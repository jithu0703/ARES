package com.ares.response;

import com.ares.detection.Alert;
import com.ares.detection.DetectionEngine;
import com.ares.detection.correlation.EntityResolver;
import com.ares.detection.correlation.Incident;
import com.ares.graph.AttackStage;
import com.ares.graph.GraphConfig;
import com.ares.response.ResponseRecord.Status;
import com.ares.response.action.ActionRequest;
import com.ares.response.action.ActionResult;
import com.ares.response.action.ResponseAction;
import com.ares.risk.AssetInventory;
import com.ares.risk.RiskAssessment;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;

/**
 * Turns risk-assessed incidents into response actions.
 *
 * <p>For each incident the {@link PolicyEngine} decides which actions run automatically and which wait for
 * approval. Each action is then resolved to concrete targets (source IPs, hosts, accounts) and passed through
 * the safeguards, in order:
 * <ol>
 *   <li>dedupe: an action on a target is attempted once per incident, so re-assessments of a growing
 *       incident only add what is new;</li>
 *   <li>guards ({@link ResponseGuard}), e.g. false-positive suppression;</li>
 *   <li>approval: escalated actions, and host isolation / process kills on assets at least
 *       {@code protectedCriticality} critical, wait for {@link #approve};</li>
 *   <li>dry-run;</li>
 *   <li>limits: concurrent actions and actions per time window.</li>
 * </ol>
 * If an action fails and {@code rollbackOnFailure} is set, the actions already executed for the same decision
 * are rolled back in reverse order and the rest are skipped. Executed actions expire after
 * {@code autoRollbackSeconds} (see {@link #sweep()}), and {@link #rollback(String)} undoes an incident's
 * actions at once and stops all further automated response to it.
 *
 * <p>Register this listener <em>after</em> the {@code RiskEngine}: it reads the incident's assessment from
 * it. Every state change lands in the audit trail. Thread-safe; actions are expected to be fast.
 */
public class ResponseOrchestrator implements DetectionEngine.Listener {

    private static final Logger logger = LoggerFactory.getLogger(ResponseOrchestrator.class);
    private static final String NO_TARGET = "-";

    private final PolicyEngine policies;
    private final Map<ActionType, ResponseAction> actions;
    private final GraphConfig graphConfig;
    private final AssetInventory inventory;
    private final EntityResolver resolver;
    private final ResponseConfig config;
    private final ProtectedAddresses protectedAddresses;
    private final Function<String, Optional<RiskAssessment>> assessments;
    private final List<ResponseGuard> guards = new CopyOnWriteArrayList<>();
    private final LongSupplier clock;
    private final Consumer<ResponseRecord> sink;
    private volatile EffectivenessTracker adaptive; // null: policies apply exactly as written

    private final Map<String, IncidentState> states = new LinkedHashMap<>(); // oldest-touched first
    private final Map<String, Pending> pending = new LinkedHashMap<>();
    private final Deque<ResponseRecord> audit = new ArrayDeque<>();
    private final Deque<Long> recent = new ArrayDeque<>(); // execution times inside the rate window
    private int activeCount;
    private long sequence;

    private static final class IncidentState {
        final Map<String, Active> active = new LinkedHashMap<>(); // execution order
        final Set<String> attempted = new HashSet<>();
        final Set<String> vetoes = new HashSet<>();
        Incident incident;
        boolean closed;
    }

    private record Active(ResponseRecord record, ActionRequest request) {
    }

    private record Pending(ResponseRecord record, ActionRequest request) {
    }

    private record Planned(ActionType type, String target, boolean escalated, String policyId, boolean learned) {
    }

    /**
     * @param assessments looks up the latest risk assessment of an incident ({@code RiskEngine::assessmentOf})
     * @param guards      consulted in order; the first veto holds back the incident's response
     * @param clock       wall-clock milliseconds, for audit times, expiry and the rate window
     * @param sink        receives every audit record as it is made; must not block. Exceptions are ignored.
     */
    public ResponseOrchestrator(PolicyEngine policies, Map<ActionType, ResponseAction> actions,
                                GraphConfig graphConfig, AssetInventory inventory, EntityResolver resolver,
                                ResponseConfig config, Function<String, Optional<RiskAssessment>> assessments,
                                List<ResponseGuard> guards, LongSupplier clock, Consumer<ResponseRecord> sink) {
        this.policies = policies;
        this.actions = Map.copyOf(actions);
        this.graphConfig = graphConfig;
        this.inventory = inventory;
        this.resolver = resolver;
        this.config = config;
        this.protectedAddresses = ProtectedAddresses.parse(config.protectedAddresses());
        this.assessments = assessments;
        this.guards.addAll(guards);
        this.clock = clock;
        this.sink = sink;
    }

    @Override
    public void onIncident(Incident incident) {
        if (!config.enabled()) {
            return;
        }
        try {
            sweep();
            assessments.apply(incident.incidentId()).ifPresent(a -> respond(incident, a));
        } catch (RuntimeException e) {
            logger.error("Response failed for incident {}", incident.incidentId(), e);
        }
    }

    /** @return the records of what this call decided, in order (also in the audit trail) */
    public synchronized List<ResponseRecord> respond(Incident incident, RiskAssessment assessment) {
        List<ResponseRecord> out = new ArrayList<>();
        IncidentState st = touch(incident.incidentId());
        st.incident = incident;
        if (st.closed) {
            return out;
        }
        ResponseContext ctx = contextOf(assessment, incident);
        Decision decision = policies.evaluate(ctx);

        List<Planned> plan = new ArrayList<>();
        EffectivenessTracker learner = adaptive;
        for (ActionType type : decision.permitted()) {
            String policyId = decision.sources().get(type);
            boolean undoneTooOften = learner != null && learner.shouldEscalate(policyId, type);
            addTargets(plan, type, undoneTooOften, undoneTooOften, policyId, incident, ctx);
        }
        for (ActionType type : decision.escalated()) {
            addTargets(plan, type, true, false, decision.sources().get(type), incident, ctx);
        }

        Optional<String> veto = plan.isEmpty() ? Optional.empty() : veto(incident, ctx);
        List<Active> done = new ArrayList<>();
        boolean aborted = false;
        for (Planned p : plan) {
            String key = key(p.type(), p.target());
            if (st.attempted.contains(key)) {
                continue;
            }
            ResponseRecord rec = newRecord(incident.incidentId(), p, decision.matched());
            if (veto.isPresent()) {
                if (st.vetoes.add(veto.get())) {
                    out.add(emit(rec.next(Status.SKIPPED, "held back: " + veto.get(), now())));
                }
                continue;
            }
            if (aborted) {
                st.attempted.add(key);
                out.add(emit(rec.next(Status.SKIPPED, "aborted: an earlier action of this decision failed", now())));
                continue;
            }
            ActionRequest request = new ActionRequest(incident.incidentId(), p.type(), p.target());
            if (p.target().equals(NO_TARGET)) {
                st.attempted.add(key);
                out.add(emit(rec.next(Status.SKIPPED, "no applicable target in this incident", now())));
            } else if (p.escalated() || isProtected(p)) {
                st.attempted.add(key);
                ResponseRecord waiting = emit(rec.next(Status.PENDING_APPROVAL, waitingReason(p), now()));
                pending.put(rec.recordId(), new Pending(waiting, request));
                out.add(waiting);
            } else if (config.dryRun()) {
                st.attempted.add(key);
                out.add(emit(rec.next(Status.DRY_RUN, "dry run: would execute", now())));
            } else {
                String limit = limitReached();
                if (limit != null) {
                    out.add(emit(rec.next(Status.SKIPPED, limit, now())));
                    continue;
                }
                st.attempted.add(key);
                ResponseRecord result = run(st, rec, request);
                out.add(result);
                if (result.status() == Status.EXECUTED) {
                    done.add(st.active.get(key));
                } else if (config.rollbackOnFailure()) {
                    aborted = true;
                    Collections.reverse(done);
                    for (Active a : done) {
                        out.add(undo(st, a, "an action of the same decision failed"));
                    }
                    done.clear();
                }
            }
        }
        trim();
        return out;
    }

    /**
     * Undoes everything the incident's actions did, declines its pending approvals and stops all further
     * automated response to it. Used for manual rollback and by the false-positive feedback.
     *
     * @return the records made, in order
     */
    public synchronized List<ResponseRecord> rollback(String incidentId, String reason) {
        List<ResponseRecord> out = new ArrayList<>();
        IncidentState st = states.computeIfAbsent(incidentId, id -> new IncidentState());
        st.closed = true;
        for (Pending p : new ArrayList<>(pending.values())) {
            if (p.record().incidentId().equals(incidentId)) {
                pending.remove(p.record().recordId());
                out.add(emit(p.record().next(Status.REJECTED, reason, now())));
            }
        }
        List<Active> reversed = new ArrayList<>(st.active.values());
        Collections.reverse(reversed);
        for (Active a : reversed) {
            out.add(undo(st, a, reason));
        }
        trim();
        return out;
    }

    /** Rolls back executed actions that have outlived {@code autoRollbackSeconds}. */
    public synchronized List<ResponseRecord> sweep() {
        List<ResponseRecord> out = new ArrayList<>();
        if (config.autoRollbackSeconds() == 0) {
            return out;
        }
        long now = now();
        long ttl = config.autoRollbackSeconds() * 1000;
        for (IncidentState st : states.values()) {
            for (Active a : new ArrayList<>(st.active.values())) {
                if (now - a.record().timestamp() >= ttl) {
                    out.add(undo(st, a, "expired after " + config.autoRollbackSeconds() + "s"));
                }
            }
        }
        return out;
    }

    /** Runs a pending action on an operator's say-so. Empty if the id is not pending. */
    public synchronized Optional<ResponseRecord> approve(String recordId) {
        Pending p = pending.remove(recordId);
        if (p == null) {
            return Optional.empty();
        }
        IncidentState st = touch(p.record().incidentId());
        if (st.closed) {
            return Optional.of(emit(p.record().next(Status.REJECTED, "incident was rolled back", now())));
        }
        return Optional.of(run(st, p.record(), p.request()));
    }

    /** Declines a pending action. Empty if the id is not pending. */
    public synchronized Optional<ResponseRecord> reject(String recordId) {
        Pending p = pending.remove(recordId);
        return p == null ? Optional.empty() : Optional.of(emit(p.record().next(Status.REJECTED, "rejected by operator", now())));
    }

    public synchronized List<ResponseRecord> pending() {
        List<ResponseRecord> out = new ArrayList<>();
        pending.values().forEach(p -> out.add(p.record()));
        return out;
    }

    /** @return the incident's executed actions still in effect, in execution order */
    public synchronized List<ResponseRecord> active(String incidentId) {
        IncidentState st = states.get(incidentId);
        List<ResponseRecord> out = new ArrayList<>();
        if (st != null) {
            st.active.values().forEach(a -> out.add(a.record()));
        }
        return out;
    }

    /**
     * Lets the orchestrator learn from outcomes: an automatic action whose (policy, action) pair the tracker finds
     * ineffective waits for approval instead. Pass null to apply policies exactly as written.
     */
    public void setAdaptive(EffectivenessTracker tracker) {
        this.adaptive = tracker;
    }

    /** Adds a veto consulted before any action of an incident runs. */
    public void addGuard(ResponseGuard guard) {
        guards.add(guard);
    }

    /** @return the latest snapshot of the incident as the orchestrator saw it, if it is still remembered */
    public synchronized Optional<Incident> incidentOf(String incidentId) {
        IncidentState st = states.get(incidentId);
        return st == null ? Optional.empty() : Optional.ofNullable(st.incident);
    }

    public synchronized int activeCount() {
        return activeCount;
    }

    public synchronized boolean isClosed(String incidentId) {
        IncidentState st = states.get(incidentId);
        return st != null && st.closed;
    }

    /** @return the audit trail, oldest first (bounded by {@code maxAuditRecords}) */
    public synchronized List<ResponseRecord> audit() {
        return new ArrayList<>(audit);
    }

    // ---- internals ----

    private ResponseContext contextOf(RiskAssessment a, Incident incident) {
        Set<AttackStage> stages = new LinkedHashSet<>();
        incident.ruleIds().forEach(r -> stages.add(graphConfig.stageFor(r)));
        String assetType = inventory.find(a.targetEntity()).map(AssetInventory.Asset::type).orElse(null);
        return new ResponseContext(incident.incidentId(), a.score(), a.level(), incident.severity(),
                incident.ruleIds(), stages, a.pathLength(), a.pathConfidence(), a.targetEntity(), assetType,
                a.criticality());
    }

    private Optional<String> veto(Incident incident, ResponseContext ctx) {
        for (ResponseGuard g : guards) {
            Optional<String> reason = g.veto(incident, ctx);
            if (reason.isPresent()) {
                return reason;
            }
        }
        return Optional.empty();
    }

    private void addTargets(List<Planned> plan, ActionType type, boolean escalated, boolean learned, String policyId,
                            Incident incident, ResponseContext ctx) {
        List<String> targets = targetsFor(type, incident, ctx);
        if (targets.isEmpty()) {
            plan.add(new Planned(type, NO_TARGET, escalated, policyId, learned));
        }
        targets.forEach(t -> plan.add(new Planned(type, t, escalated, policyId, learned)));
    }

    private String waitingReason(Planned p) {
        if (p.learned()) {
            return "approval required: " + p.policyId() + " / " + p.type() + " has often been undone (effectiveness "
                    + String.format("%.2f", adaptive.score(p.policyId(), p.type())) + ")";
        }
        return p.escalated() ? "policy requires approval" : "protected asset requires approval";
    }

    private List<String> targetsFor(ActionType type, Incident incident, ResponseContext ctx) {
        Set<String> out = new LinkedHashSet<>();
        switch (type) {
            case BLOCK_IP, RATE_LIMIT -> {
                // attackers only: an internal asset is contained by isolating it, not by blocking its address
                for (Alert a : incident.alerts()) {
                    String ip = a.entities().get("srcIp");
                    String key = resolver.resolveAttribute("srcIp", ip);
                    String blockable = key != null && key.startsWith("ip:") ? TargetAddress.blockable(ip, protectedAddresses) : null;
                    if (blockable != null) {
                        out.add(blockable);
                    }
                }
                if ("ip".equals(ctx.targetKind())) {
                    String blockable = TargetAddress.blockable(valueOf(ctx.targetEntity()), protectedAddresses);
                    if (blockable != null) {
                        out.add(blockable);
                    }
                }
            }
            case ISOLATE_HOST, KILL_PROCESS -> {
                if (isKind(ctx.targetEntity(), "asset", "host")) {
                    out.add(valueOf(ctx.targetEntity()));
                } else {
                    incident.entityKeys().stream().filter(k -> isKind(k, "asset", "host"))
                            .forEach(k -> out.add(valueOf(k)));
                }
            }
            case DISABLE_ACCOUNT, FORCE_PASSWORD_RESET -> {
                incident.entityKeys().stream().filter(k -> isKind(k, "user")).forEach(k -> out.add(valueOf(k)));
                if (out.isEmpty() && isKind(ctx.targetEntity(), "user")) {
                    out.add(valueOf(ctx.targetEntity()));
                }
            }
        }
        return new ArrayList<>(out);
    }

    private static boolean isKind(String entityKey, String... kinds) {
        int i = entityKey.indexOf(':');
        String kind = i < 0 ? entityKey : entityKey.substring(0, i);
        for (String k : kinds) {
            if (k.equals(kind)) {
                return true;
            }
        }
        return false;
    }

    private static String valueOf(String entityKey) {
        return entityKey.substring(entityKey.indexOf(':') + 1);
    }

    private boolean isProtected(Planned p) {
        return (p.type() == ActionType.ISOLATE_HOST || p.type() == ActionType.KILL_PROCESS)
                && inventory.find("asset:" + p.target())
                .filter(a -> a.criticality() >= config.protectedCriticality()).isPresent();
    }

    /** @return why no further action may start now, or null */
    private String limitReached() {
        long now = now();
        long windowMs = config.windowSeconds() * 1000;
        while (!recent.isEmpty() && now - recent.peekFirst() >= windowMs) {
            recent.removeFirst();
        }
        if (activeCount >= config.maxActive()) {
            return "limit reached: " + config.maxActive() + " actions already in effect";
        }
        if (recent.size() >= config.maxPerWindow()) {
            return "limit reached: " + config.maxPerWindow() + " actions in the last " + config.windowSeconds() + "s";
        }
        return null;
    }

    private ResponseRecord run(IncidentState st, ResponseRecord rec, ActionRequest request) {
        ResponseAction action = actions.get(request.type());
        ActionResult result;
        if (action == null) {
            result = ActionResult.failed("no implementation for " + request.type());
        } else {
            try {
                result = action.execute(request);
            } catch (RuntimeException e) {
                result = ActionResult.failed(request.type() + " threw " + e);
            }
        }
        if (!result.ok()) {
            return emit(rec.next(Status.FAILED, result.detail(), now()));
        }
        ResponseRecord executed = emit(rec.next(Status.EXECUTED, result.detail(), now()));
        if (st.active.put(key(request.type(), request.target()), new Active(executed, request)) == null) {
            activeCount++;
        }
        recent.addLast(executed.timestamp());
        return executed;
    }

    private ResponseRecord undo(IncidentState st, Active a, String reason) {
        ActionRequest request = a.request();
        ActionResult result;
        ResponseAction action = actions.get(request.type());
        if (action == null) {
            result = ActionResult.failed("no implementation for " + request.type());
        } else {
            try {
                result = action.rollback(request);
            } catch (RuntimeException e) {
                result = ActionResult.failed("rollback of " + request.type() + " threw " + e);
            }
        }
        if (!result.ok()) {
            return emit(a.record().next(Status.ROLLBACK_FAILED, reason + "; " + result.detail(), now()));
        }
        if (st.active.remove(key(request.type(), request.target())) != null) {
            activeCount--;
        }
        return emit(a.record().next(Status.ROLLED_BACK, reason + "; " + result.detail(), now()));
    }

    private ResponseRecord newRecord(String incidentId, Planned p, List<String> policyIds) {
        ResponseRecord rec = new ResponseRecord("rsp-" + (++sequence), incidentId, p.type(), p.target(), Status.SKIPPED,
                "", now(), policyIds);
        EffectivenessTracker learner = adaptive;
        if (learner != null) {
            learner.register(rec.recordId(), p.policyId(), p.type());
        }
        return rec;
    }

    private ResponseRecord emit(ResponseRecord r) {
        audit.addLast(r);
        while (audit.size() > config.maxAuditRecords()) {
            audit.removeFirst();
        }
        logger.info("RESPONSE {} incident {} {} {} - {}", r.status(), r.incidentId(), r.type(), r.target(), r.detail());
        EffectivenessTracker learner = adaptive;
        if (learner != null) {
            learner.accept(r);
        }
        try {
            sink.accept(r);
        } catch (RuntimeException e) {
            logger.warn("Response sink failed", e);
        }
        return r;
    }

    private IncidentState touch(String incidentId) {
        IncidentState st = states.remove(incidentId);
        if (st == null) {
            st = new IncidentState();
        }
        states.put(incidentId, st);
        return st;
    }

    /** Forgets the oldest incidents beyond the bound, undoing their actions first so nothing lingers. */
    private void trim() {
        while (states.size() > config.maxTrackedIncidents()) {
            Map.Entry<String, IncidentState> eldest = states.entrySet().iterator().next();
            List<Active> reversed = new ArrayList<>(eldest.getValue().active.values());
            Collections.reverse(reversed);
            reversed.forEach(a -> undo(eldest.getValue(), a, "incident evicted from the response history"));
            pending.values().removeIf(p -> p.record().incidentId().equals(eldest.getKey()));
            states.remove(eldest.getKey());
        }
    }

    private long now() {
        return clock.getAsLong();
    }

    private static String key(ActionType type, String target) {
        return type + "|" + target;
    }
}
