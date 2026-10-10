package com.ares.response;

import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.ares.detection.correlation.EntityResolver;
import com.ares.detection.correlation.Incident;
import com.ares.graph.GraphConfig;
import com.ares.response.ResponseRecord.Status;
import com.ares.response.action.ActionCatalog;
import com.ares.response.action.SimulatedEnvironment;
import com.ares.risk.AssetInventory;
import com.ares.risk.RiskAssessment;
import com.ares.risk.RiskLevel;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ResponseOrchestratorTest {

    private static final long T0 = 1_700_000_000_000L;

    private final SimulatedEnvironment env = new SimulatedEnvironment();
    private final AtomicLong clock = new AtomicLong(T0);
    private final List<ResponseRecord> sunk = new ArrayList<>();
    private final Map<String, RiskAssessment> assessmentById = new java.util.HashMap<>();
    private final List<ResponseGuard> guards = new ArrayList<>();
    private final AssetInventory inventory = new AssetInventory();
    private final EntityResolver resolver = new EntityResolver();

    ResponseOrchestratorTest() {
        inventory.register(new AssetInventory.Asset("ws-1", "WORKSTATION", 0.6));
        inventory.register(new AssetInventory.Asset("srv-1", "SERVER", 0.9));
        inventory.register(new AssetInventory.Asset("fw-1", "FIREWALL", 0.8));
        resolver.register("ws-1", "ws-1", "10.0.0.5");
        resolver.register("srv-1", "srv-1", "10.0.0.9");
        resolver.register("fw-1", "fw-1", "10.0.0.1");
    }

    private ResponseConfig config(boolean dryRun, long autoRollbackSeconds, boolean rollbackOnFailure,
                                  int maxActive, int maxPerWindow, int maxIncidents) {
        return new ResponseConfig(true, dryRun, "policies/default-policies.conf", autoRollbackSeconds,
                rollbackOnFailure, 0.85, maxActive, maxPerWindow, 60, maxIncidents, 1000);
    }

    private ResponseConfig config() {
        return config(false, 3600, true, 100, 100, 100);
    }

    private ResponseOrchestrator orchestrator(ResponseConfig config, List<Policy> policies) {
        return new ResponseOrchestrator(new PolicyEngine(policies), ActionCatalog.simulated(env),
                GraphConfig.load(), inventory, resolver, config, id -> Optional.ofNullable(assessmentById.get(id)),
                guards, clock::get, sunk::add);
    }

    private ResponseOrchestrator orchestrator(ResponseConfig config) {
        return orchestrator(config, PolicyLoader.loadResource("policies/default-policies.conf"));
    }

    private static Incident incident(String id, Severity sev, Set<String> entityKeys, Set<String> ruleIds,
                                     String srcIp) {
        Alert alert = Alert.create(T0, "rule", ruleIds.iterator().next(), sev, 1, "test",
                srcIp == null ? Map.of() : Map.of("srcIp", srcIp), List.of());
        return new Incident(id, entityKeys, T0, T0, sev, List.of(alert), 1, Set.of("rule"), ruleIds, true);
    }

    private static RiskAssessment assessment(String incidentId, RiskLevel level, String target, double criticality,
                                             int pathLength) {
        double score = switch (level) {
            case LOW -> 10;
            case MEDIUM -> 30;
            case HIGH -> 60;
            case CRITICAL -> 90;
        };
        return new RiskAssessment(incidentId, T0, score, level, target, 5, criticality, Severity.HIGH, pathLength,
                0.8, 0.7, 0.7);
    }

    private Incident scanner(String id) {
        assessmentById.put(id, assessment(id, RiskLevel.HIGH, "ip:203.0.113.5", 0.5, 1));
        return incident(id, Severity.HIGH, Set.of("ip:203.0.113.5"), Set.of("NET-001"), "203.0.113.5");
    }

    private Incident workstationAttack(String id) {
        assessmentById.put(id, assessment(id, RiskLevel.HIGH, "asset:ws-1", 0.6, 3));
        return incident(id, Severity.HIGH, Set.of("asset:ws-1"), Set.of("HOST-004"), null);
    }

    private static List<Status> statuses(List<ResponseRecord> records) {
        return records.stream().map(ResponseRecord::status).toList();
    }

    // ---- executing ----

    @Test
    void blocksAHighRiskExternalScanner() {
        ResponseOrchestrator o = orchestrator(config());
        Incident i = scanner("i1");

        List<ResponseRecord> out = o.respond(i, assessmentById.get("i1"));

        assertTrue(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
        assertTrue(statuses(out).stream().allMatch(s -> s == Status.EXECUTED), out.toString());
        assertEquals(out.size(), o.activeCount());
        assertEquals(out, sunk);
        assertEquals("RSP-001", out.get(0).policyIds().get(0));
    }

    @Test
    void reassessmentOnlyAddsWhatIsNew() {
        ResponseOrchestrator o = orchestrator(config());
        Incident i = scanner("i1");
        o.respond(i, assessmentById.get("i1"));
        int audited = o.audit().size();

        List<ResponseRecord> again = o.respond(i, assessmentById.get("i1"));

        assertTrue(again.isEmpty());
        assertEquals(audited, o.audit().size());
    }

    @Test
    void workstationUnderMultiStepAttackIsContained() {
        ResponseOrchestrator o = orchestrator(config());
        Incident i = workstationAttack("i1");

        o.respond(i, assessmentById.get("i1"));

        assertTrue(env.isApplied(ActionType.KILL_PROCESS, "ws-1"));
        assertTrue(env.isApplied(ActionType.ISOLATE_HOST, "ws-1"));
    }

    @Test
    void accountActionsTargetTheIncidentsUsers() {
        assessmentById.put("i1", assessment("i1", RiskLevel.HIGH, "user:alice", 0.5, 2));
        Incident i = incident("i1", Severity.HIGH, Set.of("user:alice", "ip:198.51.100.2"), Set.of("AUTH-001"),
                "198.51.100.2");
        ResponseOrchestrator o = orchestrator(config());

        o.respond(i, assessmentById.get("i1"));

        assertTrue(env.isApplied(ActionType.DISABLE_ACCOUNT, "alice"));
        assertTrue(env.isApplied(ActionType.FORCE_PASSWORD_RESET, "alice"));
    }

    @Test
    void internalAssetsAreNeverBlockedByAddress() {
        List<Policy> blockAll = PolicyLoader.fromConfig(ConfigFactory.parseString(
                "policies = [{ id = B, effect = PERMIT, actions = [BLOCK_IP] }]"));
        assessmentById.put("i1", assessment("i1", RiskLevel.HIGH, "asset:ws-1", 0.6, 1));
        Incident i = incident("i1", Severity.HIGH, Set.of("asset:ws-1"), Set.of("HOST-004"), "10.0.0.5");
        ResponseOrchestrator o = orchestrator(config(), blockAll);

        List<ResponseRecord> out = o.respond(i, assessmentById.get("i1"));

        assertEquals(List.of(Status.SKIPPED), statuses(out));
        assertTrue(env.targets(ActionType.BLOCK_IP).isEmpty());
    }

    @Test
    void networkDevicesAreNeverIsolatedEvenWhenAnotherPolicyPermitsIt() {
        List<Policy> policies = new ArrayList<>(PolicyLoader.loadResource("policies/default-policies.conf"));
        policies.addAll(PolicyLoader.fromConfig(ConfigFactory.parseString(
                "policies = [{ id = X, effect = PERMIT, priority = 1, actions = [ISOLATE_HOST] }]")));
        assessmentById.put("i1", assessment("i1", RiskLevel.CRITICAL, "asset:fw-1", 0.8, 3));
        Incident i = incident("i1", Severity.CRITICAL, Set.of("asset:fw-1"), Set.of("NET-001"), "203.0.113.5");
        ResponseOrchestrator o = orchestrator(config(), policies);

        o.respond(i, assessmentById.get("i1"));

        assertFalse(env.isApplied(ActionType.ISOLATE_HOST, "fw-1"));
        assertTrue(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5")); // the attacker is still blocked
    }

    // ---- approval ----

    @Test
    void serverIsolationWaitsForApproval() {
        assessmentById.put("i1", assessment("i1", RiskLevel.CRITICAL, "asset:srv-1", 0.9, 3));
        Incident i = incident("i1", Severity.CRITICAL, Set.of("asset:srv-1"), Set.of("HOST-004"), null);
        ResponseOrchestrator o = orchestrator(config());

        List<ResponseRecord> out = o.respond(i, assessmentById.get("i1"));

        assertTrue(statuses(out).stream().allMatch(s -> s == Status.PENDING_APPROVAL), out.toString());
        assertFalse(env.isApplied(ActionType.ISOLATE_HOST, "srv-1"));
        assertEquals(out.size(), o.pending().size());
    }

    @Test
    void approvingRunsTheActionAndRejectingDropsIt() {
        assessmentById.put("i1", assessment("i1", RiskLevel.CRITICAL, "asset:srv-1", 0.9, 3));
        Incident i = incident("i1", Severity.CRITICAL, Set.of("asset:srv-1"), Set.of("HOST-004"), null);
        ResponseOrchestrator o = orchestrator(config());
        List<ResponseRecord> out = o.respond(i, assessmentById.get("i1"));
        ResponseRecord isolate = out.stream().filter(r -> r.type() == ActionType.ISOLATE_HOST).findFirst().orElseThrow();
        ResponseRecord kill = out.stream().filter(r -> r.type() == ActionType.KILL_PROCESS).findFirst().orElseThrow();

        ResponseRecord approved = o.approve(isolate.recordId()).orElseThrow();
        ResponseRecord rejected = o.reject(kill.recordId()).orElseThrow();

        assertEquals(Status.EXECUTED, approved.status());
        assertTrue(env.isApplied(ActionType.ISOLATE_HOST, "srv-1"));
        assertEquals(Status.REJECTED, rejected.status());
        assertFalse(env.isApplied(ActionType.KILL_PROCESS, "srv-1"));
        assertTrue(o.pending().isEmpty());
        assertTrue(o.approve(isolate.recordId()).isEmpty());
    }

    @Test
    void protectedAssetsNeedApprovalEvenWhenAPolicyPermits() {
        List<Policy> permitIsolate = PolicyLoader.fromConfig(ConfigFactory.parseString(
                "policies = [{ id = P, effect = PERMIT, actions = [ISOLATE_HOST] }]"));
        assessmentById.put("i1", assessment("i1", RiskLevel.HIGH, "asset:srv-1", 0.9, 2));
        Incident i = incident("i1", Severity.HIGH, Set.of("asset:srv-1"), Set.of("HOST-004"), null);
        ResponseOrchestrator o = orchestrator(config(), permitIsolate);

        List<ResponseRecord> out = o.respond(i, assessmentById.get("i1"));

        assertEquals(List.of(Status.PENDING_APPROVAL), statuses(out));
        assertTrue(out.get(0).detail().contains("protected"));
    }

    @Test
    void approvingAfterRollbackIsRejected() {
        assessmentById.put("i1", assessment("i1", RiskLevel.CRITICAL, "asset:srv-1", 0.9, 3));
        Incident i = incident("i1", Severity.CRITICAL, Set.of("asset:srv-1"), Set.of("HOST-004"), null);
        ResponseOrchestrator o = orchestrator(config());
        ResponseRecord waiting = o.respond(i, assessmentById.get("i1")).get(0);

        o.rollback("i1", "operator");

        assertTrue(o.pending().isEmpty());
        assertTrue(o.approve(waiting.recordId()).isEmpty());
        assertFalse(env.isApplied(waiting.type(), "srv-1"));
    }

    // ---- dry run ----

    @Test
    void dryRunAuditsButDoesNothing() {
        ResponseOrchestrator o = orchestrator(config(true, 3600, true, 100, 100, 100));
        Incident i = scanner("i1");

        List<ResponseRecord> out = o.respond(i, assessmentById.get("i1"));

        assertTrue(statuses(out).stream().allMatch(s -> s == Status.DRY_RUN), out.toString());
        assertTrue(env.targets(ActionType.BLOCK_IP).isEmpty());
        assertEquals(0, o.activeCount());
    }

    // ---- failure and rollback ----

    @Test
    void failureRollsBackEarlierActionsOfTheDecision() {
        env.failExecute(ActionType.ISOLATE_HOST, "ws-1"); // RSP-004 runs KILL_PROCESS first, then ISOLATE_HOST
        ResponseOrchestrator o = orchestrator(config());
        Incident i = workstationAttack("i1");

        List<ResponseRecord> out = o.respond(i, assessmentById.get("i1"));

        assertEquals(List.of(Status.EXECUTED, Status.FAILED, Status.ROLLED_BACK), statuses(out));
        assertFalse(env.isApplied(ActionType.KILL_PROCESS, "ws-1"));
        assertEquals(0, o.activeCount());
    }

    @Test
    void failureKeepsEarlierActionsWhenRollbackOnFailureIsOff() {
        env.failExecute(ActionType.ISOLATE_HOST, "ws-1");
        ResponseOrchestrator o = orchestrator(config(false, 3600, false, 100, 100, 100));
        Incident i = workstationAttack("i1");

        List<ResponseRecord> out = o.respond(i, assessmentById.get("i1"));

        assertEquals(List.of(Status.EXECUTED, Status.FAILED), statuses(out));
        assertTrue(env.isApplied(ActionType.KILL_PROCESS, "ws-1"));
        assertEquals(1, o.activeCount());
    }

    @Test
    void manualRollbackUndoesEverythingInReverseAndClosesTheIncident() {
        ResponseOrchestrator o = orchestrator(config());
        Incident i = workstationAttack("i1");
        o.respond(i, assessmentById.get("i1"));

        List<ResponseRecord> out = o.rollback("i1", "operator request");

        assertEquals(List.of(ActionType.ISOLATE_HOST, ActionType.KILL_PROCESS),
                out.stream().map(ResponseRecord::type).toList());
        assertTrue(statuses(out).stream().allMatch(s -> s == Status.ROLLED_BACK));
        assertTrue(env.targets(ActionType.ISOLATE_HOST).isEmpty());
        assertTrue(o.isClosed("i1"));
        assertTrue(o.respond(i, assessmentById.get("i1")).isEmpty());
    }

    @Test
    void failedRollbackStaysActiveAndCanBeRetried() {
        ResponseOrchestrator o = orchestrator(config());
        Incident i = scanner("i1");
        o.respond(i, assessmentById.get("i1"));
        env.failRollback(ActionType.BLOCK_IP, null);

        List<ResponseRecord> first = o.rollback("i1", "fp");
        assertTrue(statuses(first).contains(Status.ROLLBACK_FAILED));
        assertTrue(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
        assertTrue(o.activeCount() > 0);

        env.clearFailures();
        o.rollback("i1", "fp again");
        assertFalse(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
        assertEquals(0, o.activeCount());
    }

    @Test
    void actionsExpireAfterTheAutoRollbackWindow() {
        ResponseOrchestrator o = orchestrator(config(false, 600, true, 100, 100, 100));
        Incident i = scanner("i1");
        o.respond(i, assessmentById.get("i1"));

        clock.addAndGet(599_000);
        assertTrue(o.sweep().isEmpty());
        clock.addAndGet(1_000);
        List<ResponseRecord> expired = o.sweep();

        assertFalse(expired.isEmpty());
        assertTrue(statuses(expired).stream().allMatch(s -> s == Status.ROLLED_BACK));
        assertTrue(expired.get(0).detail().contains("expired"));
        assertFalse(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
        assertEquals(0, o.activeCount());
    }

    @Test
    void zeroAutoRollbackKeepsActionsForever() {
        ResponseOrchestrator o = orchestrator(config(false, 0, true, 100, 100, 100));
        o.respond(scanner("i1"), assessmentById.get("i1"));

        clock.addAndGet(10_000_000_000L);

        assertTrue(o.sweep().isEmpty());
        assertTrue(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
    }

    // ---- limits, guards, bounds ----

    @Test
    void rateLimitSkipsExcessActionsAndRetriesLater() {
        ResponseOrchestrator o = orchestrator(config(false, 3600, true, 100, 1, 100));
        Incident i = scanner("i1"); // BLOCK_IP and RATE_LIMIT both apply

        List<ResponseRecord> first = o.respond(i, assessmentById.get("i1"));
        assertEquals(List.of(Status.EXECUTED, Status.SKIPPED), statuses(first));
        assertTrue(first.get(1).detail().contains("limit"));

        clock.addAndGet(61_000);
        List<ResponseRecord> later = o.respond(i, assessmentById.get("i1"));
        assertEquals(List.of(Status.EXECUTED), statuses(later));
        assertEquals(2, o.activeCount());
    }

    @Test
    void concurrentActionCapSkipsFurtherActions() {
        ResponseOrchestrator o = orchestrator(config(false, 3600, true, 1, 100, 100));

        List<ResponseRecord> out = o.respond(scanner("i1"), assessmentById.get("i1"));

        assertEquals(List.of(Status.EXECUTED, Status.SKIPPED), statuses(out));
        assertEquals(1, o.activeCount());
    }

    @Test
    void aGuardVetoHoldsBackResponseAndIsReportedOnce() {
        guards.add((incident, ctx) -> Optional.of("maintenance window"));
        ResponseOrchestrator o = orchestrator(config());
        Incident i = scanner("i1");

        List<ResponseRecord> first = o.respond(i, assessmentById.get("i1"));
        List<ResponseRecord> second = o.respond(i, assessmentById.get("i1"));

        assertEquals(List.of(Status.SKIPPED), statuses(first).stream().distinct().toList());
        assertTrue(first.get(0).detail().contains("maintenance window"));
        assertTrue(second.isEmpty());
        assertEquals(0, o.activeCount());
        assertTrue(env.targets(ActionType.BLOCK_IP).isEmpty());
    }

    @Test
    void oldestIncidentIsRolledBackWhenHistoryOverflows() {
        ResponseOrchestrator o = orchestrator(config(false, 3600, true, 100, 100, 1));
        o.respond(scanner("i1"), assessmentById.get("i1"));
        assertTrue(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));

        assessmentById.put("i2", assessment("i2", RiskLevel.HIGH, "ip:198.51.100.9", 0.5, 1));
        Incident second = incident("i2", Severity.HIGH, Set.of("ip:198.51.100.9"), Set.of("NET-001"), "198.51.100.9");
        o.respond(second, assessmentById.get("i2"));

        assertFalse(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
        assertTrue(env.isApplied(ActionType.BLOCK_IP, "198.51.100.9"));
        assertTrue(o.active("i1").isEmpty());
    }

    @Test
    void sharedBlockSurvivesOneIncidentsRollback() {
        ResponseOrchestrator o = orchestrator(config());
        o.respond(scanner("i1"), assessmentById.get("i1"));
        o.respond(scanner("i2"), assessmentById.get("i2"));

        o.rollback("i1", "fp");

        assertTrue(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
        assertEquals(Set.of("i2"), env.holdersOf(ActionType.BLOCK_IP, "203.0.113.5"));
    }

    // ---- listener entry point ----

    @Test
    void onIncidentLooksUpTheAssessment() {
        ResponseOrchestrator o = orchestrator(config());

        o.onIncident(scanner("i1"));

        assertTrue(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
    }

    @Test
    void onIncidentWithoutAnAssessmentDoesNothing() {
        ResponseOrchestrator o = orchestrator(config());
        Incident i = scanner("i1");
        assessmentById.clear();

        o.onIncident(i);

        assertTrue(o.audit().isEmpty());
    }

    @Test
    void disabledOrchestratorIgnoresIncidents() {
        ResponseConfig base = config();
        ResponseConfig off = new ResponseConfig(false, base.dryRun(), base.policiesResource(),
                base.autoRollbackSeconds(), base.rollbackOnFailure(), base.protectedCriticality(), base.maxActive(),
                base.maxPerWindow(), base.windowSeconds(), base.maxTrackedIncidents(), base.maxAuditRecords());
        ResponseOrchestrator o = orchestrator(off);

        o.onIncident(scanner("i1"));

        assertTrue(o.audit().isEmpty());
        assertTrue(env.targets(ActionType.BLOCK_IP).isEmpty());
    }

    @Test
    void auditTrailIsBounded() {
        ResponseConfig base = config();
        ResponseConfig small = new ResponseConfig(true, false, base.policiesResource(), 3600, true, 0.85, 100, 100,
                60, 100, 2);
        ResponseOrchestrator o = orchestrator(small);

        o.respond(workstationAttack("i1"), assessmentById.get("i1")); // two actions, then rollback adds two more
        o.rollback("i1", "x");

        assertEquals(2, o.audit().size());
    }

    @Test
    void protectedAddressesAreNeverBlockedOrRateLimited() {
        ResponseConfig base = config();
        ResponseConfig protectedCfg = new ResponseConfig(true, false, base.policiesResource(), 3600, true, 0.85, 100,
                100, 60, 100, 1000, List.of("203.0.113.0/24"));
        ResponseOrchestrator o = orchestrator(protectedCfg);

        o.respond(scanner("i1"), assessmentById.get("i1")); // scanner is 203.0.113.5, inside the protected range

        assertTrue(env.targets(ActionType.BLOCK_IP).isEmpty());
        assertTrue(env.targets(ActionType.RATE_LIMIT).isEmpty());
    }

    @Test
    void addressesOutsideTheProtectedListAreStillBlocked() {
        ResponseConfig base = config();
        ResponseConfig protectedCfg = new ResponseConfig(true, false, base.policiesResource(), 3600, true, 0.85, 100,
                100, 60, 100, 1000, List.of("198.51.100.0/24", "203.0.113.6"));
        ResponseOrchestrator o = orchestrator(protectedCfg);

        o.respond(scanner("i1"), assessmentById.get("i1"));

        assertTrue(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
    }

    // ---- adaptive policies ----

    private ResponseOrchestrator learning() {
        ResponseOrchestrator o = orchestrator(config());
        o.setAdaptive(new EffectivenessTracker(new AdaptiveConfig(true, 2, 0.35, 2, 2, 200, 100)));
        return o;
    }

    private void blockAndUndoByOperator(ResponseOrchestrator o, String incidentId) {
        o.respond(scanner(incidentId), assessmentById.get(incidentId));
        o.rollback(incidentId, "rolled back by operator");
    }

    @Test
    void anActionOperatorsKeepUndoingStopsRunningUnattended() {
        ResponseOrchestrator o = learning();
        blockAndUndoByOperator(o, "i1");
        blockAndUndoByOperator(o, "i2");

        List<ResponseRecord> out = o.respond(scanner("i3"), assessmentById.get("i3"));

        ResponseRecord block = out.stream().filter(r -> r.type() == ActionType.BLOCK_IP).findFirst().orElseThrow();
        assertEquals(Status.PENDING_APPROVAL, block.status());
        assertTrue(block.detail().contains("RSP-001"), block.detail());
        assertFalse(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
    }

    @Test
    void approvingTheProposalsRestoresAutomaticResponse() {
        ResponseOrchestrator o = learning();
        blockAndUndoByOperator(o, "i1");
        blockAndUndoByOperator(o, "i2");
        for (String id : List.of("i3", "i4", "i5")) {
            o.respond(scanner(id), assessmentById.get(id));
            o.pending().stream().filter(r -> r.type() == ActionType.BLOCK_IP).forEach(r -> o.approve(r.recordId()));
            o.rollback(id, "expired after 1s"); // each stood until it expired
        }

        List<ResponseRecord> out = o.respond(scanner("i6"), assessmentById.get("i6"));

        assertEquals(Status.EXECUTED, out.stream().filter(r -> r.type() == ActionType.BLOCK_IP).findFirst()
                .orElseThrow().status());
    }

    @Test
    void withoutAFailingHistoryOrWhenOffNothingChanges() {
        ResponseOrchestrator fresh = learning();
        assertEquals(Status.EXECUTED, fresh.respond(scanner("i1"), assessmentById.get("i1")).stream()
                .filter(r -> r.type() == ActionType.BLOCK_IP).findFirst().orElseThrow().status());

        ResponseOrchestrator off = orchestrator(config()); // no tracker set
        blockAndUndoByOperator(off, "j1");
        blockAndUndoByOperator(off, "j2");
        assertEquals(Status.EXECUTED, off.respond(scanner("j3"), assessmentById.get("j3")).stream()
                .filter(r -> r.type() == ActionType.BLOCK_IP).findFirst().orElseThrow().status());
    }

    @Test
    void adaptationNeverLiftsADeny() {
        ResponseOrchestrator o = learning();
        // a firewall as the victim: RSP-006 denies isolating it, whatever the history says
        assessmentById.put("f1", assessment("f1", RiskLevel.HIGH, "asset:fw-1", 0.8, 3));
        Incident i = incident("f1", Severity.HIGH, Set.of("asset:fw-1"), Set.of("HOST-004"), null);

        o.respond(i, assessmentById.get("f1"));

        assertTrue(o.audit().stream().noneMatch(r -> r.type() == ActionType.ISOLATE_HOST
                && (r.status() == Status.EXECUTED || r.status() == Status.PENDING_APPROVAL)));
    }

    @Test
    void configIsLoadedAndValidated() {
        ResponseConfig c = ResponseConfig.load();
        assertTrue(c.enabled());
        assertEquals("policies/default-policies.conf", c.policiesResource());
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> config(false, -1, true, 1, 1, 1));
    }
}
