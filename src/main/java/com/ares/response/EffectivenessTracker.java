package com.ares.response;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Learns how well each (policy, action) pair has worked, from what happened to the responses it caused, and makes the
 * response engine more cautious about pairs that keep being undone.
 *
 * <p>Outcomes counted, once per response (the first one wins):
 * <ul>
 *   <li>good: the action stayed in effect until it expired, or an operator approved it;</li>
 *   <li>bad: an operator rolled it back, reported its incident as a false positive, or rejected it.</li>
 * </ul>
 * Failures, limits, dry runs and rollbacks caused by another action failing say nothing about the policy and are not
 * counted. The score is the mean of a Beta distribution seeded with the configured prior, so a new pair starts neutral
 * and moves only as evidence accumulates; counts are halved past {@code maxObservations} so old history fades.
 *
 * <p>Adaptation only ever tightens: {@link #shouldEscalate} turns an automatic action into one that waits for approval.
 * It never loosens a policy, lifts a DENY or approves anything by itself, and because an approved action counts as good
 * the pair recovers on its own once operators keep approving it. Thread-safe.
 */
public class EffectivenessTracker {

    /** Prefix of the rollback reason an operator's manual rollback records (see {@code OperatorActions}). */
    static final String OPERATOR_ROLLBACK_PREFIX = "rolled back by operator";
    static final String EXPIRY_PREFIX = "expired after";
    static final String OPERATOR_REJECTION = "rejected by operator";

    /** One pair's history. */
    public record Stats(String policyId, ActionType type, double positive, double negative, double score,
                        boolean judged, boolean escalating) {
    }

    private record Key(String policyId, ActionType type) {
    }

    private static final class Counts {
        double positive;
        double negative;
    }

    private final AdaptiveConfig config;
    private final Map<Key, Counts> counts = new HashMap<>();
    private final Map<String, Key> awaiting = new LinkedHashMap<>(); // recordId -> pair, oldest first
    private final Set<String> wasAwaitingApproval = new HashSet<>();

    public EffectivenessTracker(AdaptiveConfig config) {
        this.config = config;
    }

    public boolean enabled() {
        return config.enabled();
    }

    /** Remembers which pair caused a response, so its later outcome can be credited to it. */
    public synchronized void register(String recordId, String policyId, ActionType type) {
        if (!config.enabled() || policyId == null) {
            return;
        }
        awaiting.put(recordId, new Key(policyId, type));
        while (awaiting.size() > config.maxTracked()) {
            awaiting.remove(awaiting.keySet().iterator().next());
        }
    }

    /** Takes in one audit record (every state change of every response). */
    public synchronized void accept(ResponseRecord record) {
        if (!config.enabled()) {
            return;
        }
        Key key = awaiting.get(record.recordId());
        if (key == null) {
            return;
        }
        switch (record.status()) {
            case EXECUTED -> {
                if (wasAwaitingApproval.remove(record.recordId())) {
                    settle(record, key, true); // an operator approved it
                }
            }
            case PENDING_APPROVAL -> wasAwaitingApproval.add(record.recordId());
            case ROLLED_BACK -> {
                if (blamesPolicy(record.detail())) {
                    settle(record, key, false);
                } else if (record.detail().startsWith(EXPIRY_PREFIX)) {
                    settle(record, key, true);
                }
            }
            case REJECTED -> {
                if (blamesPolicy(record.detail()) || record.detail().startsWith(OPERATOR_REJECTION)) {
                    settle(record, key, false);
                }
            }
            case SKIPPED, DRY_RUN, FAILED -> forget(record.recordId());
            default -> { }
        }
    }

    /** @return true if the reason says an operator found the response unwarranted */
    private static boolean blamesPolicy(String detail) {
        return detail.startsWith(FeedbackService.FALSE_POSITIVE_REASON) || detail.startsWith(OPERATOR_ROLLBACK_PREFIX);
    }

    private void settle(ResponseRecord record, Key key, boolean good) {
        Counts c = counts.computeIfAbsent(key, k -> new Counts());
        if (good) {
            c.positive++;
        } else {
            c.negative++;
        }
        if (c.positive + c.negative > config.maxObservations()) {
            c.positive /= 2;
            c.negative /= 2;
        }
        forget(record.recordId());
    }

    private void forget(String recordId) {
        awaiting.remove(recordId);
        wasAwaitingApproval.remove(recordId);
    }

    /** @return effectiveness in (0, 1); 0.5-ish for a pair with no history, depending on the priors */
    public synchronized double score(String policyId, ActionType type) {
        Counts c = counts.get(new Key(policyId, type));
        double pos = c == null ? 0 : c.positive;
        double neg = c == null ? 0 : c.negative;
        return (pos + config.priorPositive()) / (pos + neg + config.priorPositive() + config.priorNegative());
    }

    /** @return true if this pair has been undone often enough that its automatic actions should wait for approval */
    public synchronized boolean shouldEscalate(String policyId, ActionType type) {
        if (!config.enabled() || policyId == null) {
            return false;
        }
        Counts c = counts.get(new Key(policyId, type));
        return c != null && c.positive + c.negative >= config.minObservations()
                && score(policyId, type) < config.escalateBelow();
    }

    /** @return every pair with history, lowest score first */
    public synchronized List<Stats> snapshot() {
        List<Stats> out = new ArrayList<>();
        for (Map.Entry<Key, Counts> e : counts.entrySet()) {
            Counts c = e.getValue();
            Key k = e.getKey();
            boolean judged = c.positive + c.negative >= config.minObservations();
            double score = score(k.policyId(), k.type());
            out.add(new Stats(k.policyId(), k.type(), c.positive, c.negative, score, judged,
                    judged && score < config.escalateBelow()));
        }
        out.sort(Comparator.comparingDouble(Stats::score));
        return out;
    }
}
