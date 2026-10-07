package com.ares.detection.rule;

import com.ares.detection.Alert;
import com.ares.detection.DetectionConfig;
import com.ares.detection.Detector;
import com.ares.detection.EventEntities;
import com.ares.event.NormalizationService.NormalizedEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Signature-based detector. Evaluates every enabled {@link Rule} against each event.
 *
 * <p>Threshold rules keep, per rule and group, the hits seen inside the sliding window. Because a group
 * is cleared as soon as it fires and holds at most one entry per distinct key, its state never exceeds
 * {@code threshold.count} entries. The number of tracked groups per rule is capped (least recently used
 * evicted first) so a flood of unique sources cannot exhaust memory.
 *
 * <p>Windows use event time, tolerate out-of-order events, and are evaluated per group.
 * {@link #process} is single-threaded; {@link #reload} may be called from any thread.
 */
public class RuleDetector implements Detector {

    private static final Logger logger = LoggerFactory.getLogger(RuleDetector.class);
    static final int MAX_GROUPS_PER_RULE = 10_000;

    private record Hit(long timestamp, String eventId) {
    }

    /** Hits for one group, keyed by the distinct value (or event id for plain count rules). */
    private static final class GroupState {
        final Map<String, Hit> hits = new LinkedHashMap<>();
        long latest = Long.MIN_VALUE;
    }

    private volatile List<Rule> rules;
    private List<Rule> appliedRules = List.of();
    private final Map<String, Map<String, GroupState>> state = new HashMap<>();

    public RuleDetector(List<Rule> rules) {
        this.rules = enabledOnly(rules);
    }

    /** Builds a detector from the rule resource named in the configuration. */
    public static RuleDetector fromConfig(DetectionConfig config) {
        return new RuleDetector(RuleLoader.loadResource(config.rulesResource(), config.maxRules()));
    }

    /** Atomically replaces the rule set. State for rules that survive the reload is kept. */
    public void reload(List<Rule> newRules) {
        this.rules = enabledOnly(newRules);
        logger.info("Rule set reloaded: {} enabled rules", rules.size());
    }

    public int enabledRuleCount() {
        return rules.size();
    }

    @Override
    public String name() {
        return "rule";
    }

    @Override
    public List<Alert> process(NormalizedEvent event) {
        List<Rule> current = rules;
        if (current != appliedRules) {
            dropStateForRemovedRules(current);
            appliedRules = current;
        }

        List<Alert> alerts = new ArrayList<>();
        for (Rule rule : current) {
            if (!rule.matches(event)) {
                continue;
            }
            Alert alert = rule.threshold() == null ? immediateAlert(rule, event) : evaluateThreshold(rule, event);
            if (alert != null) {
                alerts.add(alert);
            }
        }
        return alerts;
    }

    private Alert immediateAlert(Rule rule, NormalizedEvent event) {
        return Alert.create(event.getTimestamp(), name(), rule.id(), rule.severity(), 1,
                rule.name(), EventEntities.of(event), List.of(event.getEventId()));
    }

    private Alert evaluateThreshold(Rule rule, NormalizedEvent event) {
        Threshold t = rule.threshold();

        String groupField = null;
        String groupValue = null;
        for (String field : t.groupBy()) {
            Object v = Condition.resolve(event, field);
            if (v != null && !v.toString().isBlank()) {
                groupField = field;
                groupValue = v.toString();
                break;
            }
        }
        if (groupValue == null) {
            return null;
        }

        String distinctKey = event.getEventId();
        if (t.distinctField() != null) {
            Object v = Condition.resolve(event, t.distinctField());
            if (v == null) {
                return null;
            }
            distinctKey = v.toString();
        }

        Map<String, GroupState> groups = state.computeIfAbsent(rule.id(), id -> newGroupMap());
        GroupState group = groups.computeIfAbsent(groupField + "=" + groupValue, k -> new GroupState());

        long ts = event.getTimestamp();
        group.latest = Math.max(group.latest, ts);
        long cutoff = group.latest - t.windowMillis();
        for (Iterator<Hit> it = group.hits.values().iterator(); it.hasNext(); ) {
            if (it.next().timestamp() < cutoff) {
                it.remove();
            }
        }
        if (ts < cutoff) {
            return null; // event itself is older than the window; ignore
        }
        group.hits.put(distinctKey, new Hit(ts, event.getEventId()));

        if (group.hits.size() < t.count()) {
            return null;
        }

        List<String> evidence = group.hits.values().stream().map(Hit::eventId).distinct().toList();
        int observed = group.hits.size();
        group.hits.clear();

        Map<String, String> entities = new LinkedHashMap<>(EventEntities.of(event));
        entities.putIfAbsent(groupField, groupValue);
        String what = t.distinctField() == null ? "events" : "distinct " + t.distinctField() + " values";
        String description = String.format("%s: %d %s for %s=%s within %ds",
                rule.name(), observed, what, groupField, groupValue, t.windowSeconds());
        return Alert.create(ts, name(), rule.id(), rule.severity(), observed, description, entities, evidence);
    }

    private static Map<String, GroupState> newGroupMap() {
        return new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, GroupState> eldest) {
                return size() > MAX_GROUPS_PER_RULE;
            }
        };
    }

    private void dropStateForRemovedRules(List<Rule> current) {
        List<String> ids = current.stream().map(Rule::id).toList();
        state.keySet().removeIf(id -> !ids.contains(id));
    }

    private static List<Rule> enabledOnly(List<Rule> all) {
        return all.stream().filter(Rule::enabled).toList();
    }
}
