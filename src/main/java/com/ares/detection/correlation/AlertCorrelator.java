package com.ares.detection.correlation;

import com.ares.detection.Alert;
import com.ares.detection.DetectionConfig;
import com.ares.detection.Severity;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Temporal-window event correlation. Alerts that share a resolved entity key and lie within
 * {@code windowSeconds} of an incident's time span join that incident; an alert bridging two incidents
 * merges them. Incidents with fewer than {@code minAlerts} alerts are tracked but not reported, unless one of
 * their alerts has a rule id the operator marked immediate (a decoy touched, a known-malicious address): one such
 * alert is evidence enough.
 *
 * <p>Time is alert time (event time), not wall-clock, and the correlator tolerates modest reordering:
 * an incident closes only once an alert more than one window past its last alert has been seen.
 * Memory is bounded: at most {@code maxIncidents} are tracked (closed ones are evicted first, oldest
 * first) and each incident retains at most {@link #MAX_ALERTS_PER_INCIDENT} alerts.
 *
 * <p>Not thread-safe; drive it from a single thread or actor.
 */
public class AlertCorrelator {

    static final int MAX_ALERTS_PER_INCIDENT = 500;
    private static final int ESCALATION_RULE_COUNT = 3;

    private static final class Tracked {
        final String id;
        final Set<String> keys = new LinkedHashSet<>();
        final List<Alert> alerts = new ArrayList<>();
        final Set<String> alertIds = new HashSet<>();
        final Set<String> detectors = new LinkedHashSet<>();
        final Set<String> ruleIds = new LinkedHashSet<>();
        long firstSeen = Long.MAX_VALUE;
        long lastSeen = Long.MIN_VALUE;
        int alertCount;
        Severity maxSeverity = Severity.LOW;
        boolean open = true;
        boolean immediate;
        final long sequence;

        boolean reportable(int minAlerts) {
            return immediate || alertCount >= minAlerts;
        }

        Tracked(String id, long sequence) {
            this.id = id;
            this.sequence = sequence;
        }

        void add(Alert a) {
            if (!alertIds.add(a.alertId())) {
                return;
            }
            alerts.add(a);
            alertCount++;
            if (alerts.size() > MAX_ALERTS_PER_INCIDENT) {
                alertIds.remove(alerts.remove(0).alertId());
            }
            detectors.add(a.detector());
            ruleIds.add(a.ruleId());
            firstSeen = Math.min(firstSeen, a.timestamp());
            lastSeen = Math.max(lastSeen, a.timestamp());
            maxSeverity = Severity.max(maxSeverity, a.severity());
        }

        Severity effectiveSeverity() {
            if (ruleIds.size() >= ESCALATION_RULE_COUNT && maxSeverity != Severity.CRITICAL) {
                return Severity.values()[maxSeverity.ordinal() + 1];
            }
            return maxSeverity;
        }

        Incident snapshot() {
            alerts.sort(Comparator.comparingLong(Alert::timestamp));
            return new Incident(id, keys, firstSeen, lastSeen, effectiveSeverity(), alerts, alertCount,
                    detectors, ruleIds, open);
        }
    }

    private final EntityResolver resolver;
    private final long windowMillis;
    private final int minAlerts;
    private final int maxIncidents;
    private final Set<String> immediateRuleIds;

    private final Map<String, Tracked> incidents = new LinkedHashMap<>();
    private final Map<String, Set<String>> incidentsByKey = new HashMap<>();
    private long watermark = Long.MIN_VALUE;
    private long sequence;

    public AlertCorrelator(EntityResolver resolver, int windowSeconds, int minAlerts, int maxIncidents) {
        this(resolver, windowSeconds, minAlerts, maxIncidents, Set.of());
    }

    /** @param immediateRuleIds an incident holding an alert of one of these rules is reported from its first alert */
    public AlertCorrelator(EntityResolver resolver, int windowSeconds, int minAlerts, int maxIncidents,
                           Set<String> immediateRuleIds) {
        if (windowSeconds < 1 || minAlerts < 1 || maxIncidents < 1) {
            throw new IllegalArgumentException("windowSeconds, minAlerts and maxIncidents must be positive");
        }
        this.resolver = resolver;
        this.windowMillis = windowSeconds * 1000L;
        this.minAlerts = minAlerts;
        this.maxIncidents = maxIncidents;
        this.immediateRuleIds = Set.copyOf(immediateRuleIds);
    }

    public static AlertCorrelator fromConfig(DetectionConfig c, EntityResolver resolver) {
        return new AlertCorrelator(resolver, c.correlationWindowSeconds(), c.correlationMinAlerts(),
                c.correlationMaxIncidents(), c.correlationImmediateRuleIds());
    }

    /**
     * Correlates one alert.
     *
     * @return the incident this alert now belongs to, if it has reached {@code minAlerts}; otherwise empty.
     *         Incidents closed by this alert advancing the clock are available from {@link #incidents()}.
     */
    public Optional<Incident> add(Alert alert) {
        watermark = Math.max(watermark, alert.timestamp());
        closeExpired();

        Set<String> keys = new LinkedHashSet<>(resolver.resolve(alert.entities()));
        if (keys.isEmpty()) {
            keys.add("alert:" + alert.alertId()); // nothing to link on: an incident of its own
        }

        List<Tracked> matches = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String key : keys) {
            for (String id : incidentsByKey.getOrDefault(key, Set.of())) {
                Tracked t = incidents.get(id);
                if (t != null && t.open && seen.add(id) && withinWindow(t, alert.timestamp())) {
                    matches.add(t);
                }
            }
        }

        Tracked target;
        if (matches.isEmpty()) {
            target = new Tracked("inc_" + UUID.randomUUID(), sequence++);
            incidents.put(target.id, target);
        } else {
            matches.sort(Comparator.comparingLong(t -> t.sequence));
            target = matches.get(0);
            for (int i = 1; i < matches.size(); i++) {
                merge(target, matches.get(i));
            }
        }

        target.add(alert);
        if (immediateRuleIds.contains(alert.ruleId())) {
            target.immediate = true;
        }
        for (String key : keys) {
            link(target, key);
        }
        evictIfNeeded();

        return target.reportable(minAlerts)
                ? Optional.of(target.snapshot()) : Optional.empty();
    }

    /** Snapshots of all tracked incidents (open and closed) that have reached {@code minAlerts}. */
    public List<Incident> incidents() {
        List<Incident> out = new ArrayList<>();
        for (Tracked t : incidents.values()) {
            if (t.reportable(minAlerts)) {
                out.add(t.snapshot());
            }
        }
        return out;
    }

    /** Closes every open incident, e.g. at shutdown; returns the reportable ones that were open. */
    public List<Incident> closeAll() {
        List<Incident> closed = new ArrayList<>();
        for (Tracked t : incidents.values()) {
            if (t.open) {
                t.open = false;
                if (t.reportable(minAlerts)) {
                    closed.add(t.snapshot());
                }
            }
        }
        return closed;
    }

    private boolean withinWindow(Tracked t, long ts) {
        return ts >= t.firstSeen - windowMillis && ts <= t.lastSeen + windowMillis;
    }

    private void closeExpired() {
        for (Tracked t : incidents.values()) {
            if (t.open && t.lastSeen + windowMillis < watermark) {
                t.open = false;
            }
        }
    }

    private void link(Tracked t, String key) {
        t.keys.add(key);
        incidentsByKey.computeIfAbsent(key, k -> new HashSet<>()).add(t.id);
    }

    private void merge(Tracked into, Tracked from) {
        for (Alert a : from.alerts) {
            into.add(a);
        }
        into.alertCount += from.alertCount - from.alerts.size(); // alerts `from` had already dropped
        into.immediate |= from.immediate;
        for (String key : from.keys) {
            Set<String> ids = incidentsByKey.get(key);
            if (ids != null) {
                ids.remove(from.id);
            }
            link(into, key);
        }
        incidents.remove(from.id);
    }

    private void evictIfNeeded() {
        while (incidents.size() > maxIncidents) {
            Tracked victim = null;
            for (Tracked t : incidents.values()) {
                if (victim == null || (!t.open && victim.open)
                        || (t.open == victim.open && t.lastSeen < victim.lastSeen)) {
                    victim = t;
                }
            }
            for (String key : victim.keys) {
                Set<String> ids = incidentsByKey.get(key);
                if (ids != null) {
                    ids.remove(victim.id);
                    if (ids.isEmpty()) {
                        incidentsByKey.remove(key);
                    }
                }
            }
            incidents.remove(victim.id);
        }
    }
}
