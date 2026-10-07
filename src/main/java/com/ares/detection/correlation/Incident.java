package com.ares.detection.correlation;

import com.ares.detection.Alert;
import com.ares.detection.Severity;

import java.util.List;
import java.util.Set;

/**
 * A group of related alerts: they concern the same entity (after resolution) and fall within the
 * correlation window of one another. Instances are immutable snapshots; the correlator publishes a new
 * snapshot, with the same {@code incidentId}, whenever an incident grows or merges.
 *
 * @param incidentId  stable identifier (when incidents merge, the oldest one's id survives)
 * @param entityKeys  canonical entity keys shared by the alerts (see {@link EntityResolver})
 * @param firstSeen   earliest alert time (ms)
 * @param lastSeen    latest alert time (ms)
 * @param severity    the highest alert severity, raised one level when {@code ruleIds.size() >= 3}
 * @param alerts      the most recent alerts (bounded), oldest first
 * @param alertCount  total alerts correlated, including any no longer retained in {@code alerts}
 * @param detectors   names of the detectors that contributed
 * @param ruleIds     distinct rule / feature identifiers that contributed
 * @param open        false once the window has passed with no further related alert
 */
public record Incident(String incidentId,
                       Set<String> entityKeys,
                       long firstSeen,
                       long lastSeen,
                       Severity severity,
                       List<Alert> alerts,
                       int alertCount,
                       Set<String> detectors,
                       Set<String> ruleIds,
                       boolean open) {

    public Incident {
        entityKeys = Set.copyOf(entityKeys);
        alerts = List.copyOf(alerts);
        detectors = Set.copyOf(detectors);
        ruleIds = Set.copyOf(ruleIds);
    }
}
