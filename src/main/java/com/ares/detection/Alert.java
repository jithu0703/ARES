package com.ares.detection;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * A single detection raised by a {@link Detector}.
 *
 * @param alertId          unique identifier
 * @param timestamp        event time (ms) of the evidence that triggered the alert
 * @param detector         detector that raised it (e.g. "rule", "zscore", "ewma", "isolation-forest")
 * @param ruleId           rule id for signature alerts, or "&lt;feature&gt;" / model name for anomaly alerts
 * @param severity         assessed severity
 * @param score            detector-specific strength: threshold hits for rules, z-score / EWMA deviation /
 *                         isolation score for anomaly detectors
 * @param description      human-readable summary
 * @param entities         entity attributes involved (srcIp, dstIp, user, host)
 * @param evidenceEventIds ids of the normalized events backing the alert
 */
public record Alert(String alertId,
                    long timestamp,
                    String detector,
                    String ruleId,
                    Severity severity,
                    double score,
                    String description,
                    Map<String, String> entities,
                    List<String> evidenceEventIds) {

    public Alert {
        Objects.requireNonNull(alertId, "alertId");
        Objects.requireNonNull(detector, "detector");
        Objects.requireNonNull(ruleId, "ruleId");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(description, "description");
        entities = entities == null ? Map.of() : Map.copyOf(entities);
        evidenceEventIds = evidenceEventIds == null ? List.of() : List.copyOf(evidenceEventIds);
    }

    public static Alert create(long timestamp, String detector, String ruleId, Severity severity, double score,
                               String description, Map<String, String> entities, List<String> evidenceEventIds) {
        return new Alert("alert_" + UUID.randomUUID(), timestamp, detector, ruleId, severity, score,
                description, entities, evidenceEventIds);
    }
}
