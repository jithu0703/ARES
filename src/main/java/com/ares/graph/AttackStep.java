package com.ares.graph;

import com.ares.detection.Severity;

import java.util.Objects;

/**
 * One observed step of an attack: an alert, placed between the entity it came from and the entity it
 * targeted. A step becomes an edge of the {@link AttackGraph}.
 *
 * @param alertId    id of the backing alert (steps are unique per alert)
 * @param incidentId incident the alert was correlated into
 * @param timestamp  alert time (ms)
 * @param ruleId     rule / feature identifier of the alert
 * @param stage      kill-chain stage derived from the rule
 * @param severity   alert severity
 * @param source     canonical key of the acting entity (see {@code EntityResolver})
 * @param target     canonical key of the affected entity (equal to {@code source} for purely local activity)
 */
public record AttackStep(String alertId,
                         String incidentId,
                         long timestamp,
                         String ruleId,
                         AttackStage stage,
                         Severity severity,
                         String source,
                         String target) {

    public AttackStep {
        Objects.requireNonNull(alertId, "alertId");
        Objects.requireNonNull(incidentId, "incidentId");
        Objects.requireNonNull(ruleId, "ruleId");
        Objects.requireNonNull(stage, "stage");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(target, "target");
    }
}
