package com.ares.detection.rule;

import com.ares.detection.Severity;
import com.ares.event.NormalizationService.NormalizedEvent;

import java.util.List;
import java.util.Objects;

/**
 * A signature rule: every condition must match (logical AND). With a {@link Threshold} the rule fires
 * on volume within a window; without one it fires on every matching event.
 */
public record Rule(String id,
                   String name,
                   String description,
                   Severity severity,
                   List<String> tags,
                   boolean enabled,
                   List<Condition> conditions,
                   Threshold threshold) {

    public Rule {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(severity, "severity");
        description = description == null ? "" : description;
        tags = tags == null ? List.of() : List.copyOf(tags);
        if (conditions == null || conditions.isEmpty()) {
            throw new IllegalArgumentException("rule " + id + " needs at least one condition");
        }
        conditions = List.copyOf(conditions);
    }

    public boolean matches(NormalizedEvent event) {
        for (Condition c : conditions) {
            if (!c.matches(event)) {
                return false;
            }
        }
        return true;
    }
}
