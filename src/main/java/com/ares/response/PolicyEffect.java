package com.ares.response;

import java.util.Locale;

/** What a matching policy asks for. */
public enum PolicyEffect {
    /** Run the listed actions automatically. */
    PERMIT,
    /** Forbid the listed actions (all actions when the list is empty); overrides every PERMIT. */
    DENY,
    /** Propose the listed actions but require human approval instead of running them. */
    ESCALATE;

    /**
     * Parses an effect label case-insensitively.
     *
     * @throws IllegalArgumentException if the label is null or unknown
     */
    public static PolicyEffect parse(String label) {
        if (label == null) {
            throw new IllegalArgumentException("effect must not be null");
        }
        return valueOf(label.trim().toUpperCase(Locale.ROOT));
    }
}
