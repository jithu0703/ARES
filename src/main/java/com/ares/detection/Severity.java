package com.ares.detection;

import java.util.Locale;

/** Ordered alert/incident severity. Declaration order is ascending severity. */
public enum Severity {
    LOW, MEDIUM, HIGH, CRITICAL;

    /**
     * Parses a severity label case-insensitively.
     *
     * @throws IllegalArgumentException if the label is null or unknown
     */
    public static Severity parse(String label) {
        if (label == null) {
            throw new IllegalArgumentException("severity must not be null");
        }
        return valueOf(label.trim().toUpperCase(Locale.ROOT));
    }

    public boolean atLeast(Severity other) {
        return compareTo(other) >= 0;
    }

    public static Severity max(Severity a, Severity b) {
        return a.compareTo(b) >= 0 ? a : b;
    }
}
