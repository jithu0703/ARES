package com.ares.detection.rule;

import java.util.List;

/**
 * Turns a per-event rule into a rate/volume rule: the rule fires once {@code count} matching events
 * (or {@code count} distinct values of {@code distinctField}) have been seen for the same group within
 * {@code windowSeconds}.
 *
 * @param count         hits needed to fire
 * @param windowSeconds sliding window length
 * @param groupBy       entity fields tried in order; the first one present on an event is the group key.
 *                      Events carrying none of them are ignored by the rule.
 * @param distinctField when set, counts distinct values of this field rather than events (e.g. port scans)
 */
public record Threshold(int count, int windowSeconds, List<String> groupBy, String distinctField) {

    public Threshold {
        if (count < 1) {
            throw new IllegalArgumentException("threshold.count must be at least 1");
        }
        if (windowSeconds < 1) {
            throw new IllegalArgumentException("threshold.windowSeconds must be at least 1");
        }
        if (groupBy == null || groupBy.isEmpty()) {
            throw new IllegalArgumentException("threshold.groupBy must name at least one field");
        }
        groupBy = List.copyOf(groupBy);
    }

    public long windowMillis() {
        return windowSeconds * 1000L;
    }
}
