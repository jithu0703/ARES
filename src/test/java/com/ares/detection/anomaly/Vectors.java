package com.ares.detection.anomaly;

/** Helpers for building feature vectors in tests. */
public final class Vectors {

    public static final long WINDOW_MS = 60_000L;

    private Vectors() {
    }

    /** A vector for {@code entity} in window number {@code index} with only eventCount set. */
    public static FeatureVector events(String entity, int index, double eventCount) {
        return with(entity, index, FeatureVector.EVENT_COUNT, eventCount);
    }

    public static FeatureVector with(String entity, int index, String feature, double value) {
        double[] v = new double[FeatureVector.SIZE];
        v[FeatureVector.NAMES.indexOf(feature)] = value;
        return new FeatureVector("srcIp", entity, index * WINDOW_MS, (index + 1) * WINDOW_MS, v,
                java.util.List.of("evt-" + index));
    }

    public static FeatureVector full(String entity, int index, double[] values) {
        return new FeatureVector("srcIp", entity, index * WINDOW_MS, (index + 1) * WINDOW_MS, values,
                java.util.List.of());
    }
}
