package com.ares.detection.stat;

import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.ares.detection.anomaly.FeatureDetector;
import com.ares.detection.anomaly.FeatureVector;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Flags windows whose feature value lies more than {@code threshold} standard deviations from that
 * entity's own running baseline (z-score = (x - mean) / stddev), catching sudden spikes.
 *
 * <p>Each (entity, feature) pair has its own baseline. No alerts are raised until {@code warmupWindows}
 * observations exist. The standard deviation is floored at {@code minStdDev} so flat baselines (e.g.
 * always 0 events) do not flag trivial changes. Anomalous windows are kept out of the baseline so an
 * attack cannot teach the detector that it is normal; but if a feature stays anomalous for a whole
 * warm-up period the shift is accepted as the new normal and the baseline is rebuilt.
 */
public class ZScoreDetector implements FeatureDetector {

    static final int MAX_ENTITIES = 100_000;

    private static final class FeatureState {
        final RunningStats stats = new RunningStats();
        int consecutiveAnomalies;
    }

    private final double threshold;
    private final int warmupWindows;
    private final double minStdDev;
    private final Map<String, FeatureState[]> baselines = new LinkedHashMap<>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, FeatureState[]> eldest) {
            return size() > MAX_ENTITIES;
        }
    };

    public ZScoreDetector(double threshold, int warmupWindows, double minStdDev) {
        if (threshold <= 0 || warmupWindows < 2 || minStdDev <= 0) {
            throw new IllegalArgumentException("threshold and minStdDev must be positive and warmupWindows >= 2");
        }
        this.threshold = threshold;
        this.warmupWindows = warmupWindows;
        this.minStdDev = minStdDev;
    }

    @Override
    public String name() {
        return "zscore";
    }

    @Override
    public List<Alert> evaluate(FeatureVector vector) {
        FeatureState[] states = baselines.computeIfAbsent(vector.entityType() + "=" + vector.entity(), k -> {
            FeatureState[] s = new FeatureState[FeatureVector.SIZE];
            for (int i = 0; i < s.length; i++) {
                s[i] = new FeatureState();
            }
            return s;
        });

        double[] values = vector.values();
        List<Alert> alerts = new ArrayList<>();
        for (int i = 0; i < values.length; i++) {
            FeatureState state = states[i];
            double x = values[i];
            RunningStats stats = state.stats;

            if (stats.count() < warmupWindows) {
                stats.add(x);
                continue;
            }

            double sd = Math.max(stats.stdDev(), minStdDev);
            double z = (x - stats.mean()) / sd;
            if (Math.abs(z) <= threshold) {
                state.consecutiveAnomalies = 0;
                stats.add(x);
                continue;
            }

            String feature = FeatureVector.NAMES.get(i);
            Severity severity = Math.abs(z) >= 2 * threshold ? Severity.HIGH : Severity.MEDIUM;
            alerts.add(Alert.create(vector.windowEnd(), name(), feature, severity, Math.abs(z),
                    String.format("%s %s=%s is %.1f standard deviations %s its baseline mean %.1f",
                            vector.entity(), feature, trim(x), Math.abs(z), z > 0 ? "above" : "below", stats.mean()),
                    vector.entities(), vector.sampleEventIds()));

            if (++state.consecutiveAnomalies >= warmupWindows) {
                stats.reset();
                stats.add(x);
                state.consecutiveAnomalies = 0;
            }
        }
        return alerts;
    }

    private static String trim(double x) {
        return x == Math.rint(x) ? Long.toString((long) x) : String.format("%.2f", x);
    }
}
