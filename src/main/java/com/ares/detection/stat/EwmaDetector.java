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
 * Exponentially weighted moving-average control chart. Smooths each (entity, feature) series with
 * {@code ewma = alpha * x + (1 - alpha) * ewma} and alerts when the smoothed value strays more than
 * {@code limitWidth} EWMA standard deviations from the in-control mean, where
 * {@code sd(ewma) = sigma * sqrt(alpha / (2 - alpha))}. Compared with the z-score detector this is
 * slower to react to one-off spikes but much better at spotting small sustained shifts.
 *
 * <p>The in-control mean and sigma come from the first {@code warmupWindows} observations and are then
 * held fixed, as in a classic control chart: letting in-control samples update them would let a slow
 * drift absorb itself and never trip the limit. After a whole warm-up period out of control, the shift
 * is accepted as the new normal and the chart is rebuilt from scratch. The same {@code minStdDev}
 * floor as the z-score detector applies.
 */
public class EwmaDetector implements FeatureDetector {

    static final int MAX_ENTITIES = 100_000;

    private static final class FeatureState {
        final RunningStats baseline = new RunningStats();
        double ewma;
        boolean seeded;
        int consecutiveOutOfControl;
    }

    private final double alpha;
    private final double limitWidth;
    private final int warmupWindows;
    private final double minStdDev;
    private final double ewmaFactor;
    private final Map<String, FeatureState[]> charts = new LinkedHashMap<>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, FeatureState[]> eldest) {
            return size() > MAX_ENTITIES;
        }
    };

    public EwmaDetector(double alpha, double limitWidth, int warmupWindows, double minStdDev) {
        if (alpha <= 0 || alpha > 1 || limitWidth <= 0 || warmupWindows < 2 || minStdDev <= 0) {
            throw new IllegalArgumentException(
                    "alpha must be in (0,1], limitWidth and minStdDev positive, warmupWindows >= 2");
        }
        this.alpha = alpha;
        this.limitWidth = limitWidth;
        this.warmupWindows = warmupWindows;
        this.minStdDev = minStdDev;
        this.ewmaFactor = Math.sqrt(alpha / (2 - alpha));
    }

    @Override
    public String name() {
        return "ewma";
    }

    @Override
    public List<Alert> evaluate(FeatureVector vector) {
        FeatureState[] states = charts.computeIfAbsent(vector.entityType() + "=" + vector.entity(), k -> {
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

            if (state.baseline.count() < warmupWindows) {
                state.baseline.add(x);
                state.seeded = false;
                continue;
            }
            if (!state.seeded) {
                state.ewma = state.baseline.mean();
                state.seeded = true;
            }

            state.ewma = alpha * x + (1 - alpha) * state.ewma;

            double mean = state.baseline.mean();
            double sigma = Math.max(state.baseline.stdDev(), minStdDev);
            double deviation = (state.ewma - mean) / (sigma * ewmaFactor);

            if (Math.abs(deviation) <= limitWidth) {
                state.consecutiveOutOfControl = 0;
                continue;
            }

            String feature = FeatureVector.NAMES.get(i);
            Severity severity = Math.abs(deviation) >= 2 * limitWidth ? Severity.HIGH : Severity.MEDIUM;
            alerts.add(Alert.create(vector.windowEnd(), name(), feature, severity, Math.abs(deviation),
                    String.format("%s %s moving average %.1f is %.1f control-limit widths %s the baseline mean %.1f",
                            vector.entity(), feature, state.ewma, Math.abs(deviation),
                            deviation > 0 ? "above" : "below", mean),
                    vector.entities(), vector.sampleEventIds()));

            if (++state.consecutiveOutOfControl >= warmupWindows) {
                state.baseline.reset();
                state.baseline.add(x);
                state.seeded = false;
                state.consecutiveOutOfControl = 0;
            }
        }
        return alerts;
    }
}
