package com.ares.detection.anomaly;

import com.ares.detection.Alert;
import com.ares.detection.DetectionConfig;
import com.ares.detection.Detector;
import com.ares.detection.ml.IsolationForestDetector;
import com.ares.detection.stat.EwmaDetector;
import com.ares.detection.stat.ZScoreDetector;
import com.ares.event.NormalizationService.NormalizedEvent;

import java.util.ArrayList;
import java.util.List;

/**
 * Event-stream front end for the anomaly algorithms: aggregates events into per-entity feature windows
 * and hands each closed window to every {@link FeatureDetector}.
 *
 * <p>Alerts surface when a window <em>closes</em>, i.e. when the first event of a later window arrives
 * (or on {@link #flush()}), so they trail the anomalous behaviour by up to one window length.
 */
public class AnomalyDetector implements Detector {

    private final FeatureWindowAggregator aggregator;
    private final List<FeatureDetector> detectors;

    public AnomalyDetector(FeatureWindowAggregator aggregator, List<FeatureDetector> detectors) {
        this.aggregator = aggregator;
        this.detectors = List.copyOf(detectors);
    }

    /** Wires the Z-score, EWMA and Isolation Forest detectors from configuration. */
    public static AnomalyDetector fromConfig(DetectionConfig c) {
        return new AnomalyDetector(
                new FeatureWindowAggregator(c.windowSizeSeconds()),
                List.of(
                        new ZScoreDetector(c.zScoreThreshold(), c.warmupWindows(), c.minStdDev()),
                        new EwmaDetector(c.ewmaAlpha(), c.ewmaLimitWidth(), c.warmupWindows(), c.minStdDev()),
                        new IsolationForestDetector(c)));
    }

    @Override
    public String name() {
        return "anomaly";
    }

    @Override
    public List<Alert> process(NormalizedEvent event) {
        return evaluate(aggregator.add(event));
    }

    /** Closes all open windows and evaluates them (shutdown, or end of a replayed batch). */
    public List<Alert> flush() {
        return evaluate(aggregator.flushAll());
    }

    public long lateEventsDropped() {
        return aggregator.lateEventsDropped();
    }

    private List<Alert> evaluate(List<FeatureVector> vectors) {
        List<Alert> alerts = new ArrayList<>();
        for (FeatureVector v : vectors) {
            for (FeatureDetector d : detectors) {
                alerts.addAll(d.evaluate(v));
            }
        }
        return alerts;
    }
}
