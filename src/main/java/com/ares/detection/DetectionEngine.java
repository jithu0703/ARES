package com.ares.detection;

import com.ares.detection.anomaly.AnomalyDetector;
import com.ares.detection.correlation.AlertCorrelator;
import com.ares.detection.correlation.EntityResolver;
import com.ares.detection.correlation.Incident;
import com.ares.detection.rule.RuleDetector;
import com.ares.detection.rule.RuleLoader;
import com.ares.event.NormalizationService.NormalizedEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;

/**
 * The detection stack as a single synchronous unit: every event goes through the rule and anomaly
 * detectors, and every resulting alert through the correlator. A failure in one detector or listener is
 * logged and isolated so that one bad event cannot take the pipeline down.
 *
 * <p>Not thread-safe; {@link DetectionPipeline} drives it from a single actor.
 */
public class DetectionEngine {

    /** Receives results as they are produced. Implementations must not block. */
    public interface Listener {
        default void onAlert(Alert alert) {
        }

        /** Called each time a reportable incident is created or grows (same id, new snapshot). */
        default void onIncident(Incident incident) {
        }
    }

    /** Running totals. */
    public record Stats(long events, long alerts, long incidentUpdates, int enabledRules, long lateEventsDropped) {
    }

    private static final Logger logger = LoggerFactory.getLogger(DetectionEngine.class);

    private final DetectionConfig config;
    private final RuleDetector ruleDetector; // null when disabled
    private final AnomalyDetector anomalyDetector; // null when disabled
    private final List<Detector> extraDetectors; // threat intelligence, deception, ...
    private final AlertCorrelator correlator;
    private final Listener listener;

    private long events;
    private long alerts;
    private long incidentUpdates;

    public DetectionEngine(DetectionConfig config, RuleDetector ruleDetector, AnomalyDetector anomalyDetector,
                           AlertCorrelator correlator, Listener listener) {
        this(config, ruleDetector, anomalyDetector, List.of(), correlator, listener);
    }

    /** @param extraDetectors further detectors run on every event after the rule and anomaly detectors */
    public DetectionEngine(DetectionConfig config, RuleDetector ruleDetector, AnomalyDetector anomalyDetector,
                           List<Detector> extraDetectors, AlertCorrelator correlator, Listener listener) {
        this.extraDetectors = List.copyOf(extraDetectors);
        this.config = config;
        this.ruleDetector = ruleDetector;
        this.anomalyDetector = anomalyDetector;
        this.correlator = correlator;
        this.listener = listener;
    }

    /** Builds the engine from configuration, honouring the rule/anomaly enabled switches. */
    public static DetectionEngine fromConfig(DetectionConfig config, EntityResolver resolver, Listener listener) {
        return fromConfig(config, resolver, listener, List.of());
    }

    /** As above, with further detectors (each engine needs its own: detectors are stateful). */
    public static DetectionEngine fromConfig(DetectionConfig config, EntityResolver resolver, Listener listener,
                                             List<Detector> extraDetectors) {
        return new DetectionEngine(
                config,
                config.ruleEnabled() ? RuleDetector.fromConfig(config) : null,
                config.anomalyEnabled() ? AnomalyDetector.fromConfig(config) : null,
                extraDetectors,
                AlertCorrelator.fromConfig(config, resolver),
                listener);
    }

    /** Runs one event through all detectors and the correlator. */
    public List<Alert> process(NormalizedEvent event) {
        events++;
        List<Alert> produced = new ArrayList<>();
        if (ruleDetector != null) {
            run(ruleDetector, event, produced);
        }
        if (anomalyDetector != null) {
            run(anomalyDetector, event, produced);
        }
        for (Detector extra : extraDetectors) {
            run(extra, event, produced);
        }
        for (Alert alert : produced) {
            publish(alert);
        }
        return produced;
    }

    /** Closes open anomaly windows and publishes what they yield. */
    public List<Alert> flush() {
        List<Alert> produced = new ArrayList<>();
        if (anomalyDetector != null) {
            try {
                produced.addAll(anomalyDetector.flush());
            } catch (RuntimeException e) {
                logger.error("Anomaly detector failed while flushing", e);
            }
        }
        for (Alert alert : produced) {
            publish(alert);
        }
        return produced;
    }

    /**
     * Re-reads the configured rule resource. On any error the previous rule set stays active.
     *
     * @return true if the new rule set was applied
     */
    public boolean reloadRules() {
        if (ruleDetector == null) {
            return false;
        }
        try {
            ruleDetector.reload(RuleLoader.loadResource(config.rulesResource(), config.maxRules()));
            return true;
        } catch (RuntimeException e) {
            logger.error("Rule reload failed; keeping the previous rule set: {}", e.getMessage());
            return false;
        }
    }

    public Stats stats() {
        return new Stats(events, alerts, incidentUpdates,
                ruleDetector == null ? 0 : ruleDetector.enabledRuleCount(),
                anomalyDetector == null ? 0 : anomalyDetector.lateEventsDropped());
    }

    private void run(Detector detector, NormalizedEvent event, List<Alert> out) {
        try {
            out.addAll(detector.process(event));
        } catch (RuntimeException e) {
            logger.error("Detector '{}' failed on event {}", detector.name(), event.getEventId(), e);
        }
    }

    private void publish(Alert alert) {
        alerts++;
        try {
            listener.onAlert(alert);
        } catch (RuntimeException e) {
            logger.error("Alert listener failed", e);
        }
        try {
            correlator.add(alert).ifPresent(incident -> {
                incidentUpdates++;
                try {
                    listener.onIncident(incident);
                } catch (RuntimeException e) {
                    logger.error("Incident listener failed", e);
                }
            });
        } catch (RuntimeException e) {
            logger.error("Correlation failed for alert {}", alert.alertId(), e);
        }
    }
}
