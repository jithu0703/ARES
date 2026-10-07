package com.ares.detection;

import com.ares.detection.correlation.Incident;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;

/**
 * Delivers every detection result to several listeners, in the given order, so that a later listener can
 * rely on an earlier one having run (the risk engine needs the attack graph builder to go first). A
 * listener that throws is logged and skipped; the others still receive the result.
 */
public class CompositeListener implements DetectionEngine.Listener {

    private static final Logger logger = LoggerFactory.getLogger(CompositeListener.class);

    private final List<DetectionEngine.Listener> listeners;

    public CompositeListener(DetectionEngine.Listener... listeners) {
        this.listeners = List.of(listeners);
    }

    @Override
    public void onAlert(Alert alert) {
        for (DetectionEngine.Listener l : listeners) {
            try {
                l.onAlert(alert);
            } catch (RuntimeException e) {
                logger.error("Listener {} failed on alert {}", l.getClass().getSimpleName(), alert.alertId(), e);
            }
        }
    }

    @Override
    public void onIncident(Incident incident) {
        for (DetectionEngine.Listener l : listeners) {
            try {
                l.onIncident(incident);
            } catch (RuntimeException e) {
                logger.error("Listener {} failed on incident {}", l.getClass().getSimpleName(),
                        incident.incidentId(), e);
            }
        }
    }
}
