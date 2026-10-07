package com.ares.graph;

import com.ares.detection.Alert;
import com.ares.detection.DetectionEngine;
import com.ares.detection.correlation.EntityResolver;
import com.ares.detection.correlation.Incident;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Map;

/**
 * Feeds the {@link AttackGraph} from the detection engine: every alert of a reported incident becomes a
 * step between the acting entity and the affected one. Incidents are re-published as they grow, which is
 * fine because the graph ignores alerts it has already seen.
 *
 * <p>Acting entity: the first of {@code srcIp}, {@code user}, {@code host}. Affected entity: the first of
 * {@code dstIp}, {@code host}, falling back to the acting entity for purely local activity. Alerts with
 * no usable entity at all are skipped.
 */
public class AttackGraphBuilder implements DetectionEngine.Listener {

    private static final Logger logger = LoggerFactory.getLogger(AttackGraphBuilder.class);

    private static final List<String> SOURCE_ATTRIBUTES = List.of("srcIp", "user", "host");
    private static final List<String> TARGET_ATTRIBUTES = List.of("dstIp", "host");

    private final AttackGraph graph;
    private final GraphConfig config;
    private final EntityResolver resolver;

    public AttackGraphBuilder(AttackGraph graph, GraphConfig config, EntityResolver resolver) {
        this.graph = graph;
        this.config = config;
        this.resolver = resolver;
    }

    public AttackGraph graph() {
        return graph;
    }

    @Override
    public void onIncident(Incident incident) {
        int added = 0;
        for (Alert alert : incident.alerts()) {
            AttackStep step = toStep(incident.incidentId(), alert);
            if (step != null && graph.addStep(step)) {
                added++;
            }
        }
        int pruned = graph.pruneBefore(incident.lastSeen() - config.retentionSeconds() * 1000L);
        if (added > 0 || pruned > 0) {
            logger.debug("Incident {}: +{} steps, -{} pruned ({} entities, {} steps)", incident.incidentId(),
                    added, pruned, graph.entityCount(), graph.stepCount());
        }
    }

    /** Builds the step for an alert, or null when the alert names no entity. */
    AttackStep toStep(String incidentId, Alert alert) {
        Map<String, String> entities = alert.entities();
        String source = firstKey(entities, SOURCE_ATTRIBUTES);
        String target = firstKey(entities, TARGET_ATTRIBUTES);
        if (source == null) {
            source = target;
        }
        if (source == null) {
            return null;
        }
        if (target == null) {
            target = source;
        }
        return new AttackStep(alert.alertId(), incidentId, alert.timestamp(), alert.ruleId(),
                config.stageFor(alert.ruleId()), alert.severity(), source, target);
    }

    private String firstKey(Map<String, String> entities, List<String> attributes) {
        for (String attribute : attributes) {
            String key = resolver.resolveAttribute(attribute, entities.get(attribute));
            if (key != null) {
                return key;
            }
        }
        return null;
    }
}
