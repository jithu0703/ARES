package com.ares.risk;

import com.ares.detection.DetectionEngine;
import com.ares.detection.correlation.Incident;
import com.ares.graph.AttackGraph;
import com.ares.graph.AttackPath;
import com.ares.graph.AttackPathFinder;
import com.ares.graph.AttackStep;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Consumer;

/**
 * Scores incidents. For each entity along an incident's attack path:
 *
 * <pre>
 * impact     = (cvssWeight x cvss/10 + criticalityWeight x criticality) / (cvssWeight + criticalityWeight)
 * strength   = pathConfidence x (1 - 0.5^pathLength)
 * likelihood = severityFactor x ((1 - pathWeight) + pathWeight x strength)
 * risk       = 100 x likelihood x impact
 * </pre>
 *
 * The incident's risk is the highest over those entities. A single uncorroborated step has strength 0.5;
 * a long, well-linked path approaches 1. Per-entity risk combines the incidents that peak there as
 * independent events: {@code 1 - product(1 - risk_i / 100)}.
 *
 * <p>Register this listener <em>after</em> the {@code AttackGraphBuilder} so the graph already holds the
 * incident's steps. Thread-safe.
 */
public class RiskEngine implements DetectionEngine.Listener {

    private static final Logger logger = LoggerFactory.getLogger(RiskEngine.class);

    private final AttackGraph graph;
    private final AttackPathFinder pathFinder;
    private final AssetInventory inventory;
    private final VulnerabilityCatalog catalog;
    private final RiskConfig config;
    private final Consumer<RiskAssessment> sink;

    private final Map<String, RiskAssessment> latest; // insertion-ordered, bounded; guarded by this

    /**
     * @param sink receives every assessment as it is made; must not block. Exceptions are logged and ignored.
     */
    public RiskEngine(AttackGraph graph, AttackPathFinder pathFinder, AssetInventory inventory,
                      VulnerabilityCatalog catalog, RiskConfig config, Consumer<RiskAssessment> sink) {
        this.graph = graph;
        this.pathFinder = pathFinder;
        this.inventory = inventory;
        this.catalog = catalog;
        this.config = config;
        this.sink = sink;
        this.latest = new LinkedHashMap<>() {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, RiskAssessment> eldest) {
                return size() > RiskEngine.this.config.maxTrackedIncidents();
            }
        };
    }

    @Override
    public void onIncident(Incident incident) {
        try {
            RiskAssessment assessment = assess(incident);
            synchronized (this) {
                latest.remove(incident.incidentId()); // re-insert so the oldest incident is evicted first
                latest.put(incident.incidentId(), assessment);
            }
            sink.accept(assessment);
        } catch (RuntimeException e) {
            logger.error("Risk assessment failed for incident {}", incident.incidentId(), e);
        }
    }

    /** Scores the incident against the current graph. */
    public RiskAssessment assess(Incident incident) {
        Optional<AttackPath> path = pathFinder.bestPathForIncident(graph, incident.incidentId());
        int length = path.map(p -> p.steps().size()).orElse(1);
        double confidence = path.map(AttackPath::confidence).orElse(1.0);

        Set<String> targets = new LinkedHashSet<>();
        path.ifPresent(p -> p.steps().stream().map(AttackStep::target).forEach(targets::add));
        if (targets.isEmpty()) {
            targets.addAll(incident.entityKeys());
        }

        double strength = confidence * (1 - Math.pow(0.5, length));
        double likelihood = config.severityFactor().get(incident.severity())
                * ((1 - config.pathWeight()) + config.pathWeight() * strength);

        RiskAssessment best = null;
        for (String target : targets) {
            double cvss;
            double criticality;
            Optional<AssetInventory.Asset> asset = inventory.find(target);
            if (asset.isPresent()) {
                cvss = catalog.worst(asset.get().id(), asset.get().type()).map(v -> v.cvss().base())
                        .orElse(0.0);
                criticality = asset.get().criticality();
            } else {
                cvss = config.unknownCvss();
                criticality = config.unknownCriticality();
            }
            double impact = (config.cvssWeight() * cvss / 10.0 + config.criticalityWeight() * criticality)
                    / (config.cvssWeight() + config.criticalityWeight());
            double score = 100 * likelihood * impact;
            if (best == null || score > best.score()) {
                best = new RiskAssessment(incident.incidentId(), incident.lastSeen(), score,
                        config.levelOf(score), target, cvss, criticality, incident.severity(), length,
                        confidence, likelihood, impact);
            }
        }
        if (best == null) { // no path and no entities: nothing to be exposed
            return new RiskAssessment(incident.incidentId(), incident.lastSeen(), 0, config.levelOf(0), "",
                    0, 0, incident.severity(), length, confidence, likelihood, 0);
        }
        return best;
    }

    /** @return the most recent assessment of the incident, if it is still tracked */
    public synchronized Optional<RiskAssessment> assessmentOf(String incidentId) {
        return Optional.ofNullable(latest.get(incidentId));
    }

    /** @return the number of incidents currently tracked */
    public synchronized int trackedIncidents() {
        return latest.size();
    }

    /** @return per-entity risk, highest first */
    public synchronized List<AssetRisk> assetRisks() {
        return rollUp(latest.values(), config);
    }

    /**
     * Combines assessments into per-entity risk, highest first, treating the incidents that peak at one
     * entity as independent events: {@code 1 - product(1 - risk_i / 100)}. Assessments without a target are
     * ignored.
     */
    public static List<AssetRisk> rollUp(Collection<RiskAssessment> assessments, RiskConfig config) {
        Map<String, Double> survival = new TreeMap<>(); // product of (1 - risk/100) per entity
        Map<String, List<String>> incidents = new TreeMap<>();
        for (RiskAssessment a : assessments) {
            if (a.targetEntity().isEmpty()) {
                continue;
            }
            survival.merge(a.targetEntity(), 1 - a.score() / 100.0, (x, y) -> x * y);
            incidents.computeIfAbsent(a.targetEntity(), k -> new ArrayList<>()).add(a.incidentId());
        }
        List<AssetRisk> out = new ArrayList<>();
        survival.forEach((entity, s) -> {
            double score = 100 * (1 - s);
            out.add(new AssetRisk(entity, score, config.levelOf(score), incidents.get(entity)));
        });
        out.sort(Comparator.comparingDouble(AssetRisk::score).reversed());
        return out;
    }
}
