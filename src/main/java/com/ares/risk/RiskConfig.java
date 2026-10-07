package com.ares.risk;

import com.ares.detection.Severity;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;

import java.util.EnumMap;
import java.util.Map;

/**
 * Typed view of the {@code ares.risk.*} configuration subtree.
 *
 * @param severityFactor      likelihood contribution of the incident severity, in (0, 1]
 * @param cvssWeight          weight of the CVSS score in the impact (relative to {@code criticalityWeight})
 * @param criticalityWeight   weight of the asset criticality in the impact
 * @param pathWeight          share of the likelihood that depends on the strength of the attack path, in [0, 1)
 * @param mediumThreshold     score at which the level becomes MEDIUM
 * @param highThreshold       score at which the level becomes HIGH
 * @param criticalThreshold   score at which the level becomes CRITICAL
 * @param unknownCriticality  criticality of entities not in the inventory (external IPs, unknown hosts)
 * @param unknownCvss         CVSS score assumed for entities not in the inventory
 * @param typeCriticality     fallback criticality per node type, for inventory assets that carry none
 * @param maxTrackedIncidents bound on remembered incident assessments; the oldest are dropped first
 */
public record RiskConfig(Map<Severity, Double> severityFactor,
                         double cvssWeight,
                         double criticalityWeight,
                         double pathWeight,
                         double mediumThreshold,
                         double highThreshold,
                         double criticalThreshold,
                         double unknownCriticality,
                         double unknownCvss,
                         Map<String, Double> typeCriticality,
                         int maxTrackedIncidents) {

    public RiskConfig {
        severityFactor = Map.copyOf(severityFactor);
        typeCriticality = Map.copyOf(typeCriticality);
    }

    /** Loads from the default application configuration. */
    public static RiskConfig load() {
        return from(ConfigFactory.load());
    }

    /** @param root a config containing the {@code ares.risk} subtree */
    public static RiskConfig from(Config root) {
        Config r = root.getConfig("ares.risk");
        Map<Severity, Double> factors = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            factors.put(s, r.getDouble("severityFactor." + s.name()));
        }
        Config c = r.getConfig("assetCriticality");
        Map<String, Double> byType = Map.of(
                "SERVER", c.getDouble("servers"),
                "WORKSTATION", c.getDouble("workstations"),
                "DATABASE", c.getDouble("databases"),
                "NETWORK_DEVICE", c.getDouble("networkDevices"));
        RiskConfig cfg = new RiskConfig(
                factors,
                r.getDouble("impact.cvssWeight"),
                r.getDouble("impact.criticalityWeight"),
                r.getDouble("likelihood.pathWeight"),
                r.getDouble("levels.medium"),
                r.getDouble("levels.high"),
                r.getDouble("levels.critical"),
                r.getDouble("unknown.criticality"),
                r.getDouble("unknown.cvss"),
                byType,
                r.getInt("maxTrackedIncidents"));
        cfg.validate();
        return cfg;
    }

    /** @return the fallback criticality for a node type (firewalls, routers, switches count as network devices) */
    public double criticalityForType(String type) {
        Double c = typeCriticality.get(type);
        return c != null ? c : typeCriticality.get("NETWORK_DEVICE");
    }

    public RiskLevel levelOf(double score) {
        if (score >= criticalThreshold) {
            return RiskLevel.CRITICAL;
        }
        if (score >= highThreshold) {
            return RiskLevel.HIGH;
        }
        return score >= mediumThreshold ? RiskLevel.MEDIUM : RiskLevel.LOW;
    }

    private void validate() {
        severityFactor.forEach((s, f) -> require(f > 0 && f <= 1, "severityFactor." + s + " must be in (0, 1]"));
        require(cvssWeight >= 0 && criticalityWeight >= 0 && cvssWeight + criticalityWeight > 0,
                "impact weights must be non-negative and not both zero");
        require(pathWeight >= 0 && pathWeight < 1, "likelihood.pathWeight must be in [0, 1)");
        require(mediumThreshold > 0 && mediumThreshold < highThreshold && highThreshold < criticalThreshold
                        && criticalThreshold <= 100,
                "levels must satisfy 0 < medium < high < critical <= 100");
        require(unknownCriticality >= 0 && unknownCriticality <= 1, "unknown.criticality must be in [0, 1]");
        require(unknownCvss >= 0 && unknownCvss <= 10, "unknown.cvss must be in [0, 10]");
        typeCriticality.forEach((t, v) -> require(v >= 0 && v <= 1, "assetCriticality for " + t + " must be in [0, 1]"));
        require(maxTrackedIncidents > 0, "maxTrackedIncidents must be positive");
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException("Invalid ares.risk config: " + message);
        }
    }
}
