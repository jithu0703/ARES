package com.ares.detection;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;

import java.util.Set;

/**
 * Typed view of the {@code ares.detection.*} configuration subtree.
 */
public record DetectionConfig(
        boolean ruleEnabled,
        int ruleUpdateIntervalHours,
        int maxRules,
        String rulesResource,

        boolean anomalyEnabled,
        double contamination,
        int nEstimators,
        int windowSizeSeconds,
        int warmupWindows,
        double minStdDev,
        double zScoreThreshold,
        double ewmaAlpha,
        double ewmaLimitWidth,
        int forestSampleSize,
        int forestMinTrainingWindows,
        int forestMaxTrainingWindows,
        int forestRetrainEvery,
        long forestSeed,

        int correlationWindowSeconds,
        int correlationMinAlerts,
        int correlationMaxIncidents,
        Set<String> correlationImmediateRuleIds) {

    /** Loads from the default application configuration. */
    public static DetectionConfig load() {
        return from(ConfigFactory.load());
    }

    /** @param root a config containing the {@code ares.detection} subtree */
    public static DetectionConfig from(Config root) {
        Config d = root.getConfig("ares.detection");
        Config rule = d.getConfig("rule");
        Config a = d.getConfig("anomaly");
        Config c = d.getConfig("correlation");
        DetectionConfig cfg = new DetectionConfig(
                rule.getBoolean("enabled"),
                rule.getInt("ruleUpdateIntervalHours"),
                rule.getInt("maxRules"),
                rule.getString("rulesResource"),

                a.getBoolean("enabled"),
                a.getDouble("contamination"),
                a.getInt("nEstimators"),
                a.getInt("windowSize"),
                a.getInt("warmupWindows"),
                a.getDouble("minStdDev"),
                a.getDouble("zscore.threshold"),
                a.getDouble("ewma.alpha"),
                a.getDouble("ewma.limitWidth"),
                a.getInt("isolationForest.sampleSize"),
                a.getInt("isolationForest.minTrainingWindows"),
                a.getInt("isolationForest.maxTrainingWindows"),
                a.getInt("isolationForest.retrainEvery"),
                a.getLong("isolationForest.seed"),

                c.getInt("windowSeconds"),
                c.getInt("minAlerts"),
                c.getInt("maxIncidents"),
                c.hasPath("immediateRuleIds") ? Set.copyOf(c.getStringList("immediateRuleIds")) : Set.of());
        cfg.validate();
        return cfg;
    }

    private void validate() {
        require(maxRules > 0, "rule.maxRules must be positive");
        require(ruleUpdateIntervalHours > 0, "rule.ruleUpdateIntervalHours must be positive");
        require(contamination > 0 && contamination < 0.5, "anomaly.contamination must be in (0, 0.5)");
        require(nEstimators > 0, "anomaly.nEstimators must be positive");
        require(windowSizeSeconds > 0, "anomaly.windowSize must be positive");
        require(warmupWindows >= 2, "anomaly.warmupWindows must be at least 2");
        require(minStdDev > 0, "anomaly.minStdDev must be positive");
        require(zScoreThreshold > 0, "anomaly.zscore.threshold must be positive");
        require(ewmaAlpha > 0 && ewmaAlpha <= 1, "anomaly.ewma.alpha must be in (0, 1]");
        require(ewmaLimitWidth > 0, "anomaly.ewma.limitWidth must be positive");
        require(forestSampleSize >= 2, "isolationForest.sampleSize must be at least 2");
        require(forestMinTrainingWindows >= 2, "isolationForest.minTrainingWindows must be at least 2");
        require(forestMaxTrainingWindows >= forestMinTrainingWindows,
                "isolationForest.maxTrainingWindows must be >= minTrainingWindows");
        require(forestRetrainEvery > 0, "isolationForest.retrainEvery must be positive");
        require(correlationWindowSeconds > 0, "correlation.windowSeconds must be positive");
        require(correlationMinAlerts >= 1, "correlation.minAlerts must be at least 1");
        require(correlationMaxIncidents > 0, "correlation.maxIncidents must be positive");
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException("Invalid ares.detection config: " + message);
        }
    }
}
