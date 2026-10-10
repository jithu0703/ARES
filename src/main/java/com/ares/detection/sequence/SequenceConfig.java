package com.ares.detection.sequence;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;

/**
 * Typed view of the {@code ares.detection.sequence} subtree.
 *
 * @param enabled         false removes the detector
 * @param windowSize      transitions averaged to judge an entity's recent behaviour
 * @param thresholdBits   mean surprisal (bits) of the window at or above which an entity alerts
 * @param minTransitions  transitions the model must have learned before any alert
 * @param smoothing       additive smoothing of transition probabilities
 * @param novelWeight     weight with which a surprising transition is learned (1 for an ordinary one), so an attacker's
 *                        sequence cannot teach the model that it is normal quickly
 * @param maxSymbols      distinct event symbols kept; further ones share one overflow symbol
 * @param maxEntities     entities whose recent sequence is remembered
 * @param cooldownSeconds one alert per entity per this long (event time)
 */
public record SequenceConfig(boolean enabled,
                             int windowSize,
                             double thresholdBits,
                             long minTransitions,
                             double smoothing,
                             double novelWeight,
                             int maxSymbols,
                             int maxEntities,
                             long cooldownSeconds) {

    public SequenceConfig {
        require(windowSize >= 1, "windowSize must be at least 1");
        require(thresholdBits > 0, "thresholdBits must be positive");
        require(minTransitions >= 1, "minTransitions must be at least 1");
        require(smoothing > 0, "smoothing must be positive");
        require(novelWeight >= 0 && novelWeight <= 1, "novelWeight must be in [0, 1]");
        require(maxSymbols >= 2, "maxSymbols must be at least 2");
        require(maxEntities >= 1, "maxEntities must be positive");
        require(cooldownSeconds >= 0, "cooldownSeconds must not be negative");
    }

    /** Loads from the default application configuration. */
    public static SequenceConfig load() {
        return from(ConfigFactory.load());
    }

    /** @param root a config containing the {@code ares.detection.sequence} subtree */
    public static SequenceConfig from(Config root) {
        Config c = root.getConfig("ares.detection.sequence");
        return new SequenceConfig(c.getBoolean("enabled"), c.getInt("windowSize"), c.getDouble("thresholdBits"),
                c.getLong("minTransitions"), c.getDouble("smoothing"), c.getDouble("novelWeight"),
                c.getInt("maxSymbols"), c.getInt("maxEntities"), c.getLong("cooldownSeconds"));
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException("Invalid ares.detection.sequence config: " + message);
        }
    }
}
