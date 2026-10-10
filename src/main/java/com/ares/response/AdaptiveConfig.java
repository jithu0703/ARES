package com.ares.response;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;

/**
 * Typed view of the {@code ares.response.adaptive} subtree: how the {@link EffectivenessTracker} judges
 * (policy, action) pairs from their history.
 *
 * @param enabled          false leaves policies exactly as written
 * @param minObservations  a pair is judged only after this many counted outcomes
 * @param escalateBelow    a judged pair whose effectiveness score is below this needs human approval
 * @param priorPositive    pseudo-count of good outcomes every pair starts with
 * @param priorNegative    pseudo-count of bad outcomes every pair starts with
 * @param maxObservations  when a pair's counts exceed this they are halved, so old history fades
 * @param maxTracked       bound on remembered responses awaiting an outcome
 */
public record AdaptiveConfig(boolean enabled,
                             int minObservations,
                             double escalateBelow,
                             double priorPositive,
                             double priorNegative,
                             double maxObservations,
                             int maxTracked) {

    /** Adaptation switched off. */
    public static final AdaptiveConfig DISABLED = new AdaptiveConfig(false, 5, 0.35, 2, 2, 200, 1000);

    public AdaptiveConfig {
        require(minObservations >= 1, "minObservations must be at least 1");
        require(escalateBelow >= 0 && escalateBelow <= 1, "escalateBelow must be in [0, 1]");
        require(priorPositive > 0 && priorNegative > 0, "priors must be positive");
        require(maxObservations > minObservations, "maxObservations must exceed minObservations");
        require(maxTracked >= 1, "maxTracked must be positive");
    }

    /** Loads from the default application configuration. */
    public static AdaptiveConfig load() {
        return from(ConfigFactory.load());
    }

    /** @param root a config containing the {@code ares.response.adaptive} subtree */
    public static AdaptiveConfig from(Config root) {
        Config c = root.getConfig("ares.response.adaptive");
        return new AdaptiveConfig(c.getBoolean("enabled"), c.getInt("minObservations"), c.getDouble("escalateBelow"),
                c.getDouble("priorPositive"), c.getDouble("priorNegative"), c.getDouble("maxObservations"),
                c.getInt("maxTracked"));
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException("Invalid ares.response.adaptive config: " + message);
        }
    }
}
