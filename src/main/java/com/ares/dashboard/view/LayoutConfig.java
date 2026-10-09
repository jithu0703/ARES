package com.ares.dashboard.view;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;

/**
 * Typed view of the {@code ares.dashboard.networkLayout.*} configuration subtree.
 *
 * @param repulsion  strength of the push between every pair of nodes (inverse-square)
 * @param attraction spring constant of a link
 * @param damping    share of a node's velocity kept each step, in (0, 1)
 * @param iterations simulation steps
 */
public record LayoutConfig(double repulsion, double attraction, double damping, int iterations) {

    public LayoutConfig {
        require(repulsion > 0, "repulsion must be positive");
        require(attraction > 0, "attraction must be positive");
        require(damping > 0 && damping < 1, "damping must be in (0, 1)");
        require(iterations > 0, "iterations must be positive");
    }

    /** Loads from the default application configuration. */
    public static LayoutConfig load() {
        return from(ConfigFactory.load());
    }

    /** @param root a config containing the {@code ares.dashboard.networkLayout} subtree */
    public static LayoutConfig from(Config root) {
        Config c = root.getConfig("ares.dashboard.networkLayout");
        String algorithm = c.getString("algorithm");
        require("force-directed".equals(algorithm), "algorithm must be \"force-directed\", got \"" + algorithm + "\"");
        return new LayoutConfig(c.getDouble("repulsion"), c.getDouble("attraction"), c.getDouble("damping"),
                c.getInt("iterations"));
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException("Invalid ares.dashboard.networkLayout config: " + message);
        }
    }
}
