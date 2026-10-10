package com.ares.intel;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;

/**
 * Typed view of the {@code ares.intel.*} configuration subtree.
 *
 * @param enabled         false removes the threat-intel detector
 * @param resource        classpath resource holding the indicators (used when {@code path} is empty)
 * @param path            file holding the indicators; takes precedence over {@code resource} and is re-read when it changes
 * @param reloadSeconds   how often a file feed is checked for changes; 0 loads it once
 * @param maxIndicators   the feed is rejected if it lists more indicators than this
 * @param cooldownSeconds one alert per rule and address per this long (event time), so a scanner is one alert, not thousands
 * @param maxTracked      bound on remembered (rule, address) pairs for the cooldown
 */
public record ThreatIntelConfig(boolean enabled,
                                String resource,
                                String path,
                                long reloadSeconds,
                                int maxIndicators,
                                long cooldownSeconds,
                                int maxTracked) {

    public ThreatIntelConfig {
        resource = resource == null ? "" : resource;
        path = path == null ? "" : path;
        require(reloadSeconds >= 0, "reloadSeconds must not be negative");
        require(maxIndicators > 0, "maxIndicators must be positive");
        require(cooldownSeconds >= 0, "cooldownSeconds must not be negative");
        require(maxTracked > 0, "maxTracked must be positive");
        require(!enabled || !resource.isBlank() || !path.isBlank(), "enabled needs a resource or a path");
    }

    /** Loads from the default application configuration. */
    public static ThreatIntelConfig load() {
        return from(ConfigFactory.load());
    }

    /** @param root a config containing the {@code ares.intel} subtree */
    public static ThreatIntelConfig from(Config root) {
        Config c = root.getConfig("ares.intel");
        return new ThreatIntelConfig(
                c.getBoolean("enabled"),
                c.getString("feed.resource"),
                c.getString("feed.path"),
                c.getLong("feed.reloadSeconds"),
                c.getInt("feed.maxIndicators"),
                c.getLong("cooldownSeconds"),
                c.getInt("maxTracked"));
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException("Invalid ares.intel config: " + message);
        }
    }
}
