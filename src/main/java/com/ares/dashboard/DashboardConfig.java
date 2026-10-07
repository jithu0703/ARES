package com.ares.dashboard;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;

/**
 * Typed view of the {@code ares.dashboard.*} configuration subtree.
 *
 * @param refreshIntervalMs  how often the UI re-reads the store
 * @param maxHistoryPoints   alerts kept for the live view
 * @param maxIncidents       incidents (with risk and attack path) kept
 * @param maxResponseRecords response audit entries kept
 */
public record DashboardConfig(long refreshIntervalMs, int maxHistoryPoints, int maxIncidents,
                              int maxResponseRecords) {

    public DashboardConfig {
        require(refreshIntervalMs > 0, "refreshIntervalMs must be positive");
        require(maxHistoryPoints > 0, "maxHistoryPoints must be positive");
        require(maxIncidents > 0, "maxIncidents must be positive");
        require(maxResponseRecords > 0, "maxResponseRecords must be positive");
    }

    /** Loads from the default application configuration. */
    public static DashboardConfig load() {
        return from(ConfigFactory.load());
    }

    /** @param root a config containing the {@code ares.dashboard} subtree */
    public static DashboardConfig from(Config root) {
        Config d = root.getConfig("ares.dashboard");
        return new DashboardConfig(d.getLong("refreshIntervalMs"), d.getInt("maxHistoryPoints"),
                d.getInt("maxIncidents"), d.getInt("maxResponseRecords"));
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException("Invalid ares.dashboard config: " + message);
        }
    }
}
