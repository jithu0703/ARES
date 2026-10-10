package com.ares.response;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;

import java.util.List;

/**
 * Typed view of the {@code ares.response.*} configuration subtree.
 *
 * @param enabled              false turns the orchestrator into a no-op
 * @param dryRun               evaluate and audit, but execute nothing
 * @param policiesResource     classpath resource holding the policies
 * @param autoRollbackSeconds  executed actions are rolled back after this long; 0 disables expiry
 * @param rollbackOnFailure    roll back a decision's already executed actions when one of them fails
 * @param protectedCriticality assets at least this critical never have hosts isolated / processes killed without approval
 * @param maxActive            most actions in effect at once
 * @param maxPerWindow         most new actions per {@code windowSeconds}
 * @param windowSeconds        length of the rate-limit window
 * @param maxTrackedIncidents  bound on remembered incident state
 * @param maxAuditRecords      bound on the audit trail
 * @param protectedAddresses   IP literals or CIDR ranges (DNS, gateways, ...) that are never blocked or rate limited
 */
public record ResponseConfig(boolean enabled,
                             boolean dryRun,
                             String policiesResource,
                             long autoRollbackSeconds,
                             boolean rollbackOnFailure,
                             double protectedCriticality,
                             int maxActive,
                             int maxPerWindow,
                             long windowSeconds,
                             int maxTrackedIncidents,
                             int maxAuditRecords,
                             List<String> protectedAddresses) {

    /** A config with no protected addresses. */
    public ResponseConfig(boolean enabled, boolean dryRun, String policiesResource, long autoRollbackSeconds,
                          boolean rollbackOnFailure, double protectedCriticality, int maxActive, int maxPerWindow,
                          long windowSeconds, int maxTrackedIncidents, int maxAuditRecords) {
        this(enabled, dryRun, policiesResource, autoRollbackSeconds, rollbackOnFailure, protectedCriticality,
                maxActive, maxPerWindow, windowSeconds, maxTrackedIncidents, maxAuditRecords, List.of());
    }

    public ResponseConfig {
        protectedAddresses = protectedAddresses == null ? List.of() : List.copyOf(protectedAddresses);
        ProtectedAddresses.parse(protectedAddresses); // fail fast on a malformed entry
        require(autoRollbackSeconds >= 0, "autoRollbackSeconds must not be negative");
        require(protectedCriticality >= 0 && protectedCriticality <= 1, "protectedCriticality must be in [0, 1]");
        require(maxActive > 0, "limits.maxActive must be positive");
        require(maxPerWindow > 0, "limits.maxPerWindow must be positive");
        require(windowSeconds > 0, "limits.windowSeconds must be positive");
        require(maxTrackedIncidents > 0, "maxTrackedIncidents must be positive");
        require(maxAuditRecords > 0, "maxAuditRecords must be positive");
    }

    /** Loads from the default application configuration. */
    public static ResponseConfig load() {
        return from(ConfigFactory.load());
    }

    /** @param root a config containing the {@code ares.response} subtree */
    public static ResponseConfig from(Config root) {
        Config r = root.getConfig("ares.response");
        return new ResponseConfig(
                r.getBoolean("enabled"),
                r.getBoolean("dryRun"),
                r.getString("policiesResource"),
                r.getLong("autoRollbackSeconds"),
                r.getBoolean("rollbackOnFailure"),
                r.getDouble("protectedCriticality"),
                r.getInt("limits.maxActive"),
                r.getInt("limits.maxPerWindow"),
                r.getLong("limits.windowSeconds"),
                r.getInt("maxTrackedIncidents"),
                r.getInt("maxAuditRecords"),
                r.hasPath("protectedAddresses") ? r.getStringList("protectedAddresses") : List.of());
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException("Invalid ares.response config: " + message);
        }
    }
}
