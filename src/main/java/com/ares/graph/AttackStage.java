package com.ares.graph;

import java.util.Locale;

/**
 * Coarse kill-chain stage of an attack step. Declaration order follows the typical progression of an
 * intrusion; {@link #UNKNOWN} is used when nothing is known about an alert (for example anomaly alerts).
 */
public enum AttackStage {
    RECONNAISSANCE,
    CREDENTIAL_ACCESS,
    INITIAL_ACCESS,
    EXECUTION,
    PERSISTENCE,
    DEFENSE_EVASION,
    LATERAL_MOVEMENT,
    EXFILTRATION,
    UNKNOWN;

    /**
     * Parses a stage label case-insensitively.
     *
     * @throws IllegalArgumentException if the label is null or unknown
     */
    public static AttackStage parse(String label) {
        if (label == null) {
            throw new IllegalArgumentException("stage must not be null");
        }
        return valueOf(label.trim().toUpperCase(Locale.ROOT));
    }
}
