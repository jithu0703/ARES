package com.ares.dashboard.view;

import com.ares.dashboard.view.TopologyViewModel.Health;
import com.ares.detection.Severity;
import com.ares.graph.AttackStage;
import com.ares.response.ResponseRecord.Status;
import com.ares.risk.RiskLevel;

/**
 * The dashboard's colours as {@code #rrggbb} strings, chosen for a dark background. Kept free of JavaFX so the
 * mapping is testable; the UI turns them into paints. Severity, risk level and health share one ramp, so the
 * same red means the same thing on every tab.
 */
public final class Palette {

    private Palette() {
    }

    public static final String BACKGROUND = "#1e2127";
    public static final String SURFACE = "#262a31";
    public static final String GRID = "#3a3f48";
    public static final String TEXT = "#d7dae0";
    public static final String MUTED = "#8b929e";
    public static final String LINK = "#4a505b";
    public static final String ATTACK = "#ff5c5c";
    public static final String EXTERNAL = "#c678dd";
    public static final String SUCCESS = "#98c379";

    private static final String OK = "#5c9ded";
    private static final String LOW = "#98c379";
    private static final String MEDIUM = "#e5c07b";
    private static final String HIGH = "#f0883e";
    private static final String CRITICAL = "#ff5c5c";

    public static String health(Health h) {
        return switch (h) {
            case NORMAL -> OK;
            case LOW -> LOW;
            case MEDIUM -> MEDIUM;
            case HIGH -> HIGH;
            case CRITICAL -> CRITICAL;
        };
    }

    public static String severity(Severity s) {
        return switch (s) {
            case LOW -> LOW;
            case MEDIUM -> MEDIUM;
            case HIGH -> HIGH;
            case CRITICAL -> CRITICAL;
        };
    }

    /** @param level may be null (not assessed yet) */
    public static String level(RiskLevel level) {
        return level == null ? MUTED : switch (level) {
            case LOW -> LOW;
            case MEDIUM -> MEDIUM;
            case HIGH -> HIGH;
            case CRITICAL -> CRITICAL;
        };
    }

    /** Kill-chain stages, cool (early) to hot (late); unknown is grey. */
    public static String stage(AttackStage stage) {
        return switch (stage) {
            case RECONNAISSANCE -> "#56b6c2";
            case CREDENTIAL_ACCESS -> "#5c9ded";
            case INITIAL_ACCESS -> "#a48df0";
            case EXECUTION -> "#c678dd";
            case PERSISTENCE -> "#e5c07b";
            case DEFENSE_EVASION -> "#d19a66";
            case LATERAL_MOVEMENT -> "#f0883e";
            case EXFILTRATION -> "#ff5c5c";
            case UNKNOWN -> MUTED;
        };
    }

    /** Green when an action is in effect as intended, amber when it needs a human, red when something failed. */
    public static String status(Status status) {
        return switch (status) {
            case EXECUTED -> LOW;
            case PENDING_APPROVAL -> MEDIUM;
            case FAILED, ROLLBACK_FAILED -> CRITICAL;
            case ROLLED_BACK, REJECTED, SKIPPED, DRY_RUN -> MUTED;
        };
    }
}
