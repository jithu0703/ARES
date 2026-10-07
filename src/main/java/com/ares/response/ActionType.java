package com.ares.response;

import java.util.Locale;

/** The kinds of response ARES can take, at network level and host level. */
public enum ActionType {
    // network level
    BLOCK_IP,
    ISOLATE_HOST,
    RATE_LIMIT,
    // host / identity level
    KILL_PROCESS,
    DISABLE_ACCOUNT,
    FORCE_PASSWORD_RESET;

    /**
     * Parses an action label case-insensitively.
     *
     * @throws IllegalArgumentException if the label is null or unknown
     */
    public static ActionType parse(String label) {
        if (label == null) {
            throw new IllegalArgumentException("action must not be null");
        }
        return valueOf(label.trim().toUpperCase(Locale.ROOT));
    }
}
