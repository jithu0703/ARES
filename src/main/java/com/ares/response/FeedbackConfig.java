package com.ares.response;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;

/**
 * Typed view of the {@code ares.response.feedback.*} configuration subtree.
 *
 * @param suppressionSeconds how long a reported false positive silences the same pattern
 * @param maxSuppressions    bound on remembered suppressions; the oldest are dropped first
 */
public record FeedbackConfig(long suppressionSeconds, int maxSuppressions) {

    public FeedbackConfig {
        if (suppressionSeconds <= 0) {
            throw new IllegalArgumentException("Invalid ares.response.feedback config: suppressionSeconds must be positive");
        }
        if (maxSuppressions <= 0) {
            throw new IllegalArgumentException("Invalid ares.response.feedback config: maxSuppressions must be positive");
        }
    }

    /** Loads from the default application configuration. */
    public static FeedbackConfig load() {
        return from(ConfigFactory.load());
    }

    /** @param root a config containing the {@code ares.response.feedback} subtree */
    public static FeedbackConfig from(Config root) {
        Config f = root.getConfig("ares.response.feedback");
        return new FeedbackConfig(f.getLong("suppressionSeconds"), f.getInt("maxSuppressions"));
    }
}
