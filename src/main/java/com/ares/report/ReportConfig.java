package com.ares.report;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;

import java.nio.file.Path;

/**
 * Typed view of the {@code ares.report.*} configuration subtree.
 *
 * @param directory where reports are written
 */
public record ReportConfig(Path directory) {

    /** Loads from the default application configuration. */
    public static ReportConfig load() {
        return from(ConfigFactory.load());
    }

    /** @param root a config containing the {@code ares.report} subtree */
    public static ReportConfig from(Config root) {
        String dir = root.getString("ares.report.directory");
        if (dir.isBlank()) {
            throw new IllegalArgumentException("Invalid ares.report config: directory must not be blank");
        }
        return new ReportConfig(Path.of(dir));
    }
}
