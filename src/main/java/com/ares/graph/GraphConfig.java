package com.ares.graph;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import com.typesafe.config.ConfigValue;
import com.typesafe.config.ConfigValueType;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Typed view of the {@code ares.graph.*} configuration subtree.
 *
 * @param stageByRule      rule id to kill-chain stage; unlisted rules get {@code defaultStage}
 * @param defaultStage     stage for alerts without a mapping (anomaly alerts, new rules)
 * @param retentionSeconds steps older than this (relative to the newest incident) are pruned
 */
public record GraphConfig(Map<String, AttackStage> stageByRule,
                          AttackStage defaultStage,
                          long retentionSeconds) {

    public GraphConfig {
        stageByRule = Map.copyOf(stageByRule);
    }

    /** Loads from the default application configuration. */
    public static GraphConfig load() {
        return from(ConfigFactory.load());
    }

    /** @param root a config containing the {@code ares.graph} subtree */
    public static GraphConfig from(Config root) {
        Config g = root.getConfig("ares.graph");
        Map<String, AttackStage> stages = new LinkedHashMap<>();
        for (Map.Entry<String, ConfigValue> e : g.getConfig("stages").root().entrySet()) {
            if (e.getValue().valueType() != ConfigValueType.STRING) {
                throw new IllegalArgumentException("Invalid ares.graph config: stages." + e.getKey()
                        + " must be a stage name");
            }
            try {
                stages.put(e.getKey(), AttackStage.parse((String) e.getValue().unwrapped()));
            } catch (IllegalArgumentException ex) {
                throw new IllegalArgumentException("Invalid ares.graph config: stages." + e.getKey()
                        + " is not a known attack stage", ex);
            }
        }
        AttackStage defaultStage;
        try {
            defaultStage = AttackStage.parse(g.getString("defaultStage"));
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException(
                    "Invalid ares.graph config: defaultStage is not a known attack stage", ex);
        }
        long retention = g.getLong("retentionSeconds");
        if (retention <= 0) {
            throw new IllegalArgumentException("Invalid ares.graph config: retentionSeconds must be positive");
        }
        return new GraphConfig(stages, defaultStage, retention);
    }

    public AttackStage stageFor(String ruleId) {
        return stageByRule.getOrDefault(ruleId, defaultStage);
    }
}
