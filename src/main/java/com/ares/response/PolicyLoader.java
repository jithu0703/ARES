package com.ares.response;

import com.ares.detection.Severity;
import com.ares.graph.AttackStage;
import com.ares.risk.RiskLevel;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigException;
import com.typesafe.config.ConfigFactory;
import com.typesafe.config.ConfigParseOptions;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Function;

/**
 * Reads policies from HOCON. Each entry of the top-level {@code policies} list looks like
 *
 * <pre>
 * { id = "RSP-001", description = "...", priority = 100, effect = PERMIT, enabled = true
 *   when { minRiskLevel = HIGH, minScore = 0, minSeverity = HIGH, ruleIds = [AUTH-001], stages = [LATERAL_MOVEMENT]
 *          minPathLength = 2, minPathConfidence = 0.6, targetKinds = [ip], assetTypes = [SERVER]
 *          minCriticality = 0, maxCriticality = 1 }
 *   actions = [BLOCK_IP] }
 * </pre>
 *
 * Only {@code id}, {@code effect} and (except for DENY) {@code actions} are required. Invalid entries fail
 * loudly rather than silently weakening the response.
 */
public final class PolicyLoader {

    private PolicyLoader() {
    }

    /**
     * Loads the policies from a classpath resource.
     *
     * @throws IllegalArgumentException if the resource is missing, malformed or holds an invalid policy
     */
    public static List<Policy> loadResource(String resource) {
        try {
            return fromConfig(ConfigFactory.parseResourcesAnySyntax(resource,
                    ConfigParseOptions.defaults().setAllowMissing(false)).resolve());
        } catch (ConfigException.IO | ConfigException.Parse e) {
            throw new IllegalArgumentException("Cannot read response policies from " + resource + ": "
                    + e.getMessage(), e);
        }
    }

    /** @param root a config with a {@code policies} list; a missing list yields no policies */
    public static List<Policy> fromConfig(Config root) {
        List<Policy> out = new ArrayList<>();
        if (!root.hasPath("policies")) {
            return out;
        }
        for (Config c : root.getConfigList("policies")) {
            String id = c.hasPath("id") ? c.getString("id") : "<unnamed>";
            try {
                out.add(parse(c));
            } catch (ConfigException | IllegalArgumentException e) {
                throw new IllegalArgumentException("Invalid response policy " + id + ": " + e.getMessage(), e);
            }
        }
        return out;
    }

    private static Policy parse(Config c) {
        PolicyCondition condition = c.hasPath("when") ? parseCondition(c.getConfig("when")) : PolicyCondition.ANY;
        return new Policy(c.getString("id"),
                c.hasPath("description") ? c.getString("description") : "",
                c.hasPath("priority") ? c.getInt("priority") : 0,
                PolicyEffect.parse(c.getString("effect")),
                condition,
                c.hasPath("actions") ? list(c, "actions", ActionType::parse) : List.of(),
                !c.hasPath("enabled") || c.getBoolean("enabled"));
    }

    private static PolicyCondition parseCondition(Config w) {
        return new PolicyCondition(
                w.hasPath("minRiskLevel")
                        ? RiskLevel.valueOf(w.getString("minRiskLevel").trim().toUpperCase(Locale.ROOT)) : null,
                w.hasPath("minScore") ? w.getDouble("minScore") : 0,
                w.hasPath("minSeverity") ? Severity.parse(w.getString("minSeverity")) : null,
                new LinkedHashSet<>(w.hasPath("ruleIds") ? w.getStringList("ruleIds") : List.of()),
                w.hasPath("stages") ? new LinkedHashSet<>(list(w, "stages", AttackStage::parse)) : Set.of(),
                w.hasPath("minPathLength") ? w.getInt("minPathLength") : 0,
                w.hasPath("minPathConfidence") ? w.getDouble("minPathConfidence") : 0,
                normalized(w, "targetKinds", true),
                normalized(w, "assetTypes", false),
                w.hasPath("minCriticality") ? w.getDouble("minCriticality") : 0,
                w.hasPath("maxCriticality") ? w.getDouble("maxCriticality") : 1);
    }

    private static <T> List<T> list(Config c, String path, Function<String, T> parser) {
        List<T> out = new ArrayList<>();
        for (String s : c.getStringList(path)) {
            out.add(parser.apply(s));
        }
        return out;
    }

    private static Set<String> normalized(Config c, String path, boolean lowerCase) {
        Set<String> out = new LinkedHashSet<>();
        if (c.hasPath(path)) {
            for (String s : c.getStringList(path)) {
                out.add(lowerCase ? s.trim().toLowerCase(Locale.ROOT) : s.trim().toUpperCase(Locale.ROOT));
            }
        }
        return out;
    }
}
