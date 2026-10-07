package com.ares.detection.rule;

import com.ares.detection.Severity;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigException;
import com.typesafe.config.ConfigFactory;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Parses rule definitions from HOCON. Expected shape:
 * <pre>
 * rules = [
 *   {
 *     id = "AUTH-001", name = "Failed logon burst", severity = high, tags = [auth],
 *     match = [ { field = type, op = eq, value = system_log } ],
 *     threshold { count = 5, windowSeconds = 60, groupBy = [srcIp, user], distinctField = dstPort }
 *   }
 * ]
 * </pre>
 * Parsing is strict: a malformed rule fails the whole load, naming the offending rule, so a bad edit
 * can never silently weaken coverage.
 */
public final class RuleLoader {

    private RuleLoader() {
    }

    /** Loads rules from a classpath resource. */
    public static List<Rule> loadResource(String resource, int maxRules) {
        Config config = ConfigFactory.parseResources(RuleLoader.class.getClassLoader(), resource);
        if (config.isEmpty()) {
            throw new IllegalArgumentException("rule resource not found or empty: " + resource);
        }
        return parse(config.resolve(), maxRules);
    }

    /** Parses the {@code rules} list of an already-loaded config. */
    public static List<Rule> parse(Config config, int maxRules) {
        if (!config.hasPath("rules")) {
            throw new IllegalArgumentException("rule definitions must contain a 'rules' list");
        }
        List<? extends Config> raw = config.getConfigList("rules");
        if (raw.size() > maxRules) {
            throw new IllegalArgumentException(
                    "rule set has " + raw.size() + " rules, exceeding ares.detection.rule.maxRules=" + maxRules);
        }
        List<Rule> rules = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < raw.size(); i++) {
            Config c = raw.get(i);
            String label = c.hasPath("id") ? c.getString("id") : "#" + i;
            try {
                Rule rule = parseRule(c);
                if (!seen.add(rule.id())) {
                    throw new IllegalArgumentException("duplicate rule id");
                }
                rules.add(rule);
            } catch (IllegalArgumentException | ConfigException e) {
                throw new IllegalArgumentException("invalid rule " + label + ": " + e.getMessage(), e);
            }
        }
        return List.copyOf(rules);
    }

    private static Rule parseRule(Config c) {
        List<Condition> conditions = new ArrayList<>();
        for (Config m : c.getConfigList("match")) {
            Object value = m.hasPath("value") ? m.getValue("value").unwrapped() : null;
            conditions.add(new Condition(m.getString("field"), Condition.Op.parse(m.getString("op")), value));
        }

        Threshold threshold = null;
        if (c.hasPath("threshold")) {
            Config t = c.getConfig("threshold");
            threshold = new Threshold(
                    t.getInt("count"),
                    t.getInt("windowSeconds"),
                    t.getStringList("groupBy"),
                    t.hasPath("distinctField") ? t.getString("distinctField") : null);
        }

        return new Rule(
                c.getString("id"),
                c.getString("name"),
                c.hasPath("description") ? c.getString("description") : "",
                Severity.parse(c.getString("severity")),
                c.hasPath("tags") ? c.getStringList("tags") : List.of(),
                !c.hasPath("enabled") || c.getBoolean("enabled"),
                conditions,
                threshold);
    }
}
