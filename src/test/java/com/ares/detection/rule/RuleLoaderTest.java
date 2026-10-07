package com.ares.detection.rule;

import com.ares.detection.Severity;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleLoaderTest {

    private static List<Rule> parse(String hocon, int max) {
        return RuleLoader.parse(ConfigFactory.parseString(hocon), max);
    }

    @Test
    @DisplayName("the shipped default rule set loads and is internally consistent")
    void defaultRulesLoad() {
        List<Rule> rules = RuleLoader.loadResource("rules/default-rules.conf", 10_000);

        assertFalse(rules.isEmpty());
        assertEquals(rules.size(), rules.stream().map(Rule::id).distinct().count(), "ids must be unique");
        assertTrue(rules.stream().anyMatch(r -> r.threshold() != null));
        assertTrue(rules.stream().anyMatch(r -> r.threshold() == null));
    }

    @Test
    @DisplayName("a full rule definition is parsed field by field")
    void parsesFullRule() {
        Rule rule = parse("""
                rules = [{
                  id = R1, name = "Burst", description = d, severity = HIGH, tags = [a, b], enabled = false
                  match = [ { field = eventId, op = eq, value = 4625 }, { field = srcIp, op = exists } ]
                  threshold { count = 3, windowSeconds = 30, groupBy = [srcIp, user], distinctField = dstPort }
                }]""", 10).get(0);

        assertAll(
                () -> assertEquals("R1", rule.id()),
                () -> assertEquals(Severity.HIGH, rule.severity()),
                () -> assertEquals(List.of("a", "b"), rule.tags()),
                () -> assertFalse(rule.enabled()),
                () -> assertEquals(2, rule.conditions().size()),
                () -> assertNotNull(rule.threshold()),
                () -> assertEquals(3, rule.threshold().count()),
                () -> assertEquals(List.of("srcIp", "user"), rule.threshold().groupBy()),
                () -> assertEquals("dstPort", rule.threshold().distinctField()));
    }

    @Test
    @DisplayName("optional fields default sensibly")
    void defaults() {
        Rule rule = parse("""
                rules = [{ id = R1, name = n, severity = low, match = [{ field = type, op = eq, value = x }] }]""",
                10).get(0);

        assertAll(
                () -> assertTrue(rule.enabled()),
                () -> assertNull(rule.threshold()),
                () -> assertTrue(rule.tags().isEmpty()),
                () -> assertEquals("", rule.description()));
    }

    @Test
    @DisplayName("malformed rules fail the load and name the offender")
    void malformedRulesAreRejected() {
        String badSeverity = "rules = [{ id = BAD1, name = n, severity = urgent, match = [{ field = f, op = eq, value = 1 }] }]";
        String badOp = "rules = [{ id = BAD2, name = n, severity = low, match = [{ field = f, op = approx, value = 1 }] }]";
        String badRegex = "rules = [{ id = BAD3, name = n, severity = low, match = [{ field = f, op = regex, value = \"(\" }] }]";
        String noMatch = "rules = [{ id = BAD4, name = n, severity = low, match = [] }]";
        String badThreshold = "rules = [{ id = BAD5, name = n, severity = low, match = [{ field = f, op = eq, value = 1 }],"
                + " threshold { count = 0, windowSeconds = 5, groupBy = [srcIp] } }]";

        assertAll(
                () -> assertTrue(assertThrows(IllegalArgumentException.class, () -> parse(badSeverity, 10))
                        .getMessage().contains("BAD1")),
                () -> assertTrue(assertThrows(IllegalArgumentException.class, () -> parse(badOp, 10))
                        .getMessage().contains("BAD2")),
                () -> assertTrue(assertThrows(IllegalArgumentException.class, () -> parse(badRegex, 10))
                        .getMessage().contains("BAD3")),
                () -> assertTrue(assertThrows(IllegalArgumentException.class, () -> parse(noMatch, 10))
                        .getMessage().contains("BAD4")),
                () -> assertTrue(assertThrows(IllegalArgumentException.class, () -> parse(badThreshold, 10))
                        .getMessage().contains("BAD5")));
    }

    @Test
    @DisplayName("duplicate ids, a missing rules list and exceeding maxRules are rejected")
    void structuralErrors() {
        String rule = "{ id = R1, name = n, severity = low, match = [{ field = f, op = eq, value = 1 }] }";
        assertAll(
                () -> assertThrows(IllegalArgumentException.class, () -> parse("rules = [" + rule + ", " + rule + "]", 10)),
                () -> assertThrows(IllegalArgumentException.class, () -> parse("other = 1", 10)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> parse("rules = [" + rule + ", " + rule.replace("R1", "R2") + "]", 1)));
    }

    @Test
    @DisplayName("a missing resource is an error, not an empty rule set")
    void missingResource() {
        assertThrows(IllegalArgumentException.class, () -> RuleLoader.loadResource("rules/does-not-exist.conf", 10));
    }
}
