package com.ares.detection.rule;

import com.ares.detection.TestEvents;
import com.ares.detection.rule.Condition.Op;
import com.ares.event.NormalizationService.NormalizedEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ConditionTest {

    private static final NormalizedEvent EVENT = TestEvents.log(TestEvents.T0, "4625",
            "An account failed to log on", Map.of("dstPort", 445, "srcIp", "10.0.0.5", "flag", true));

    private static boolean check(String field, Op op, Object value) {
        return new Condition(field, op, value).matches(EVENT);
    }

    @Test
    @DisplayName("eq compares numbers numerically and text case-insensitively")
    void eqIsLoose() {
        assertTrue(check("eventId", Op.EQ, 4625), "string attribute vs numeric literal");
        assertTrue(check("dstPort", Op.EQ, "445"), "numeric attribute vs string literal");
        assertTrue(check("type", Op.EQ, "SYSTEM_LOG"));
        assertTrue(check("flag", Op.EQ, true));
        assertFalse(check("dstPort", Op.EQ, 446));
    }

    @Test
    @DisplayName("ne is true for different values and for absent fields")
    void ne() {
        assertTrue(check("dstPort", Op.NE, 80));
        assertFalse(check("dstPort", Op.NE, 445));
        assertTrue(check("missing", Op.NE, "x"));
    }

    @Test
    @DisplayName("contains and regex search the field text case-insensitively")
    void textOps() {
        assertTrue(check("rawData", Op.CONTAINS, "FAILED TO LOG"));
        assertFalse(check("rawData", Op.CONTAINS, "succeeded"));
        assertTrue(check("rawData", Op.REGEX, "fail(ed|ure)"));
        assertFalse(check("rawData", Op.REGEX, "^failed"));
    }

    @Test
    @DisplayName("numeric comparisons work on numeric and numeric-looking attributes")
    void numericOps() {
        assertTrue(check("dstPort", Op.GT, 444));
        assertTrue(check("dstPort", Op.GTE, 445));
        assertFalse(check("dstPort", Op.LT, 445));
        assertTrue(check("dstPort", Op.LTE, 445));
        assertTrue(check("eventId", Op.GT, 4000), "string attribute holding a number");
        assertFalse(check("srcIp", Op.GT, 1), "non-numeric field never satisfies a numeric comparison");
    }

    @Test
    @DisplayName("in matches any listed value; exists tests presence")
    void inAndExists() {
        assertTrue(check("dstPort", Op.IN, List.of(22, 445, 3389)));
        assertFalse(check("dstPort", Op.IN, List.of(22, 80)));
        assertTrue(check("srcIp", Op.EXISTS, null));
        assertFalse(check("missing", Op.EXISTS, null));
        assertTrue(check("missing", Op.EXISTS, false));
    }

    @Test
    @DisplayName("missing fields fail every operator except ne and exists=false")
    void missingFields() {
        assertFalse(check("missing", Op.EQ, "x"));
        assertFalse(check("missing", Op.CONTAINS, "x"));
        assertFalse(check("missing", Op.GT, 1));
        assertFalse(check("missing", Op.IN, List.of("x")));
    }

    @Test
    @DisplayName("invalid definitions are rejected at construction")
    void rejectsInvalidDefinitions() {
        assertThrows(IllegalArgumentException.class, () -> new Condition("f", Op.EQ, null));
        assertThrows(IllegalArgumentException.class, () -> new Condition("f", Op.IN, "not-a-list"));
        assertThrows(IllegalArgumentException.class, () -> new Condition("f", Op.GT, "abc"));
        assertThrows(java.util.regex.PatternSyntaxException.class, () -> new Condition("f", Op.REGEX, "("));
    }

    private static NormalizedEvent withRaw(String raw) {
        return new NormalizedEvent("e1", TestEvents.T0, "Syslog", "system_log", "low", Map.of(), raw);
    }

    @Test
    @org.junit.jupiter.api.Timeout(value = 5, unit = java.util.concurrent.TimeUnit.SECONDS)
    void aBacktrackingPatternCannotStallOnCraftedText() {
        String crafted = "a".repeat(5000) + "!";
        Condition catastrophic = new Condition("rawData", Op.REGEX, "(a+)+$");

        assertFalse(catastrophic.matches(withRaw(crafted)));
    }

    @Test
    void regexStillMatchesOrdinaryTextAndLooksOnlyAtTheStartOfHugeValues() {
        Condition c = new Condition("rawData", Op.REGEX, "malware|ransomware");

        assertTrue(c.matches(withRaw("dropper: Ransomware detected")));
        assertFalse(c.matches(withRaw("x".repeat(Condition.REGEX_MAX_INPUT) + "malware")));
    }
}
