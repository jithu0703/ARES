package com.ares.detection;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DetectionConfigTest {

    private static Config override(String hocon) {
        return ConfigFactory.parseString(hocon).withFallback(ConfigFactory.load());
    }

    @Test
    @DisplayName("the shipped application.conf loads with the documented values")
    void defaults() {
        DetectionConfig c = DetectionConfig.load();

        assertAll(
                () -> assertTrue(c.ruleEnabled()),
                () -> assertEquals(24, c.ruleUpdateIntervalHours()),
                () -> assertEquals(10_000, c.maxRules()),
                () -> assertEquals("rules/default-rules.conf", c.rulesResource()),
                () -> assertEquals(0.1, c.contamination()),
                () -> assertEquals(100, c.nEstimators()),
                () -> assertEquals(60, c.windowSizeSeconds()),
                () -> assertEquals(3.0, c.zScoreThreshold()),
                () -> assertEquals(0.3, c.ewmaAlpha()),
                () -> assertEquals(300, c.correlationWindowSeconds()),
                () -> assertEquals(2, c.correlationMinAlerts()));
    }

    @Test
    @DisplayName("values can be overridden")
    void overrides() {
        DetectionConfig c = DetectionConfig.from(override("ares.detection.anomaly.zscore.threshold = 4.5"));
        assertEquals(4.5, c.zScoreThreshold());
    }

    @Test
    @DisplayName("out-of-range values are rejected with the offending key named")
    void rejectsInvalid() {
        assertAll(
                () -> assertTrue(assertThrows(IllegalArgumentException.class, () -> DetectionConfig.from(
                        override("ares.detection.anomaly.contamination = 0.9"))).getMessage().contains("contamination")),
                () -> assertTrue(assertThrows(IllegalArgumentException.class, () -> DetectionConfig.from(
                        override("ares.detection.anomaly.ewma.alpha = 0"))).getMessage().contains("alpha")),
                () -> assertTrue(assertThrows(IllegalArgumentException.class, () -> DetectionConfig.from(
                        override("ares.detection.rule.maxRules = 0"))).getMessage().contains("maxRules")),
                () -> assertTrue(assertThrows(IllegalArgumentException.class, () -> DetectionConfig.from(
                        override("ares.detection.correlation.minAlerts = 0"))).getMessage().contains("minAlerts")));
    }
}
