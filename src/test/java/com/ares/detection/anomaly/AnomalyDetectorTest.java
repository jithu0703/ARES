package com.ares.detection.anomaly;

import com.ares.detection.Alert;
import com.ares.detection.DetectionConfig;
import com.ares.detection.TestEvents;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.ares.detection.TestEvents.T0;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnomalyDetectorTest {

    private static final long WINDOW = 10_000L;
    private static final long W0 = (T0 / WINDOW) * WINDOW;

    private static DetectionConfig config() {
        return DetectionConfig.from(ConfigFactory.parseString("""
                ares.detection.anomaly.windowSize = 10
                ares.detection.anomaly.warmupWindows = 8
                """).withFallback(ConfigFactory.load()));
    }

    /** One window of ordinary traffic from {@code src}: 4-6 packets to a couple of ports. */
    private static void normalWindow(AnomalyDetector d, List<Alert> out, int index, String src) {
        int packets = 4 + index % 3;
        for (int p = 0; p < packets; p++) {
            out.addAll(d.process(TestEvents.tcp(W0 + index * WINDOW + p * 100L, src, "10.0.1.1",
                    p % 2 == 0 ? 80 : 443, false, true, 500)));
        }
    }

    @Test
    @DisplayName("a traffic burst is detected only after its window closes, and names the entity")
    void burstDetectedEndToEnd() {
        AnomalyDetector d = AnomalyDetector.fromConfig(config());
        List<Alert> alerts = new ArrayList<>();

        for (int w = 0; w < 12; w++) {
            normalWindow(d, alerts, w, "10.0.0.5");
        }
        assertTrue(alerts.isEmpty(), "ordinary traffic must be quiet, got " + alerts);

        // Window 12: a scan-like burst across many ports.
        for (int p = 0; p < 300; p++) {
            alerts.addAll(d.process(TestEvents.tcp(W0 + 12 * WINDOW + p * 20L, "10.0.0.5", "10.0.1.1",
                    1000 + p, true, false, 60)));
        }
        assertTrue(alerts.isEmpty(), "the burst window is still open");

        alerts.addAll(d.process(TestEvents.tcp(W0 + 13 * WINDOW, "10.0.0.5", "10.0.1.1", 80, false, true, 500)));

        assertFalse(alerts.isEmpty(), "closing the window should report the burst");
        assertAll(
                () -> assertTrue(alerts.stream().allMatch(a -> "10.0.0.5".equals(a.entities().get("srcIp")))),
                () -> assertTrue(alerts.stream().anyMatch(a -> a.detector().equals("zscore")
                        && a.ruleId().equals(FeatureVector.DISTINCT_DST_PORTS))),
                () -> assertTrue(alerts.stream().anyMatch(a -> a.detector().equals("ewma"))),
                () -> assertTrue(alerts.stream().allMatch(a -> a.timestamp() == W0 + 13 * WINDOW)));
    }

    @Test
    @DisplayName("flush evaluates the still-open window")
    void flushEvaluatesOpenWindow() {
        AnomalyDetector d = AnomalyDetector.fromConfig(config());
        List<Alert> alerts = new ArrayList<>();
        for (int w = 0; w < 12; w++) {
            normalWindow(d, alerts, w, "10.0.0.5");
        }
        for (int p = 0; p < 300; p++) {
            d.process(TestEvents.tcp(W0 + 12 * WINDOW + p * 20L, "10.0.0.5", "10.0.1.1", 1000 + p, true, false, 60));
        }

        assertFalse(d.flush().isEmpty());
        assertTrue(d.flush().isEmpty());
    }

    @Test
    @DisplayName("late events are counted and ignored")
    void lateEvents() {
        AnomalyDetector d = AnomalyDetector.fromConfig(config());
        d.process(TestEvents.tcp(W0 + 5 * WINDOW, "10.0.0.5", "10.0.1.1", 80, false, true, 500));
        d.process(TestEvents.tcp(W0, "10.0.0.5", "10.0.1.1", 80, false, true, 500));
        assertEquals(1, d.lateEventsDropped());
    }

    @Test
    @DisplayName("each entity is baselined independently")
    void entitiesIndependent() {
        AnomalyDetector d = AnomalyDetector.fromConfig(config());
        List<Alert> alerts = new ArrayList<>();
        for (int w = 0; w < 12; w++) {
            normalWindow(d, alerts, w, "10.0.0.5");
            normalWindow(d, alerts, w, "10.0.0.6");
        }
        assertTrue(alerts.isEmpty());
    }
}
