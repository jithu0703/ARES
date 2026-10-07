package com.ares.detection.stat;

import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.ares.detection.anomaly.FeatureVector;
import com.ares.detection.anomaly.Vectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ZScoreAndEwmaDetectorTest {

    private static final String E = "10.0.0.1";

    /** Alternating 9/11 gives mean 10 and sample stddev just above 1. */
    private static double baseline(int i) {
        return i % 2 == 0 ? 9 : 11;
    }

    private static int warmUp(ZScoreDetector d, String entity, int windows) {
        for (int i = 0; i < windows; i++) {
            assertTrue(d.evaluate(Vectors.events(entity, i, baseline(i))).isEmpty());
        }
        return windows;
    }

    // ---- RunningStats -------------------------------------------------------------------------------

    @Test
    @DisplayName("RunningStats matches the textbook mean and sample standard deviation")
    void runningStats() {
        RunningStats s = new RunningStats();
        for (double x : new double[]{2, 4, 4, 4, 5, 5, 7, 9}) {
            s.add(x);
        }
        assertAll(
                () -> assertEquals(8, s.count()),
                () -> assertEquals(5.0, s.mean(), 1e-12),
                () -> assertEquals(32.0 / 7.0, s.variance(), 1e-12),
                () -> assertEquals(0.0, new RunningStats().variance()));
        s.reset();
        assertEquals(0, s.count());
    }

    // ---- Z-score ------------------------------------------------------------------------------------

    @Test
    @DisplayName("z-score: nothing fires during warm-up, however extreme the value")
    void zScoreWarmup() {
        ZScoreDetector d = new ZScoreDetector(3.0, 10, 1.0);
        for (int i = 0; i < 10; i++) {
            assertTrue(d.evaluate(Vectors.events(E, i, i == 5 ? 10_000 : 10)).isEmpty());
        }
    }

    @Test
    @DisplayName("z-score: a spike after warm-up raises a high-severity alert naming the feature and entity")
    void zScoreSpike() {
        ZScoreDetector d = new ZScoreDetector(3.0, 10, 1.0);
        int n = warmUp(d, E, 10);

        List<Alert> alerts = d.evaluate(Vectors.events(E, n, 100));

        assertEquals(1, alerts.size());
        Alert a = alerts.get(0);
        assertAll(
                () -> assertEquals("zscore", a.detector()),
                () -> assertEquals(FeatureVector.EVENT_COUNT, a.ruleId()),
                () -> assertEquals(Severity.HIGH, a.severity()),
                () -> assertTrue(a.score() > 50, "score " + a.score()),
                () -> assertEquals(E, a.entities().get("srcIp")),
                () -> assertTrue(a.description().contains("above")),
                () -> assertEquals(List.of("evt-10"), a.evidenceEventIds()));
    }

    @Test
    @DisplayName("z-score: values inside the threshold do not alert; a drop alerts as 'below'")
    void zScoreNormalAndDrop() {
        ZScoreDetector d = new ZScoreDetector(3.0, 10, 1.0);
        int n = warmUp(d, E, 10);

        assertTrue(d.evaluate(Vectors.events(E, n, 12)).isEmpty(), "2 sd is within 3 sd");
        List<Alert> drop = d.evaluate(Vectors.events(E, n + 1, 0));
        assertAll(
                () -> assertEquals(1, drop.size()),
                () -> assertTrue(drop.get(0).description().contains("below")));
    }

    @Test
    @DisplayName("z-score: a moderate outlier is MEDIUM, between 1x and 2x the threshold")
    void zScoreMediumSeverity() {
        ZScoreDetector d = new ZScoreDetector(3.0, 10, 1.0);
        int n = warmUp(d, E, 10);
        // baseline sd ~1.05, mean 10: 14 is ~3.8 sd
        List<Alert> alerts = d.evaluate(Vectors.events(E, n, 14));
        assertEquals(Severity.MEDIUM, alerts.get(0).severity());
    }

    @Test
    @DisplayName("z-score: anomalies stay out of the baseline, so a repeat spike still alerts")
    void zScoreDoesNotLearnAnomalies() {
        ZScoreDetector d = new ZScoreDetector(3.0, 10, 1.0);
        int n = warmUp(d, E, 10);

        assertFalse(d.evaluate(Vectors.events(E, n, 100)).isEmpty());
        assertFalse(d.evaluate(Vectors.events(E, n + 1, 100)).isEmpty());
        assertTrue(d.evaluate(Vectors.events(E, n + 2, 10)).isEmpty(), "back to normal is quiet");
    }

    @Test
    @DisplayName("z-score: a shift that persists for a whole warm-up period becomes the new normal")
    void zScoreAdaptsToSustainedShift() {
        ZScoreDetector d = new ZScoreDetector(3.0, 10, 1.0);
        int n = warmUp(d, E, 10);

        int alerts = 0;
        for (int i = 0; i < 10; i++) {
            alerts += d.evaluate(Vectors.events(E, n + i, 50)).size();
        }
        assertEquals(10, alerts, "every shifted window alerts until the baseline is rebuilt");

        for (int i = 10; i < 30; i++) {
            assertTrue(d.evaluate(Vectors.events(E, n + i, 50)).isEmpty(), "window " + i);
        }
    }

    @Test
    @DisplayName("z-score: the stddev floor stops flat baselines from hair-triggering")
    void zScoreStdDevFloor() {
        ZScoreDetector d = new ZScoreDetector(3.0, 10, 1.0);
        for (int i = 0; i < 10; i++) {
            d.evaluate(Vectors.events(E, i, 0));
        }
        assertTrue(d.evaluate(Vectors.events(E, 10, 2)).isEmpty(), "z = 2 under a floor of 1");
        assertFalse(d.evaluate(Vectors.events(E, 11, 5)).isEmpty());
    }

    @Test
    @DisplayName("z-score: baselines are kept per entity and per feature")
    void zScorePerEntityAndFeature() {
        ZScoreDetector d = new ZScoreDetector(3.0, 10, 1.0);
        int n = warmUp(d, E, 10);

        assertTrue(d.evaluate(Vectors.events("10.0.0.2", n, 100)).isEmpty(), "new entity is still warming up");
        List<Alert> alerts = d.evaluate(Vectors.with(E, n, FeatureVector.BYTES, 5000));
        assertTrue(alerts.stream().anyMatch(a -> a.ruleId().equals(FeatureVector.BYTES)),
                "bytes spike should alert");
    }

    // ---- EWMA ---------------------------------------------------------------------------------------

    @Test
    @DisplayName("ewma: stable series never alert")
    void ewmaStable() {
        EwmaDetector d = new EwmaDetector(0.3, 3.0, 10, 1.0);
        for (int i = 0; i < 60; i++) {
            assertTrue(d.evaluate(Vectors.events(E, i, baseline(i))).isEmpty(), "window " + i);
        }
    }

    @Test
    @DisplayName("ewma: a spike is flagged with the entity and feature")
    void ewmaSpike() {
        EwmaDetector d = new EwmaDetector(0.3, 3.0, 10, 1.0);
        for (int i = 0; i < 10; i++) {
            d.evaluate(Vectors.events(E, i, baseline(i)));
        }
        List<Alert> alerts = d.evaluate(Vectors.events(E, 10, 100));

        assertEquals(1, alerts.size());
        assertAll(
                () -> assertEquals("ewma", alerts.get(0).detector()),
                () -> assertEquals(FeatureVector.EVENT_COUNT, alerts.get(0).ruleId()),
                () -> assertEquals(E, alerts.get(0).entities().get("srcIp")),
                () -> assertTrue(alerts.get(0).score() > 3.0));
    }

    @Test
    @DisplayName("ewma catches a small sustained shift that the z-score detector misses")
    void ewmaCatchesSmallSustainedShift() {
        EwmaDetector ewma = new EwmaDetector(0.3, 3.0, 10, 1.0);
        ZScoreDetector z = new ZScoreDetector(3.0, 10, 1.0);
        for (int i = 0; i < 10; i++) {
            ewma.evaluate(Vectors.events(E, i, baseline(i)));
            z.evaluate(Vectors.events(E, i, baseline(i)));
        }

        List<Alert> ewmaAlerts = new ArrayList<>();
        List<Alert> zAlerts = new ArrayList<>();
        for (int i = 10; i < 18; i++) {
            // +2.5 on a baseline with sd ~1.05: under 3 sd per point, but a clear persistent drift
            ewmaAlerts.addAll(ewma.evaluate(Vectors.events(E, i, 12.5)));
            zAlerts.addAll(z.evaluate(Vectors.events(E, i, 12.5)));
        }

        assertAll(
                () -> assertTrue(zAlerts.isEmpty(), "z-score should not see it"),
                () -> assertFalse(ewmaAlerts.isEmpty(), "ewma should"));
    }

    @Test
    @DisplayName("ewma: a persistent shift is eventually accepted as the new normal")
    void ewmaAdapts() {
        EwmaDetector d = new EwmaDetector(0.3, 3.0, 10, 1.0);
        for (int i = 0; i < 10; i++) {
            d.evaluate(Vectors.events(E, i, baseline(i)));
        }
        int alerts = 0;
        for (int i = 10; i < 80; i++) {
            alerts += d.evaluate(Vectors.events(E, i, 40)).size();
        }
        assertTrue(alerts > 0 && alerts < 40, "alerted " + alerts + " times, expected it to settle");
        assertTrue(d.evaluate(Vectors.events(E, 80, 40)).isEmpty());
    }

    // ---- validation ---------------------------------------------------------------------------------

    @Test
    @DisplayName("constructors reject nonsensical parameters")
    void validation() {
        assertAll(
                () -> assertThrows(IllegalArgumentException.class, () -> new ZScoreDetector(0, 10, 1)),
                () -> assertThrows(IllegalArgumentException.class, () -> new ZScoreDetector(3, 1, 1)),
                () -> assertThrows(IllegalArgumentException.class, () -> new ZScoreDetector(3, 10, 0)),
                () -> assertThrows(IllegalArgumentException.class, () -> new EwmaDetector(0, 3, 10, 1)),
                () -> assertThrows(IllegalArgumentException.class, () -> new EwmaDetector(1.5, 3, 10, 1)),
                () -> assertThrows(IllegalArgumentException.class, () -> new EwmaDetector(0.3, 0, 10, 1)));
    }
}
