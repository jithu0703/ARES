package com.ares.detection.ml;

import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.ares.detection.anomaly.FeatureVector;
import com.ares.detection.anomaly.Vectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IsolationForestTest {

    private static double[][] cluster(int n, long seed) {
        Random r = new Random(seed);
        double[][] data = new double[n][2];
        for (double[] row : data) {
            row[0] = r.nextGaussian();
            row[1] = r.nextGaussian();
        }
        return data;
    }

    @Test
    @DisplayName("c(n) matches the closed-form values from the paper")
    void averagePathLength() {
        assertAll(
                () -> assertEquals(0.0, IsolationForest.averagePathLength(1)),
                () -> assertEquals(1.0, IsolationForest.averagePathLength(2)),
                () -> assertEquals(10.245, IsolationForest.averagePathLength(256), 0.01));
    }

    @Test
    @DisplayName("outliers score high, inliers low")
    void separatesOutliersFromInliers() {
        IsolationForest forest = IsolationForest.fit(cluster(500, 1), 100, 256, 7);

        double inlier = forest.score(new double[]{0, 0});
        double outlier = forest.score(new double[]{9, 9});

        assertAll(
                () -> assertTrue(inlier < 0.5, "inlier scored " + inlier),
                () -> assertTrue(outlier > 0.65, "outlier scored " + outlier),
                () -> assertTrue(outlier > inlier + 0.2));
    }

    @Test
    @DisplayName("scores stay inside (0, 1]")
    void scoresAreBounded() {
        IsolationForest forest = IsolationForest.fit(cluster(300, 2), 50, 128, 3);
        for (double[] p : new double[][]{{0, 0}, {100, -100}, {-1e9, 1e9}, {0.5, 0.5}}) {
            double s = forest.score(p);
            assertTrue(s > 0 && s <= 1, "score " + s);
        }
    }

    @Test
    @DisplayName("the same seed gives the same model; different seeds differ")
    void deterministicForSeed() {
        double[][] data = cluster(300, 5);
        double[] probe = {2.5, -1.0};

        double a = IsolationForest.fit(data, 50, 128, 11).score(probe);
        double b = IsolationForest.fit(data, 50, 128, 11).score(probe);
        double c = IsolationForest.fit(data, 50, 128, 12).score(probe);

        assertAll(
                () -> assertEquals(a, b),
                () -> assertTrue(a != c));
    }

    @Test
    @DisplayName("constant data cannot be split and scores as indistinguishable (~0.5)")
    void constantData() {
        double[][] data = new double[100][3];
        for (double[] row : data) {
            row[0] = 4;
            row[1] = 4;
            row[2] = 4;
        }
        IsolationForest forest = IsolationForest.fit(data, 20, 64, 1);
        assertEquals(0.5, forest.score(new double[]{4, 4, 4}), 0.05);
    }

    @Test
    @DisplayName("sample size is capped by the amount of data")
    void sampleSizeCapped() {
        IsolationForest forest = IsolationForest.fit(cluster(20, 4), 10, 256, 1);
        assertAll(
                () -> assertEquals(20, forest.sampleSize()),
                () -> assertEquals(10, forest.treeCount()));
    }

    @Test
    @DisplayName("invalid training input is rejected")
    void validation() {
        assertAll(
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IsolationForest.fit(new double[][]{{1, 2}}, 10, 8, 1)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IsolationForest.fit(new double[][]{{1, 2}, {1}}, 10, 8, 1)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> IsolationForest.fit(new double[][]{{}, {}}, 10, 8, 1)),
                () -> assertThrows(IllegalArgumentException.class, () -> IsolationForest.fit(cluster(10, 1), 0, 8, 1)),
                () -> assertThrows(IllegalArgumentException.class, () -> IsolationForest.fit(cluster(10, 1), 5, 1, 1)));
    }

    // ---- detector -----------------------------------------------------------------------------------

    /** Typical window: ~20 events, ~15 packets, ~3 destinations, nothing exotic. */
    private static FeatureVector typical(int index, Random r) {
        double[] v = new double[FeatureVector.SIZE];
        v[FeatureVector.NAMES.indexOf(FeatureVector.EVENT_COUNT)] = 20 + r.nextInt(5);
        v[FeatureVector.NAMES.indexOf(FeatureVector.PACKET_COUNT)] = 15 + r.nextInt(5);
        v[FeatureVector.NAMES.indexOf(FeatureVector.BYTES)] = 9000 + r.nextInt(2000);
        v[FeatureVector.NAMES.indexOf(FeatureVector.DISTINCT_DST_IPS)] = 2 + r.nextInt(3);
        v[FeatureVector.NAMES.indexOf(FeatureVector.DISTINCT_DST_PORTS)] = 2 + r.nextInt(3);
        return Vectors.full("10.0.0." + (1 + index % 5), index, v);
    }

    private static FeatureVector scanner(int index) {
        double[] v = new double[FeatureVector.SIZE];
        v[FeatureVector.NAMES.indexOf(FeatureVector.EVENT_COUNT)] = 900;
        v[FeatureVector.NAMES.indexOf(FeatureVector.PACKET_COUNT)] = 900;
        v[FeatureVector.NAMES.indexOf(FeatureVector.BYTES)] = 54000;
        v[FeatureVector.NAMES.indexOf(FeatureVector.DISTINCT_DST_IPS)] = 40;
        v[FeatureVector.NAMES.indexOf(FeatureVector.DISTINCT_DST_PORTS)] = 800;
        v[FeatureVector.NAMES.indexOf(FeatureVector.SYN_COUNT)] = 850;
        return Vectors.full("10.0.9.9", index, v);
    }

    private IsolationForestDetector detector() {
        return new IsolationForestDetector(100, 64, 0.05, 60, 500, 1000, 1);
    }

    @Test
    @DisplayName("detector stays silent until it has trained, then flags a scanner-like window")
    void detectorTrainsThenAlerts() {
        IsolationForestDetector d = detector();
        Random r = new Random(9);

        assertTrue(d.evaluate(scanner(0)).isEmpty(), "untrained: no alerts");
        assertFalse(d.isTrained());
        assertTrue(Double.isNaN(d.threshold()));

        for (int i = 1; i < 60; i++) {
            assertTrue(d.evaluate(typical(i, r)).isEmpty(), "training window " + i);
        }
        assertTrue(d.isTrained());

        List<Alert> alerts = d.evaluate(scanner(61));
        assertEquals(1, alerts.size());
        Alert a = alerts.get(0);
        assertAll(
                () -> assertEquals("isolation-forest", a.detector()),
                () -> assertEquals("10.0.9.9", a.entities().get("srcIp")),
                () -> assertTrue(a.score() > d.threshold()),
                () -> assertTrue(a.severity().atLeast(Severity.MEDIUM)),
                () -> assertTrue(a.description().contains("distinctDstPorts")
                        || a.description().contains("bytes")
                        || a.description().contains("packetCount")
                        || a.description().contains("eventCount"), a.description()));
    }

    @Test
    @DisplayName("an ordinary window after training does not alert")
    void typicalWindowsAreQuiet() {
        IsolationForestDetector d = detector();
        Random r = new Random(9);
        for (int i = 0; i < 60; i++) {
            d.evaluate(typical(i, r));
        }
        // The centre of the training distribution.
        double[] centre = new double[FeatureVector.SIZE];
        centre[FeatureVector.NAMES.indexOf(FeatureVector.EVENT_COUNT)] = 22;
        centre[FeatureVector.NAMES.indexOf(FeatureVector.PACKET_COUNT)] = 17;
        centre[FeatureVector.NAMES.indexOf(FeatureVector.BYTES)] = 10000;
        centre[FeatureVector.NAMES.indexOf(FeatureVector.DISTINCT_DST_IPS)] = 3;
        centre[FeatureVector.NAMES.indexOf(FeatureVector.DISTINCT_DST_PORTS)] = 3;

        assertTrue(d.evaluate(Vectors.full("10.0.0.1", 100, centre)).isEmpty());
    }

    @Test
    @DisplayName("the threshold never drops below the floor, even for uniform training data")
    void thresholdFloor() {
        IsolationForestDetector d = detector();
        for (int i = 0; i < 60; i++) {
            d.evaluate(Vectors.events("10.0.0.1", i, 10));
        }
        assertTrue(d.isTrained());
        assertTrue(d.threshold() >= IsolationForestDetector.MIN_THRESHOLD);
    }

    @Test
    @DisplayName("the model refits periodically and keeps working")
    void retrains() {
        IsolationForestDetector d = new IsolationForestDetector(50, 64, 0.05, 60, 200, 25, 1);
        Random r = new Random(3);
        List<Alert> alerts = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            alerts.addAll(d.evaluate(typical(i, r)));
        }
        assertTrue(d.isTrained());
        assertFalse(Double.isNaN(d.threshold()));
        assertTrue(alerts.size() < 60, "about contamination (5%) of 240 scored windows, got " + alerts.size());
        assertFalse(d.evaluate(scanner(301)).isEmpty());
    }

    @Test
    @DisplayName("invalid detector parameters are rejected")
    void detectorValidation() {
        assertAll(
                () -> assertThrows(IllegalArgumentException.class,
                        () -> new IsolationForestDetector(0, 64, 0.1, 60, 500, 100, 1)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> new IsolationForestDetector(10, 64, 0.0, 60, 500, 100, 1)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> new IsolationForestDetector(10, 64, 0.1, 600, 500, 100, 1)));
    }
}
