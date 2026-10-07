package com.ares.detection.ml;

import com.ares.detection.Alert;
import com.ares.detection.DetectionConfig;
import com.ares.detection.Severity;
import com.ares.detection.anomaly.FeatureDetector;
import com.ares.detection.anomaly.FeatureVector;

import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Deque;
import java.util.List;
import java.util.stream.IntStream;

/**
 * Multivariate anomaly detection over feature windows using an {@link IsolationForest}.
 *
 * <p>One model is shared by all entities (it learns what a typical window looks like across the
 * estate). It buffers the first {@code minTrainingWindows} windows without alerting, fits, then scores
 * every later window. The alert threshold is the {@code 1 - contamination} quantile of the training
 * scores, never below {@link #MIN_THRESHOLD} (scores under 0.5 mean "normal", so a perfectly uniform
 * training set must not make routine variation look anomalous). Windows judged anomalous are not
 * added to the rolling training buffer, and the model is refitted every {@code retrainEvery} windows.
 */
public class IsolationForestDetector implements FeatureDetector {

    /** Floor for the alert threshold; scores around 0.5 carry no evidence of being anomalous. */
    static final double MIN_THRESHOLD = 0.55;

    private final int nTrees;
    private final int sampleSize;
    private final double contamination;
    private final int minTrainingWindows;
    private final int maxTrainingWindows;
    private final int retrainEvery;
    private final long seed;

    private final Deque<double[]> training = new ArrayDeque<>();
    private IsolationForest model;
    private double threshold;
    private double[] featureMean;
    private double[] featureStd;
    private int sinceFit;
    private int fits;

    public IsolationForestDetector(DetectionConfig c) {
        this(c.nEstimators(), c.forestSampleSize(), c.contamination(), c.forestMinTrainingWindows(),
                c.forestMaxTrainingWindows(), c.forestRetrainEvery(), c.forestSeed());
    }

    public IsolationForestDetector(int nTrees, int sampleSize, double contamination, int minTrainingWindows,
                                   int maxTrainingWindows, int retrainEvery, long seed) {
        if (nTrees < 1 || sampleSize < 2 || contamination <= 0 || contamination >= 0.5
                || minTrainingWindows < 2 || maxTrainingWindows < minTrainingWindows || retrainEvery < 1) {
            throw new IllegalArgumentException("invalid isolation forest parameters");
        }
        this.nTrees = nTrees;
        this.sampleSize = sampleSize;
        this.contamination = contamination;
        this.minTrainingWindows = minTrainingWindows;
        this.maxTrainingWindows = maxTrainingWindows;
        this.retrainEvery = retrainEvery;
        this.seed = seed;
    }

    @Override
    public String name() {
        return "isolation-forest";
    }

    /** @return true once the first model has been fitted and windows are being scored */
    public boolean isTrained() {
        return model != null;
    }

    /** @return current alert threshold, or NaN before the first fit */
    public double threshold() {
        return model == null ? Double.NaN : threshold;
    }

    @Override
    public List<Alert> evaluate(FeatureVector vector) {
        double[] x = vector.values();

        if (model == null) {
            remember(x);
            if (training.size() >= minTrainingWindows) {
                fit();
            }
            return List.of();
        }

        double score = model.score(x);
        List<Alert> alerts = List.of();
        if (score > threshold) {
            Severity severity = score >= 0.75 ? Severity.HIGH : Severity.MEDIUM;
            alerts = List.of(Alert.create(vector.windowEnd(), name(), "isolation-forest", severity, score,
                    String.format("%s window is anomalous (isolation score %.3f > %.3f); most unusual: %s",
                            vector.entity(), score, threshold, describeDeviations(x)),
                    vector.entities(), vector.sampleEventIds()));
        } else {
            remember(x);
        }

        if (++sinceFit >= retrainEvery) {
            fit();
        }
        return alerts;
    }

    private void remember(double[] x) {
        training.addLast(x);
        while (training.size() > maxTrainingWindows) {
            training.removeFirst();
        }
    }

    private void fit() {
        double[][] data = training.toArray(new double[0][]);
        model = IsolationForest.fit(data, nTrees, sampleSize, seed + fits++);
        sinceFit = 0;

        double[] scores = Arrays.stream(data).mapToDouble(model::score).sorted().toArray();
        int idx = Math.min(scores.length - 1, (int) Math.floor((1 - contamination) * scores.length));
        threshold = Math.max(scores[idx], MIN_THRESHOLD);

        int width = data[0].length;
        featureMean = new double[width];
        featureStd = new double[width];
        for (int f = 0; f < width; f++) {
            double sum = 0;
            for (double[] row : data) {
                sum += row[f];
            }
            featureMean[f] = sum / data.length;
            double sq = 0;
            for (double[] row : data) {
                sq += (row[f] - featureMean[f]) * (row[f] - featureMean[f]);
            }
            featureStd[f] = Math.sqrt(sq / data.length);
        }
    }

    /** Names the (up to) two features furthest from the training mean, to make alerts actionable. */
    private String describeDeviations(double[] x) {
        double[] dev = new double[x.length];
        for (int f = 0; f < x.length; f++) {
            dev[f] = (x[f] - featureMean[f]) / Math.max(featureStd[f], 1e-9);
        }
        return IntStream.range(0, x.length).boxed()
                .sorted(Comparator.comparingDouble((Integer f) -> -Math.abs(dev[f])))
                .limit(2)
                .map(f -> String.format("%s=%.1f (typical %.1f)", FeatureVector.NAMES.get(f), x[f], featureMean[f]))
                .reduce((a, b) -> a + ", " + b)
                .orElse("n/a");
    }
}
