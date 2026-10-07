package com.ares.detection.ml;

import java.util.Random;

/**
 * Isolation Forest (Liu, Ting &amp; Zhou, 2008) for unsupervised anomaly scoring of numeric vectors.
 *
 * <p>Each tree recursively splits a random subsample on a random feature at a random value; anomalies
 * are isolated in fewer splits, so a short average path length means a high score. The score is
 * {@code 2^(-E[h(x)] / c(psi))} in (0, 1]: near 1 is anomalous, well below 0.5 is normal, and about 0.5
 * means the point is indistinguishable from the rest.
 *
 * <p>Instances are immutable once fitted and safe to share between threads.
 */
public final class IsolationForest {

    private static final double EULER_MASCHERONI = 0.5772156649015329;

    private static final class Node {
        final int feature;
        final double split;
        final Node left;
        final Node right;
        final int size; // leaf only: training points that reached this leaf

        Node(int feature, double split, Node left, Node right) {
            this.feature = feature;
            this.split = split;
            this.left = left;
            this.right = right;
            this.size = 0;
        }

        Node(int size) {
            this.feature = -1;
            this.split = 0;
            this.left = null;
            this.right = null;
            this.size = size;
        }

        boolean isLeaf() {
            return left == null;
        }
    }

    private final Node[] trees;
    private final double normalizer; // c(psi)
    private final int sampleSize;

    private IsolationForest(Node[] trees, int sampleSize) {
        this.trees = trees;
        this.sampleSize = sampleSize;
        this.normalizer = averagePathLength(sampleSize);
    }

    /**
     * Fits a forest.
     *
     * @param data       training vectors, all the same non-zero length, at least two of them
     * @param nTrees     number of trees
     * @param sampleSize subsample size per tree; capped at {@code data.length}
     * @param seed       RNG seed, making the fit reproducible
     */
    public static IsolationForest fit(double[][] data, int nTrees, int sampleSize, long seed) {
        if (data.length < 2) {
            throw new IllegalArgumentException("need at least 2 training vectors, got " + data.length);
        }
        if (nTrees < 1 || sampleSize < 2) {
            throw new IllegalArgumentException("nTrees must be >= 1 and sampleSize >= 2");
        }
        int width = data[0].length;
        if (width == 0) {
            throw new IllegalArgumentException("vectors must have at least one feature");
        }
        for (double[] row : data) {
            if (row.length != width) {
                throw new IllegalArgumentException("training vectors have inconsistent lengths");
            }
        }

        int psi = Math.min(sampleSize, data.length);
        int heightLimit = (int) Math.ceil(Math.log(psi) / Math.log(2));
        Random random = new Random(seed);
        Node[] trees = new Node[nTrees];
        int[] indices = new int[data.length];
        for (int i = 0; i < indices.length; i++) {
            indices[i] = i;
        }

        for (int t = 0; t < nTrees; t++) {
            // Partial Fisher-Yates: the first psi slots become a uniform sample without replacement.
            for (int i = 0; i < psi; i++) {
                int j = i + random.nextInt(indices.length - i);
                int tmp = indices[i];
                indices[i] = indices[j];
                indices[j] = tmp;
            }
            double[][] sample = new double[psi][];
            for (int i = 0; i < psi; i++) {
                sample[i] = data[indices[i]];
            }
            trees[t] = build(sample, 0, heightLimit, random);
        }
        return new IsolationForest(trees, psi);
    }

    /** @return anomaly score in (0, 1]; higher is more anomalous */
    public double score(double[] x) {
        double total = 0;
        for (Node tree : trees) {
            total += pathLength(x, tree);
        }
        double meanPath = total / trees.length;
        return Math.pow(2, -meanPath / normalizer);
    }

    public int treeCount() {
        return trees.length;
    }

    public int sampleSize() {
        return sampleSize;
    }

    /** Average path length of an unsuccessful BST search over {@code n} points: c(n) in the paper. */
    static double averagePathLength(int n) {
        if (n <= 1) {
            return 0;
        }
        if (n == 2) {
            return 1;
        }
        return 2 * (Math.log(n - 1) + EULER_MASCHERONI) - 2.0 * (n - 1) / n;
    }

    private static Node build(double[][] rows, int depth, int heightLimit, Random random) {
        if (depth >= heightLimit || rows.length <= 1) {
            return new Node(rows.length);
        }

        int width = rows[0].length;
        double[] min = new double[width];
        double[] max = new double[width];
        System.arraycopy(rows[0], 0, min, 0, width);
        System.arraycopy(rows[0], 0, max, 0, width);
        for (double[] row : rows) {
            for (int f = 0; f < width; f++) {
                if (row[f] < min[f]) {
                    min[f] = row[f];
                }
                if (row[f] > max[f]) {
                    max[f] = row[f];
                }
            }
        }

        // Only features that still vary can split the data; choose one of them uniformly.
        int candidates = 0;
        for (int f = 0; f < width; f++) {
            if (max[f] > min[f]) {
                candidates++;
            }
        }
        if (candidates == 0) {
            return new Node(rows.length);
        }
        int pick = random.nextInt(candidates);
        int feature = -1;
        for (int f = 0; f < width; f++) {
            if (max[f] > min[f] && pick-- == 0) {
                feature = f;
                break;
            }
        }

        // Strictly inside (min, max) so both sides are non-empty.
        double split = min[feature] + random.nextDouble() * (max[feature] - min[feature]);
        if (split <= min[feature]) {
            split = Math.nextUp(min[feature]);
        }

        int leftCount = 0;
        for (double[] row : rows) {
            if (row[feature] < split) {
                leftCount++;
            }
        }
        double[][] left = new double[leftCount][];
        double[][] right = new double[rows.length - leftCount][];
        int l = 0;
        int r = 0;
        for (double[] row : rows) {
            if (row[feature] < split) {
                left[l++] = row;
            } else {
                right[r++] = row;
            }
        }
        return new Node(feature, split,
                build(left, depth + 1, heightLimit, random),
                build(right, depth + 1, heightLimit, random));
    }

    private static double pathLength(double[] x, Node node) {
        int depth = 0;
        while (!node.isLeaf()) {
            node = x[node.feature] < node.split ? node.left : node.right;
            depth++;
        }
        // Leaves that stopped at the height limit stand in for the subtree that was never built.
        return depth + averagePathLength(node.size);
    }
}
