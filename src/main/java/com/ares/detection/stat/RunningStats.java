package com.ares.detection.stat;

/** Numerically stable running mean/variance (Welford's algorithm). */
public final class RunningStats {

    private long n;
    private double mean;
    private double m2;

    public void add(double x) {
        n++;
        double delta = x - mean;
        mean += delta / n;
        m2 += delta * (x - mean);
    }

    public void reset() {
        n = 0;
        mean = 0;
        m2 = 0;
    }

    public long count() {
        return n;
    }

    public double mean() {
        return mean;
    }

    /** Sample variance; 0 until two observations exist. */
    public double variance() {
        return n < 2 ? 0 : m2 / (n - 1);
    }

    public double stdDev() {
        return Math.sqrt(variance());
    }
}
