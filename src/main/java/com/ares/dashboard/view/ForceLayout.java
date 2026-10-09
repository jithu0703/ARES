package com.ares.dashboard.view;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * Force-directed placement of a graph: every pair of nodes repels (inverse-square), every edge pulls like a
 * spring, a weak pull towards the centre keeps disconnected parts together, and velocities are damped until
 * the picture settles. Deterministic for the same input and seed. Positions are normalised to
 * {@code [MARGIN, 1 - MARGIN]} on both axes.
 */
public final class ForceLayout {

    /** An undirected edge between two node ids. */
    public record Edge(String a, String b) {
    }

    /** A position with both coordinates in [0, 1]. */
    public record Point(double x, double y) {
    }

    public static final double MARGIN = 0.05;

    private static final double CANVAS = 1000;
    private static final double GRAVITY = 0.001;
    private static final double MAX_STEP = 50;

    private final LayoutConfig config;
    private final long seed;

    public ForceLayout(LayoutConfig config, long seed) {
        this.config = config;
        this.seed = seed;
    }

    /**
     * @param ids   the nodes, in a stable order
     * @param edges edges between them; edges naming an unknown node and self-loops are ignored
     * @return a position per id, in input order
     */
    public Map<String, Point> layout(List<String> ids, List<Edge> edges) {
        int n = ids.size();
        Map<String, Point> out = new LinkedHashMap<>();
        if (n == 0) {
            return out;
        }
        if (n == 1) {
            out.put(ids.get(0), new Point(0.5, 0.5));
            return out;
        }

        Map<String, Integer> index = new HashMap<>();
        for (int i = 0; i < n; i++) {
            index.put(ids.get(i), i);
        }
        List<int[]> springs = new java.util.ArrayList<>();
        for (Edge e : edges) {
            Integer a = index.get(e.a());
            Integer b = index.get(e.b());
            if (a != null && b != null && !a.equals(b)) {
                springs.add(new int[]{a, b});
            }
        }

        Random random = new Random(seed);
        double[] x = new double[n];
        double[] y = new double[n];
        double[] vx = new double[n];
        double[] vy = new double[n];
        for (int i = 0; i < n; i++) {
            x[i] = CANVAS * (0.25 + 0.5 * random.nextDouble());
            y[i] = CANVAS * (0.25 + 0.5 * random.nextDouble());
        }

        double[] fx = new double[n];
        double[] fy = new double[n];
        for (int step = 0; step < config.iterations(); step++) {
            java.util.Arrays.fill(fx, 0);
            java.util.Arrays.fill(fy, 0);

            for (int i = 0; i < n; i++) {
                for (int j = i + 1; j < n; j++) {
                    double dx = x[i] - x[j];
                    double dy = y[i] - y[j];
                    double d2 = dx * dx + dy * dy;
                    if (d2 < 1e-6) { // coincident: push apart in a pseudo-random direction
                        double angle = random.nextDouble() * 2 * Math.PI;
                        dx = Math.cos(angle);
                        dy = Math.sin(angle);
                        d2 = 1;
                    }
                    double d = Math.sqrt(d2);
                    double f = config.repulsion() / d2;
                    fx[i] += f * dx / d;
                    fy[i] += f * dy / d;
                    fx[j] -= f * dx / d;
                    fy[j] -= f * dy / d;
                }
            }
            for (int[] s : springs) {
                double dx = x[s[1]] - x[s[0]];
                double dy = y[s[1]] - y[s[0]];
                fx[s[0]] += config.attraction() * dx;
                fy[s[0]] += config.attraction() * dy;
                fx[s[1]] -= config.attraction() * dx;
                fy[s[1]] -= config.attraction() * dy;
            }
            for (int i = 0; i < n; i++) {
                fx[i] += GRAVITY * (CANVAS / 2 - x[i]);
                fy[i] += GRAVITY * (CANVAS / 2 - y[i]);
                vx[i] = (vx[i] + fx[i]) * config.damping();
                vy[i] = (vy[i] + fy[i]) * config.damping();
                double speed = Math.hypot(vx[i], vy[i]);
                if (speed > MAX_STEP) {
                    vx[i] *= MAX_STEP / speed;
                    vy[i] *= MAX_STEP / speed;
                }
                x[i] += vx[i];
                y[i] += vy[i];
            }
        }

        normalise(x);
        normalise(y);
        for (int i = 0; i < n; i++) {
            out.put(ids.get(i), new Point(x[i], y[i]));
        }
        return out;
    }

    private static void normalise(double[] v) {
        double min = Double.MAX_VALUE;
        double max = -Double.MAX_VALUE;
        for (double d : v) {
            min = Math.min(min, d);
            max = Math.max(max, d);
        }
        double span = max - min;
        for (int i = 0; i < v.length; i++) {
            v[i] = span < 1e-9 ? 0.5 : MARGIN + (1 - 2 * MARGIN) * (v[i] - min) / span;
        }
    }
}
