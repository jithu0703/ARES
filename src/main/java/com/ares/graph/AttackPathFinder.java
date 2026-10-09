package com.ares.graph;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

/**
 * Extracts attack progressions from the graph. Steps are linked by the {@link BayesianLinker}; because
 * links only point forward in time the result is a DAG, and the best chain ending at each step is found by
 * dynamic programming. "Best" means the largest total log-odds of its links, so a longer chain of
 * well-supported links beats a short one, while a chain padded with weak links gains almost nothing
 * (every kept link has posterior of at least {@code minPosterior}).
 *
 * <p>Works on a snapshot of the graph; safe to call while the builder keeps adding steps.
 */
public class AttackPathFinder {

    private final BayesianLinker linker;

    // The best chain ending at a step depends only on the steps before it, so what was computed for an unchanged
    // prefix of the (time-sorted) step list is reused: appending steps costs only the new ones, not the whole
    // graph. Risk scoring and the dashboard both ask after every incident update.
    private List<AttackStep> cachedSteps = List.of();
    private double[] score = new double[0];
    private double[] viaPosterior = new double[0];
    private int[] viaFrom = new int[0];

    public AttackPathFinder(BayesianLinker linker) {
        this.linker = linker;
    }

    /** @return the best chain over the whole graph, or empty if the graph has no steps */
    public Optional<AttackPath> bestPath(AttackGraph graph) {
        return best(graph, null, null);
    }

    /** @return the best chain containing at least one step of the incident, or empty if it has none */
    public Optional<AttackPath> bestPathForIncident(AttackGraph graph, String incidentId) {
        return best(graph, incidentId, null);
    }

    /** @return the best chain whose last step hits {@code entityKey}, or empty if nothing hit it */
    public Optional<AttackPath> bestPathEndingAt(AttackGraph graph, String entityKey) {
        return best(graph, null, entityKey);
    }

    /**
     * @param incidentId if set, only chains containing a step of this incident qualify
     * @param endKey     if set, only chains whose last step targets this entity qualify
     */
    private synchronized Optional<AttackPath> best(AttackGraph graph, String incidentId, String endKey) {
        List<AttackStep> steps = graph.steps();
        int n = steps.size();
        int keep = commonPrefix(steps);
        if (score.length < n) {
            int capacity = Math.max(n, score.length * 2);
            score = Arrays.copyOf(score, capacity);
            viaPosterior = Arrays.copyOf(viaPosterior, capacity);
            viaFrom = Arrays.copyOf(viaFrom, capacity);
        }
        for (int j = keep; j < n; j++) {
            extend(steps, j);
        }
        cachedSteps = steps;

        boolean[] hit = incidentId == null ? null : new boolean[n];
        int best = -1;
        for (int j = 0; j < n; j++) {
            if (hit != null) {
                hit[j] = steps.get(j).incidentId().equals(incidentId) || (viaFrom[j] >= 0 && hit[viaFrom[j]]);
            }
            boolean accepted = (hit == null || hit[j]) && (endKey == null || steps.get(j).target().equals(endKey));
            if (accepted && (best < 0 || score[j] > score[best])) {
                best = j;
            }
        }
        return best < 0 ? Optional.empty() : Optional.of(chainEndingAt(best, steps));
    }

    private int commonPrefix(List<AttackStep> steps) {
        int limit = Math.min(steps.size(), cachedSteps.size());
        int i = 0;
        while (i < limit && steps.get(i).equals(cachedSteps.get(i))) {
            i++;
        }
        return i;
    }

    /** Finds the best link into step {@code j}; strictly better links win, so the nearest earlier step wins ties. */
    private void extend(List<AttackStep> steps, int j) {
        AttackStep later = steps.get(j);
        long maxGapMs = linker.maxGapMs();
        double minPosterior = linker.minPosterior();
        score[j] = 0;
        viaFrom[j] = -1;
        for (int i = j - 1; i >= 0; i--) {
            AttackStep earlier = steps.get(i);
            if (later.timestamp() - earlier.timestamp() > maxGapMs) {
                break; // sorted by time, so everything further back is out of range too
            }
            double p = linker.linkPosterior(earlier, later);
            if (p >= minPosterior) {
                double s = score[i] + Math.log(p / (1 - p));
                if (viaFrom[j] < 0 || s > score[j]) {
                    score[j] = s;
                    viaFrom[j] = i;
                    viaPosterior[j] = p;
                }
            }
        }
    }

    private AttackPath chainEndingAt(int end, List<AttackStep> steps) {
        List<AttackStep> chain = new ArrayList<>();
        List<StepLink> used = new ArrayList<>();
        int current = end;
        chain.add(steps.get(current));
        while (viaFrom[current] >= 0) {
            int from = viaFrom[current];
            used.add(new StepLink(steps.get(from), steps.get(current), viaPosterior[current]));
            chain.add(steps.get(from));
            current = from;
        }
        Collections.reverse(chain);
        Collections.reverse(used);
        return new AttackPath(chain, used, score[end]);
    }
}
