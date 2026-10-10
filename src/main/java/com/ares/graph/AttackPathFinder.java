package com.ares.graph;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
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

    // Positions (in the step list) of the steps per acting / affected entity. Only steps sharing an entity with a
    // later step can link to it when the configuration says unrelated steps never link, so those are the only
    // candidates looked at; otherwise (or when disabled) every step in the gap window is.
    private final boolean indexed;
    private final Map<String, Positions> bySource = new HashMap<>();
    private final Map<String, Positions> byTarget = new HashMap<>();
    private int[] candidates = new int[64];

    public AttackPathFinder(BayesianLinker linker) {
        this(linker, true);
    }

    /** @param useIndex false forces the scan over every step in the gap window (kept for equivalence tests) */
    AttackPathFinder(BayesianLinker linker, boolean useIndex) {
        this.linker = linker;
        this.indexed = useIndex && linker.unrelatedStepsNeverLink();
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
        if (indexed) {
            for (int p = cachedSteps.size() - 1; p >= keep; p--) {
                bySource.get(cachedSteps.get(p).source()).removeLast();
                byTarget.get(cachedSteps.get(p).target()).removeLast();
            }
        }
        for (int j = keep; j < n; j++) {
            extend(steps, j);
            if (indexed) {
                bySource.computeIfAbsent(steps.get(j).source(), k -> new Positions()).add(j);
                byTarget.computeIfAbsent(steps.get(j).target(), k -> new Positions()).add(j);
            }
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
        if (indexed) {
            int count = gatherCandidates(steps, j, maxGapMs);
            Arrays.sort(candidates, 0, count);
            int previous = -1;
            for (int c = count - 1; c >= 0; c--) { // nearest first, as the scan does
                int i = candidates[c];
                if (i != previous) {
                    consider(steps, i, j, later, minPosterior);
                    previous = i;
                }
            }
            return;
        }
        for (int i = j - 1; i >= 0; i--) {
            AttackStep earlier = steps.get(i);
            if (later.timestamp() - earlier.timestamp() > maxGapMs) {
                break; // sorted by time, so everything further back is out of range too
            }
            consider(steps, i, j, later, minPosterior);
        }
    }

    private void consider(List<AttackStep> steps, int i, int j, AttackStep later, double minPosterior) {
        double p = linker.linkPosterior(steps.get(i), later);
        if (p >= minPosterior) {
            double s = score[i] + Math.log(p / (1 - p));
            if (viaFrom[j] < 0 || s > score[j]) {
                score[j] = s;
                viaFrom[j] = i;
                viaPosterior[j] = p;
            }
        }
    }

    /**
     * Collects the positions before {@code j}, within the gap window, of steps that share an entity with the
     * later step: the same actor, the same victim, or the later actor having been the earlier victim.
     */
    private int gatherCandidates(List<AttackStep> steps, int j, long maxGapMs) {
        AttackStep later = steps.get(j);
        long oldest = later.timestamp() - maxGapMs;
        int count = collect(bySource.get(later.source()), steps, oldest, 0);
        count = collect(byTarget.get(later.target()), steps, oldest, count);
        return collect(byTarget.get(later.source()), steps, oldest, count);
    }

    private int collect(Positions list, List<AttackStep> steps, long oldest, int count) {
        if (list == null) {
            return count;
        }
        for (int k = list.size - 1; k >= 0; k--) {
            int i = list.items[k];
            if (steps.get(i).timestamp() < oldest) {
                break; // positions ascend with time
            }
            if (count == candidates.length) {
                candidates = Arrays.copyOf(candidates, count * 2);
            }
            candidates[count++] = i;
        }
        return count;
    }

    /** Ascending step positions for one entity. */
    private static final class Positions {
        int[] items = new int[4];
        int size;

        void add(int position) {
            if (size == items.length) {
                items = Arrays.copyOf(items, size * 2);
            }
            items[size++] = position;
        }

        void removeLast() {
            size--;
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
