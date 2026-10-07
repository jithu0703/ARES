package com.ares.graph;

import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Predicate;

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

    public AttackPathFinder(BayesianLinker linker) {
        this.linker = linker;
    }

    /** @return the best chain over the whole graph, or empty if the graph has no steps */
    public Optional<AttackPath> bestPath(AttackGraph graph) {
        return best(graph, p -> true);
    }

    /** @return the best chain containing at least one step of the incident, or empty if it has none */
    public Optional<AttackPath> bestPathForIncident(AttackGraph graph, String incidentId) {
        return best(graph, p -> p.steps().stream().anyMatch(s -> s.incidentId().equals(incidentId)));
    }

    /** @return the best chain whose last step hits {@code entityKey}, or empty if nothing hit it */
    public Optional<AttackPath> bestPathEndingAt(AttackGraph graph, String entityKey) {
        return best(graph, p -> p.last().target().equals(entityKey));
    }

    private Optional<AttackPath> best(AttackGraph graph, Predicate<AttackPath> accept) {
        List<AttackStep> steps = graph.steps();
        List<StepLink> links = linker.link(steps);

        // incoming links per step index; links are generated grouped by later step, in order
        int n = steps.size();
        List<List<StepLink>> incoming = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            incoming.add(new ArrayList<>());
        }
        Map<AttackStep, Integer> index = new IdentityHashMap<>();
        for (int i = 0; i < n; i++) {
            index.put(steps.get(i), i);
        }
        for (StepLink l : links) {
            incoming.get(index.get(l.to())).add(l);
        }

        double[] score = new double[n];
        StepLink[] via = new StepLink[n];
        AttackPath best = null;
        for (int j = 0; j < n; j++) {
            for (StepLink l : incoming.get(j)) {
                double s = score[index.get(l.from())] + l.logOdds();
                if (via[j] == null || s > score[j]) {
                    score[j] = s;
                    via[j] = l;
                }
            }
            AttackPath candidate = chainEndingAt(j, steps, index, via, score[j]);
            if (accept.test(candidate) && (best == null || candidate.evidence() > best.evidence())) {
                best = candidate;
            }
        }
        return Optional.ofNullable(best);
    }

    private static AttackPath chainEndingAt(int end, List<AttackStep> steps, Map<AttackStep, Integer> index,
                                            StepLink[] via, double evidence) {
        List<AttackStep> chain = new ArrayList<>();
        List<StepLink> used = new ArrayList<>();
        AttackStep current = steps.get(end);
        chain.add(current);
        StepLink l = via[end];
        while (l != null) {
            used.add(l);
            current = l.from();
            chain.add(current);
            l = via[index.get(current)];
        }
        Collections.reverse(chain);
        Collections.reverse(used);
        return new AttackPath(chain, used, evidence);
    }
}
