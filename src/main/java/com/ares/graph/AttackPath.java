package com.ares.graph;

import java.util.List;

/**
 * A chain of attack steps believed to belong to one progression, oldest first.
 *
 * @param steps    the steps, strictly increasing in time; a single step is a (trivial) chain
 * @param links    the {@code steps.size() - 1} links joining consecutive steps
 * @param evidence sum of the links' log-odds: grows with chain length and link strength; 0 for one step
 */
public record AttackPath(List<AttackStep> steps, List<StepLink> links, double evidence) {

    public AttackPath {
        steps = List.copyOf(steps);
        links = List.copyOf(links);
    }

    /**
     * Geometric mean of the link posteriors: how convincing the typical link is, independent of length.
     * A single step has no links, so its confidence is 1.
     */
    public double confidence() {
        if (links.isEmpty()) {
            return 1.0;
        }
        double logSum = 0;
        for (StepLink l : links) {
            logSum += Math.log(l.posterior());
        }
        return Math.exp(logSum / links.size());
    }

    public AttackStep first() {
        return steps.get(0);
    }

    public AttackStep last() {
        return steps.get(steps.size() - 1);
    }
}
