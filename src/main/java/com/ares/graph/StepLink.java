package com.ares.graph;

/**
 * A believed causal link between two attack steps.
 *
 * @param from      the earlier step
 * @param to        the later step
 * @param posterior probability, in (0, 1), that {@code to} continues the attack that {@code from} began
 */
public record StepLink(AttackStep from, AttackStep to, double posterior) {

    /** Log-odds of the posterior: the weight of this link as evidence for an attack chain. */
    public double logOdds() {
        return Math.log(posterior / (1 - posterior));
    }
}
