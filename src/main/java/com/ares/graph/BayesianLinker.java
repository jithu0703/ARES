package com.ares.graph;

import java.util.ArrayList;
import java.util.List;

/**
 * Estimates how likely it is that one attack step continues another, by Bayes' rule in odds form:
 *
 * <pre>posterior odds = prior odds(stage transition) x LR(time gap) x LR(shared entities)</pre>
 *
 * <ul>
 *   <li>the prior comes from the kill-chain transition (reconnaissance usually precedes credential
 *       access, not the other way round);</li>
 *   <li>the time likelihood ratio decays by half every {@code halfLifeSeconds}; it is above 1 for close
 *       steps, neutral at two half-lives with the default bounds, and drops towards its floor after that;</li>
 *   <li>the entity likelihood ratio rewards the strongest relation between the two steps: the later actor
 *       is the earlier victim (lateral movement), the same actor, or the same victim.</li>
 * </ul>
 *
 * <p>All parameters are hand-tuned in configuration, not learned. Stateless and thread-safe.
 */
public class BayesianLinker {

    private final LinkingConfig config;
    /** Prior odds per (earlier, later) stage ordinal: the stage lookup runs for every pair of steps considered. */
    private final double[][] priorOdds;
    private final double minOdds;
    private final double maxPriorOdds;

    public BayesianLinker(LinkingConfig config) {
        this.config = config;
        AttackStage[] stages = AttackStage.values();
        this.priorOdds = new double[stages.length][stages.length];
        double maxOdds = 0;
        for (AttackStage earlier : stages) {
            for (AttackStage later : stages) {
                double prior = config.priorFor(earlier, later);
                priorOdds[earlier.ordinal()][later.ordinal()] = prior / (1 - prior);
                maxOdds = Math.max(maxOdds, priorOdds[earlier.ordinal()][later.ordinal()]);
            }
        }
        this.maxPriorOdds = maxOdds;
        this.minOdds = config.minPosterior() / (1 - config.minPosterior());
    }

    /**
     * @return the posterior that {@code later} continues {@code earlier}, or 0 when it cannot: the later
     *         step is not strictly after the earlier one, or the gap exceeds {@code maxGapSeconds}
     */
    public double posterior(AttackStep earlier, AttackStep later) {
        long gapMs = later.timestamp() - earlier.timestamp();
        if (gapMs <= 0 || gapMs > config.maxGapSeconds() * 1000L) {
            return 0;
        }
        double odds = priorOdds[earlier.stage().ordinal()][later.stage().ordinal()] * timeLikelihood(gapMs)
                * entityLikelihood(earlier, later);
        return odds / (1 + odds);
    }

    /**
     * As {@link #posterior}, but only exact when the result reaches {@code minPosterior}; otherwise it may return
     * 0. Skips the time decay for the many pairs that cannot link even at zero gap, which is what path finding
     * spends its time on.
     */
    double linkPosterior(AttackStep earlier, AttackStep later) {
        long gapMs = later.timestamp() - earlier.timestamp();
        if (gapMs <= 0 || gapMs > config.maxGapSeconds() * 1000L) {
            return 0;
        }
        double odds = priorOdds[earlier.stage().ordinal()][later.stage().ordinal()] * entityLikelihood(earlier, later);
        if (odds * config.timeMaxLr() < minOdds) {
            return 0; // the time likelihood never exceeds timeMaxLr
        }
        odds *= timeLikelihood(gapMs);
        return odds / (1 + odds);
    }

    /**
     * @return true if the configuration guarantees that two steps sharing no entity never reach
     *         {@code minPosterior}, even at the best prior and zero gap; only then may path finding look at
     *         related steps alone without changing its result
     */
    boolean unrelatedStepsNeverLink() {
        return maxPriorOdds * config.timeMaxLr() * config.unrelatedLr() < minOdds;
    }

    /** @return the longest gap, in ms, over which two steps can be linked */
    long maxGapMs() {
        return config.maxGapSeconds() * 1000L;
    }

    /** @return the smallest posterior {@link #link} keeps */
    double minPosterior() {
        return config.minPosterior();
    }

    /**
     * Links every pair of steps whose posterior reaches {@code minPosterior}.
     *
     * @param steps steps sorted by time, as returned by {@link AttackGraph#steps()}
     * @return links ordered by their later step's position, then by their earlier step's
     */
    public List<StepLink> link(List<AttackStep> steps) {
        List<StepLink> links = new ArrayList<>();
        long maxGapMs = config.maxGapSeconds() * 1000L;
        for (int j = 0; j < steps.size(); j++) {
            AttackStep later = steps.get(j);
            for (int i = j - 1; i >= 0; i--) {
                AttackStep earlier = steps.get(i);
                if (later.timestamp() - earlier.timestamp() > maxGapMs) {
                    break; // sorted by time, so everything further back is out of range too
                }
                double p = posterior(earlier, later);
                if (p >= config.minPosterior()) {
                    links.add(new StepLink(earlier, later, p));
                }
            }
        }
        return links;
    }

    double timeLikelihood(long gapMs) {
        double halfLives = gapMs / 1000.0 / config.halfLifeSeconds();
        double lr = config.timeMaxLr() * Math.pow(0.5, halfLives);
        return Math.max(config.timeMinLr(), lr);
    }

    double entityLikelihood(AttackStep earlier, AttackStep later) {
        double lr = config.unrelatedLr();
        if (later.source().equals(earlier.target())) {
            // victim turned attacker; a self-edge (local activity) only says "same actor"
            lr = Math.max(lr, earlier.source().equals(earlier.target()) ? config.sameActorLr() : config.chainLr());
        }
        if (later.source().equals(earlier.source())) {
            lr = Math.max(lr, config.sameActorLr());
        }
        if (later.target().equals(earlier.target())) {
            lr = Math.max(lr, config.sameVictimLr());
        }
        return lr;
    }
}
