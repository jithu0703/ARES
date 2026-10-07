package com.ares.graph;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import com.typesafe.config.ConfigValue;

import java.util.EnumMap;
import java.util.Map;

/**
 * Typed view of the {@code ares.graph.linking} subtree: the hand-tuned parameters of the
 * {@link BayesianLinker}. Priors are probabilities, likelihoods are likelihood ratios (1.0 is neutral).
 *
 * @param transitions    explicit prior P(link) per (earlier stage, later stage)
 * @param forwardPrior   prior for a later stage in kill-chain order with no explicit transition
 * @param samePrior      prior for the same stage repeating
 * @param backwardPrior  prior for an earlier stage following a later one
 * @param unknownPrior   prior when either stage is {@link AttackStage#UNKNOWN}
 * @param halfLifeSeconds time gap at which the time likelihood ratio has halved
 * @param maxGapSeconds  steps further apart than this are never linked
 * @param minPosterior   links with a lower posterior are dropped
 * @param timeMaxLr      time likelihood ratio at zero gap
 * @param timeMinLr      floor of the time likelihood ratio
 * @param chainLr        later step is carried out by the earlier step's victim
 * @param sameActorLr    later step is carried out by the same actor
 * @param sameVictimLr   later step hits the same victim
 * @param unrelatedLr    steps share no entity
 */
public record LinkingConfig(Map<AttackStage, Map<AttackStage, Double>> transitions,
                            double forwardPrior,
                            double samePrior,
                            double backwardPrior,
                            double unknownPrior,
                            double halfLifeSeconds,
                            long maxGapSeconds,
                            double minPosterior,
                            double timeMaxLr,
                            double timeMinLr,
                            double chainLr,
                            double sameActorLr,
                            double sameVictimLr,
                            double unrelatedLr) {

    /** Loads from the default application configuration. */
    public static LinkingConfig load() {
        return from(ConfigFactory.load());
    }

    /** @param root a config containing the {@code ares.graph.linking} subtree */
    public static LinkingConfig from(Config root) {
        Config l = root.getConfig("ares.graph.linking");
        Config def = l.getConfig("priors.default");

        Map<AttackStage, Map<AttackStage, Double>> transitions = new EnumMap<>(AttackStage.class);
        Config tc = l.getConfig("priors.transitions");
        for (Map.Entry<String, ConfigValue> from : tc.root().entrySet()) {
            AttackStage earlier = stage("priors.transitions." + from.getKey(), from.getKey());
            Map<AttackStage, Double> row = new EnumMap<>(AttackStage.class);
            for (String toName : tc.getConfig(from.getKey()).root().keySet()) {
                String path = "priors.transitions." + from.getKey() + "." + toName;
                row.put(stage(path, toName), probability(path, tc.getDouble(from.getKey() + "." + toName)));
            }
            transitions.put(earlier, Map.copyOf(row));
        }

        LinkingConfig cfg = new LinkingConfig(
                Map.copyOf(transitions),
                probability("priors.default.forward", def.getDouble("forward")),
                probability("priors.default.same", def.getDouble("same")),
                probability("priors.default.backward", def.getDouble("backward")),
                probability("priors.default.unknown", def.getDouble("unknown")),
                l.getDouble("halfLifeSeconds"),
                l.getLong("maxGapSeconds"),
                l.getDouble("minPosterior"),
                l.getDouble("likelihood.time.max"),
                l.getDouble("likelihood.time.min"),
                l.getDouble("likelihood.entity.chain"),
                l.getDouble("likelihood.entity.sameActor"),
                l.getDouble("likelihood.entity.sameVictim"),
                l.getDouble("likelihood.entity.unrelated"));
        cfg.validate();
        return cfg;
    }

    /** Prior probability that a step of stage {@code later} was caused by one of stage {@code earlier}. */
    public double priorFor(AttackStage earlier, AttackStage later) {
        Map<AttackStage, Double> row = transitions.get(earlier);
        if (row != null && row.containsKey(later)) {
            return row.get(later);
        }
        if (earlier == AttackStage.UNKNOWN || later == AttackStage.UNKNOWN) {
            return unknownPrior;
        }
        if (earlier == later) {
            return samePrior;
        }
        return later.compareTo(earlier) > 0 ? forwardPrior : backwardPrior;
    }

    private void validate() {
        require(halfLifeSeconds > 0, "halfLifeSeconds must be positive");
        require(maxGapSeconds > 0, "maxGapSeconds must be positive");
        require(minPosterior >= 0.5 && minPosterior < 1, "minPosterior must be in [0.5, 1)");
        require(timeMinLr > 0 && timeMaxLr >= timeMinLr, "likelihood.time needs 0 < min <= max");
        require(chainLr > 0 && sameActorLr > 0 && sameVictimLr > 0 && unrelatedLr > 0,
                "likelihood.entity values must be positive");
    }

    private static AttackStage stage(String path, String name) {
        try {
            return AttackStage.parse(name);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                    "Invalid ares.graph.linking config: " + path + " is not a known attack stage", e);
        }
    }

    private static double probability(String path, double value) {
        if (!(value > 0 && value < 1)) {
            throw new IllegalArgumentException(
                    "Invalid ares.graph.linking config: " + path + " must be a probability in (0, 1)");
        }
        return value;
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException("Invalid ares.graph.linking config: " + message);
        }
    }
}
