package com.ares.graph;

import com.ares.detection.Severity;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BayesianLinkerTest {

    static final long T0 = 1_700_000_000_000L;
    static final long SEC = 1000L;

    private final LinkingConfig config = LinkingConfig.load();
    private final BayesianLinker linker = new BayesianLinker(config);

    static AttackStep step(String id, long ts, AttackStage stage, String source, String target) {
        return step(id, "inc", ts, stage, source, target);
    }

    static AttackStep step(String id, String incident, long ts, AttackStage stage, String source, String target) {
        return new AttackStep(id, incident, ts, "R-" + id, stage, Severity.MEDIUM, source, target);
    }

    // ---- posterior ----------------------------------------------------------------------------------

    @Test
    @DisplayName("close steps by the same actor in kill-chain order are very likely linked")
    void closeSameActorForwardLinked() {
        AttackStep recon = step("a", T0, AttackStage.RECONNAISSANCE, "ip:atk", "asset:web");
        AttackStep cred = step("b", T0 + 60 * SEC, AttackStage.CREDENTIAL_ACCESS, "ip:atk", "asset:web");

        assertTrue(linker.posterior(recon, cred) > 0.9);
    }

    @Test
    @DisplayName("a victim that starts acting is a stronger link than the same actor repeating")
    void victimTurnedAttackerBeatsSameActor() {
        AttackStep breakIn = step("a", T0, AttackStage.CREDENTIAL_ACCESS, "ip:atk", "asset:a");
        AttackStep lateral = step("b", T0 + 300 * SEC, AttackStage.LATERAL_MOVEMENT, "asset:a", "asset:b");
        AttackStep sameActor = step("c", T0 + 300 * SEC, AttackStage.LATERAL_MOVEMENT, "ip:atk", "asset:b");

        assertTrue(linker.posterior(breakIn, lateral) > linker.posterior(breakIn, sameActor));
    }

    @Test
    @DisplayName("an unrelated step later in time is not linked")
    void unrelatedStepNotLinked() {
        AttackStep a = step("a", T0, AttackStage.RECONNAISSANCE, "ip:x", "asset:a");
        AttackStep b = step("b", T0 + 1200 * SEC, AttackStage.CREDENTIAL_ACCESS, "ip:y", "asset:b");

        assertTrue(linker.posterior(a, b) < config.minPosterior());
    }

    @Test
    @DisplayName("going backwards in the kill chain is penalised below the link threshold")
    void backwardTransitionPenalised() {
        AttackStep lateral = step("a", T0, AttackStage.LATERAL_MOVEMENT, "ip:atk", "asset:a");
        AttackStep recon = step("b", T0 + 60 * SEC, AttackStage.RECONNAISSANCE, "ip:atk", "asset:a");

        assertTrue(linker.posterior(lateral, recon) < config.minPosterior());
    }

    @Test
    @DisplayName("posterior falls as the time gap grows")
    void posteriorDecaysWithTime() {
        AttackStep a = step("a", T0, AttackStage.RECONNAISSANCE, "ip:atk", "asset:a");
        double near = linker.posterior(a, step("b", T0 + 60 * SEC, AttackStage.CREDENTIAL_ACCESS, "ip:atk", "asset:a"));
        double far = linker.posterior(a, step("c", T0 + 3000 * SEC, AttackStage.CREDENTIAL_ACCESS, "ip:atk", "asset:a"));

        assertTrue(near > far);
    }

    @Test
    @DisplayName("steps at the same instant, in reverse order or beyond the max gap cannot be linked")
    void impossibleLinksScoreZero() {
        AttackStep a = step("a", T0, AttackStage.RECONNAISSANCE, "ip:atk", "asset:a");
        AttackStep sameTime = step("b", T0, AttackStage.CREDENTIAL_ACCESS, "ip:atk", "asset:a");
        AttackStep tooLate = step("c", T0 + (config.maxGapSeconds() + 1) * SEC,
                AttackStage.CREDENTIAL_ACCESS, "ip:atk", "asset:a");

        assertAll(
                () -> assertEquals(0, linker.posterior(a, sameTime)),
                () -> assertEquals(0, linker.posterior(sameTime, a)),
                () -> assertEquals(0, linker.posterior(a, tooLate)));
    }

    @Test
    @DisplayName("explicit transitions override the default priors")
    void explicitTransitionUsed() {
        assertAll(
                () -> assertEquals(0.6, config.priorFor(AttackStage.CREDENTIAL_ACCESS, AttackStage.LATERAL_MOVEMENT)),
                () -> assertEquals(config.samePrior(), config.priorFor(AttackStage.EXECUTION, AttackStage.EXECUTION)),
                () -> assertEquals(config.unknownPrior(), config.priorFor(AttackStage.UNKNOWN, AttackStage.EXECUTION)),
                () -> assertEquals(config.backwardPrior(),
                        config.priorFor(AttackStage.EXFILTRATION, AttackStage.RECONNAISSANCE)));
    }

    // ---- link() -------------------------------------------------------------------------------------

    @Test
    @DisplayName("link() keeps only pairs at or above minPosterior")
    void linkFiltersByThreshold() {
        AttackStep recon = step("a", T0, AttackStage.RECONNAISSANCE, "ip:atk", "asset:a");
        AttackStep cred = step("b", T0 + 60 * SEC, AttackStage.CREDENTIAL_ACCESS, "ip:atk", "asset:a");
        AttackStep noise = step("c", T0 + 90 * SEC, AttackStage.UNKNOWN, "ip:zzz", "ip:yyy");

        List<StepLink> links = linker.link(List.of(recon, cred, noise));

        assertAll(
                () -> assertEquals(1, links.size()),
                () -> assertEquals("a", links.get(0).from().alertId()),
                () -> assertEquals("b", links.get(0).to().alertId()),
                () -> assertTrue(links.get(0).posterior() >= config.minPosterior()));
    }

    @Test
    @DisplayName("link() does not scan past the max gap")
    void linkStopsAtMaxGap() {
        AttackStep a = step("a", T0, AttackStage.RECONNAISSANCE, "ip:atk", "asset:a");
        AttackStep b = step("b", T0 + (config.maxGapSeconds() + 60) * SEC, AttackStage.CREDENTIAL_ACCESS,
                "ip:atk", "asset:a");

        assertTrue(linker.link(List.of(a, b)).isEmpty());
    }

    // ---- configuration ------------------------------------------------------------------------------

    private static Config withLinking(String overrides) {
        return ConfigFactory.parseString(overrides).withFallback(ConfigFactory.load());
    }

    @Test
    @DisplayName("a probability outside (0, 1) fails the load and names the key")
    void badPriorRejected() {
        Config cfg = withLinking("ares.graph.linking.priors.default.forward = 1.5");

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> LinkingConfig.from(cfg));
        assertTrue(ex.getMessage().contains("priors.default.forward"), ex.getMessage());
    }

    @Test
    @DisplayName("an unknown stage in a transition fails the load and names the key")
    void badTransitionStageRejected() {
        Config cfg = withLinking("ares.graph.linking.priors.transitions.NOPE { EXECUTION = 0.5 }");

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> LinkingConfig.from(cfg));
        assertTrue(ex.getMessage().contains("transitions.NOPE"), ex.getMessage());
    }

    @Test
    @DisplayName("minPosterior below 0.5 is rejected")
    void badMinPosteriorRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> LinkingConfig.from(withLinking("ares.graph.linking.minPosterior = 0.3")));
    }

    @Test
    @DisplayName("time bounds must satisfy 0 < min <= max")
    void badTimeBoundsRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> LinkingConfig.from(withLinking("ares.graph.linking.likelihood.time { max = 0.05, min = 0.1 }")));
    }

    @Test
    void linkPosteriorAgreesWithPosteriorWheneverALinkIsKept() {
        LinkingConfig cfg = LinkingConfig.load();
        BayesianLinker linker = new BayesianLinker(cfg);
        String[][] entities = {{"ip:a", "asset:x"}, {"asset:x", "asset:y"}, {"ip:a", "asset:y"}, {"ip:b", "asset:z"}};
        long[] gaps = {-5 * SEC, 0, SEC, 90 * SEC, 600 * SEC, 1800 * SEC, 3600 * SEC, 4000 * SEC};
        for (AttackStage from : AttackStage.values()) {
            for (AttackStage to : AttackStage.values()) {
                for (String[] e1 : entities) {
                    for (String[] e2 : entities) {
                        for (long gap : gaps) {
                            AttackStep earlier = step("e", "i", T0, from, e1[0], e1[1]);
                            AttackStep later = step("l", "i", T0 + gap, to, e2[0], e2[1]);
                            double exact = linker.posterior(earlier, later);
                            double quick = linker.linkPosterior(earlier, later);
                            if (exact >= cfg.minPosterior()) {
                                assertEquals(exact, quick, 1e-12, from + "->" + to + " gap " + gap);
                            } else {
                                assertTrue(quick < cfg.minPosterior(), from + "->" + to + " gap " + gap);
                            }
                        }
                    }
                }
            }
        }
    }
}
