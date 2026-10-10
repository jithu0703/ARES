package com.ares.graph;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static com.ares.graph.BayesianLinkerTest.SEC;
import static com.ares.graph.BayesianLinkerTest.T0;
import static com.ares.graph.BayesianLinkerTest.step;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AttackPathFinderTest {

    private final AttackGraph graph = new AttackGraph();
    private final AttackPathFinder finder = new AttackPathFinder(new BayesianLinker(LinkingConfig.load()));

    private static List<String> ids(AttackPath path) {
        return path.steps().stream().map(AttackStep::alertId).toList();
    }

    /** recon and credential attack on a, lateral movement a -> b, plus an unrelated step. */
    private void addIntrusion() {
        graph.addStep(step("recon", "inc-1", T0, AttackStage.RECONNAISSANCE, "ip:atk", "asset:a"));
        graph.addStep(step("cred", "inc-1", T0 + 60 * SEC, AttackStage.CREDENTIAL_ACCESS, "ip:atk", "asset:a"));
        graph.addStep(step("lateral", "inc-2", T0 + 300 * SEC, AttackStage.LATERAL_MOVEMENT, "asset:a", "asset:b"));
        graph.addStep(step("noise", "inc-3", T0 + 120 * SEC, AttackStage.UNKNOWN, "ip:zzz", "ip:yyy"));
    }

    @Test
    @DisplayName("the best path follows the progression across incidents and leaves unrelated steps out")
    void bestPathFollowsProgression() {
        addIntrusion();

        AttackPath path = finder.bestPath(graph).orElseThrow();

        assertAll(
                () -> assertEquals(List.of("recon", "cred", "lateral"), ids(path)),
                () -> assertEquals(2, path.links().size()),
                () -> assertTrue(path.evidence() > 0),
                () -> assertTrue(path.confidence() > 0.5 && path.confidence() < 1));
    }

    @Test
    @DisplayName("the incident path is the chain containing that incident's steps")
    void pathForIncident() {
        addIntrusion();

        assertAll(
                () -> assertEquals(List.of("recon", "cred", "lateral"),
                        ids(finder.bestPathForIncident(graph, "inc-1").orElseThrow())),
                () -> assertEquals(List.of("recon", "cred", "lateral"),
                        ids(finder.bestPathForIncident(graph, "inc-2").orElseThrow())),
                () -> assertEquals(List.of("noise"),
                        ids(finder.bestPathForIncident(graph, "inc-3").orElseThrow())),
                () -> assertTrue(finder.bestPathForIncident(graph, "missing").isEmpty()));
    }

    @Test
    @DisplayName("the path ending at an entity stops at the last step that hit it")
    void pathEndingAtEntity() {
        addIntrusion();

        assertAll(
                () -> assertEquals(List.of("recon", "cred", "lateral"),
                        ids(finder.bestPathEndingAt(graph, "asset:b").orElseThrow())),
                () -> assertEquals(List.of("recon", "cred"),
                        ids(finder.bestPathEndingAt(graph, "asset:a").orElseThrow())),
                () -> assertTrue(finder.bestPathEndingAt(graph, "asset:nobody").isEmpty()));
    }

    @Test
    @DisplayName("a lone step is a trivial path with confidence 1 and no evidence")
    void singleStepPath() {
        graph.addStep(step("only", T0, AttackStage.EXECUTION, "ip:a", "asset:b"));

        AttackPath path = finder.bestPath(graph).orElseThrow();

        assertAll(
                () -> assertEquals(List.of("only"), ids(path)),
                () -> assertTrue(path.links().isEmpty()),
                () -> assertEquals(0, path.evidence()),
                () -> assertEquals(1.0, path.confidence()));
    }

    @Test
    @DisplayName("an empty graph has no path")
    void emptyGraph() {
        assertEquals(Optional.empty(), finder.bestPath(graph));
    }

    @Test
    @DisplayName("when two predecessors compete, the better supported one is chosen")
    void picksStrongerPredecessor() {
        graph.addStep(step("weak", T0, AttackStage.UNKNOWN, "ip:other", "asset:q"));
        graph.addStep(step("strong", T0 + 10 * SEC, AttackStage.RECONNAISSANCE, "ip:atk", "asset:a"));
        graph.addStep(step("next", T0 + 70 * SEC, AttackStage.CREDENTIAL_ACCESS, "ip:atk", "asset:a"));

        assertEquals(List.of("strong", "next"), ids(finder.bestPath(graph).orElseThrow()));
    }

    @Test
    @DisplayName("path results are stable when the graph is read repeatedly")
    void repeatedCallsAgree() {
        addIntrusion();

        assertEquals(finder.bestPath(graph), finder.bestPath(graph));
    }

    @Test
    @DisplayName("a finder reusing its earlier work agrees with a fresh one after late, earlier-dated steps and pruning")
    void incrementalResultsMatchAFreshFinder() {
        graph.addStep(step("cred", "inc-1", T0 + 60 * SEC, AttackStage.CREDENTIAL_ACCESS, "ip:atk", "asset:a"));
        graph.addStep(step("lateral", "inc-2", T0 + 300 * SEC, AttackStage.LATERAL_MOVEMENT, "asset:a", "asset:b"));
        assertEquals(List.of("cred", "lateral"), ids(finder.bestPath(graph).orElseThrow()));

        // an earlier step arrives late: it must join the chain, not be missed by the reused scores
        graph.addStep(step("recon", "inc-1", T0, AttackStage.RECONNAISSANCE, "ip:atk", "asset:a"));
        AttackPathFinder fresh = new AttackPathFinder(new BayesianLinker(LinkingConfig.load()));
        assertEquals(ids(fresh.bestPath(graph).orElseThrow()), ids(finder.bestPath(graph).orElseThrow()));
        assertEquals(List.of("recon", "cred", "lateral"), ids(finder.bestPath(graph).orElseThrow()));

        // and when the oldest steps are pruned the chain shrinks accordingly
        graph.pruneBefore(T0 + 30 * SEC);
        assertEquals(List.of("cred", "lateral"), ids(finder.bestPath(graph).orElseThrow()));
        assertEquals(ids(new AttackPathFinder(new BayesianLinker(LinkingConfig.load())).bestPath(graph).orElseThrow()),
                ids(finder.bestPath(graph).orElseThrow()));
    }

    @Test
    @DisplayName("the default configuration lets path finding use its entity index; a permissive one does not")
    void indexOnlyWhenUnrelatedStepsCannotLink() {
        assertTrue(new BayesianLinker(LinkingConfig.load()).unrelatedStepsNeverLink());
        var permissive = LinkingConfig.from(com.typesafe.config.ConfigFactory
                .parseString("ares.graph.linking.likelihood.entity.unrelated = 0.2")
                .withFallback(com.typesafe.config.ConfigFactory.load()));
        assertTrue(!new BayesianLinker(permissive).unrelatedStepsNeverLink());
    }

    @Test
    @DisplayName("the indexed finder agrees with the full scan on random, out-of-order graphs with pruning")
    void indexedMatchesFullScan() {
        BayesianLinker linker = new BayesianLinker(LinkingConfig.load());
        var random = new java.util.Random(42);
        AttackStage[] stages = AttackStage.values();
        String[] entities = {"ip:a", "ip:b", "ip:c", "asset:x", "asset:y", "asset:z", "user:u"};
        AttackGraph g = new AttackGraph();
        AttackPathFinder indexed = new AttackPathFinder(linker);
        AttackPathFinder scan = new AttackPathFinder(linker, false);

        for (int n = 0; n < 400; n++) {
            long ts = T0 + random.nextInt(5400) * SEC; // out of order, wider than the 1 h link window
            g.addStep(step("s" + n, "inc-" + random.nextInt(12), ts, stages[random.nextInt(stages.length)],
                    entities[random.nextInt(entities.length)], entities[random.nextInt(entities.length)]));
            if (n % 25 == 0) {
                if (n % 100 == 0) {
                    g.pruneBefore(T0 + random.nextInt(1800) * SEC);
                }
                assertEquals(scan.bestPath(g), indexed.bestPath(g), "after " + n + " steps");
                String entity = entities[random.nextInt(entities.length)];
                assertEquals(scan.bestPathEndingAt(g, entity), indexed.bestPathEndingAt(g, entity));
                assertEquals(scan.bestPathForIncident(g, "inc-3"), indexed.bestPathForIncident(g, "inc-3"));
            }
        }
    }

    @Test
    @DisplayName("the same finder can serve a different graph")
    void finderIsNotTiedToOneGraph() {
        addIntrusion();
        finder.bestPath(graph);

        AttackGraph other = new AttackGraph();
        other.addStep(step("solo", "inc-9", T0, AttackStage.EXECUTION, "ip:x", "asset:z"));

        assertEquals(List.of("solo"), ids(finder.bestPath(other).orElseThrow()));
    }
}
