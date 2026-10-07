package com.ares.risk;

import com.ares.detection.CompositeListener;
import com.ares.detection.DetectionConfig;
import com.ares.detection.DetectionEngine;
import com.ares.detection.TestEvents;
import com.ares.detection.correlation.EntityResolver;
import com.ares.graph.AttackGraph;
import com.ares.graph.AttackGraphBuilder;
import com.ares.graph.AttackPath;
import com.ares.graph.AttackPathFinder;
import com.ares.graph.AttackStage;
import com.ares.graph.AttackStep;
import com.ares.graph.BayesianLinker;
import com.ares.graph.GraphConfig;
import com.ares.graph.LinkingConfig;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.ares.detection.TestEvents.T0;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Raw events through detection, the attack graph and the risk engine, wired as in {@code Main}. */
class AttackPipelineTest {

    private final EntityResolver resolver = new EntityResolver();
    private final AssetInventory inventory = new AssetInventory();
    private final AttackGraph graph = new AttackGraph();
    private final List<RiskAssessment> assessments = new ArrayList<>();
    private final RiskConfig riskConfig = RiskConfig.load();
    private final AttackPathFinder finder = new AttackPathFinder(new BayesianLinker(LinkingConfig.load()));
    private final RiskEngine risk = new RiskEngine(graph, finder, inventory, VulnerabilityCatalog.load(),
            riskConfig, assessments::add);
    private final DetectionEngine engine = DetectionEngine.fromConfig(DetectionConfig.load(), resolver,
            new CompositeListener(new AttackGraphBuilder(graph, GraphConfig.load(), resolver), risk));

    AttackPipelineTest() {
        resolver.register("db-1", "db-srv-01", "10.0.5.5");
        inventory.register(new AssetInventory.Asset("db-1", "DATABASE", 1.0));
    }

    /** Port scan of the database, then a password-guessing burst against it from the same address. */
    private void runIntrusion() {
        for (int port = 1; port <= 20; port++) {
            engine.process(TestEvents.tcp(T0 + port * 100L, "203.0.113.9", "10.0.5.5", port, true, false, 60));
        }
        for (int i = 0; i < 5; i++) {
            engine.process(TestEvents.syslog(T0 + 20_000 + i * 1000L, "Failed password for alice from 203.0.113.9",
                    "203.0.113.9", "db-srv-01"));
        }
    }

    @Test
    @DisplayName("a scan followed by a brute force becomes one linked attack path with a high risk on the database")
    void scanThenBruteForce() {
        runIntrusion();

        AttackPath path = finder.bestPath(graph).orElseThrow();
        RiskAssessment last = assessments.get(assessments.size() - 1);

        assertAll(
                () -> assertEquals(List.of(AttackStage.RECONNAISSANCE, AttackStage.CREDENTIAL_ACCESS),
                        path.steps().stream().map(AttackStep::stage).toList()),
                () -> assertEquals("ip:203.0.113.9", path.first().source()),
                () -> assertEquals("asset:db-1", path.last().target()),
                () -> assertTrue(path.confidence() > 0.5),
                () -> assertEquals("asset:db-1", last.targetEntity()),
                () -> assertEquals(2, last.pathLength()),
                () -> assertTrue(last.score() >= riskConfig.highThreshold(), "score " + last.score()),
                () -> assertEquals(1, risk.assetRisks().size()),
                () -> assertEquals("asset:db-1", risk.assetRisks().get(0).entity()));
    }

    @Test
    @DisplayName("quiet traffic produces no graph and no assessments")
    void quietTraffic() {
        for (int i = 0; i < 10; i++) {
            engine.process(TestEvents.tcp(T0 + i * 1000L, "10.0.1.2", "10.0.5.5", 443, true, true, 500));
        }

        assertAll(
                () -> assertEquals(0, graph.stepCount()),
                () -> assertTrue(assessments.isEmpty()),
                () -> assertFalse(risk.assetRisks().iterator().hasNext()));
    }
}
