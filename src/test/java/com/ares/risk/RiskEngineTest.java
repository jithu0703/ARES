package com.ares.risk;

import com.ares.detection.Severity;
import com.ares.graph.AttackGraph;
import com.ares.graph.AttackPathFinder;
import com.ares.graph.AttackStage;
import com.ares.graph.AttackStep;
import com.ares.graph.BayesianLinker;
import com.ares.graph.LinkingConfig;
import com.ares.detection.correlation.Incident;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RiskEngineTest {

    private static final long T0 = 1_700_000_000_000L;
    private static final long SEC = 1000L;
    private static final long HOUR = 3600 * SEC;

    private final RiskConfig config = RiskConfig.load();
    private final AttackGraph graph = new AttackGraph();
    private final AssetInventory inventory = new AssetInventory();
    private final VulnerabilityCatalog catalog = VulnerabilityCatalog.load();
    private final List<RiskAssessment> received = new ArrayList<>();
    private final RiskEngine engine = engine(config);

    RiskEngineTest() {
        inventory.register(new AssetInventory.Asset("db-1", "DATABASE", 1.0));
        inventory.register(new AssetInventory.Asset("ws-1", "WORKSTATION", 0.4));
    }

    private RiskEngine engine(RiskConfig cfg) {
        return new RiskEngine(graph, new AttackPathFinder(new BayesianLinker(LinkingConfig.load())), inventory,
                catalog, cfg, received::add);
    }

    private static AttackStep step(String id, String incident, long ts, AttackStage stage, Severity sev,
                                   String source, String target) {
        return new AttackStep(id, incident, ts, "R-" + id, stage, sev, source, target);
    }

    private static Incident incident(String id, Severity severity, Set<String> entityKeys, long lastSeen) {
        return new Incident(id, entityKeys, lastSeen - 1000, lastSeen, severity, List.of(), 1, Set.of("rule"),
                Set.of("r"), true);
    }

    /** Adds a lone step and returns its incident; spacing of 2h per call keeps incidents from linking. */
    private Incident lone(String id, Severity severity, String target, int slot) {
        long ts = T0 + slot * 2 * HOUR;
        graph.addStep(step("s-" + id, id, ts, AttackStage.EXECUTION, severity, "ip:atk-" + id, target));
        return incident(id, severity, Set.of("ip:atk-" + id), ts);
    }

    // ---- scoring ------------------------------------------------------------------------------------

    @Test
    @DisplayName("a critical, vulnerable database scores higher than a low-criticality workstation")
    void assetValueRaisesRisk() {
        RiskAssessment db = engine.assess(lone("i1", Severity.HIGH, "asset:db-1", 0));
        RiskAssessment ws = engine.assess(lone("i2", Severity.HIGH, "asset:ws-1", 1));

        assertAll(
                () -> assertTrue(db.score() > ws.score(), db.score() + " vs " + ws.score()),
                () -> assertEquals("asset:db-1", db.targetEntity()),
                () -> assertEquals(1.0, db.criticality()),
                () -> assertEquals(catalog.worst("db-1", "DATABASE").orElseThrow().cvss().base(), db.cvss()));
    }

    @Test
    @DisplayName("higher incident severity raises the score")
    void severityRaisesRisk() {
        RiskAssessment low = engine.assess(lone("i1", Severity.LOW, "asset:db-1", 0));
        RiskAssessment critical = engine.assess(lone("i2", Severity.CRITICAL, "asset:db-1", 1));

        assertTrue(critical.score() > low.score());
    }

    @Test
    @DisplayName("a well-linked multi-step path scores higher than a lone step on the same target")
    void pathStrengthRaisesRisk() {
        RiskAssessment lone = engine.assess(lone("lone", Severity.HIGH, "asset:db-1", 5));

        graph.addStep(step("p1", "chain", T0, AttackStage.RECONNAISSANCE, Severity.HIGH, "ip:atk", "asset:ws-1"));
        graph.addStep(step("p2", "chain", T0 + 60 * SEC, AttackStage.CREDENTIAL_ACCESS, Severity.HIGH,
                "ip:atk", "asset:ws-1"));
        graph.addStep(step("p3", "chain", T0 + 300 * SEC, AttackStage.LATERAL_MOVEMENT, Severity.HIGH,
                "asset:ws-1", "asset:db-1"));
        RiskAssessment chain = engine.assess(incident("chain", Severity.HIGH, Set.of("ip:atk"), T0 + 300 * SEC));

        assertAll(
                () -> assertEquals(3, chain.pathLength()),
                () -> assertEquals(1, lone.pathLength()),
                () -> assertTrue(chain.pathConfidence() > 0.5 && chain.pathConfidence() < 1),
                () -> assertTrue(chain.likelihood() > lone.likelihood()),
                () -> assertTrue(chain.score() > lone.score()),
                () -> assertEquals("asset:db-1", chain.targetEntity()));
    }

    @Test
    @DisplayName("entities outside the inventory use the configured unknown values")
    void unknownEntityUsesDefaults() {
        RiskAssessment a = engine.assess(lone("i1", Severity.MEDIUM, "ip:198.51.100.7", 0));

        assertAll(
                () -> assertEquals(config.unknownCvss(), a.cvss()),
                () -> assertEquals(config.unknownCriticality(), a.criticality()),
                () -> assertEquals("ip:198.51.100.7", a.targetEntity()));
    }

    @Test
    @DisplayName("an incident with no steps in the graph falls back to its own entities, as a lone step")
    void incidentNotInGraph() {
        RiskAssessment a = engine.assess(incident("ghost", Severity.HIGH, Set.of("asset:db-1"), T0));

        assertAll(
                () -> assertEquals("asset:db-1", a.targetEntity()),
                () -> assertEquals(1, a.pathLength()),
                () -> assertEquals(1.0, a.pathConfidence()),
                () -> assertTrue(a.score() > 0));
    }

    @Test
    @DisplayName("an incident with neither steps nor entities has zero risk")
    void nothingToScore() {
        RiskAssessment a = engine.assess(incident("empty", Severity.CRITICAL, Set.of(), T0));

        assertAll(
                () -> assertEquals(0, a.score()),
                () -> assertEquals(RiskLevel.LOW, a.level()),
                () -> assertEquals("", a.targetEntity()));
    }

    @Test
    @DisplayName("scores stay within 0-100 even for the worst case")
    void scoreBounded() {
        graph.addStep(step("x", "i", T0, AttackStage.EXECUTION, Severity.CRITICAL, "ip:a", "asset:db-1"));
        RiskAssessment a = engine.assess(incident("i", Severity.CRITICAL, Set.of("ip:a"), T0));

        assertTrue(a.score() > 0 && a.score() <= 100, "score " + a.score());
    }

    @Test
    @DisplayName("the level follows the configured thresholds")
    void levelBands() {
        assertAll(
                () -> assertEquals(RiskLevel.LOW, config.levelOf(24.9)),
                () -> assertEquals(RiskLevel.MEDIUM, config.levelOf(25)),
                () -> assertEquals(RiskLevel.HIGH, config.levelOf(50)),
                () -> assertEquals(RiskLevel.CRITICAL, config.levelOf(75)));
    }

    // ---- listener behaviour -------------------------------------------------------------------------

    @Test
    @DisplayName("onIncident remembers the assessment and passes it to the sink")
    void onIncidentStoresAndPublishes() {
        Incident inc = lone("i1", Severity.HIGH, "asset:db-1", 0);

        engine.onIncident(inc);

        assertAll(
                () -> assertEquals(1, received.size()),
                () -> assertEquals("i1", received.get(0).incidentId()),
                () -> assertEquals(received.get(0), engine.assessmentOf("i1").orElseThrow()),
                () -> assertTrue(engine.assessmentOf("other").isEmpty()));
    }

    @Test
    @DisplayName("a failing sink does not propagate and the assessment is still remembered")
    void failingSinkIsolated() {
        RiskEngine failing = new RiskEngine(graph,
                new AttackPathFinder(new BayesianLinker(LinkingConfig.load())), inventory, catalog, config,
                a -> {
                    throw new IllegalStateException("boom");
                });

        failing.onIncident(lone("i1", Severity.HIGH, "asset:db-1", 0));

        assertTrue(failing.assessmentOf("i1").isPresent());
    }

    @Test
    @DisplayName("re-assessing an incident replaces its assessment instead of adding another")
    void reassessmentReplaces() {
        Incident inc = lone("i1", Severity.HIGH, "asset:db-1", 0);
        engine.onIncident(inc);
        engine.onIncident(inc);

        assertEquals(1, engine.trackedIncidents());
    }

    @Test
    @DisplayName("only maxTrackedIncidents assessments are kept, oldest dropped first")
    void trackingIsBounded() {
        Config cfg = ConfigFactory.parseString("ares.risk.maxTrackedIncidents = 2").withFallback(ConfigFactory.load());
        RiskEngine small = engine(RiskConfig.from(cfg));

        small.onIncident(lone("i1", Severity.HIGH, "asset:db-1", 0));
        small.onIncident(lone("i2", Severity.HIGH, "asset:db-1", 1));
        small.onIncident(lone("i3", Severity.HIGH, "asset:db-1", 2));

        assertAll(
                () -> assertEquals(2, small.trackedIncidents()),
                () -> assertFalse(small.assessmentOf("i1").isPresent()),
                () -> assertTrue(small.assessmentOf("i3").isPresent()));
    }

    // ---- per-asset roll-up --------------------------------------------------------------------------

    @Test
    @DisplayName("incidents peaking at the same entity combine to more than either alone, capped at 100")
    void assetRollUpCombines() {
        engine.onIncident(lone("i1", Severity.HIGH, "asset:db-1", 0));
        engine.onIncident(lone("i2", Severity.HIGH, "asset:db-1", 1));
        engine.onIncident(lone("i3", Severity.LOW, "asset:ws-1", 2));

        List<AssetRisk> risks = engine.assetRisks();
        double single = engine.assessmentOf("i1").orElseThrow().score();
        AssetRisk db = risks.get(0);

        assertAll(
                () -> assertEquals(2, risks.size()),
                () -> assertEquals("asset:db-1", db.entity()),
                () -> assertEquals(List.of("i1", "i2"), db.incidentIds()),
                () -> assertTrue(db.score() > single && db.score() <= 100),
                () -> assertEquals(100 * (1 - Math.pow(1 - single / 100, 2)), db.score(), 1e-9),
                () -> assertTrue(risks.get(0).score() >= risks.get(1).score()));
    }

    @Test
    @DisplayName("no assessments means no asset risks")
    void assetRisksEmpty() {
        assertTrue(engine.assetRisks().isEmpty());
    }

    // ---- configuration ------------------------------------------------------------------------------

    private static Config withRisk(String overrides) {
        return ConfigFactory.parseString(overrides).withFallback(ConfigFactory.load());
    }

    @Test
    @DisplayName("misordered level thresholds are rejected")
    void badLevelsRejected() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> RiskConfig.from(withRisk("ares.risk.levels { medium = 60, high = 50, critical = 75 }")));
    }

    @Test
    @DisplayName("pathWeight of 1 or more is rejected")
    void badPathWeightRejected() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> RiskConfig.from(withRisk("ares.risk.likelihood.pathWeight = 1.0")));
    }

    @Test
    @DisplayName("a zero severity factor is rejected and the message names the key")
    void badSeverityFactorRejected() {
        IllegalArgumentException ex = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> RiskConfig.from(withRisk("ares.risk.severityFactor.LOW = 0")));
        assertTrue(ex.getMessage().contains("severityFactor.LOW"), ex.getMessage());
    }
}
