package com.ares.graph;

import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.ares.detection.correlation.EntityResolver;
import com.ares.detection.correlation.Incident;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AttackGraphBuilderTest {

    private static final long T0 = 1_700_000_000_000L;
    private static final long MIN = 60_000L;

    private final EntityResolver resolver = new EntityResolver();
    private final GraphConfig config = GraphConfig.load();
    private final AttackGraph graph = new AttackGraph();
    private final AttackGraphBuilder builder = new AttackGraphBuilder(graph, config, resolver);

    private static Alert alert(String id, long ts, String ruleId, Map<String, String> entities) {
        return new Alert(id, ts, "rule", ruleId, Severity.HIGH, 1, "d", entities, List.of("evt"));
    }

    private static Incident incident(String id, Alert... alerts) {
        long first = alerts[0].timestamp();
        long last = alerts[alerts.length - 1].timestamp();
        return new Incident(id, Set.of("ip:x"), first, last, Severity.HIGH, List.of(alerts), alerts.length,
                Set.of("rule"), Set.of("r"), true);
    }

    // ---- entity resolution --------------------------------------------------------------------------

    @Test
    @DisplayName("network alert links the source address to the resolved destination asset")
    void networkAlertBecomesEdge() {
        resolver.register("srv-1", "app-srv-01", "10.0.0.10");

        builder.onIncident(incident("inc-1",
                alert("a1", T0, "NET-001", Map.of("srcIp", "203.0.113.9", "dstIp", "10.0.0.10"))));

        List<AttackStep> steps = graph.steps();
        assertAll(
                () -> assertEquals(1, steps.size()),
                () -> assertEquals("ip:203.0.113.9", steps.get(0).source()),
                () -> assertEquals("asset:srv-1", steps.get(0).target()),
                () -> assertEquals(AttackStage.RECONNAISSANCE, steps.get(0).stage()),
                () -> assertEquals("inc-1", steps.get(0).incidentId()));
    }

    @Test
    @DisplayName("host-based alert goes from the user to the host")
    void hostAlertUsesUserAsSource() {
        builder.onIncident(incident("inc-1",
                alert("a1", T0, "HOST-001", Map.of("user", "CORP\\Alice", "host", "WS-01.corp.local"))));

        AttackStep step = graph.steps().get(0);
        assertAll(
                () -> assertEquals("user:alice", step.source()),
                () -> assertEquals("host:ws-01", step.target()),
                () -> assertEquals(AttackStage.PERSISTENCE, step.stage()));
    }

    @Test
    @DisplayName("alert with a single entity becomes a self-edge")
    void localActivityIsSelfEdge() {
        builder.onIncident(incident("inc-1", alert("a1", T0, "HOST-003", Map.of("host", "ws-01"))));

        AttackStep step = graph.steps().get(0);
        assertAll(
                () -> assertEquals(step.source(), step.target()),
                () -> assertEquals(1, graph.entityCount()));
    }

    @Test
    @DisplayName("alerts without any entity are skipped")
    void entitylessAlertSkipped() {
        builder.onIncident(incident("inc-1", alert("a1", T0, "HOST-003", Map.of())));

        assertEquals(0, graph.stepCount());
    }

    @Test
    @DisplayName("unmapped rules (anomaly alerts) get the default stage")
    void unmappedRuleGetsDefaultStage() {
        builder.onIncident(incident("inc-1", alert("a1", T0, "bytesOut", Map.of("srcIp", "10.0.0.5"))));

        assertEquals(AttackStage.UNKNOWN, graph.steps().get(0).stage());
    }

    // ---- idempotency --------------------------------------------------------------------------------

    @Test
    @DisplayName("re-publishing a grown incident only adds the new alerts")
    void incidentSnapshotsAreIdempotent() {
        Alert a1 = alert("a1", T0, "NET-001", Map.of("srcIp", "10.0.0.5", "dstIp", "10.0.0.6"));
        Alert a2 = alert("a2", T0 + MIN, "AUTH-001", Map.of("srcIp", "10.0.0.5", "dstIp", "10.0.0.6"));

        builder.onIncident(incident("inc-1", a1));
        builder.onIncident(incident("inc-1", a1, a2));
        builder.onIncident(incident("inc-1", a1, a2));

        assertAll(
                () -> assertEquals(2, graph.stepCount()),
                () -> assertEquals(2, graph.entityCount()),
                () -> assertEquals(2, graph.stepsOf("inc-1").size()));
    }

    @Test
    @DisplayName("steps come back in time order")
    void stepsAreTimeOrdered() {
        Alert late = alert("a2", T0 + MIN, "AUTH-001", Map.of("srcIp", "10.0.0.5"));
        Alert early = alert("a1", T0, "NET-001", Map.of("srcIp", "10.0.0.5"));

        builder.onIncident(incident("inc-1", late, early));

        assertEquals(List.of("a1", "a2"), graph.steps().stream().map(AttackStep::alertId).toList());
    }

    // ---- retention ----------------------------------------------------------------------------------

    @Test
    @DisplayName("steps older than the retention window are pruned together with orphaned entities")
    void oldStepsPruned() {
        long retentionMs = config.retentionSeconds() * 1000L;
        builder.onIncident(incident("old",
                alert("a1", T0, "NET-001", Map.of("srcIp", "10.0.0.5", "dstIp", "10.0.0.6"))));
        assertEquals(2, graph.entityCount());

        builder.onIncident(incident("new",
                alert("a2", T0 + retentionMs + MIN, "NET-001", Map.of("srcIp", "10.0.0.7", "dstIp", "10.0.0.8"))));

        assertAll(
                () -> assertEquals(1, graph.stepCount()),
                () -> assertEquals(List.of("a2"), graph.steps().stream().map(AttackStep::alertId).toList()),
                () -> assertFalse(graph.hasEntity("ip:10.0.0.5")),
                () -> assertTrue(graph.hasEntity("ip:10.0.0.7")));
    }

    @Test
    @DisplayName("a pruned alert can be added again if it reappears")
    void prunedAlertIdsAreForgotten() {
        AttackStep step = new AttackStep("a1", "inc", T0, "NET-001", AttackStage.RECONNAISSANCE,
                Severity.LOW, "ip:a", "ip:b");
        assertTrue(graph.addStep(step));
        assertFalse(graph.addStep(step));

        assertEquals(1, graph.pruneBefore(T0 + 1));

        assertTrue(graph.addStep(step));
    }

    // ---- configuration ------------------------------------------------------------------------------

    @Test
    @DisplayName("default configuration maps every default rule")
    void defaultConfigMapsDefaultRules() {
        assertAll(
                () -> assertEquals(AttackStage.CREDENTIAL_ACCESS, config.stageFor("AUTH-001")),
                () -> assertEquals(AttackStage.LATERAL_MOVEMENT, config.stageFor("AUTH-003")),
                () -> assertEquals(AttackStage.EXECUTION, config.stageFor("HOST-004")),
                () -> assertEquals(AttackStage.UNKNOWN, config.stageFor("something-else")));
    }

    @Test
    @DisplayName("an unknown stage name fails the load and names the key")
    void badStageRejected() {
        var cfg = ConfigFactory.parseString(
                "ares.graph { retentionSeconds = 60, defaultStage = UNKNOWN, stages { X-1 = NOPE } }");

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> GraphConfig.from(cfg));
        assertTrue(ex.getMessage().contains("stages.X-1"), ex.getMessage());
    }

    @Test
    @DisplayName("non-positive retention is rejected")
    void badRetentionRejected() {
        var cfg = ConfigFactory.parseString(
                "ares.graph { retentionSeconds = 0, defaultStage = UNKNOWN, stages {} }");

        assertThrows(IllegalArgumentException.class, () -> GraphConfig.from(cfg));
    }
}
