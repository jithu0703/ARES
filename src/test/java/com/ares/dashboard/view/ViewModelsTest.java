package com.ares.dashboard.view;

import com.ares.dashboard.DashboardConfig;
import com.ares.dashboard.state.DashboardSnapshot;
import com.ares.dashboard.state.DashboardStore;
import com.ares.dashboard.state.IncidentView;
import com.ares.dashboard.view.TableModels.AlertRow;
import com.ares.dashboard.view.TableModels.IncidentRow;
import com.ares.dashboard.view.TableModels.ResponseRow;
import com.ares.dashboard.view.TopologyViewModel.Health;
import com.ares.dashboard.view.TopologyViewModel.NodeView;
import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.ares.detection.correlation.Incident;
import com.ares.graph.AttackPath;
import com.ares.graph.AttackStage;
import com.ares.graph.AttackStep;
import com.ares.network.NetworkTopologyGenerator.NetworkLink;
import com.ares.network.NetworkTopologyGenerator.NetworkNode;
import com.ares.network.NetworkTopologyGenerator.NetworkSegment;
import com.ares.network.NetworkTopologyGenerator.NodeType;
import com.ares.response.ActionType;
import com.ares.response.ResponseRecord;
import com.ares.response.ResponseRecord.Status;
import com.ares.risk.RiskAssessment;
import com.ares.risk.RiskConfig;
import com.ares.risk.RiskLevel;
import org.junit.jupiter.api.Test;

import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The topology view model, attack-path timeline and table rows, all driven from a real {@link DashboardStore}. */
class ViewModelsTest {

    private static final long T0 = 1_700_000_000_000L; // 2023-11-14T22:13:20Z

    private final DashboardStore store = new DashboardStore(DashboardConfig.load(), RiskConfig.load());

    private static Map<String, Object> topology() {
        List<NetworkNode> nodes = List.of(
                new NetworkNode("db-1", NodeType.DATABASE, NetworkSegment.PCI_DSS, "pg-db-01", "10.0.30.30"),
                new NetworkNode("ws-1", NodeType.WORKSTATION, NetworkSegment.INTERNAL, "ws-001", "10.0.20.20"),
                new NetworkNode("sw-1", NodeType.SWITCH, NetworkSegment.INTERNAL, "sw-01", "10.0.20.1"));
        List<NetworkLink> links = List.of(
                new NetworkLink("ws-1", "sw-1", 100, 1), new NetworkLink("sw-1", "ws-1", 100, 1), // one physical link
                new NetworkLink("sw-1", "db-1", 1000, 0.1), new NetworkLink("db-1", "sw-1", 1000, 0.1),
                new NetworkLink("db-1", "ghost", 1, 1)); // dangling: ignored
        return Map.of("nodes", nodes, "links", links);
    }

    private final TopologyViewModel model = new TopologyViewModel(topology(), new ForceLayout(LayoutConfig.load(), 1));

    private static Alert alert(long t, String rule) {
        return new Alert("a-" + t, t, "rule", rule, Severity.HIGH, 1, "desc " + rule,
                Map.of("srcIp", "203.0.113.9", "host", "db-srv"), List.of());
    }

    private static Incident incident(String id, long lastSeen) {
        return new Incident(id, Set.of("ip:203.0.113.9", "asset:db-1"), T0, lastSeen, Severity.HIGH,
                List.of(alert(T0, "NET-001")), 2, Set.of("rule"), Set.of("NET-001", "AUTH-001"), true);
    }

    private static AttackStep step(String alertId, String incident, long t, AttackStage stage, String from, String to) {
        return new AttackStep(alertId, incident, t, "R-" + alertId, stage, Severity.HIGH, from, to);
    }

    private static AttackPath path(AttackStep... steps) {
        return new AttackPath(List.of(steps), List.of(), 0);
    }

    private static RiskAssessment risk(String incidentId, String target, double score, RiskLevel level) {
        return new RiskAssessment(incidentId, T0, score, level, target, 5, 0.9, Severity.HIGH, 2, 0.8, 0.7, 0.8);
    }

    private static ResponseRecord response(String id, ActionType type, String target, Status status) {
        return new ResponseRecord(id, "i1", type, target, status, "detail", T0 + 1000, List.of("RSP-001"));
    }

    private void intrusion() {
        store.onIncident(incident("i1", T0 + 20_000));
        store.recordAssessment(risk("i1", "asset:db-1", 72, RiskLevel.HIGH), path(
                step("s1", "i1", T0, AttackStage.RECONNAISSANCE, "ip:203.0.113.9", "asset:db-1"),
                step("s2", "i1", T0 + 20_000, AttackStage.CREDENTIAL_ACCESS, "ip:203.0.113.9", "asset:db-1")));
    }

    // ---- topology ----

    @Test
    void quietNetworkShowsEveryNodeAsNormal() {
        TopologyViewModel.View v = model.view(store.snapshot());

        assertEquals(3, v.nodes().size());
        assertTrue(v.nodes().stream().allMatch(n -> n.health() == Health.NORMAL && n.riskScore() == 0 && !n.isolated()));
        assertTrue(v.externals().isEmpty());
        assertTrue(v.attackEdges().isEmpty());
    }

    @Test
    void bidirectionalAndDanglingLinksBecomeUndirectedEdges() {
        List<TopologyViewModel.EdgeView> edges = model.view(store.snapshot()).edges();

        assertEquals(2, edges.size());
        assertTrue(edges.contains(new TopologyViewModel.EdgeView("sw-1", "ws-1")));
        assertTrue(edges.contains(new TopologyViewModel.EdgeView("db-1", "sw-1")));
    }

    @Test
    void nodesHaveLayoutPositionsThatStayPutBetweenViews() {
        TopologyViewModel.View before = model.view(store.snapshot());
        intrusion();
        TopologyViewModel.View after = model.view(store.snapshot());

        for (int i = 0; i < 3; i++) {
            assertEquals(before.nodes().get(i).x(), after.nodes().get(i).x());
            assertEquals(before.nodes().get(i).y(), after.nodes().get(i).y());
        }
    }

    @Test
    void riskedAssetTurnsRedAndTheAttackerAppearsOutside() {
        intrusion();

        TopologyViewModel.View v = model.view(store.snapshot());
        NodeView db = v.nodes().stream().filter(n -> n.id().equals("db-1")).findFirst().orElseThrow();

        assertEquals(Health.HIGH, db.health());
        assertEquals(72, db.riskScore(), 1e-9);
        assertEquals(List.of("i1"), db.incidentIds());
        assertEquals(1, v.externals().size());
        assertEquals("203.0.113.9", v.externals().get(0).address());
        assertFalse(v.externals().get(0).blocked());
        assertEquals(List.of(new TopologyViewModel.AttackEdge("ip:203.0.113.9", "asset:db-1",
                        AttackStage.RECONNAISSANCE, "i1"),
                new TopologyViewModel.AttackEdge("ip:203.0.113.9", "asset:db-1", AttackStage.CREDENTIAL_ACCESS, "i1")),
                v.attackEdges());
    }

    @Test
    void executedResponsesMarkBlockedAttackersAndIsolatedHosts() {
        intrusion();
        store.recordResponse(response("r1", ActionType.BLOCK_IP, "203.0.113.9", Status.EXECUTED));
        store.recordResponse(response("r2", ActionType.ISOLATE_HOST, "db-1", Status.EXECUTED));

        TopologyViewModel.View v = model.view(store.snapshot());

        assertTrue(v.externals().get(0).blocked());
        assertTrue(v.nodes().stream().filter(n -> n.id().equals("db-1")).findFirst().orElseThrow().isolated());
    }

    @Test
    void rolledBackOrPendingResponsesDoNotShowAsInEffect() {
        intrusion();
        store.recordResponse(response("r1", ActionType.BLOCK_IP, "203.0.113.9", Status.EXECUTED));
        store.recordResponse(response("r1", ActionType.BLOCK_IP, "203.0.113.9", Status.ROLLED_BACK));
        store.recordResponse(response("r2", ActionType.ISOLATE_HOST, "db-1", Status.PENDING_APPROVAL));

        TopologyViewModel.View v = model.view(store.snapshot());

        assertFalse(v.externals().get(0).blocked());
        assertFalse(v.nodes().stream().filter(n -> n.id().equals("db-1")).findFirst().orElseThrow().isolated());
    }

    @Test
    void aFailedRollbackLeavesTheActionInEffect() {
        intrusion();
        store.recordResponse(response("r1", ActionType.BLOCK_IP, "203.0.113.9", Status.EXECUTED));
        store.recordResponse(response("r1", ActionType.BLOCK_IP, "203.0.113.9", Status.ROLLBACK_FAILED));

        assertTrue(model.view(store.snapshot()).externals().get(0).blocked());
    }

    @Test
    void auditRowsAreNewestFirstAndNeverPending() {
        store.recordResponse(response("r1", ActionType.ISOLATE_HOST, "db-1", Status.PENDING_APPROVAL));
        store.recordResponse(response("r1", ActionType.ISOLATE_HOST, "db-1", Status.EXECUTED));

        List<ResponseRow> audit = TableModels.audit(store.snapshot(), ZoneOffset.UTC);

        assertEquals(List.of(Status.EXECUTED, Status.PENDING_APPROVAL), audit.stream().map(ResponseRow::status).toList());
        assertTrue(audit.stream().noneMatch(ResponseRow::pending));
    }

    @Test
    void emptyTopologyIsHandled() {
        TopologyViewModel empty = new TopologyViewModel(Map.of(), new ForceLayout(LayoutConfig.load(), 1));

        assertTrue(empty.view(store.snapshot()).nodes().isEmpty());
    }

    // ---- timeline ----

    @Test
    void timelineHasALanePerEntityWithEachStepOnBothEnds() {
        intrusion();

        AttackPathTimeline t = AttackPathTimeline.of(store.snapshot().incidents());

        assertEquals(List.of("ip:203.0.113.9", "asset:db-1"), t.lanes().stream().map(AttackPathTimeline.Lane::entity).toList());
        AttackPathTimeline.Lane attacker = t.lanes().get(0);
        AttackPathTimeline.Lane db = t.lanes().get(1);
        assertEquals(2, attacker.events().size());
        assertTrue(attacker.events().stream().allMatch(AttackPathTimeline.Event::outgoing));
        assertTrue(db.events().stream().noneMatch(AttackPathTimeline.Event::outgoing));
        assertEquals("ip:203.0.113.9", db.events().get(0).peer());
        assertEquals(T0, t.start());
        assertEquals(T0 + 20_000, t.end());
        assertEquals(0.0, t.fraction(T0));
        assertEquals(0.5, t.fraction(T0 + 10_000), 1e-9);
        assertEquals(1.0, t.fraction(T0 + 20_000));
    }

    @Test
    void sharedStepsAppearOnceAndLocalStepsOnOneLane() {
        AttackStep local = step("s9", "i2", T0 + 5, AttackStage.PERSISTENCE, "asset:ws-1", "asset:ws-1");
        store.onIncident(incident("i1", T0));
        store.onIncident(incident("i2", T0));
        AttackStep shared = step("s1", "i1", T0, AttackStage.RECONNAISSANCE, "ip:203.0.113.9", "asset:db-1");
        store.recordAssessment(risk("i1", "asset:db-1", 50, RiskLevel.HIGH), path(shared));
        store.recordAssessment(risk("i2", "asset:db-1", 50, RiskLevel.HIGH), path(shared, local));

        AttackPathTimeline t = AttackPathTimeline.of(store.snapshot().incidents());
        long events = t.lanes().stream().mapToLong(l -> l.events().size()).sum();

        assertEquals(3, t.lanes().size());
        assertEquals(1 + 1 + 1, events); // shared: 2 events (source+target lanes) ... local: 1 event
        AttackPathTimeline.Lane ws = t.lanes().stream().filter(l -> l.entity().equals("asset:ws-1")).findFirst().orElseThrow();
        assertEquals(1, ws.events().size());
    }

    @Test
    void emptyTimelineAndSingleInstantTimeline() {
        AttackPathTimeline none = AttackPathTimeline.of(List.of());
        assertTrue(none.isEmpty());
        assertEquals(0.5, none.fraction(123));

        store.onIncident(incident("i1", T0));
        store.recordAssessment(risk("i1", "asset:db-1", 50, RiskLevel.HIGH),
                path(step("s1", "i1", T0, AttackStage.RECONNAISSANCE, "ip:1.1.1.1", "asset:db-1")));
        AttackPathTimeline one = AttackPathTimeline.of(store.snapshot().incidents());
        assertEquals(0.5, one.fraction(T0));
    }

    @Test
    void incidentsWithoutAPathAreSkippedByTheTimeline() {
        store.onIncident(incident("i1", T0));

        assertTrue(AttackPathTimeline.of(store.snapshot().incidents()).isEmpty());
    }

    // ---- tables ----

    @Test
    void tableRowsAreFormattedForDisplay() {
        intrusion();
        store.onAlert(alert(T0, "NET-001"));
        store.recordResponse(response("r1", ActionType.BLOCK_IP, "203.0.113.9", Status.EXECUTED));
        store.recordResponse(response("r2", ActionType.ISOLATE_HOST, "db-1", Status.PENDING_APPROVAL));
        DashboardSnapshot s = store.snapshot();

        AlertRow a = TableModels.alerts(s, ZoneOffset.UTC).get(0);
        IncidentRow i = TableModels.incidents(s, ZoneOffset.UTC).get(0);
        List<ResponseRow> responses = TableModels.responses(s, ZoneOffset.UTC);

        assertEquals("22:13:20", a.time());
        assertEquals("NET-001", a.rule());
        assertEquals("host=db-srv, srcIp=203.0.113.9", a.entities());
        assertEquals("72.0", i.riskScore());
        assertEquals(RiskLevel.HIGH, i.level());
        assertEquals("asset:db-1", i.target());
        assertEquals("AUTH-001, NET-001", i.rules());
        assertEquals("22:13:40", i.lastSeen());
        assertEquals(2, responses.size());
        assertTrue(responses.stream().filter(r -> r.recordId().equals("r2")).findFirst().orElseThrow().pending());
        assertFalse(responses.stream().filter(r -> r.recordId().equals("r1")).findFirst().orElseThrow().pending());
        assertEquals("72.0", TableModels.assetRisks(s).get(0).score());
        assertEquals(1, TableModels.assetRisks(s).get(0).incidents());
    }

    @Test
    void anUnassessedIncidentShowsDashes() {
        store.onIncident(incident("i1", T0));

        IncidentRow row = TableModels.incidents(store.snapshot(), ZoneOffset.UTC).get(0);

        assertEquals("-", row.riskScore());
        assertEquals("-", row.target());
        assertNull(row.level());
    }

    @Test
    void timeFormattingHonoursTheZone() {
        assertEquals("22:13:20", TableModels.time(T0, ZoneOffset.UTC));
        assertEquals("23:13:20", TableModels.time(T0, ZoneOffset.ofHours(1)));
    }

    @Test
    void incidentViewIsUsedAsIs() {
        intrusion();
        IncidentView v = store.snapshot().incidents().get(0);

        assertNotNullPath(v);
    }

    private static void assertNotNullPath(IncidentView v) {
        assertEquals(2, v.path().steps().size());
    }
}
