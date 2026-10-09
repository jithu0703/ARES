package com.ares.demo;

import com.ares.dashboard.DashboardConfig;
import com.ares.dashboard.state.DashboardSnapshot;
import com.ares.dashboard.state.DashboardStore;
import com.ares.dashboard.state.IncidentView;
import com.ares.demo.DemoScenario.Cast;
import com.ares.demo.DemoScenario.Phase;
import com.ares.detection.Alert;
import com.ares.detection.CompositeListener;
import com.ares.detection.DetectionConfig;
import com.ares.detection.DetectionEngine;
import com.ares.detection.correlation.EntityResolver;
import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.graph.AttackGraph;
import com.ares.graph.AttackGraphBuilder;
import com.ares.graph.AttackPathFinder;
import com.ares.graph.AttackStage;
import com.ares.graph.AttackStep;
import com.ares.graph.BayesianLinker;
import com.ares.graph.GraphConfig;
import com.ares.graph.LinkingConfig;
import com.ares.network.NetworkTopologyGenerator;
import com.ares.network.NetworkTopologyGenerator.NodeType;
import com.ares.response.ActionType;
import com.ares.response.PolicyEngine;
import com.ares.response.PolicyLoader;
import com.ares.response.ResponseConfig;
import com.ares.response.ResponseOrchestrator;
import com.ares.response.ResponseRecord;
import com.ares.response.ResponseRecord.Status;
import com.ares.response.action.ActionCatalog;
import com.ares.response.action.SimulatedEnvironment;
import com.ares.risk.AssetInventory;
import com.ares.risk.RiskConfig;
import com.ares.risk.RiskEngine;
import com.ares.risk.RiskLevel;
import com.ares.risk.VulnerabilityCatalog;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The demo story through the real pipeline (detection, graph, risk, response, dashboard store), wired as in Main. */
class DemoScenarioTest {

    private static final long T0 = 1_700_000_000_000L;

    private final Map<String, Object> topology = new NetworkTopologyGenerator().generateTopology();
    private final Cast cast = DemoScenario.cast(topology);
    private final SimulatedEnvironment env = new SimulatedEnvironment();
    private final EntityResolver resolver = EntityResolver.fromTopology(topology);
    private final RiskConfig riskConfig = RiskConfig.load();
    private final AssetInventory inventory = AssetInventory.fromTopology(topology, riskConfig);
    private final AttackGraph graph = new AttackGraph();
    private final AttackPathFinder finder = new AttackPathFinder(new BayesianLinker(LinkingConfig.load()));
    private final DashboardStore store = new DashboardStore(DashboardConfig.load(), riskConfig);
    private final RiskEngine risk = new RiskEngine(graph, finder, inventory, VulnerabilityCatalog.load(), riskConfig,
            store.riskSink(id -> finder.bestPathForIncident(graph, id)));
    private final ResponseOrchestrator responder = new ResponseOrchestrator(
            new PolicyEngine(PolicyLoader.loadResource(ResponseConfig.load().policiesResource())),
            ActionCatalog.simulated(env), GraphConfig.load(), inventory, resolver, ResponseConfig.load(),
            risk::assessmentOf, List.of(), () -> T0, store::recordResponse);
    private final DetectionEngine engine = DetectionEngine.fromConfig(DetectionConfig.load(), resolver,
            new CompositeListener(new AttackGraphBuilder(graph, GraphConfig.load(), resolver), store, risk, responder));

    private DashboardSnapshot runStory() {
        for (Phase p : DemoScenario.script(cast, T0)) {
            p.events().forEach(engine::process);
        }
        return store.snapshot();
    }

    private static IncidentView incidentOn(DashboardSnapshot s, String entityKey) {
        return s.incidents().stream().filter(v -> v.incident().entityKeys().contains(entityKey)).findFirst()
                .orElseThrow(() -> new AssertionError("no incident on " + entityKey + " in " + s.incidents()));
    }

    @Test
    void castPicksADatabaseServerAndWorkstation() {
        assertEquals(NodeType.DATABASE, cast.database().getType());
        assertEquals(NodeType.SERVER, cast.server().getType());
        assertEquals(NodeType.WORKSTATION, cast.workstation().getType());
        assertThrows(IllegalArgumentException.class, () -> DemoScenario.cast(Map.of()));
    }

    @Test
    void scriptIsTimeOrderedAndStartsAtT0() {
        List<NormalizedEvent> all = DemoScenario.script(cast, T0).stream().flatMap(p -> p.events().stream()).toList();

        assertEquals(T0, all.get(0).getTimestamp());
        for (int i = 1; i < all.size(); i++) {
            assertTrue(all.get(i).getTimestamp() >= all.get(i - 1).getTimestamp(), "out of order at " + i);
        }
        assertTrue(all.get(all.size() - 1).getTimestamp() - T0 <= 45_000, "the story should stay short");
    }

    @Test
    void everyStageOfTheStoryRaisesItsAlert() {
        DashboardSnapshot s = runStory();

        Set<String> rules = new TreeSet<>();
        s.alerts().stream().map(Alert::ruleId).forEach(rules::add);
        assertTrue(rules.containsAll(Set.of("NET-001", "AUTH-002", "HOST-001", "AUTH-003", "NET-002")), rules.toString());
    }

    @Test
    void theIntrusionBecomesOneIncidentWhosePathEndsOnTheServer() {
        DashboardSnapshot s = runStory();
        IncidentView intrusion = incidentOn(s, "ip:" + DemoScenario.ATTACKER);

        assertTrue(intrusion.incident().entityKeys().contains("asset:" + cast.database().getId()));
        List<AttackStep> steps = intrusion.path().steps();
        Set<AttackStage> stages = new TreeSet<>();
        steps.forEach(st -> stages.add(st.stage()));
        assertTrue(stages.containsAll(Set.of(AttackStage.RECONNAISSANCE, AttackStage.CREDENTIAL_ACCESS,
                AttackStage.LATERAL_MOVEMENT)), stages.toString());
        assertEquals("asset:" + cast.server().getId(), steps.get(steps.size() - 1).target());
        assertTrue(intrusion.risk().level().compareTo(RiskLevel.HIGH) >= 0, intrusion.risk().toString());
    }

    @Test
    void theScannerIsASeparateIncident() {
        DashboardSnapshot s = runStory();

        IncidentView intrusion = incidentOn(s, "ip:" + DemoScenario.ATTACKER);
        IncidentView noise = incidentOn(s, "ip:" + DemoScenario.SCANNER);
        assertFalse(intrusion.incident().incidentId().equals(noise.incident().incidentId()));
    }

    @Test
    void theAttackerIsBlockedAndIsolatingTheDatabaseWaitsForApproval() {
        DashboardSnapshot s = runStory();

        assertTrue(env.isApplied(ActionType.BLOCK_IP, DemoScenario.ATTACKER));
        assertFalse(env.isApplied(ActionType.ISOLATE_HOST, cast.database().getId()));
        List<ResponseRecord> pending = s.pendingActions();
        assertTrue(pending.stream().anyMatch(r -> r.type() == ActionType.ISOLATE_HOST
                && r.target().equals(cast.database().getId()) && r.status() == Status.PENDING_APPROVAL),
                pending.toString());
    }

    @Test
    void playDeliversEachEventWhenTheClockReachesIt() throws InterruptedException {
        AtomicLong now = new AtomicLong(T0);
        List<Long> sleeps = new ArrayList<>();
        List<NormalizedEvent> delivered = new ArrayList<>();

        DemoScenario.play(cast, delivered::add, now::get, ms -> {
            sleeps.add(ms);
            now.addAndGet(ms);
        });

        List<NormalizedEvent> expected = DemoScenario.script(cast, T0).stream().flatMap(p -> p.events().stream()).toList();
        assertEquals(expected.size(), delivered.size());
        for (int i = 0; i < delivered.size(); i++) {
            assertEquals(expected.get(i).getTimestamp(), delivered.get(i).getTimestamp());
        }
        assertEquals(expected.get(expected.size() - 1).getTimestamp() - T0, sleeps.stream().mapToLong(Long::longValue).sum());
    }

    @Test
    void playStopsWhenInterrupted() {
        List<NormalizedEvent> delivered = new ArrayList<>();

        assertThrows(InterruptedException.class, () -> DemoScenario.play(cast, delivered::add, () -> T0, ms -> {
            throw new InterruptedException();
        }));
        assertTrue(delivered.size() < 5, "only the events due at once are delivered");
    }
}
