package com.ares.response;

import com.ares.detection.CompositeListener;
import com.ares.detection.DetectionConfig;
import com.ares.detection.DetectionEngine;
import com.ares.detection.TestEvents;
import com.ares.detection.correlation.EntityResolver;
import com.ares.graph.AttackGraph;
import com.ares.graph.AttackGraphBuilder;
import com.ares.graph.AttackPathFinder;
import com.ares.graph.BayesianLinker;
import com.ares.graph.GraphConfig;
import com.ares.graph.LinkingConfig;
import com.ares.response.ResponseRecord.Status;
import com.ares.response.action.ActionCatalog;
import com.ares.response.action.SimulatedEnvironment;
import com.ares.risk.AssetInventory;
import com.ares.risk.RiskConfig;
import com.ares.risk.RiskEngine;
import com.ares.risk.VulnerabilityCatalog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.ares.detection.TestEvents.T0;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Raw events through detection, graph, risk and autonomous response, wired as in {@code Main}. */
class ResponsePipelineTest {

    private final SimulatedEnvironment env = new SimulatedEnvironment();
    private final EntityResolver resolver = new EntityResolver();
    private final AssetInventory inventory = new AssetInventory();
    private final AttackGraph graph = new AttackGraph();
    private final RiskEngine risk = new RiskEngine(graph, new AttackPathFinder(new BayesianLinker(LinkingConfig.load())),
            inventory, VulnerabilityCatalog.load(), RiskConfig.load(), a -> { });
    private final ResponseOrchestrator responder = new ResponseOrchestrator(
            new PolicyEngine(PolicyLoader.loadResource(ResponseConfig.load().policiesResource())),
            ActionCatalog.simulated(env), GraphConfig.load(), inventory, resolver, ResponseConfig.load(),
            risk::assessmentOf, List.of(), () -> T0, r -> { });
    private final FeedbackService feedback = new FeedbackService(responder, FeedbackConfig.load(), () -> T0);
    private final DetectionEngine engine = DetectionEngine.fromConfig(DetectionConfig.load(), resolver,
            new CompositeListener(new AttackGraphBuilder(graph, GraphConfig.load(), resolver), risk, responder));

    ResponsePipelineTest() {
        resolver.register("db-1", "db-srv-01", "10.0.5.5");
        inventory.register(new AssetInventory.Asset("db-1", "DATABASE", 1.0));
    }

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
    @DisplayName("an intrusion blocks the attacker automatically but leaves isolating the database to a human")
    void intrusionIsContained() {
        runIntrusion();

        List<ResponseRecord> pending = responder.pending();
        assertAll(
                () -> assertTrue(env.isApplied(ActionType.BLOCK_IP, "203.0.113.9")),
                () -> assertFalse(env.isApplied(ActionType.ISOLATE_HOST, "db-1")),
                () -> assertTrue(pending.stream().anyMatch(r -> r.type() == ActionType.ISOLATE_HOST
                        && r.target().equals("db-1"))),
                () -> assertTrue(responder.audit().stream().anyMatch(r -> r.status() == Status.EXECUTED
                        && r.type() == ActionType.BLOCK_IP)));
    }

    @Test
    @DisplayName("approving the pending isolation executes it")
    void operatorApprovesIsolation() {
        runIntrusion();
        ResponseRecord isolate = responder.pending().stream().filter(r -> r.type() == ActionType.ISOLATE_HOST)
                .findFirst().orElseThrow();

        assertEquals(Status.EXECUTED, responder.approve(isolate.recordId()).orElseThrow().status());
        assertTrue(env.isApplied(ActionType.ISOLATE_HOST, "db-1"));
    }

    @Test
    @DisplayName("reporting the incident as a false positive undoes the response and silences the pattern")
    void falsePositiveUndoesTheResponse() {
        runIntrusion();
        String incidentId = responder.audit().get(0).incidentId();

        feedback.markFalsePositive(incidentId, "scheduled vulnerability scan");

        assertAll(
                () -> assertFalse(env.isApplied(ActionType.BLOCK_IP, "203.0.113.9")),
                () -> assertEquals(0, responder.activeCount()),
                () -> assertTrue(responder.pending().isEmpty()),
                () -> assertFalse(feedback.suppressions().isEmpty()));
    }

    @Test
    @DisplayName("quiet traffic triggers no response")
    void quietTraffic() {
        for (int i = 0; i < 10; i++) {
            engine.process(TestEvents.tcp(T0 + i * 1000L, "10.0.1.2", "10.0.5.5", 443, true, true, 500));
        }

        assertTrue(responder.audit().isEmpty());
    }
}
