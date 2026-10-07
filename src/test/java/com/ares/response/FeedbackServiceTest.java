package com.ares.response;

import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.ares.detection.correlation.EntityResolver;
import com.ares.detection.correlation.Incident;
import com.ares.graph.GraphConfig;
import com.ares.response.ResponseRecord.Status;
import com.ares.response.action.ActionCatalog;
import com.ares.response.action.SimulatedEnvironment;
import com.ares.risk.AssetInventory;
import com.ares.risk.RiskAssessment;
import com.ares.risk.RiskLevel;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FeedbackServiceTest {

    private static final long T0 = 1_700_000_000_000L;

    private final SimulatedEnvironment env = new SimulatedEnvironment();
    private final AtomicLong clock = new AtomicLong(T0);
    private final Map<String, RiskAssessment> assessments = new HashMap<>();
    private final ResponseOrchestrator orchestrator;
    private final FeedbackService feedback;

    FeedbackServiceTest() {
        ResponseConfig config = new ResponseConfig(true, false, "policies/default-policies.conf", 3600, true, 0.85,
                100, 100, 60, 100, 1000);
        orchestrator = new ResponseOrchestrator(
                new PolicyEngine(PolicyLoader.loadResource("policies/default-policies.conf")),
                ActionCatalog.simulated(env), GraphConfig.load(), new AssetInventory(), new EntityResolver(), config,
                id -> Optional.ofNullable(assessments.get(id)), List.of(), clock::get, r -> { });
        feedback = new FeedbackService(orchestrator, new FeedbackConfig(3600, 10), clock::get);
    }

    private Incident scanner(String id, String ip, String... rules) {
        Set<String> ruleIds = Set.of(rules);
        assessments.put(id, new RiskAssessment(id, T0, 60, RiskLevel.HIGH, "ip:" + ip, 5, 0.5, Severity.HIGH, 1, 0.8,
                0.7, 0.7));
        Alert alert = Alert.create(T0, "rule", rules[0], Severity.HIGH, 1, "scan", Map.of("srcIp", ip), List.of());
        return new Incident(id, Set.of("ip:" + ip), T0, T0, Severity.HIGH, List.of(alert), 1, Set.of("rule"), ruleIds,
                true);
    }

    @Test
    void reportingRollsBackTheIncidentsResponse() {
        Incident i = scanner("i1", "203.0.113.5", "NET-001");
        orchestrator.respond(i, assessments.get("i1"));
        assertTrue(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));

        FeedbackService.Result r = feedback.markFalsePositive("i1", "pen test");

        assertFalse(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
        assertEquals(0, orchestrator.activeCount());
        assertTrue(r.rolledBack().stream().allMatch(x -> x.status() == Status.ROLLED_BACK));
        assertTrue(r.rolledBack().get(0).detail().contains("false positive: pen test"));
        assertTrue(orchestrator.isClosed("i1"));
    }

    @Test
    void theSamePatternOnANewIncidentIsHeldBack() {
        orchestrator.respond(scanner("i1", "203.0.113.5", "NET-001"), assessments.get("i1"));
        feedback.markFalsePositive("i1", "pen test");

        Incident again = scanner("i2", "203.0.113.5", "NET-001");
        List<ResponseRecord> out = orchestrator.respond(again, assessments.get("i2"));

        assertFalse(out.isEmpty());
        assertTrue(out.stream().allMatch(r -> r.status() == Status.SKIPPED));
        assertTrue(out.get(0).detail().contains("false positive reported on incident i1"));
        assertFalse(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
    }

    @Test
    void anIncidentThatGainsAnotherRuleIsADifferentPattern() {
        orchestrator.respond(scanner("i1", "203.0.113.5", "NET-001"), assessments.get("i1"));
        feedback.markFalsePositive("i1", "");

        Incident wider = scanner("i2", "203.0.113.5", "NET-001", "AUTH-001");
        orchestrator.respond(wider, assessments.get("i2"));

        assertTrue(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
    }

    @Test
    void otherEntitiesAreUnaffected() {
        orchestrator.respond(scanner("i1", "203.0.113.5", "NET-001"), assessments.get("i1"));
        feedback.markFalsePositive("i1", "");

        orchestrator.respond(scanner("i2", "198.51.100.9", "NET-001"), assessments.get("i2"));

        assertTrue(env.isApplied(ActionType.BLOCK_IP, "198.51.100.9"));
    }

    @Test
    void suppressionsExpire() {
        orchestrator.respond(scanner("i1", "203.0.113.5", "NET-001"), assessments.get("i1"));
        feedback.markFalsePositive("i1", "");
        assertEquals(1, feedback.suppressions().size());

        clock.addAndGet(3_600_000);

        assertTrue(feedback.suppressions().isEmpty());
        orchestrator.respond(scanner("i2", "203.0.113.5", "NET-001"), assessments.get("i2"));
        assertTrue(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
    }

    @Test
    void unsuppressLiftsTheSuppression() {
        orchestrator.respond(scanner("i1", "203.0.113.5", "NET-001"), assessments.get("i1"));
        feedback.markFalsePositive("i1", "");

        assertTrue(feedback.unsuppress("ip:203.0.113.5"));
        assertFalse(feedback.unsuppress("ip:203.0.113.5"));

        orchestrator.respond(scanner("i2", "203.0.113.5", "NET-001"), assessments.get("i2"));
        assertTrue(env.isApplied(ActionType.BLOCK_IP, "203.0.113.5"));
    }

    @Test
    void repeatedReportsMergeRulesAndRefreshExpiry() {
        orchestrator.respond(scanner("i1", "203.0.113.5", "NET-001"), assessments.get("i1"));
        feedback.markFalsePositive("i1", "");
        clock.addAndGet(1_000_000);
        Incident wider = scanner("i2", "203.0.113.5", "NET-001", "AUTH-001");
        orchestrator.respond(wider, assessments.get("i2"));
        feedback.markFalsePositive("i2", "also this");

        Suppression s = feedback.suppressions().get(0);

        assertEquals(Set.of("NET-001", "AUTH-001"), s.ruleIds());
        assertEquals(T0 + 1_000_000 + 3_600_000, s.expiresAt());
        assertEquals("i2", s.incidentId());
    }

    @Test
    void suppressionStoreIsBounded() {
        for (int n = 0; n < 12; n++) {
            Incident i = scanner("i" + n, "203.0.113." + n, "NET-001");
            orchestrator.respond(i, assessments.get("i" + n));
            feedback.markFalsePositive(i, "");
        }

        List<Suppression> kept = feedback.suppressions();

        assertEquals(10, kept.size());
        assertEquals("ip:203.0.113.2", kept.get(0).entityKey()); // the two oldest were dropped
    }

    @Test
    void reportingAnUnknownIncidentIsAnError() {
        assertThrows(IllegalArgumentException.class, () -> feedback.markFalsePositive("nope", ""));
    }

    @Test
    void anIncidentTheOrchestratorHasNotSeenCanStillBeReportedDirectly() {
        Incident unseen = scanner("i9", "203.0.113.50", "NET-001");

        FeedbackService.Result r = feedback.markFalsePositive(unseen, null);

        assertTrue(r.rolledBack().isEmpty());
        assertEquals(1, r.suppressions().size());
        assertEquals("", r.suppressions().get(0).note());
        assertTrue(orchestrator.isClosed("i9"));
    }

    @Test
    void feedbackConfigLoadsAndValidates() {
        FeedbackConfig c = FeedbackConfig.load();
        assertEquals(86400, c.suppressionSeconds());
        assertThrows(IllegalArgumentException.class, () -> new FeedbackConfig(0, 1));
        assertThrows(IllegalArgumentException.class, () -> new FeedbackConfig(1, 0));
    }
}
