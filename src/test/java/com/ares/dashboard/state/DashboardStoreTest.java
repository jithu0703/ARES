package com.ares.dashboard.state;

import com.ares.dashboard.DashboardConfig;
import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.ares.detection.correlation.Incident;
import com.ares.graph.AttackPath;
import com.ares.graph.AttackStage;
import com.ares.graph.AttackStep;
import com.ares.response.ActionType;
import com.ares.response.ResponseRecord;
import com.ares.response.ResponseRecord.Status;
import com.ares.risk.RiskAssessment;
import com.ares.risk.RiskConfig;
import com.ares.risk.RiskLevel;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DashboardStoreTest {

    private static final long T0 = 1_700_000_000_000L;

    private final DashboardStore store = new DashboardStore(new DashboardConfig(1000, 3, 2, 4), RiskConfig.load());

    private static Alert alert(long t, String rule) {
        return Alert.create(t, "rule", rule, Severity.HIGH, 1, "d", Map.of("srcIp", "1.2.3.4"), List.of());
    }

    private static Incident incident(String id, long lastSeen, int alertCount) {
        return new Incident(id, Set.of("ip:1.2.3.4"), T0, lastSeen, Severity.HIGH, List.of(), alertCount,
                Set.of("rule"), Set.of("NET-001"), true);
    }

    private static RiskAssessment risk(String incidentId, String target, double score) {
        return new RiskAssessment(incidentId, T0, score, RiskLevel.HIGH, target, 5, 0.5, Severity.HIGH, 1, 1, 0.7, 0.7);
    }

    private static ResponseRecord response(String id, String incidentId, Status status, long t) {
        return new ResponseRecord(id, incidentId, ActionType.BLOCK_IP, "1.2.3.4", status, "", t, List.of("RSP-001"));
    }

    private static AttackPath path() {
        AttackStep step = new AttackStep("a1", "i1", T0, "NET-001", AttackStage.RECONNAISSANCE, Severity.HIGH,
                "ip:1.2.3.4", "asset:db-1");
        return new AttackPath(List.of(step), List.of(), 0);
    }

    @Test
    void emptyStoreGivesAnEmptySnapshot() {
        DashboardSnapshot s = store.snapshot();

        assertTrue(s.alerts().isEmpty());
        assertTrue(s.incidents().isEmpty());
        assertTrue(s.assetRisks().isEmpty());
        assertTrue(s.pendingActions().isEmpty());
        assertEquals(0, s.alertsSeen());
    }

    @Test
    void alertsAreNewestFirstAndBoundedButStillCounted() {
        for (int i = 1; i <= 5; i++) {
            store.onAlert(alert(T0 + i, "R" + i));
        }

        DashboardSnapshot s = store.snapshot();

        assertEquals(List.of("R5", "R4", "R3"), s.alerts().stream().map(Alert::ruleId).toList());
        assertEquals(5, s.alertsSeen());
    }

    @Test
    void anIncidentUpdateReplacesItsSnapshotWithoutDuplicating() {
        store.onIncident(incident("i1", T0, 2));
        store.onIncident(incident("i1", T0 + 5, 4));

        DashboardSnapshot s = store.snapshot();

        assertEquals(1, s.incidents().size());
        assertEquals(4, s.incidents().get(0).incident().alertCount());
        assertEquals(1, s.incidentsSeen());
    }

    @Test
    void incidentsAreMostRecentlyActiveFirst() {
        store.onIncident(incident("old", T0, 1));
        store.onIncident(incident("new", T0 + 100, 1));

        assertEquals(List.of("new", "old"),
                store.snapshot().incidents().stream().map(v -> v.incident().incidentId()).toList());
    }

    @Test
    void oldestIncidentIsEvictedBeyondTheBound() {
        store.onIncident(incident("i1", T0, 1));
        store.onIncident(incident("i2", T0 + 1, 1));
        store.onIncident(incident("i3", T0 + 2, 1));

        assertTrue(store.incident("i1").isEmpty());
        assertTrue(store.incident("i3").isPresent());
        assertEquals(3, store.snapshot().incidentsSeen());
    }

    @Test
    void updatingAnIncidentProtectsItFromEviction() {
        store.onIncident(incident("i1", T0, 1));
        store.onIncident(incident("i2", T0 + 1, 1));
        store.onIncident(incident("i1", T0 + 2, 2)); // i1 is now the freshest
        store.onIncident(incident("i3", T0 + 3, 1));

        assertTrue(store.incident("i1").isPresent());
        assertTrue(store.incident("i2").isEmpty());
    }

    @Test
    void assessmentAndPathAttachToTheirIncident() {
        store.onIncident(incident("i1", T0, 1));
        AttackPath p = path();

        store.recordAssessment(risk("i1", "asset:db-1", 70), p);

        IncidentView v = store.incident("i1").orElseThrow();
        assertEquals(70, v.risk().score());
        assertSame(p, v.path());
    }

    @Test
    void anIncidentWithoutAnAssessmentHasNullRiskAndPath() {
        store.onIncident(incident("i1", T0, 1));

        IncidentView v = store.incident("i1").orElseThrow();

        assertNull(v.risk());
        assertNull(v.path());
    }

    @Test
    void assessmentForAnUnknownIncidentIsIgnored() {
        store.recordAssessment(risk("ghost", "asset:db-1", 70), null);

        assertTrue(store.snapshot().assetRisks().isEmpty());
        assertTrue(store.incident("ghost").isEmpty());
    }

    @Test
    void assetRisksRollUpTheLatestAssessmentsAndDropEvictedIncidents() {
        store.onIncident(incident("i1", T0, 1));
        store.onIncident(incident("i2", T0 + 1, 1));
        store.recordAssessment(risk("i1", "asset:db-1", 50), null);
        store.recordAssessment(risk("i2", "asset:db-1", 50), null);

        double combined = store.snapshot().assetRisks().get(0).score();
        assertEquals(75.0, combined, 1e-9); // 1 - 0.5 * 0.5

        store.onIncident(incident("i3", T0 + 2, 1)); // evicts i1
        assertEquals(50.0, store.snapshot().assetRisks().get(0).score(), 1e-9);
    }

    @Test
    void riskSinkLooksUpThePathPerAssessment() {
        store.onIncident(incident("i1", T0, 1));
        AttackPath p = path();

        store.riskSink(id -> id.equals("i1") ? Optional.of(p) : Optional.empty())
                .accept(risk("i1", "asset:db-1", 60));

        assertSame(p, store.incident("i1").orElseThrow().path());
    }

    @Test
    void pendingActionsAreTheAttemptsWhoseLatestStateIsPending() {
        store.recordResponse(response("r1", "i1", Status.PENDING_APPROVAL, T0));
        store.recordResponse(response("r2", "i1", Status.PENDING_APPROVAL, T0 + 1));
        store.recordResponse(response("r1", "i1", Status.EXECUTED, T0 + 2)); // r1 was approved

        DashboardSnapshot s = store.snapshot();

        assertEquals(List.of("r2"), s.pendingActions().stream().map(ResponseRecord::recordId).toList());
        assertEquals(2, s.responses().size()); // latest state per attempt
        assertEquals(Status.EXECUTED, s.responses().stream().filter(r -> r.recordId().equals("r1")).findFirst()
                .orElseThrow().status());
        assertEquals(3, s.audit().size()); // every change
    }

    @Test
    void responsesAreNewestFirstAndAuditIsPerIncident() {
        store.recordResponse(response("r1", "i1", Status.EXECUTED, T0));
        store.recordResponse(response("r2", "i2", Status.EXECUTED, T0 + 1));
        store.recordResponse(response("r1", "i1", Status.ROLLED_BACK, T0 + 2));

        assertEquals(List.of("r1", "r2"),
                store.snapshot().responses().stream().map(ResponseRecord::recordId).toList());
        assertEquals(List.of(Status.EXECUTED, Status.ROLLED_BACK),
                store.auditOf("i1").stream().map(ResponseRecord::status).toList());
    }

    @Test
    void responseHistoryIsBounded() {
        for (int i = 0; i < 6; i++) {
            store.recordResponse(response("r" + i, "i1", Status.EXECUTED, T0 + i));
        }

        DashboardSnapshot s = store.snapshot();

        assertEquals(4, s.responses().size());
        assertEquals(4, s.audit().size());
        assertEquals("r5", s.responses().get(0).recordId());
    }

    @Test
    void versionChangesOnEveryMutationOnly() {
        long v0 = store.version();
        store.snapshot();
        assertEquals(v0, store.version());

        store.onAlert(alert(T0, "R"));
        long v1 = store.version();
        store.onIncident(incident("i1", T0, 1));
        long v2 = store.version();
        store.recordAssessment(risk("i1", "x", 1), null);
        long v3 = store.version();
        store.recordResponse(response("r", "i1", Status.EXECUTED, T0));

        assertTrue(v0 < v1 && v1 < v2 && v2 < v3 && v3 < store.version());
        assertEquals(store.version(), store.snapshot().version());
    }

    @Test
    void snapshotsAreIsolatedFromLaterChanges() {
        store.onAlert(alert(T0, "R1"));
        DashboardSnapshot before = store.snapshot();

        store.onAlert(alert(T0 + 1, "R2"));

        assertEquals(1, before.alerts().size());
        assertNotEquals(before.version(), store.version());
        assertThrows(UnsupportedOperationException.class, () -> before.alerts().add(alert(T0, "X")));
    }

    @Test
    void concurrentWritersAndReadersDoNotCorruptTheStore() throws Exception {
        DashboardStore big = new DashboardStore(new DashboardConfig(1000, 50, 50, 50), RiskConfig.load());
        ExecutorService pool = Executors.newFixedThreadPool(4);
        CountDownLatch done = new CountDownLatch(4);
        List<Throwable> failures = java.util.Collections.synchronizedList(new ArrayList<>());
        for (int t = 0; t < 3; t++) {
            int writer = t;
            pool.submit(() -> {
                try {
                    for (int i = 0; i < 500; i++) {
                        big.onAlert(alert(T0 + i, "R"));
                        big.onIncident(incident("w" + writer + "-" + (i % 20), T0 + i, i));
                        big.recordAssessment(risk("w" + writer + "-" + (i % 20), "asset:a" + (i % 5), i % 100), null);
                        big.recordResponse(response("r" + writer + "-" + i, "w" + writer, Status.EXECUTED, T0 + i));
                    }
                } catch (Throwable e) {
                    failures.add(e);
                } finally {
                    done.countDown();
                }
            });
        }
        pool.submit(() -> {
            try {
                for (int i = 0; i < 500; i++) {
                    DashboardSnapshot s = big.snapshot();
                    assertTrue(s.alerts().size() <= 50 && s.incidents().size() <= 50 && s.responses().size() <= 50);
                }
            } catch (Throwable e) {
                failures.add(e);
            } finally {
                done.countDown();
            }
        });
        assertTrue(done.await(30, TimeUnit.SECONDS));
        pool.shutdownNow();

        assertTrue(failures.isEmpty(), failures.toString());
        assertEquals(1500, big.snapshot().alertsSeen());
    }

    @Test
    void configLoadsAndValidates() {
        DashboardConfig c = DashboardConfig.load();
        assertEquals(2000, c.refreshIntervalMs());
        assertEquals(300, c.maxHistoryPoints());
        assertThrows(IllegalArgumentException.class, () -> new DashboardConfig(0, 1, 1, 1));
        assertThrows(IllegalArgumentException.class, () -> DashboardConfig.from(ConfigFactory.parseString(
                "ares.dashboard { refreshIntervalMs = 1, maxHistoryPoints = 0, maxIncidents = 1, maxResponseRecords = 1 }")));
    }
}
