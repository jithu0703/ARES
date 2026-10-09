package com.ares.integration;

import com.ares.dashboard.state.IncidentView;
import com.ares.demo.DemoScenario;
import com.ares.detection.TestEvents;
import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.response.ActionType;
import com.ares.response.ResponseRecord;
import com.ares.response.ResponseRecord.Status;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Quiet traffic, failing actions, concurrent attackers, dry-run and limits. */
class ResilienceIntegrationTest {

    @Test
    void ordinaryTrafficRaisesNothing() {
        Harness h = new Harness();
        Random rnd = new Random(7);
        String server = h.cast.server().getIpAddress();
        List<NormalizedEvent> events = new ArrayList<>();
        for (int i = 0; i < 600; i++) {
            events.add(TestEvents.tcp(Harness.T0 + i * 1000L, "10.0.1." + (10 + i % 5), server, 443, true, true,
                    400 + rnd.nextInt(200)));
        }

        h.play(events);

        assertTrue(h.pipeline.store().snapshot().incidents().isEmpty(),
                h.pipeline.store().snapshot().alerts().toString());
        assertTrue(h.pipeline.responder().audit().isEmpty());
        assertEquals(0, h.pipeline.graph().stepCount());
    }

    @Test
    void aFailingActionIsAuditedAndNeverLeftApplied() {
        Harness h = new Harness();
        h.env.failExecute(ActionType.BLOCK_IP, null);

        h.playStory();

        assertTrue(h.auditWith(Status.FAILED).stream().anyMatch(r -> r.type() == ActionType.BLOCK_IP));
        assertFalse(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.ATTACKER));
        assertFalse(h.pipeline.store().snapshot().incidents().isEmpty(), "detection carries on regardless");
    }

    @Test
    void aFailingRollbackIsReportedAndTheEffectStaysVisible() {
        Harness h = new Harness();
        h.playStory();
        h.env.failRollback(ActionType.BLOCK_IP, null);
        String id = h.auditWith(Status.EXECUTED).stream().filter(r -> r.type() == ActionType.BLOCK_IP).findFirst()
                .orElseThrow().incidentId();

        h.pipeline.responder().rollback(id, "test");

        assertTrue(h.auditWith(Status.ROLLBACK_FAILED).stream().anyMatch(r -> r.type() == ActionType.BLOCK_IP));
        assertTrue(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.ATTACKER));
    }

    @Test
    void twoAttackersAtOnceStaySeparate() {
        Harness h = new Harness();
        String a = "203.0.113.50";
        String b = "203.0.113.60";
        List<NormalizedEvent> events = new ArrayList<>();
        for (int i = 0; i < 25; i++) {
            events.add(TestEvents.tcp(Harness.T0 + i * 100L, a, h.cast.database().getIpAddress(), 2000 + i, true,
                    false, 60));
            events.add(TestEvents.tcp(Harness.T0 + i * 100L + 50, b, h.cast.workstation().getIpAddress(), 3000 + i,
                    true, false, 60));
        }
        // a second alert each, so both clear the correlator's reporting threshold
        events.add(TestEvents.tcp(Harness.T0 + 3000, a, h.cast.database().getIpAddress(), 23, true, false, 60));
        events.add(TestEvents.tcp(Harness.T0 + 3050, b, h.cast.workstation().getIpAddress(), 23, true, false, 60));

        h.play(events);

        List<IncidentView> incidents = h.pipeline.store().snapshot().incidents();
        assertEquals(2, incidents.size(), incidents.toString());
        for (IncidentView v : incidents) {
            var keys = v.incident().entityKeys();
            assertFalse(keys.contains("ip:" + a) && keys.contains("ip:" + b), "attackers merged: " + keys);
        }
    }

    @Test
    void dryRunAuditsWhatWouldHappenButChangesNothing() {
        Harness h = new Harness(Harness.with("ares.response.dryRun=true"));

        h.playStory();

        assertFalse(h.auditWith(Status.DRY_RUN).isEmpty());
        assertTrue(h.auditWith(Status.EXECUTED).isEmpty());
        assertFalse(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.ATTACKER));
    }

    @Test
    void theRateLimitCapsRunawayAutomation() {
        Harness h = new Harness(Harness.with("ares.response.limits.maxPerWindow=1"));

        h.playStory();

        List<ResponseRecord> audit = h.pipeline.responder().audit();
        assertEquals(1, h.auditWith(Status.EXECUTED).size(), audit.toString());
        assertTrue(h.auditWith(Status.SKIPPED).stream().anyMatch(r -> r.detail().toLowerCase().contains("limit")),
                audit.toString());
    }

    @Test
    void anAttackerWhoseAddressIsNotRemoteIsNeverBlocked() {
        Harness h = new Harness();
        String linkLocal = "169.254.7.7";
        List<NormalizedEvent> events = new ArrayList<>();
        for (int i = 0; i < 25; i++) {
            events.add(TestEvents.tcp(Harness.T0 + i * 100L, linkLocal, h.cast.database().getIpAddress(), 2000 + i,
                    true, false, 60));
        }
        events.add(TestEvents.tcp(Harness.T0 + 3000, linkLocal, h.cast.database().getIpAddress(), 23, true, false, 60));

        h.play(events);

        assertFalse(h.pipeline.store().snapshot().incidents().isEmpty(), "it is still detected");
        assertTrue(h.env.targets(ActionType.BLOCK_IP).isEmpty(), h.env.targets(ActionType.BLOCK_IP).toString());
        assertTrue(h.env.targets(ActionType.RATE_LIMIT).isEmpty());
    }
}
