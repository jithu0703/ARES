package com.ares.integration;

import com.ares.deception.DeceptionConfig;
import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.response.ActionType;
import com.ares.response.ResponseRecord;
import com.ares.response.ResponseRecord.Status;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The response engine learning from its operators, through the shipped wiring. */
class AdaptiveIntegrationTest {

    private static int ids;

    private final String decoyIp = DeceptionConfig.load().decoys().get(0).ip();

    private static NormalizedEvent touch(long ts, String visitor, String dst) {
        Map<String, Object> a = new HashMap<>();
        a.put("srcIp", visitor);
        a.put("dstIp", dst);
        a.put("dstPort", 445);
        a.put("protocol", "TCP");
        a.put("tcpSyn", true);
        a.put("tcpAck", false);
        return new NormalizedEvent("ad_pkt_" + ids++, ts, "packet_capture", "network_packet", "low", a, "SYN");
    }

    private String incidentOf(Harness h, String visitor) {
        return h.pipeline.store().snapshot().incidents().stream()
                .filter(v -> v.incident().entityKeys().contains("ip:" + visitor))
                .findFirst().orElseThrow().incident().incidentId();
    }

    private ResponseRecord block(Harness h, String visitor) {
        String incident = incidentOf(h, visitor);
        return h.pipeline.responder().audit().stream()
                .filter(r -> r.incidentId().equals(incident) && r.type() == ActionType.BLOCK_IP)
                .reduce((first, second) -> second).orElseThrow();
    }

    @Test
    @DisplayName("blocks an operator keeps undoing start waiting for approval; unchanged behaviour when adaptation is off")
    void operatorsTeachTheEngine() {
        Harness h = new Harness(Harness.with("ares.response.adaptive.enabled=true",
                "ares.response.adaptive.minObservations=2"));
        for (String visitor : List.of("203.0.113.71", "203.0.113.72")) {
            h.play(List.of(touch(Harness.T0, visitor, decoyIp)));
            assertEquals(Status.EXECUTED, block(h, visitor).status(), "unattended while the history is clean");
            h.pipeline.responder().rollback(incidentOf(h, visitor), "rolled back by operator");
        }

        h.play(List.of(touch(Harness.T0, "203.0.113.73", decoyIp)));

        assertWaitsForApproval(h);
    }

    private void assertWaitsForApproval(Harness h) {
        ResponseRecord third = block(h, "203.0.113.73");
        assertEquals(Status.PENDING_APPROVAL, third.status());
        assertTrue(third.detail().contains("RSP-007"), third.detail());
        assertFalse(h.env.isApplied(ActionType.BLOCK_IP, "203.0.113.73"));
        assertTrue(h.pipeline.effectiveness().snapshot().get(0).escalating());

        h.pipeline.responder().approve(third.recordId());
        assertTrue(h.env.isApplied(ActionType.BLOCK_IP, "203.0.113.73"), "approving still runs it");
    }

    @Test
    @DisplayName("with adaptation off (the default) the same history changes nothing")
    void offByDefault() {
        Harness h = new Harness();
        for (String visitor : List.of("203.0.113.71", "203.0.113.72", "203.0.113.73")) {
            h.play(List.of(touch(Harness.T0, visitor, decoyIp)));
            assertEquals(Status.EXECUTED, block(h, visitor).status());
            h.pipeline.responder().rollback(incidentOf(h, visitor), "rolled back by operator");
        }
        assertTrue(h.pipeline.effectiveness().snapshot().isEmpty());
    }
}
