package com.ares.integration;

import com.ares.demo.DemoScenario;
import com.ares.deception.DeceptionConfig;
import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.response.ActionType;
import com.ares.response.ResponseRecord.Status;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Deception and threat intelligence through the shipped wiring: one hostile touch is enough to contain the source. */
class IntelligenceIntegrationTest {

    private static int ids;

    private static NormalizedEvent syn(long ts, String src, String dst, int port) {
        Map<String, Object> a = new HashMap<>();
        a.put("srcIp", src);
        a.put("dstIp", dst);
        a.put("srcPort", 40000);
        a.put("dstPort", port);
        a.put("protocol", "TCP");
        a.put("tcpSyn", true);
        a.put("tcpAck", false);
        a.put("packetLength", 60);
        return new NormalizedEvent("it_pkt_" + ids++, ts, "packet_capture", "network_packet", "low", a, "SYN");
    }

    private final Harness h = new Harness();
    private final String decoyIp = DeceptionConfig.load().decoys().get(0).ip();

    @Test
    @DisplayName("an outside address touching a decoy becomes an incident and is blocked, at once")
    void decoyTouchBlocksTheVisitor() {
        h.play(List.of(syn(Harness.T0, "203.0.113.77", decoyIp, 445)));

        assertTrue(h.pipeline.store().snapshot().incidents().stream()
                .anyMatch(v -> v.incident().ruleIds().contains("DECOY-001")));
        assertTrue(h.env.isApplied(ActionType.BLOCK_IP, "203.0.113.77"));
        assertFalse(h.executed(ActionType.ISOLATE_HOST), "the decoy itself is never isolated");
    }

    @Test
    @DisplayName("an inside machine touching a decoy is reported but never blocked by address")
    void insideVisitorIsReportedNotBlocked() {
        String inside = h.cast.workstation().getIpAddress();
        h.play(List.of(syn(Harness.T0, inside, decoyIp, 445)));

        assertTrue(h.pipeline.store().snapshot().incidents().stream()
                .anyMatch(v -> v.incident().ruleIds().contains("DECOY-001")));
        assertTrue(h.env.targets(ActionType.BLOCK_IP).isEmpty());
    }

    @Test
    @DisplayName("a listed address is detected on first contact and blocked")
    void listedAddressIsBlocked() {
        h.play(List.of(syn(Harness.T0, DemoScenario.LISTED, h.cast.workstation().getIpAddress(), 3389)));

        assertTrue(h.pipeline.store().snapshot().incidents().stream()
                .anyMatch(v -> v.incident().ruleIds().contains("TI-001")));
        assertTrue(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.LISTED));
    }

    @Test
    @DisplayName("with threat intelligence and deception off, the same traffic raises nothing")
    void switchedOff() {
        Harness off = new Harness(Harness.with("ares.intel.enabled=false", "ares.deception.enabled=false"));
        off.play(List.of(
                syn(Harness.T0, DemoScenario.LISTED, off.cast.workstation().getIpAddress(), 3389),
                syn(Harness.T0, "203.0.113.77", decoyIp, 445)));

        assertTrue(off.pipeline.store().snapshot().incidents().isEmpty());
        assertTrue(off.pipeline.responder().audit().isEmpty());
    }

    @Test
    @DisplayName("sequence anomaly detection is wired in when enabled, and absent by default")
    void sequenceDetectorIsWiredWhenEnabled() {
        Harness on = new Harness(Harness.with("ares.detection.sequence.enabled=true",
                "ares.detection.sequence.minTransitions=50"));
        long t = Harness.T0;
        for (int i = 0; i < 100; i++) {
            on.engine.process(syn(t += 100, "10.0.20.15", "10.0.10.5", 443));
            on.engine.process(syn(t += 100, "10.0.20.15", "10.0.10.6", 25));
        }
        int alerts = 0;
        for (int port : new int[]{3389, 22, 445, 23, 135, 139, 88, 389}) {
            alerts += on.engine.process(syn(t += 100, "10.0.20.15", "10.0.10.9", port)).stream()
                    .filter(a -> a.ruleId().equals("SEQ-001")).count();
        }
        assertEquals(1, alerts);

        Harness off = new Harness();
        assertEquals(0, off.engine.stats().alerts());
    }

    @Test
    @DisplayName("the demo's deception phases run through the pipeline and contain both visitors")
    void demoPhases() {
        h.play(DemoScenario.deceptionPhases(h.topology, h.cast, Harness.T0).stream()
                .flatMap(p -> p.events().stream()).toList());

        assertEquals(2, h.pipeline.responder().audit().stream()
                .filter(r -> r.type() == ActionType.BLOCK_IP && r.status() == Status.EXECUTED).count());
        assertTrue(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.PROBER));
        assertTrue(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.LISTED));
    }
}
