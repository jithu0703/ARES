package com.ares.deception;

import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.ares.network.NetworkTopologyGenerator;
import com.ares.network.NetworkTopologyGenerator.NetworkLink;
import com.ares.network.NetworkTopologyGenerator.NetworkNode;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static com.ares.detection.TestEvents.T0;
import static com.ares.detection.TestEvents.syslog;
import static com.ares.detection.TestEvents.tcp;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DeceptionTest {

    private final DeceptionConfig config = DeceptionConfig.load();
    private final Map<String, Object> real = new NetworkTopologyGenerator().generateTopology();
    private final Map<String, Object> planted = Decoys.plant(real, config);
    private final String decoyIp = config.decoys().get(0).ip();
    private final String decoyHost = config.decoys().get(0).hostname();

    @SuppressWarnings("unchecked")
    private static List<NetworkNode> nodes(Map<String, Object> topology) {
        return (List<NetworkNode>) topology.get("nodes");
    }

    // ---- planting -----------------------------------------------------------------------------------

    @Test
    @DisplayName("decoys are added after the real nodes as marked, low-criticality servers; the input is untouched")
    void plantsDecoys() {
        int before = nodes(real).size();
        List<NetworkNode> after = nodes(planted);

        assertAll(
                () -> assertEquals(before, nodes(real).size(), "the original topology is not modified"),
                () -> assertEquals(before + 2, after.size()),
                () -> assertTrue(after.subList(before, after.size()).stream().allMatch(Decoys::isDecoy)),
                () -> assertTrue(after.subList(0, before).stream().noneMatch(Decoys::isDecoy)),
                () -> assertEquals(0.05, after.get(before).getAttributes().get("criticality")),
                () -> assertEquals(decoyIp, after.get(before).getIpAddress()),
                () -> assertTrue(((List<?>) planted.get("links")).size() >= ((List<?>) real.get("links")).size()));
    }

    @Test
    @DisplayName("decoys are linked to a switch when the network has one")
    void linksToSwitch() {
        boolean hasSwitch = nodes(real).stream().anyMatch(n -> n.getType() == NetworkTopologyGenerator.NodeType.SWITCH);
        long decoyLinks = ((List<?>) planted.get("links")).stream().map(NetworkLink.class::cast)
                .filter(l -> l.getTargetId().startsWith("decoy-")).count();

        assertEquals(hasSwitch ? 2 : 0, decoyLinks);
    }

    @Test
    @DisplayName("a decoy that clashes with an existing address, host or id is skipped")
    void clashesSkipped() {
        NetworkNode existing = nodes(real).get(0);
        DeceptionConfig clash = new DeceptionConfig(true, 0.05, 60, 100, List.of(
                new DeceptionConfig.Decoy("x1", "fresh-host", existing.getSegment(), existing.getIpAddress()),
                new DeceptionConfig.Decoy(existing.getId(), "other-host", existing.getSegment(), "10.9.9.9"),
                new DeceptionConfig.Decoy("x3", existing.getHostname(), existing.getSegment(), "10.9.9.8"),
                new DeceptionConfig.Decoy("ok", "ok-host", existing.getSegment(), "10.9.9.7")));

        List<NetworkNode> after = nodes(Decoys.plant(real, clash));

        assertEquals(nodes(real).size() + 1, after.size());
        assertEquals("ok", after.get(after.size() - 1).getId());
    }

    @Test
    @DisplayName("disabled deception plants nothing and returns the topology itself")
    void disabled() {
        DeceptionConfig off = new DeceptionConfig(false, 0.05, 60, 100, config.decoys());
        assertSame(real, Decoys.plant(real, off));
    }

    @Test
    @DisplayName("config is validated")
    void configValidation() {
        assertThrows(IllegalArgumentException.class, () -> new DeceptionConfig(true, 2, 60, 10, List.of()));
        assertThrows(IllegalArgumentException.class, () -> new DeceptionConfig(true, 0.1, 60, 10, List.of(
                new DeceptionConfig.Decoy("a", "h1", NetworkTopologyGenerator.NetworkSegment.HR, "10.0.0.1"),
                new DeceptionConfig.Decoy("a", "h2", NetworkTopologyGenerator.NetworkSegment.HR, "10.0.0.2"))));
        assertThrows(IllegalArgumentException.class, () -> DeceptionConfig.from(ConfigFactory.parseString(
                "ares.deception.decoys = [{id=a, hostname=h, segment=NOWHERE, ip=\"10.0.0.1\"}]")
                .withFallback(ConfigFactory.load())));
    }

    // ---- detector -----------------------------------------------------------------------------------

    private DecoyDetector detector() {
        return new DecoyDetector(planted, config);
    }

    @Test
    @DisplayName("traffic to a decoy raises DECOY-001: the visitor is the source, the decoy the destination")
    void touchRaisesAlert() {
        List<Alert> alerts = detector().process(tcp(T0, "203.0.113.77", decoyIp, 445, true, false, 60));

        assertEquals(1, alerts.size());
        Alert a = alerts.get(0);
        assertAll(
                () -> assertEquals("DECOY-001", a.ruleId()),
                () -> assertEquals(Severity.CRITICAL, a.severity()),
                () -> assertEquals("203.0.113.77", a.entities().get("srcIp")),
                () -> assertEquals(decoyIp, a.entities().get("dstIp")));
    }

    @Test
    @DisplayName("a log entry naming the decoy host counts as a touch, and gets the decoy as destination")
    void logNamingDecoy() {
        List<Alert> alerts = detector().process(syslog(T0, "sshd: Accepted password for root", "203.0.113.77", decoyHost));

        assertEquals(1, alerts.size());
        assertEquals(decoyIp, alerts.get(0).entities().get("dstIp"));
    }

    @Test
    @DisplayName("traffic originating from a decoy raises DECOY-002")
    void decoyCallingOut() {
        List<Alert> alerts = detector().process(tcp(T0, decoyIp, "203.0.113.77", 443, true, false, 60));

        assertEquals(List.of("DECOY-002"), alerts.stream().map(Alert::ruleId).toList());
    }

    @Test
    @DisplayName("ordinary traffic raises nothing, and a topology without decoys watches nothing")
    void ordinaryTraffic() {
        assertTrue(detector().process(tcp(T0, "203.0.113.77", "10.0.20.15", 80, true, false, 60)).isEmpty());
        DecoyDetector none = new DecoyDetector(real, config);
        assertEquals(0, none.decoyCount());
        assertTrue(none.process(tcp(T0, "203.0.113.77", decoyIp, 445, true, false, 60)).isEmpty());
    }

    @Test
    @DisplayName("one visitor alerts once per cooldown; a different visitor alerts at once")
    void cooldownPerVisitor() {
        DecoyDetector d = detector();
        int alerts = 0;
        for (int i = 0; i < 20; i++) {
            alerts += d.process(tcp(T0 + i * 50L, "203.0.113.77", decoyIp, 445 + i, true, false, 60)).size();
        }
        assertEquals(1, alerts);
        assertEquals(1, d.process(tcp(T0 + 1000, "203.0.113.78", decoyIp, 445, true, false, 60)).size());
    }
}
