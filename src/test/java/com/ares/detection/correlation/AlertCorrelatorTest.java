package com.ares.detection.correlation;

import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.ares.network.NetworkTopologyGenerator;
import com.ares.network.NetworkTopologyGenerator.NetworkNode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static com.ares.detection.TestEvents.T0;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AlertCorrelatorTest {

    private static final long MIN = 60_000L;

    private final EntityResolver resolver = new EntityResolver();

    private AlertCorrelator correlator(int windowSeconds, int minAlerts, int maxIncidents) {
        return new AlertCorrelator(resolver, windowSeconds, minAlerts, maxIncidents);
    }

    private static Alert alert(long ts, String ruleId, Severity severity, Map<String, String> entities) {
        return Alert.create(ts, "rule", ruleId, severity, 1, "d", entities, List.of("evt"));
    }

    private static Alert alert(long ts, String ruleId, String srcIp) {
        return alert(ts, ruleId, Severity.MEDIUM, Map.of("srcIp", srcIp));
    }

    @Test
    @DisplayName("an alert of an immediate rule is reported on its own; others still wait for minAlerts")
    void immediateRulesReportFromTheFirstAlert() {
        AlertCorrelator c = new AlertCorrelator(resolver, 300, 2, 100, java.util.Set.of("DECOY-001"));

        Optional<Incident> ordinary = c.add(alert(T0, "NET-001", "10.0.0.5"));
        Optional<Incident> immediate = c.add(alert(T0, "DECOY-001", "203.0.113.9"));
        Optional<Incident> joined = c.add(alert(T0 + MIN, "NET-001", "203.0.113.9"));

        assertAll(
                () -> assertTrue(ordinary.isEmpty()),
                () -> assertTrue(immediate.isPresent()),
                () -> assertEquals(1, immediate.get().alertCount()),
                () -> assertTrue(joined.isPresent()),
                () -> assertEquals(immediate.get().incidentId(), joined.get().incidentId()),
                () -> assertEquals(1, c.incidents().size(), "only the immediate incident is reportable"));
    }

    // ---- grouping -----------------------------------------------------------------------------------

    @Test
    @DisplayName("alerts on the same entity inside the window form one incident once minAlerts is reached")
    void groupsRelatedAlerts() {
        AlertCorrelator c = correlator(300, 2, 100);

        Optional<Incident> first = c.add(alert(T0, "NET-001", "10.0.0.5"));
        Optional<Incident> second = c.add(alert(T0 + 2 * MIN, "AUTH-001", "10.0.0.5"));

        assertAll(
                () -> assertTrue(first.isEmpty(), "one alert is below minAlerts=2"),
                () -> assertTrue(second.isPresent()),
                () -> assertEquals(2, second.get().alertCount()),
                () -> assertEquals(T0, second.get().firstSeen()),
                () -> assertEquals(T0 + 2 * MIN, second.get().lastSeen()),
                () -> assertEquals(java.util.Set.of("NET-001", "AUTH-001"), second.get().ruleIds()),
                () -> assertTrue(second.get().entityKeys().contains("ip:10.0.0.5")),
                () -> assertTrue(second.get().open()));
    }

    @Test
    @DisplayName("different entities are not grouped")
    void separateEntities() {
        AlertCorrelator c = correlator(300, 2, 100);
        c.add(alert(T0, "NET-001", "10.0.0.5"));
        assertTrue(c.add(alert(T0 + 1000, "NET-001", "10.0.0.6")).isEmpty());
        assertTrue(c.incidents().isEmpty());
    }

    @Test
    @DisplayName("an alert after the window has elapsed starts a new incident and closes the old one")
    void windowExpiry() {
        AlertCorrelator c = correlator(300, 1, 100);
        Incident a = c.add(alert(T0, "R1", "10.0.0.5")).orElseThrow();
        Incident b = c.add(alert(T0 + 6 * MIN, "R1", "10.0.0.5")).orElseThrow();

        List<Incident> all = c.incidents();
        assertAll(
                () -> assertTrue(!a.incidentId().equals(b.incidentId())),
                () -> assertEquals(2, all.size()),
                () -> assertFalse(all.stream().filter(i -> i.incidentId().equals(a.incidentId()))
                        .findFirst().orElseThrow().open()),
                () -> assertTrue(b.open()));
    }

    @Test
    @DisplayName("an out-of-order alert inside the window still joins the incident")
    void outOfOrder() {
        AlertCorrelator c = correlator(300, 2, 100);
        c.add(alert(T0 + 4 * MIN, "R1", "10.0.0.5"));
        Incident inc = c.add(alert(T0 + 1 * MIN, "R2", "10.0.0.5")).orElseThrow();

        assertAll(
                () -> assertEquals(2, inc.alertCount()),
                () -> assertEquals(T0 + 1 * MIN, inc.firstSeen()),
                () -> assertEquals(T0 + 1 * MIN, inc.alerts().get(0).timestamp(), "alerts are time-ordered"));
    }

    @Test
    @DisplayName("duplicate alert ids are not double counted")
    void duplicateAlerts() {
        AlertCorrelator c = correlator(300, 1, 100);
        Alert a = alert(T0, "R1", "10.0.0.5");
        c.add(a);
        assertEquals(1, c.add(a).orElseThrow().alertCount());
    }

    // ---- entity resolution --------------------------------------------------------------------------

    @Test
    @DisplayName("an IP-based alert and a hostname-based alert link when they are the same asset")
    void ipAndHostLinkViaAsset() {
        resolver.register("srv-001", "app-srv-01", "10.0.20.15");
        AlertCorrelator c = correlator(300, 2, 100);

        c.add(alert(T0, "NET-001", Severity.HIGH, Map.of("srcIp", "10.0.20.15")));
        Incident inc = c.add(alert(T0 + MIN, "HOST-002", Severity.HIGH, Map.of("host", "APP-SRV-01.corp.local")))
                .orElseThrow();

        assertAll(
                () -> assertEquals(2, inc.alertCount()),
                () -> assertEquals(java.util.Set.of("asset:srv-001"), inc.entityKeys()));
    }

    @Test
    @DisplayName("an alert linking two incidents merges them under the oldest id")
    void bridgeMerges() {
        AlertCorrelator c = correlator(300, 1, 100);
        Incident byIp = c.add(alert(T0, "R1", "10.0.0.5")).orElseThrow();
        c.add(alert(T0 + MIN, "R2", Severity.MEDIUM, Map.of("user", "bob")));
        assertEquals(2, c.incidents().size());

        Incident merged = c.add(alert(T0 + 2 * MIN, "R3", Severity.MEDIUM,
                Map.of("srcIp", "10.0.0.5", "user", "BOB"))).orElseThrow();

        assertAll(
                () -> assertEquals(byIp.incidentId(), merged.incidentId()),
                () -> assertEquals(3, merged.alertCount()),
                () -> assertEquals(1, c.incidents().size()),
                () -> assertTrue(merged.entityKeys().containsAll(java.util.Set.of("ip:10.0.0.5", "user:bob"))));
    }

    @Test
    @DisplayName("dstIp does not link alerts, so alerts sharing only a victim stay separate")
    void dstIpDoesNotLink() {
        AlertCorrelator c = correlator(300, 2, 100);
        c.add(alert(T0, "R1", Severity.MEDIUM, Map.of("srcIp", "10.0.0.5", "dstIp", "10.0.1.1")));
        assertTrue(c.add(alert(T0 + 1000, "R1", Severity.MEDIUM, Map.of("srcIp", "10.0.0.6", "dstIp", "10.0.1.1")))
                .isEmpty());
    }

    @Test
    @DisplayName("an alert with nothing to link on becomes its own incident")
    void unlinkableAlert() {
        AlertCorrelator c = correlator(300, 1, 100);
        c.add(alert(T0, "R1", Severity.LOW, Map.of()));
        c.add(alert(T0 + 1000, "R1", Severity.LOW, Map.of()));
        assertEquals(2, c.incidents().size());
    }

    // ---- severity -----------------------------------------------------------------------------------

    @Test
    @DisplayName("incident severity is the maximum alert severity, escalated once for three distinct rules")
    void severityEscalation() {
        AlertCorrelator c = correlator(300, 1, 100);
        c.add(alert(T0, "R1", Severity.MEDIUM, Map.of("srcIp", "10.0.0.5")));
        Incident two = c.add(alert(T0 + 1000, "R2", Severity.LOW, Map.of("srcIp", "10.0.0.5"))).orElseThrow();
        Incident three = c.add(alert(T0 + 2000, "R3", Severity.LOW, Map.of("srcIp", "10.0.0.5"))).orElseThrow();

        c.add(alert(T0, "A", Severity.CRITICAL, Map.of("srcIp", "10.0.9.9")));
        c.add(alert(T0, "B", Severity.CRITICAL, Map.of("srcIp", "10.0.9.9")));
        Incident critical = c.add(alert(T0, "C", Severity.CRITICAL, Map.of("srcIp", "10.0.9.9"))).orElseThrow();

        assertAll(
                () -> assertEquals(Severity.MEDIUM, two.severity()),
                () -> assertEquals(Severity.HIGH, three.severity()),
                () -> assertEquals(Severity.CRITICAL, critical.severity(), "never escalates past CRITICAL"));
    }

    // ---- lifecycle and bounds -----------------------------------------------------------------------

    @Test
    @DisplayName("closeAll closes open incidents and reports only reportable ones")
    void closeAll() {
        AlertCorrelator c = correlator(300, 2, 100);
        c.add(alert(T0, "R1", "10.0.0.5"));
        c.add(alert(T0 + 1000, "R2", "10.0.0.5"));
        c.add(alert(T0, "R1", "10.0.0.6"));

        List<Incident> closed = c.closeAll();
        assertAll(
                () -> assertEquals(1, closed.size()),
                () -> assertFalse(closed.get(0).open()),
                () -> assertTrue(c.closeAll().isEmpty(), "second call has nothing left to close"));
    }

    @Test
    @DisplayName("tracked incidents are bounded; closed incidents are evicted before open ones")
    void boundedTracking() {
        AlertCorrelator c = correlator(60, 1, 3);
        for (int i = 0; i < 10; i++) {
            c.add(alert(T0 + i * 10 * MIN, "R1", "10.0.0." + i));
        }
        List<Incident> tracked = c.incidents();
        assertAll(
                () -> assertEquals(3, tracked.size()),
                () -> assertTrue(tracked.stream().anyMatch(Incident::open), "the newest incident survives"),
                () -> assertTrue(tracked.stream().anyMatch(i -> i.entityKeys().contains("ip:10.0.0.9"))));
    }

    @Test
    @DisplayName("an incident keeps a bounded alert list but counts every alert")
    void alertListBounded() {
        AlertCorrelator c = correlator(3600, 1, 10);
        Incident last = null;
        for (int i = 0; i < AlertCorrelator.MAX_ALERTS_PER_INCIDENT + 50; i++) {
            last = c.add(alert(T0 + i, "R1", "10.0.0.5")).orElseThrow();
        }
        Incident result = last;
        assertAll(
                () -> assertEquals(AlertCorrelator.MAX_ALERTS_PER_INCIDENT, result.alerts().size()),
                () -> assertEquals(AlertCorrelator.MAX_ALERTS_PER_INCIDENT + 50, result.alertCount()));
    }

    @Test
    @DisplayName("invalid parameters are rejected")
    void validation() {
        assertAll(
                () -> assertThrows(IllegalArgumentException.class, () -> correlator(0, 1, 1)),
                () -> assertThrows(IllegalArgumentException.class, () -> correlator(1, 0, 1)),
                () -> assertThrows(IllegalArgumentException.class, () -> correlator(1, 1, 0)));
    }

    // ---- EntityResolver -----------------------------------------------------------------------------

    @Test
    @DisplayName("hosts and users are normalized; unknown identifiers keep typed keys")
    void resolverNormalization() {
        assertAll(
                () -> assertEquals(java.util.Set.of("host:web-01"), resolver.resolve(Map.of("host", "WEB-01.Corp.Local"))),
                () -> assertEquals(java.util.Set.of("user:alice"), resolver.resolve(Map.of("user", "CORP\\Alice"))),
                () -> assertEquals(java.util.Set.of("user:alice"), resolver.resolve(Map.of("user", "alice@corp.local"))),
                () -> assertEquals(java.util.Set.of("ip:1.2.3.4"), resolver.resolve(Map.of("srcIp", " 1.2.3.4 "))),
                () -> assertTrue(resolver.resolve(Map.of("dstIp", "1.2.3.4")).isEmpty()),
                () -> assertTrue(resolver.resolve(Map.of()).isEmpty()),
                () -> assertThrows(IllegalArgumentException.class, () -> resolver.register(" ", "h", "1.1.1.1")));
    }

    @Test
    @DisplayName("every node of a generated topology resolves by IP and by host name")
    void resolverFromTopology() {
        Map<String, Object> topology = new NetworkTopologyGenerator().generateTopology();
        EntityResolver r = EntityResolver.fromTopology(topology);

        for (Object o : (List<?>) topology.get("nodes")) {
            NetworkNode n = (NetworkNode) o;
            java.util.Set<String> byIp = r.resolve(Map.of("srcIp", n.getIpAddress()));
            java.util.Set<String> byHost = r.resolve(Map.of("host", n.getHostname()));
            assertEquals(byIp.size(), 1);
            assertTrue(byIp.iterator().next().startsWith("asset:"), "ip " + n.getIpAddress());
            assertTrue(byHost.iterator().next().startsWith("asset:"), "host " + n.getHostname());
        }
    }
}
