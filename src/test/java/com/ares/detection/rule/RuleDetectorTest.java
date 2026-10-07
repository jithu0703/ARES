package com.ares.detection.rule;

import com.ares.detection.Alert;
import com.ares.detection.DetectionConfig;
import com.ares.detection.Severity;
import com.ares.detection.TestEvents;
import com.ares.event.NormalizationService.NormalizedEvent;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.ares.detection.TestEvents.T0;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleDetectorTest {

    private RuleDetector detector;

    @BeforeEach
    void setUp() {
        detector = RuleDetector.fromConfig(DetectionConfig.from(ConfigFactory.load()));
    }

    private List<Alert> feed(NormalizedEvent... events) {
        List<Alert> all = new ArrayList<>();
        for (NormalizedEvent e : events) {
            all.addAll(detector.process(e));
        }
        return all;
    }

    private static List<Alert> forRule(List<Alert> alerts, String ruleId) {
        return alerts.stream().filter(a -> a.ruleId().equals(ruleId)).toList();
    }

    @Test
    @DisplayName("a single-event rule fires on every match")
    void immediateRule() {
        List<Alert> alerts = feed(
                TestEvents.windowsLog(T0, "4720", "10.0.0.1", "alice"),
                TestEvents.windowsLog(T0 + 1, "4624", "10.0.0.1", "alice"),
                TestEvents.windowsLog(T0 + 2, "4720", "10.0.0.2", "bob"));

        List<Alert> hits = forRule(alerts, "HOST-002");
        assertAll(
                () -> assertEquals(2, hits.size()),
                () -> assertEquals(Severity.HIGH, hits.get(0).severity()),
                () -> assertEquals("rule", hits.get(0).detector()),
                () -> assertEquals("alice", hits.get(0).entities().get("user")),
                () -> assertEquals(1, hits.get(0).evidenceEventIds().size()));
    }

    @Test
    @DisplayName("failed-logon burst fires at the threshold, not before")
    void thresholdFiresAtCount() {
        List<NormalizedEvent> events = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            events.add(TestEvents.windowsLog(T0 + i * 1000L, "4625", "10.0.0.9", "alice"));
        }

        List<Alert> beforeThreshold = forRule(feed(events.subList(0, 4).toArray(new NormalizedEvent[0])), "AUTH-001");
        List<Alert> atThreshold = forRule(feed(events.get(4)), "AUTH-001");

        assertAll(
                () -> assertTrue(beforeThreshold.isEmpty()),
                () -> assertEquals(1, atThreshold.size()),
                () -> assertEquals(5.0, atThreshold.get(0).score()),
                () -> assertEquals(5, atThreshold.get(0).evidenceEventIds().size()),
                () -> assertEquals("10.0.0.9", atThreshold.get(0).entities().get("srcIp")));
    }

    @Test
    @DisplayName("hits older than the window do not count")
    void windowExpiry() {
        List<Alert> alerts = new ArrayList<>();
        // 5 failures, but each 20s apart: never 5 within 60s
        for (int i = 0; i < 5; i++) {
            alerts.addAll(detector.process(TestEvents.windowsLog(T0 + i * 20_000L, "4625", "10.0.0.9", "alice")));
        }
        assertTrue(forRule(alerts, "AUTH-001").isEmpty());
    }

    @Test
    @DisplayName("groups are independent per source")
    void groupsAreIndependent() {
        List<Alert> alerts = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            alerts.addAll(detector.process(TestEvents.windowsLog(T0 + i, "4625", "10.0.0.1", "alice")));
            alerts.addAll(detector.process(TestEvents.windowsLog(T0 + i, "4625", "10.0.0.2", "bob")));
        }
        assertTrue(forRule(alerts, "AUTH-001").isEmpty(), "4 failures from each of two sources must not fire");
    }

    @Test
    @DisplayName("the group resets after firing, so a second burst fires again")
    void resetsAfterFire() {
        List<Alert> alerts = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            alerts.addAll(detector.process(TestEvents.windowsLog(T0 + i, "4625", "10.0.0.1", "alice")));
        }
        assertEquals(2, forRule(alerts, "AUTH-001").size());
    }

    @Test
    @DisplayName("group key falls back through groupBy fields; events with none are ignored")
    void groupByFallback() {
        List<Alert> alerts = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            alerts.addAll(detector.process(TestEvents.windowsLog(T0 + i, "4625", null, "alice")));
        }
        List<Alert> unkeyed = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            unkeyed.addAll(detector.process(TestEvents.windowsLog(T0 + i, "4625", null, null)));
        }

        assertAll(
                () -> assertEquals(1, forRule(alerts, "AUTH-001").size(), "falls back to user"),
                () -> assertTrue(forRule(unkeyed, "AUTH-001").isEmpty(), "no entity, no group"));
    }

    @Test
    @DisplayName("out-of-order events are placed in the window by event time")
    void outOfOrderEvents() {
        List<Alert> alerts = feed(
                TestEvents.windowsLog(T0 + 50_000, "4625", "10.0.0.1", "a"),
                TestEvents.windowsLog(T0 + 10_000, "4625", "10.0.0.1", "a"),
                TestEvents.windowsLog(T0 + 40_000, "4625", "10.0.0.1", "a"),
                TestEvents.windowsLog(T0 + 20_000, "4625", "10.0.0.1", "a"),
                TestEvents.windowsLog(T0 + 30_000, "4625", "10.0.0.1", "a"));
        assertEquals(1, forRule(alerts, "AUTH-001").size());
    }

    @Test
    @DisplayName("port scan counts distinct destination ports, not packets")
    void portScanCountsDistinctPorts() {
        List<Alert> sameportFlood = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            sameportFlood.addAll(detector.process(
                    TestEvents.tcp(T0 + i * 10L, "10.0.9.9", "10.0.1.1", 443, true, false, 60)));
        }

        List<Alert> scan = new ArrayList<>();
        for (int port = 1; port <= 15; port++) {
            scan.addAll(detector.process(
                    TestEvents.tcp(T0 + port * 100L, "10.0.9.8", "10.0.1.1", port, true, false, 60)));
        }

        assertAll(
                () -> assertTrue(forRule(sameportFlood, "NET-001").isEmpty()),
                () -> assertEquals(1, forRule(scan, "NET-001").size()),
                () -> assertEquals(15.0, forRule(scan, "NET-001").get(0).score()));
    }

    @Test
    @DisplayName("SYN+ACK replies are not treated as scan probes")
    void synAckIgnored() {
        List<Alert> alerts = new ArrayList<>();
        for (int port = 1; port <= 30; port++) {
            alerts.addAll(detector.process(
                    TestEvents.tcp(T0 + port * 10L, "10.0.9.8", "10.0.1.1", port, true, true, 60)));
        }
        assertTrue(forRule(alerts, "NET-001").isEmpty());
    }

    @Test
    @DisplayName("regex and contains rules match message text")
    void textRules() {
        List<Alert> alerts = feed(
                TestEvents.syslog(T0, "<35>web-01 auth err: Failed password attempt for user=x", "10.0.0.1", "web-01"),
                TestEvents.log(T0, "1", "Ransomware activity detected", java.util.Map.of()));

        assertEquals(1, forRule(alerts, "HOST-004").size());
        assertEquals(Severity.CRITICAL, forRule(alerts, "HOST-004").get(0).severity());
    }

    @Test
    @DisplayName("disabled rules never fire, and reload swaps the rule set")
    void disabledAndReload() {
        Rule disabled = new Rule("D1", "d", "", Severity.LOW, List.of(), false,
                List.of(new Condition("type", Condition.Op.EQ, "system_log")), null);
        Rule enabled = new Rule("E1", "e", "", Severity.LOW, List.of(), true,
                List.of(new Condition("type", Condition.Op.EQ, "system_log")), null);

        RuleDetector d = new RuleDetector(List.of(disabled));
        NormalizedEvent event = TestEvents.windowsLog(T0, "1", "10.0.0.1", "a");
        assertTrue(d.process(event).isEmpty());

        d.reload(List.of(disabled, enabled));
        List<Alert> alerts = d.process(event);
        assertAll(
                () -> assertEquals(1, d.enabledRuleCount()),
                () -> assertEquals(1, alerts.size()),
                () -> assertEquals("E1", alerts.get(0).ruleId()));
    }

    @Test
    @DisplayName("tracked groups per rule are bounded")
    void groupStateIsBounded() {
        Rule rule = new Rule("B1", "b", "", Severity.LOW, List.of(), true,
                List.of(new Condition("type", Condition.Op.EQ, "system_log")),
                new Threshold(2, 60, List.of("srcIp"), null));
        RuleDetector d = new RuleDetector(List.of(rule));

        // Many unique sources, one event each: nothing may fire and memory must stay bounded.
        for (int i = 0; i < RuleDetector.MAX_GROUPS_PER_RULE + 500; i++) {
            assertTrue(d.process(TestEvents.windowsLog(T0, "1", "src-" + i, null)).isEmpty());
        }
        // An evicted early source starts from scratch (one hit, below the threshold of two).
        assertTrue(d.process(TestEvents.windowsLog(T0, "1", "src-0", null)).isEmpty());
        // A recent source still has its earlier hit and fires.
        assertEquals(1, d.process(TestEvents.windowsLog(T0 + 1, "1",
                "src-" + (RuleDetector.MAX_GROUPS_PER_RULE + 499), null)).size());
    }
}
