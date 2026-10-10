package com.ares.integration;

import com.ares.demo.DemoScenario;
import com.ares.deception.DeceptionConfig;
import com.ares.detection.Alert;
import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.graph.AttackStage;
import com.ares.response.ActionType;
import com.ares.response.ResponseRecord.Status;
import com.ares.risk.RiskLevel;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import static com.ares.detection.TestEvents.syslog;
import static com.ares.detection.TestEvents.tcp;
import static com.ares.detection.TestEvents.windowsLog;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs ARES over a handful of scripted scenarios, checks the outcome that matters for each, and writes the numbers to
 * {@code target/eval-report.md} (the evaluation chapter of the write-up quotes it). Everything is deterministic: fixed
 * seeds, event time only.
 */
class EvaluationReportTest {

    private static final long T0 = Harness.T0;
    private final StringBuilder report = new StringBuilder("# ARES evaluation run\n\n");

    /** Plays events through the engine and returns every alert they produced, in order. */
    private static List<Alert> play(Harness h, List<NormalizedEvent> events) {
        List<Alert> out = new ArrayList<>();
        events.forEach(e -> out.addAll(h.engine.process(e)));
        out.addAll(h.engine.flush());
        return out;
    }

    private static Map<String, Integer> byRule(List<Alert> alerts) {
        Map<String, Integer> m = new TreeMap<>();
        alerts.forEach(a -> m.merge(a.ruleId(), 1, Integer::sum));
        return m;
    }

    @Test
    void evaluate() throws IOException {
        killChain();
        benignTraffic();
        deceptionAndIntel();
        falsePositiveFeedback();
        Path out = Path.of("target", "eval-report.md");
        Files.createDirectories(out.getParent());
        Files.writeString(out, report.toString());
    }

    // ---- 1. the demo kill chain ------------------------------------------------------------------------------

    private void killChain() {
        Harness h = new Harness();
        List<Alert> alerts = new ArrayList<>();
        Map<String, Long> firstSeen = new TreeMap<>();
        for (NormalizedEvent e : h.story(T0)) {
            for (Alert a : h.engine.process(e)) {
                alerts.add(a);
                firstSeen.putIfAbsent(a.ruleId(), a.timestamp() - T0);
            }
        }
        var snapshot = h.pipeline.store().snapshot();
        var intrusion = snapshot.incidents().stream()
                .filter(v -> v.incident().entityKeys().contains("ip:" + DemoScenario.ATTACKER)).findFirst().orElseThrow();
        Set<AttackStage> stages = new TreeSet<>();
        intrusion.path().steps().forEach(s -> stages.add(s.stage()));

        report.append("## 1. Scripted kill chain (reconnaissance -> credential access -> persistence -> lateral movement)\n\n")
                .append("| Measure | Result |\n|---|---|\n")
                .append("| Events played | ").append(h.story(T0).size()).append(" |\n")
                .append("| Alerts by rule | ").append(byRule(alerts)).append(" |\n")
                .append("| First alert per rule (seconds into the story) | ").append(firstSeen.entrySet().stream()
                        .map(en -> en.getKey() + " @" + en.getValue() / 1000.0 + "s").toList()).append(" |\n")
                .append("| Incidents | ").append(snapshot.incidents().size()).append(" |\n")
                .append("| Attack-path stages recovered for the intrusion | ").append(stages).append(" |\n")
                .append("| Attack-path length / confidence | ").append(intrusion.path().steps().size()).append(" / ")
                .append(String.format("%.2f", intrusion.path().confidence())).append(" |\n")
                .append("| Risk of the intrusion | ").append(intrusion.risk().level()).append(" (")
                .append(String.format("%.0f", intrusion.risk().score())).append("/100) |\n")
                .append("| Attacker blocked | ").append(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.ATTACKER)).append(" |\n")
                .append("| Actions executed / held for approval | ").append(h.auditWith(Status.EXECUTED).size()).append(" / ")
                .append(h.pipeline.responder().pending().size()).append(" |\n\n");

        assertTrue(stages.containsAll(Set.of(AttackStage.RECONNAISSANCE, AttackStage.CREDENTIAL_ACCESS,
                AttackStage.PERSISTENCE, AttackStage.LATERAL_MOVEMENT)), stages.toString());
        assertTrue(intrusion.risk().level().compareTo(RiskLevel.HIGH) >= 0);
        assertTrue(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.ATTACKER));
    }

    // ---- 2. benign traffic: how often does ARES cry wolf? ----------------------------------------------------

    private List<NormalizedEvent> benign(int count, long start, long spanMs, long seed) {
        Random rnd = new Random(seed);
        String[] servers = {"10.0.10.11", "10.0.10.12", "10.0.20.14", "10.0.30.15"};
        int[] ports = {80, 443, 443, 443, 53, 25, 22, 3306, 8080};
        String[] users = {"alice", "bob", "carol", "dave", "erin"};
        List<NormalizedEvent> events = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            long ts = start + (long) i * spanMs / count;
            String client = "10.0.20." + (20 + rnd.nextInt(40));
            int kind = rnd.nextInt(20);
            if (kind < 15) {
                boolean syn = rnd.nextBoolean();
                events.add(tcp(ts, client, servers[rnd.nextInt(servers.length)], ports[rnd.nextInt(ports.length)], syn,
                        !syn, 60 + rnd.nextInt(1400)));
            } else if (kind < 18) {
                events.add(windowsLog(ts, "4624", client, users[rnd.nextInt(users.length)]));
            } else if (kind < 19) {
                events.add(syslog(ts, "sshd: session opened for user=" + users[rnd.nextInt(users.length)], client, "app-srv-01"));
            } else {
                // the occasional typo: one failed logon, far below the burst threshold
                events.add(windowsLog(ts, "4625", client, users[rnd.nextInt(users.length)]));
            }
        }
        return events;
    }

    private void benignTraffic() {
        int count = 20_000;
        List<NormalizedEvent> events = benign(count, T0, 2 * 3600_000L, 7);
        report.append("## 2. Benign traffic (no attacker present)\n\n")
                .append(count).append(" events over two simulated hours: 40 clients doing web/mail/ssh/db traffic, logons, and the ")
                .append("occasional single failed logon.\n\n")
                .append("| Configuration | Alerts | Incidents | Responses executed | Addresses blocked |\n|---|---|---|---|---|\n");
        String[][] variants = {
                {"default (rules + statistical + Isolation Forest, contamination 0.1)"},
                {"Isolation Forest contamination 0.01", "ares.detection.anomaly.contamination=0.01"},
                {"signature rules only (anomaly detection off)", "ares.detection.anomaly.enabled=false"}};
        for (String[] v : variants) {
            Harness h = v.length == 1 ? new Harness() : new Harness(Harness.with(java.util.Arrays.copyOfRange(v, 1, v.length)));
            List<Alert> alerts = play(h, events);
            long blocks = h.pipeline.responder().audit().stream()
                    .filter(r -> r.type() == ActionType.BLOCK_IP && r.status() == Status.EXECUTED).count();
            report.append("| ").append(v[0]).append(" | ").append(alerts.size()).append(" | ")
                    .append(h.pipeline.store().snapshot().incidents().size()).append(" | ")
                    .append(h.auditWith(Status.EXECUTED).size()).append(" | ").append(blocks).append(" |\n");
            assertEquals(0, blocks, "benign traffic must never get anyone blocked: " + v[0]);
            assertTrue(h.auditWith(Status.EXECUTED).isEmpty(), v[0]);
            if (v[0].startsWith("signature")) {
                assertTrue(alerts.isEmpty(), "the signature rules raise no false alarms on this traffic");
            }
        }
        report.append("\n");
    }

    // ---- 3. deception and threat intelligence --------------------------------------------------------------------

    private void deceptionAndIntel() {
        Harness h = new Harness();
        String decoy = DeceptionConfig.load().decoys().get(0).ip();
        List<NormalizedEvent> mixed = new ArrayList<>(benign(2_000, T0, 600_000L, 11));
        mixed.add(tcp(T0 + 300_000, DemoScenario.PROBER, decoy, 445, true, false, 60));
        mixed.add(tcp(T0 + 400_000, DemoScenario.LISTED, h.cast.workstation().getIpAddress(), 3389, true, false, 60));
        mixed.sort(java.util.Comparator.comparingLong(NormalizedEvent::getTimestamp));
        List<Alert> alerts = play(h, mixed);

        report.append("## 3. Decoy touch and listed address hidden in 2,000 benign events\n\n")
                .append("| Measure | Result |\n|---|---|\n")
                .append("| Alerts by rule | ").append(byRule(alerts)).append(" |\n")
                .append("| Decoy visitor blocked | ").append(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.PROBER)).append(" |\n")
                .append("| Listed address blocked | ").append(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.LISTED)).append(" |\n")
                .append("| Addresses blocked in total | ").append(h.env.targets(ActionType.BLOCK_IP)).append(" |\n\n");

        assertTrue(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.PROBER));
        assertTrue(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.LISTED));
        assertEquals(2, h.env.targets(ActionType.BLOCK_IP).size(), "only the two hostile addresses are blocked");
    }

    // ---- 4. operator feedback ----------------------------------------------------------------------------------

    private void falsePositiveFeedback() {
        Harness h = new Harness();
        String scanner = "198.51.100.40";
        String target = h.cast.workstation().getIpAddress();
        List<NormalizedEvent> scan1 = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            scan1.add(tcp(T0 + i * 100L, scanner, target, 2000 + i, true, false, 60));
        }
        scan1.add(tcp(T0 + 4_000, scanner, target, 23, true, false, 60)); // and a telnet attempt, as in the demo
        h.play(scan1);
        boolean blockedFirst = limited(h, scanner);
        String incident = h.pipeline.store().snapshot().incidents().stream()
                .filter(v -> v.incident().entityKeys().contains("ip:" + scanner)).findFirst().orElseThrow()
                .incident().incidentId();

        h.pipeline.feedback().markFalsePositive(incident, "authorised vulnerability scan");
        boolean blockedAfterReport = limited(h, scanner);

        List<NormalizedEvent> scan2 = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            scan2.add(tcp(T0 + 600_000 + i * 100L, scanner, target, 3000 + i, true, false, 60));
        }
        scan2.add(tcp(T0 + 604_000, scanner, target, 23, true, false, 60));
        h.play(scan2);
        boolean blockedAgain = limited(h, scanner);

        report.append("## 4. False-positive feedback (an authorised scanner)\n\n")
                .append("| Step | Scanner contained (blocked or rate-limited) |\n|---|---|\n")
                .append("| First scan | ").append(blockedFirst).append(" |\n")
                .append("| After the operator reports a false positive | ").append(blockedAfterReport).append(" |\n")
                .append("| Same scanner scans again | ").append(blockedAgain).append(" |\n\n");

        assertTrue(blockedFirst);
        assertFalse(blockedAfterReport);
        assertFalse(blockedAgain);
    }

    private static boolean limited(Harness h, String ip) {
        return h.env.isApplied(ActionType.BLOCK_IP, ip) || h.env.isApplied(ActionType.RATE_LIMIT, ip);
    }
}
