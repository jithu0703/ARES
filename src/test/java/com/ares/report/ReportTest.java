package com.ares.report;

import com.ares.dashboard.DashboardConfig;
import com.ares.dashboard.state.DashboardStore;
import com.ares.dashboard.state.IncidentView;
import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.ares.detection.correlation.Incident;
import com.ares.graph.AttackPath;
import com.ares.graph.AttackStage;
import com.ares.graph.AttackStep;
import com.ares.graph.StepLink;
import com.ares.report.IncidentReport.TimelineEntry;
import com.ares.response.ActionType;
import com.ares.response.FeedbackService;
import com.ares.response.ResponseRecord;
import com.ares.response.ResponseRecord.Status;
import com.ares.risk.AssetInventory;
import com.ares.risk.RiskAssessment;
import com.ares.risk.RiskConfig;
import com.ares.risk.RiskLevel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportTest {

    private static final long T0 = 1_700_000_000_000L;
    private static final long NOW = T0 + 600_000;

    private final AssetInventory inventory = new AssetInventory();
    private final IncidentReportBuilder builder = new IncidentReportBuilder(inventory);

    ReportTest() {
        inventory.register(new AssetInventory.Asset("db-1", "DATABASE", 1.0));
    }

    private static Alert alert(long t, String rule, String description) {
        return new Alert("a-" + t, t, "rule", rule, Severity.HIGH, 1, description,
                Map.of("srcIp", "203.0.113.9"), List.of());
    }

    private static Incident incident(boolean open, Alert... alerts) {
        return new Incident("inc-1", Set.of("ip:203.0.113.9", "asset:db-1"), T0, T0 + 20_000, Severity.HIGH,
                List.of(alerts), alerts.length + 3, Set.of("rule"), Set.of("NET-001", "AUTH-001"), open);
    }

    private static RiskAssessment risk() {
        return new RiskAssessment("inc-1", T0 + 25_000, 72.34, RiskLevel.HIGH, "asset:db-1", 8, 1.0, Severity.HIGH, 2,
                0.8, 0.7, 0.9);
    }

    private static AttackPath path() {
        AttackStep scan = new AttackStep("a-1", "inc-1", T0, "NET-001", AttackStage.RECONNAISSANCE, Severity.HIGH,
                "ip:203.0.113.9", "asset:db-1");
        AttackStep brute = new AttackStep("a-2", "inc-1", T0 + 20_000, "AUTH-001", AttackStage.CREDENTIAL_ACCESS,
                Severity.HIGH, "ip:203.0.113.9", "asset:db-1");
        return new AttackPath(List.of(scan, brute), List.of(new StepLink(scan, brute, 0.8)), 1.4);
    }

    private static ResponseRecord rec(String id, Status status, String detail, long t) {
        return new ResponseRecord(id, "inc-1", ActionType.BLOCK_IP, "203.0.113.9", status, detail, t, List.of("RSP-001"));
    }

    private IncidentReport full(boolean open, List<ResponseRecord> audit) {
        return builder.build(new IncidentView(incident(open, alert(T0, "NET-001", "port scan"),
                alert(T0 + 20_000, "AUTH-001", "password guessing")), risk(), path()), audit, NOW);
    }

    // ---- builder ----

    @Test
    void reportCollectsEverythingKnownAboutTheIncident() {
        IncidentReport r = full(true, List.of(rec("r1", Status.EXECUTED, "blocked", T0 + 30_000)));

        assertEquals("inc-1", r.incidentId());
        assertEquals(NOW, r.generatedAt());
        assertEquals("ip:203.0.113.9", r.entryPoint());
        assertEquals(72.34, r.riskScore(), 1e-9);
        assertEquals(RiskLevel.HIGH, r.riskLevel());
        assertEquals("asset:db-1", r.riskTarget());
        assertEquals(List.of("AUTH-001", "NET-001"), r.ruleIds());
        assertEquals(5, r.alertCount());
        assertEquals(List.of(AttackStage.RECONNAISSANCE, AttackStage.CREDENTIAL_ACCESS),
                r.attackPath().stream().map(IncidentReport.PathStage::stage).toList());
    }

    @Test
    void affectedSystemsCarryAssetDetailsWhenKnown() {
        IncidentReport r = full(true, List.of());

        IncidentReport.AffectedSystem db = r.affectedSystems().stream().filter(a -> a.entity().equals("asset:db-1"))
                .findFirst().orElseThrow();
        IncidentReport.AffectedSystem attacker = r.affectedSystems().stream()
                .filter(a -> a.entity().equals("ip:203.0.113.9")).findFirst().orElseThrow();

        assertEquals("DATABASE", db.assetType());
        assertEquals(1.0, db.criticality());
        assertNull(attacker.assetType());
        assertNull(attacker.criticality());
        assertEquals(2, r.affectedSystems().size()); // no duplicates
    }

    @Test
    void timelineMergesAlertsRiskAndResponsesInTimeOrder() {
        IncidentReport r = full(true, List.of(rec("r1", Status.EXECUTED, "blocked", T0 + 30_000),
                rec("r1", Status.ROLLED_BACK, "expired", T0 + 90_000)));

        List<TimelineEntry.Kind> kinds = r.timeline().stream().map(TimelineEntry::kind).toList();
        List<Long> times = r.timeline().stream().map(TimelineEntry::timestamp).toList();

        assertEquals(List.of(TimelineEntry.Kind.ALERT, TimelineEntry.Kind.ALERT, TimelineEntry.Kind.RISK,
                TimelineEntry.Kind.RESPONSE, TimelineEntry.Kind.RESPONSE), kinds);
        assertEquals(times.stream().sorted().toList(), times);
        assertEquals(1, r.responses().size()); // latest state of the one attempt
        assertEquals(Status.ROLLED_BACK, r.responses().get(0).status());
    }

    @Test
    void withoutPathOrRiskTheEntryPointFallsBackToTheFirstAlert() {
        IncidentReport r = builder.build(new IncidentView(incident(true, alert(T0, "NET-001", "scan")), null, null),
                List.of(), NOW);

        assertEquals("srcIp:203.0.113.9", r.entryPoint());
        assertNull(r.riskScore());
        assertNull(r.riskTarget());
        assertTrue(r.attackPath().isEmpty());
    }

    @Test
    void statusIsDerivedFromTheResponseState() {
        assertEquals(FinalStatus.OPEN, full(true, List.of()).status());
        assertEquals(FinalStatus.CLOSED, full(false, List.of()).status());
        assertEquals(FinalStatus.CONTAINED,
                full(true, List.of(rec("r1", Status.EXECUTED, "ok", T0))).status());
        assertEquals(FinalStatus.AWAITING_APPROVAL,
                full(true, List.of(rec("r1", Status.EXECUTED, "ok", T0), rec("r2", Status.PENDING_APPROVAL, "", T0)))
                        .status());
        assertEquals(FinalStatus.ATTENTION_REQUIRED,
                full(true, List.of(rec("r1", Status.PENDING_APPROVAL, "", T0), rec("r2", Status.FAILED, "x", T0)))
                        .status());
        assertEquals(FinalStatus.ROLLED_BACK, full(true, List.of(rec("r1", Status.EXECUTED, "ok", T0),
                rec("r1", Status.ROLLED_BACK, "expired after 3600s; unblocked", T0 + 1))).status());
    }

    @Test
    void anApprovedActionNoLongerCountsAsAwaitingApproval() {
        IncidentReport r = full(true, List.of(rec("r1", Status.PENDING_APPROVAL, "", T0),
                rec("r1", Status.EXECUTED, "isolated", T0 + 1)));

        assertEquals(FinalStatus.CONTAINED, r.status());
    }

    @Test
    void aFalsePositiveReportWinsOverEverythingElse() {
        IncidentReport r = full(true, List.of(rec("r1", Status.EXECUTED, "ok", T0),
                rec("r1", Status.ROLLED_BACK, FeedbackService.FALSE_POSITIVE_REASON + ": pen test; unblocked", T0 + 1)));

        assertEquals(FinalStatus.FALSE_POSITIVE, r.status());
    }

    // ---- rendering ----

    @Test
    void markdownHasEverySection() {
        String md = ReportRenderer.markdown(full(true, List.of(rec("r1", Status.EXECUTED, "blocked", T0 + 30_000))));

        for (String expected : List.of("# Incident Report: inc-1", "**Status:** Contained", "**Risk:** 72.3 / 100 (HIGH)",
                "**Entry point:** ip:203.0.113.9", "## Affected systems", "| asset:db-1 | DATABASE | 1.00 |",
                "## Attack path", "RECONNAISSANCE", "## Timeline", "port scan", "## Response actions",
                "| BLOCK_IP | 203.0.113.9 | EXECUTED | blocked |", "2023-11-14T22:13:20Z")) {
            assertTrue(md.contains(expected), "missing: " + expected + "\n" + md);
        }
        assertTrue(md.contains("5 were correlated in total")); // 5 alerts, only 2 retained
    }

    @Test
    void emptySectionsSayWhyTheyAreEmpty() {
        IncidentReport r = builder.build(new IncidentView(incident(true), null, null), List.of(), NOW);
        String md = ReportRenderer.markdown(r);

        assertTrue(md.contains("No attack path was reconstructed."));
        assertTrue(md.contains("No events recorded."));
        assertTrue(md.contains("No response actions were taken or proposed."));
        assertTrue(md.contains("**Risk:** not assessed"));
    }

    @Test
    void markdownNeutralisesAttackerControlledText() {
        String evil = "x | y\n## Pwned `code` <script>alert(1)</script> [link](http://evil) _em_";
        String md = ReportRenderer.markdown(builder.build(
                new IncidentView(incident(true, alert(T0, "NET-001", evil)), risk(), path()), List.of(), NOW));
        String timelineRow = md.lines().filter(l -> l.contains("Pwned")).findFirst().orElseThrow();

        assertFalse(md.contains("<script>"));
        assertTrue(timelineRow.startsWith("| 2023"), timelineRow); // the newline did not break out of the row
        assertTrue(timelineRow.contains("\\|"));
        assertTrue(timelineRow.contains("\\#\\# Pwned"));
        assertTrue(timelineRow.contains("&lt;script&gt;"));
        assertTrue(timelineRow.contains("\\[link\\]"));
        assertTrue(md.lines().noneMatch(l -> l.startsWith("## Pwned")), "never a real heading");
    }

    @Test
    void htmlEscapesAttackerControlledText() {
        String evil = "<img src=x onerror=alert(1)> & \"quoted\" 'single'";
        String html = ReportRenderer.html(builder.build(
                new IncidentView(incident(true, alert(T0, "NET-001", evil)), risk(), path()), List.of(), NOW));

        assertFalse(html.contains("<img"));
        assertTrue(html.contains("&lt;img src=x onerror=alert(1)&gt; &amp; &quot;quoted&quot; &#39;single&#39;"));
        assertTrue(html.startsWith("<!DOCTYPE html>"));
        assertTrue(html.contains("<title>Incident Report: inc-1</title>"));
    }

    @Test
    void htmlEscapesTheIncidentId() {
        Incident i = new Incident("<b>x</b>", Set.of("ip:1.1.1.1"), T0, T0, Severity.LOW, List.of(), 0, Set.of(),
                Set.of(), false);
        String html = ReportRenderer.html(builder.build(new IncidentView(i, null, null), List.of(), NOW));

        assertFalse(html.contains("<b>x</b>"));
        assertTrue(html.contains("&lt;b&gt;x&lt;/b&gt;"));
    }

    // ---- service ----

    @Test
    void serviceWritesBothFormatsAndOverwritesOnRegeneration(@TempDir Path dir) throws Exception {
        DashboardStore store = new DashboardStore(DashboardConfig.load(), RiskConfig.load());
        store.onIncident(incident(true, alert(T0, "NET-001", "port scan")));
        store.recordAssessment(risk(), path());
        store.recordResponse(rec("r1", Status.EXECUTED, "blocked", T0 + 30_000));
        ReportService service = new ReportService(store, builder, new ReportConfig(dir.resolve("out")), () -> NOW);

        ReportService.Written w = service.generate("inc-1").orElseThrow();

        assertEquals(dir.resolve("out").resolve("incident-inc-1.md"), w.markdown());
        assertTrue(Files.readString(w.markdown(), StandardCharsets.UTF_8).contains("# Incident Report: inc-1"));
        assertTrue(Files.readString(w.html(), StandardCharsets.UTF_8).contains("<h1>Incident Report: inc-1</h1>"));
        assertEquals(FinalStatus.CONTAINED, w.report().status());

        store.recordResponse(rec("r1", Status.ROLLED_BACK, "expired", T0 + 90_000));
        service.generate("inc-1");
        assertTrue(Files.readString(w.markdown()).contains("Response rolled back"));
        try (var files = Files.list(dir.resolve("out"))) {
            assertEquals(2, files.count());
        }
    }

    @Test
    void unknownIncidentGivesNoReport(@TempDir Path dir) {
        DashboardStore store = new DashboardStore(DashboardConfig.load(), RiskConfig.load());
        ReportService service = new ReportService(store, builder, new ReportConfig(dir), () -> NOW);

        assertTrue(service.generate("nope").isEmpty());
        assertTrue(service.build("nope").isEmpty());
    }

    @Test
    void generateAllWritesOneReportPerIncident(@TempDir Path dir) {
        DashboardStore store = new DashboardStore(DashboardConfig.load(), RiskConfig.load());
        store.onIncident(incident(true));
        store.onIncident(new Incident("inc-2", Set.of("user:alice"), T0, T0, Severity.LOW, List.of(), 1, Set.of(),
                Set.of("AUTH-003"), false));
        ReportService service = new ReportService(store, builder, new ReportConfig(dir), () -> NOW);

        List<ReportService.Written> written = service.generateAll();

        assertEquals(2, written.size());
        assertTrue(Files.exists(dir.resolve("incident-inc-2.html")));
    }

    @Test
    void incidentIdsCannotEscapeTheReportDirectory(@TempDir Path dir) throws Exception {
        DashboardStore store = new DashboardStore(DashboardConfig.load(), RiskConfig.load());
        store.onIncident(new Incident("../../evil", Set.of("ip:1.1.1.1"), T0, T0, Severity.LOW, List.of(), 0, Set.of(),
                Set.of(), false));
        ReportService service = new ReportService(store, builder, new ReportConfig(dir.resolve("out")), () -> NOW);

        ReportService.Written w = service.generate("../../evil").orElseThrow();

        assertEquals(dir.resolve("out"), w.markdown().getParent());
        assertFalse(w.markdown().getFileName().toString().contains(".."));
        assertEquals("incident-____evil.md", w.markdown().getFileName().toString());
    }

    @Test
    void fileSafeKeepsOnlyHarmlessCharacters() {
        assertEquals("inc_abc-123.x", ReportService.fileSafe("inc_abc-123.x"));
        assertEquals("a_b_c", ReportService.fileSafe("a/b\\c"));
        assertFalse(ReportService.fileSafe("..\\..\\x").contains(".."));
        assertEquals(120, ReportService.fileSafe("a".repeat(500)).length());
    }

    @Test
    void writeFailureSurfacesAsUncheckedIoException(@TempDir Path dir) throws Exception {
        Path file = Files.writeString(dir.resolve("not-a-dir"), "x");
        DashboardStore store = new DashboardStore(DashboardConfig.load(), RiskConfig.load());
        store.onIncident(incident(true));
        ReportService service = new ReportService(store, builder, new ReportConfig(file), () -> NOW);

        assertThrows(UncheckedIOException.class, () -> service.generate("inc-1"));
        assertTrue(service.generateAll().isEmpty()); // logged and skipped, not thrown
    }

    @Test
    void configLoads() {
        assertEquals(Path.of("reports"), ReportConfig.load().directory());
    }
}
