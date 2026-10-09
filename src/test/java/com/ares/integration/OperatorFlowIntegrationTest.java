package com.ares.integration;

import com.ares.AresPipeline;
import com.ares.dashboard.control.OperatorActions;
import com.ares.demo.DemoScenario;
import com.ares.report.IncidentReportBuilder;
import com.ares.report.ReportConfig;
import com.ares.report.ReportService;
import com.ares.response.ActionType;
import com.ares.response.ResponseRecord;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.ZoneOffset;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What an operator does after the pipeline has acted, through the same calls the dashboard makes. */
class OperatorFlowIntegrationTest {

    private final Harness h = new Harness();

    @TempDir
    Path reports;

    private OperatorActions actions() {
        AresPipeline p = h.pipeline;
        ReportService service = new ReportService(p.store(), new IncidentReportBuilder(p.inventory()),
                new ReportConfig(reports), h.clock::get);
        return new OperatorActions(p.responder(), p.feedback(), service, reports, ZoneOffset.UTC);
    }

    private String attackerIncident() {
        return h.pipeline.responder().audit().stream()
                .filter(r -> r.type() == ActionType.BLOCK_IP && r.target().equals(DemoScenario.ATTACKER))
                .findFirst().orElseThrow().incidentId();
    }

    private ResponseRecord pendingIsolation() {
        return h.pipeline.responder().pending().stream().filter(r -> r.type() == ActionType.ISOLATE_HOST)
                .findFirst().orElseThrow();
    }

    @Test
    void approveRunsThePendingAction() {
        h.playStory();

        assertTrue(actions().approve(pendingIsolation().recordId()).success());
        assertTrue(h.env.isApplied(ActionType.ISOLATE_HOST, h.cast.database().getId()));
    }

    @Test
    void rejectLeavesTheDatabaseUntouched() {
        h.playStory();

        String id = pendingIsolation().recordId();

        assertTrue(actions().reject(id).success());

        assertFalse(h.env.isApplied(ActionType.ISOLATE_HOST, h.cast.database().getId()));
        assertTrue(h.pipeline.responder().pending().stream().noneMatch(r -> r.recordId().equals(id)));
    }

    @Test
    void rollbackUndoesTheIncidentAndClosesItToFurtherResponse() {
        h.playStory();
        String id = attackerIncident();

        assertTrue(actions().rollback(id).success());

        assertFalse(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.ATTACKER));
        assertTrue(h.pipeline.responder().isClosed(id));
        assertTrue(h.pipeline.responder().pending().stream().noneMatch(r -> r.incidentId().equals(id)));
    }

    @Test
    void falsePositiveSilencesTheSamePatternWhenItRecurs() {
        h.playStory();
        assertTrue(actions().markFalsePositive(attackerIncident(), "authorised pen test").success());
        assertFalse(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.ATTACKER));

        h.clock.addAndGet(600_000);
        h.play(h.story(Harness.T0 + 600_000));

        assertFalse(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.ATTACKER), "the repeat must not be blocked");
        assertFalse(h.pipeline.feedback().suppressions().isEmpty());
    }

    @Test
    void reportExportWritesMarkdownAndHtmlForEveryIncident() throws IOException {
        h.playStory();

        assertTrue(actions().exportAll().success());

        try (Stream<Path> files = Files.list(reports)) {
            List<String> names = files.map(f -> f.getFileName().toString()).toList();
            assertEquals(2, names.stream().filter(n -> n.endsWith(".md")).count(), names.toString());
            assertEquals(2, names.stream().filter(n -> n.endsWith(".html")).count(), names.toString());
        }
    }
}
