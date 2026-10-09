package com.ares.dashboard.control;

import com.ares.dashboard.control.OperatorActions.Outcome;
import com.ares.report.ReportService;
import com.ares.response.ActionType;
import com.ares.response.FeedbackService;
import com.ares.response.ResponseOrchestrator;
import com.ares.response.ResponseRecord;
import com.ares.response.ResponseRecord.Status;
import com.ares.response.Suppression;
import org.junit.jupiter.api.Test;

import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class OperatorActionsTest {

    private static final long T0 = 1_700_000_000_000L; // 22:13:20 UTC

    private final ResponseOrchestrator orchestrator = mock(ResponseOrchestrator.class);
    private final FeedbackService feedback = mock(FeedbackService.class);
    private final ReportService reports = mock(ReportService.class);
    private final OperatorActions actions = new OperatorActions(orchestrator, feedback, reports, Path.of("reports"),
            ZoneOffset.UTC);

    private static ResponseRecord rec(String id, ActionType type, String target, Status status) {
        return new ResponseRecord(id, "i1", type, target, status, "detail " + status, T0, List.of("RSP-001"));
    }

    @Test
    void approvingRunsThePendingAction() {
        when(orchestrator.approve("r1")).thenReturn(Optional.of(rec("r1", ActionType.ISOLATE_HOST, "db-1", Status.EXECUTED)));

        Outcome o = actions.approve("r1");

        assertTrue(o.success());
        assertTrue(o.message().contains("ISOLATE_HOST on db-1 executed"), o.message());
    }

    @Test
    void anApprovedActionThatFailsIsReportedAsAFailure() {
        when(orchestrator.approve("r1")).thenReturn(Optional.of(rec("r1", ActionType.ISOLATE_HOST, "db-1", Status.FAILED)));

        Outcome o = actions.approve("r1");

        assertFalse(o.success());
        assertTrue(o.message().contains("FAILED"), o.message());
    }

    @Test
    void approvingOrRejectingSomethingNoLongerPendingFails() {
        when(orchestrator.approve("gone")).thenReturn(Optional.empty());
        when(orchestrator.reject("gone")).thenReturn(Optional.empty());

        assertFalse(actions.approve("gone").success());
        assertFalse(actions.reject("gone").success());
    }

    @Test
    void rejectingDeclinesThePendingAction() {
        when(orchestrator.reject("r1")).thenReturn(Optional.of(rec("r1", ActionType.ISOLATE_HOST, "db-1", Status.REJECTED)));

        Outcome o = actions.reject("r1");

        assertTrue(o.success());
        assertTrue(o.message().startsWith("Rejected: ISOLATE_HOST on db-1"), o.message());
    }

    @Test
    void rollbackCountsWhatWasUndoneAndDeclined() {
        when(orchestrator.rollback("i1", OperatorActions.OPERATOR_ROLLBACK_REASON)).thenReturn(List.of(
                rec("r1", ActionType.BLOCK_IP, "203.0.113.9", Status.ROLLED_BACK),
                rec("r2", ActionType.ISOLATE_HOST, "db-1", Status.REJECTED)));

        Outcome o = actions.rollback("i1");

        assertTrue(o.success());
        assertTrue(o.message().contains("1 action(s) rolled back, 1 pending action(s) declined"), o.message());
    }

    @Test
    void aRollbackThatCannotUndoAnActionIsAFailureNamingIt() {
        when(orchestrator.rollback("i1", OperatorActions.OPERATOR_ROLLBACK_REASON)).thenReturn(List.of(
                rec("r1", ActionType.BLOCK_IP, "203.0.113.9", Status.ROLLBACK_FAILED)));

        Outcome o = actions.rollback("i1");

        assertFalse(o.success());
        assertTrue(o.message().contains("could NOT undo BLOCK_IP on 203.0.113.9"), o.message());
    }

    @Test
    void falsePositiveReportsRollbackAndSuppressionExpiry() {
        Suppression s = new Suppression("ip:203.0.113.9", Set.of("NET-001"), "i1", "", T0, T0 + 3_600_000);
        when(feedback.markFalsePositive("i1", "scanner test")).thenReturn(new FeedbackService.Result("i1",
                List.of(rec("r1", ActionType.BLOCK_IP, "203.0.113.9", Status.ROLLED_BACK)), List.of(s)));

        Outcome o = actions.markFalsePositive("i1", "  scanner test ");

        assertTrue(o.success());
        assertTrue(o.message().contains("marked as false positive: 1 action(s) rolled back"), o.message());
        assertTrue(o.message().endsWith("1 suppression(s) until 2023-11-14 23:13"), o.message());
    }

    @Test
    void aBlankFalsePositiveNoteIsPassedAsNone() {
        when(feedback.markFalsePositive(any(String.class), isNull()))
                .thenReturn(new FeedbackService.Result("i1", List.of(), List.of()));

        assertTrue(actions.markFalsePositive("i1", "   ").success());
        verify(feedback).markFalsePositive("i1", null);
    }

    @Test
    void falsePositiveForAnUnknownIncidentFails() {
        when(feedback.markFalsePositive("nope", null)).thenThrow(new IllegalArgumentException("Unknown incident: nope"));

        Outcome o = actions.markFalsePositive("nope", null);

        assertFalse(o.success());
        assertTrue(o.message().contains("Unknown incident"), o.message());
    }

    @Test
    void exportingWritesTheReportOrExplainsWhyNot() {
        when(reports.generate("i1")).thenReturn(Optional.of(new ReportService.Written("i1",
                Path.of("reports/incident-i1.md"), Path.of("reports/incident-i1.html"), null)));
        when(reports.generate("old")).thenReturn(Optional.empty());

        Outcome written = actions.exportReport("i1");

        assertTrue(written.success());
        assertTrue(written.message().contains("incident-i1.md"), written.message());
        assertFalse(actions.exportReport("old").success());
    }

    @Test
    void exportAllCountsReports() {
        when(reports.generateAll()).thenReturn(List.of(
                new ReportService.Written("i1", Path.of("a.md"), Path.of("a.html"), null),
                new ReportService.Written("i2", Path.of("b.md"), Path.of("b.html"), null)));

        Outcome o = actions.exportAll();

        assertTrue(o.success());
        assertTrue(o.message().startsWith("2 report(s) written to"), o.message());
    }

    @Test
    void exportAllWithNothingToWriteIsNotASuccess() {
        when(reports.generateAll()).thenReturn(List.of());

        assertFalse(actions.exportAll().success());
    }

    @Test
    void unexpectedExceptionsBecomeFailedOutcomes() {
        when(reports.generate("i1")).thenThrow(new UncheckedIOException(new java.io.IOException("disk full")));
        when(orchestrator.rollback(any(), any())).thenThrow(new IllegalStateException("boom"));

        Outcome report = actions.exportReport("i1");
        Outcome rollback = actions.rollback("i1");

        assertFalse(report.success());
        assertTrue(report.message().contains("disk full"), report.message());
        assertFalse(rollback.success());
        assertTrue(rollback.message().contains("boom"), rollback.message());
    }
}
