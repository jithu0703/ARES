package com.ares.dashboard.control;

import com.ares.report.ReportService;
import com.ares.response.FeedbackService;
import com.ares.response.ResponseOrchestrator;
import com.ares.response.ResponseRecord;
import com.ares.response.ResponseRecord.Status;
import com.ares.response.Suppression;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * What an operator can do from the dashboard, as plain calls that never throw: each returns an {@link Outcome}
 * with a sentence for the status bar. The calls take the orchestrator's lock and may write files, so the UI runs
 * them on a worker thread, never on the FX thread. Every outcome is also logged, so operator decisions show up in
 * the log next to the automated ones.
 */
public class OperatorActions {

    private static final Logger logger = LoggerFactory.getLogger(OperatorActions.class);

    /** Reason recorded on a rollback the operator asks for. */
    public static final String OPERATOR_ROLLBACK_REASON = "rolled back by operator";

    /** @param success false if the request could not be carried out (or only partly) */
    public record Outcome(boolean success, String message) {
    }

    /** Suppressions last for hours or days, so their expiry is shown with its date. */
    private static final DateTimeFormatter UNTIL = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm", Locale.ROOT);

    private final ResponseOrchestrator orchestrator;
    private final FeedbackService feedback;
    private final ReportService reports;
    private final Path reportDirectory;
    private final ZoneId zone;

    public OperatorActions(ResponseOrchestrator orchestrator, FeedbackService feedback, ReportService reports,
                           Path reportDirectory, ZoneId zone) {
        this.orchestrator = orchestrator;
        this.feedback = feedback;
        this.reports = reports;
        this.reportDirectory = reportDirectory;
        this.zone = zone;
    }

    /** Runs a response action that is waiting for approval. */
    public Outcome approve(String recordId) {
        return guarded("Approval of " + recordId, () -> {
            Optional<ResponseRecord> r = orchestrator.approve(recordId);
            if (r.isEmpty()) {
                return fail("Action " + recordId + " is no longer awaiting approval");
            }
            ResponseRecord rec = r.get();
            String what = describe(rec);
            return switch (rec.status()) {
                case EXECUTED -> ok("Approved: " + what + " executed");
                case DRY_RUN -> ok("Approved: " + what + " (dry run, nothing changed)");
                default -> fail("Approved " + what + ", but it ended " + rec.status() + ": " + rec.detail());
            };
        });
    }

    /** Declines a response action that is waiting for approval. */
    public Outcome reject(String recordId) {
        return guarded("Rejection of " + recordId, () -> orchestrator.reject(recordId)
                .map(rec -> ok("Rejected: " + describe(rec)))
                .orElseGet(() -> fail("Action " + recordId + " is no longer awaiting approval")));
    }

    /** Undoes the incident's actions, declines its pending ones and stops further automated response to it. */
    public Outcome rollback(String incidentId) {
        return guarded("Rollback of " + incidentId, () ->
                summarise("Incident " + incidentId + " closed to automated response",
                        orchestrator.rollback(incidentId, OPERATOR_ROLLBACK_REASON)));
    }

    /** Rolls the incident back and suppresses automated response to the same pattern until the suppression expires. */
    public Outcome markFalsePositive(String incidentId, String note) {
        return guarded("False-positive report of " + incidentId, () -> {
            FeedbackService.Result result;
            try {
                result = feedback.markFalsePositive(incidentId, note == null || note.isBlank() ? null : note.trim());
            } catch (IllegalArgumentException e) {
                return fail(e.getMessage());
            }
            Outcome rolledBack = summarise("Incident " + incidentId + " marked as false positive", result.rolledBack());
            long until = result.suppressions().stream().mapToLong(Suppression::expiresAt).max().orElse(0);
            String suppressed = result.suppressions().isEmpty() ? "" : "; " + result.suppressions().size()
                    + " suppression(s) until " + UNTIL.format(Instant.ofEpochMilli(until).atZone(zone));
            return new Outcome(rolledBack.success(), rolledBack.message() + suppressed);
        });
    }

    /** Writes the incident's Markdown and HTML report. */
    public Outcome exportReport(String incidentId) {
        return guarded("Report for " + incidentId, () -> reports.generate(incidentId)
                .map(w -> ok("Report written: " + w.markdown().toAbsolutePath() + " (+ .html)"))
                .orElseGet(() -> fail("Incident " + incidentId + " is no longer remembered; no report written")));
    }

    /** Writes a report for every remembered incident. */
    public Outcome exportAll() {
        return guarded("Report export", () -> {
            int n = reports.generateAll().size();
            return n == 0 ? fail("No reports written (no incidents, or every write failed)")
                    : ok(n + " report(s) written to " + reportDirectory.toAbsolutePath());
        });
    }

    /** Counts what a rollback did; anything that could not be undone makes the outcome a failure. */
    private static Outcome summarise(String headline, List<ResponseRecord> records) {
        long undone = records.stream().filter(r -> r.status() == Status.ROLLED_BACK).count();
        long declined = records.stream().filter(r -> r.status() == Status.REJECTED).count();
        List<ResponseRecord> stuck = records.stream().filter(r -> r.status() == Status.ROLLBACK_FAILED).toList();
        StringBuilder msg = new StringBuilder(headline).append(": ")
                .append(undone).append(" action(s) rolled back, ")
                .append(declined).append(" pending action(s) declined");
        if (!stuck.isEmpty()) {
            msg.append("; could NOT undo ").append(String.join(", ", stuck.stream().map(OperatorActions::describe).toList()));
        }
        return new Outcome(stuck.isEmpty(), msg.toString());
    }

    private static String describe(ResponseRecord r) {
        return r.type() + " on " + r.target();
    }

    private static Outcome guarded(String what, Supplier<Outcome> call) {
        Outcome out;
        try {
            out = call.get();
        } catch (RuntimeException e) {
            logger.error("{} failed", what, e);
            return fail(what + " failed: " + e.getMessage());
        }
        if (out.success()) {
            logger.info("OPERATOR {}", out.message());
        } else {
            logger.warn("OPERATOR {}", out.message());
        }
        return out;
    }

    private static Outcome ok(String message) {
        return new Outcome(true, message);
    }

    private static Outcome fail(String message) {
        return new Outcome(false, message);
    }
}
