package com.ares.report;

import com.ares.dashboard.state.DashboardStore;
import com.ares.dashboard.state.IncidentView;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.LongSupplier;

/**
 * Generates post-incident reports from the {@link DashboardStore} and writes them as Markdown and HTML.
 * File I/O happens on the caller's thread: call it from a worker or the UI's background executor, never from
 * the detection actor.
 */
public class ReportService {

    private static final Logger logger = LoggerFactory.getLogger(ReportService.class);

    /** The files one report was written to. */
    public record Written(String incidentId, Path markdown, Path html, IncidentReport report) {
    }

    private final DashboardStore store;
    private final IncidentReportBuilder builder;
    private final Path directory;
    private final LongSupplier clock;

    public ReportService(DashboardStore store, IncidentReportBuilder builder, ReportConfig config, LongSupplier clock) {
        this.store = store;
        this.builder = builder;
        this.directory = config.directory();
        this.clock = clock;
    }

    /** @return the report for the incident, or empty if the store does not know it (never seen or evicted) */
    public Optional<IncidentReport> build(String incidentId) {
        return store.incident(incidentId)
                .map(v -> builder.build(v, store.auditOf(incidentId), clock.getAsLong()));
    }

    /**
     * Builds and writes the report, overwriting an earlier report of the same incident.
     *
     * @return the written files, or empty if the incident is unknown
     * @throws UncheckedIOException if the files cannot be written
     */
    public Optional<Written> generate(String incidentId) {
        return build(incidentId).map(this::write);
    }

    /** Writes a report for every incident the store remembers; one that fails is logged and skipped. */
    public List<Written> generateAll() {
        List<Written> out = new ArrayList<>();
        for (IncidentView v : store.snapshot().incidents()) {
            String id = v.incident().incidentId();
            try {
                generate(id).ifPresent(out::add);
            } catch (UncheckedIOException e) {
                logger.warn("Could not write the report for incident {}: {}", id, e.getMessage());
            }
        }
        return out;
    }

    Written write(IncidentReport report) {
        String base = "incident-" + fileSafe(report.incidentId());
        Path md = directory.resolve(base + ".md");
        Path html = directory.resolve(base + ".html");
        try {
            Files.createDirectories(directory);
            Files.writeString(md, ReportRenderer.markdown(report), StandardCharsets.UTF_8);
            Files.writeString(html, ReportRenderer.html(report), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot write report for incident " + report.incidentId() + " to "
                    + directory, e);
        }
        logger.info("Report for incident {} written to {}", report.incidentId(), md.getParent());
        return new Written(report.incidentId(), md, html, report);
    }

    /** Incident ids end up in file names: keep letters, digits, dot, dash and underscore, and never a path. */
    static String fileSafe(String id) {
        String s = id.replaceAll("[^A-Za-z0-9._-]", "_").replaceAll("\\.{2,}", "_");
        return s.length() > 120 ? s.substring(0, 120) : s;
    }
}
