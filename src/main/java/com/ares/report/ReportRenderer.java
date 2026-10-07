package com.ares.report;

import com.ares.report.IncidentReport.AffectedSystem;
import com.ares.report.IncidentReport.PathStage;
import com.ares.report.IncidentReport.TimelineEntry;
import com.ares.response.ResponseRecord;

import java.time.Instant;
import java.util.Locale;
import java.util.function.UnaryOperator;

/**
 * Renders an {@link IncidentReport} as Markdown or HTML. Everything that comes from the monitored systems
 * (alert descriptions, user names, host names) is attacker-influenced, so each value is escaped for the
 * target format. Stateless.
 */
public final class ReportRenderer {

    private ReportRenderer() {
    }

    public static String markdown(IncidentReport r) {
        UnaryOperator<String> e = ReportRenderer::mdEscape;
        StringBuilder sb = new StringBuilder();
        sb.append("# Incident Report: ").append(e.apply(r.incidentId())).append("\n\n");
        sb.append("**Status:** ").append(r.status().label()).append("  \n");
        sb.append("**Severity:** ").append(r.severity()).append("  \n");
        sb.append("**Risk:** ").append(riskText(r)).append("  \n");
        sb.append("**Entry point:** ").append(e.apply(r.entryPoint())).append("  \n");
        sb.append("**Active:** ").append(time(r.firstSeen())).append(" to ").append(time(r.lastSeen()))
                .append(r.open() ? " (still open)" : "").append("  \n");
        sb.append("**Alerts:** ").append(r.alertCount()).append(" (rules: ")
                .append(e.apply(String.join(", ", r.ruleIds()))).append(")  \n");
        sb.append("**Generated:** ").append(time(r.generatedAt())).append("\n\n");

        sb.append("## Affected systems\n\n");
        if (r.affectedSystems().isEmpty()) {
            sb.append("None identified.\n\n");
        } else {
            sb.append("| Entity | Type | Criticality |\n|---|---|---|\n");
            for (AffectedSystem a : r.affectedSystems()) {
                sb.append("| ").append(e.apply(a.entity())).append(" | ").append(a.assetType() == null ? "-" : a.assetType())
                        .append(" | ").append(a.criticality() == null ? "-" : String.format(Locale.ROOT, "%.2f", a.criticality()))
                        .append(" |\n");
            }
            sb.append('\n');
        }

        sb.append("## Attack path\n\n");
        if (r.attackPath().isEmpty()) {
            sb.append("No attack path was reconstructed.\n\n");
        } else {
            sb.append("| Time | Stage | Rule | Severity | From | To |\n|---|---|---|---|---|---|\n");
            for (PathStage s : r.attackPath()) {
                sb.append("| ").append(time(s.timestamp())).append(" | ").append(s.stage()).append(" | ")
                        .append(e.apply(s.ruleId())).append(" | ").append(s.severity()).append(" | ")
                        .append(e.apply(s.source())).append(" | ").append(e.apply(s.target())).append(" |\n");
            }
            sb.append('\n');
        }

        sb.append("## Timeline\n\n");
        if (r.timeline().isEmpty()) {
            sb.append("No events recorded.\n\n");
        } else {
            sb.append("| Time | Kind | Event |\n|---|---|---|\n");
            for (TimelineEntry t : r.timeline()) {
                sb.append("| ").append(time(t.timestamp())).append(" | ").append(t.kind()).append(" | ")
                        .append(e.apply(t.text())).append(" |\n");
            }
            if (r.alertCount() > r.timeline().stream().filter(t -> t.kind() == TimelineEntry.Kind.ALERT).count()) {
                sb.append("\n_Only the most recent alerts are retained; ").append(r.alertCount())
                        .append(" were correlated in total._\n");
            }
            sb.append('\n');
        }

        sb.append("## Response actions\n\n");
        if (r.responses().isEmpty()) {
            sb.append("No response actions were taken or proposed.\n");
        } else {
            sb.append("| Action | Target | State | Detail |\n|---|---|---|---|\n");
            for (ResponseRecord a : r.responses()) {
                sb.append("| ").append(a.type()).append(" | ").append(e.apply(a.target())).append(" | ")
                        .append(a.status()).append(" | ").append(e.apply(a.detail())).append(" |\n");
            }
        }
        return sb.toString();
    }

    public static String html(IncidentReport r) {
        UnaryOperator<String> e = ReportRenderer::htmlEscape;
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Incident Report: ")
                .append(e.apply(r.incidentId())).append("</title>\n<style>\n")
                .append("body{font-family:system-ui,sans-serif;margin:2rem;color:#1b1f23;max-width:70rem}\n")
                .append("table{border-collapse:collapse;margin:0 0 1.5rem;width:100%}\n")
                .append("th,td{border:1px solid #d0d7de;padding:.35rem .6rem;text-align:left;vertical-align:top}\n")
                .append("th{background:#f6f8fa}\n")
                .append(".status{display:inline-block;padding:.15rem .6rem;border-radius:.3rem;background:#eaeef2;font-weight:600}\n")
                .append("</style>\n</head>\n<body>\n");
        sb.append("<h1>Incident Report: ").append(e.apply(r.incidentId())).append("</h1>\n");
        sb.append("<p><span class=\"status\">").append(e.apply(r.status().label())).append("</span></p>\n<ul>\n");
        sb.append("<li><b>Severity:</b> ").append(r.severity()).append("</li>\n");
        sb.append("<li><b>Risk:</b> ").append(e.apply(riskText(r))).append("</li>\n");
        sb.append("<li><b>Entry point:</b> ").append(e.apply(r.entryPoint())).append("</li>\n");
        sb.append("<li><b>Active:</b> ").append(time(r.firstSeen())).append(" to ").append(time(r.lastSeen()))
                .append(r.open() ? " (still open)" : "").append("</li>\n");
        sb.append("<li><b>Alerts:</b> ").append(r.alertCount()).append(" (rules: ")
                .append(e.apply(String.join(", ", r.ruleIds()))).append(")</li>\n");
        sb.append("<li><b>Generated:</b> ").append(time(r.generatedAt())).append("</li>\n</ul>\n");

        sb.append("<h2>Affected systems</h2>\n");
        if (r.affectedSystems().isEmpty()) {
            sb.append("<p>None identified.</p>\n");
        } else {
            sb.append("<table>\n<tr><th>Entity</th><th>Type</th><th>Criticality</th></tr>\n");
            for (AffectedSystem a : r.affectedSystems()) {
                sb.append("<tr><td>").append(e.apply(a.entity())).append("</td><td>")
                        .append(a.assetType() == null ? "-" : e.apply(a.assetType())).append("</td><td>")
                        .append(a.criticality() == null ? "-" : String.format(Locale.ROOT, "%.2f", a.criticality()))
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }

        sb.append("<h2>Attack path</h2>\n");
        if (r.attackPath().isEmpty()) {
            sb.append("<p>No attack path was reconstructed.</p>\n");
        } else {
            sb.append("<table>\n<tr><th>Time</th><th>Stage</th><th>Rule</th><th>Severity</th><th>From</th><th>To</th></tr>\n");
            for (PathStage s : r.attackPath()) {
                sb.append("<tr><td>").append(time(s.timestamp())).append("</td><td>").append(s.stage()).append("</td><td>")
                        .append(e.apply(s.ruleId())).append("</td><td>").append(s.severity()).append("</td><td>")
                        .append(e.apply(s.source())).append("</td><td>").append(e.apply(s.target())).append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }

        sb.append("<h2>Timeline</h2>\n");
        if (r.timeline().isEmpty()) {
            sb.append("<p>No events recorded.</p>\n");
        } else {
            sb.append("<table>\n<tr><th>Time</th><th>Kind</th><th>Event</th></tr>\n");
            for (TimelineEntry t : r.timeline()) {
                sb.append("<tr><td>").append(time(t.timestamp())).append("</td><td>").append(t.kind()).append("</td><td>")
                        .append(e.apply(t.text())).append("</td></tr>\n");
            }
            sb.append("</table>\n");
            if (r.alertCount() > r.timeline().stream().filter(t -> t.kind() == TimelineEntry.Kind.ALERT).count()) {
                sb.append("<p><i>Only the most recent alerts are retained; ").append(r.alertCount())
                        .append(" were correlated in total.</i></p>\n");
            }
        }

        sb.append("<h2>Response actions</h2>\n");
        if (r.responses().isEmpty()) {
            sb.append("<p>No response actions were taken or proposed.</p>\n");
        } else {
            sb.append("<table>\n<tr><th>Action</th><th>Target</th><th>State</th><th>Detail</th></tr>\n");
            for (ResponseRecord a : r.responses()) {
                sb.append("<tr><td>").append(a.type()).append("</td><td>").append(e.apply(a.target())).append("</td><td>")
                        .append(a.status()).append("</td><td>").append(e.apply(a.detail())).append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
        sb.append("</body>\n</html>\n");
        return sb.toString();
    }

    private static String riskText(IncidentReport r) {
        if (r.riskScore() == null) {
            return "not assessed";
        }
        return String.format(Locale.ROOT, "%.1f / 100 (%s)", r.riskScore(), r.riskLevel())
                + (r.riskTarget() == null ? "" : " at " + r.riskTarget());
    }

    private static String time(long epochMs) {
        return Instant.ofEpochMilli(epochMs).toString();
    }

    /** Keeps a value inside one Markdown table cell and stops it being read as markup or HTML. */
    static String mdEscape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '|', '\\', '`', '*', '_', '[', ']', '#' -> sb.append('\\').append(c);
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '&' -> sb.append("&amp;");
                case '\r', '\n', '\t' -> sb.append(' ');
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    static String htmlEscape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '&' -> sb.append("&amp;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#39;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }
}
