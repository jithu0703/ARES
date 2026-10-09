package com.ares.dashboard.view;

import com.ares.dashboard.state.DashboardSnapshot;
import com.ares.dashboard.state.IncidentView;
import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.ares.response.ActionType;
import com.ares.response.ResponseRecord;
import com.ares.response.ResponseRecord.Status;
import com.ares.risk.AssetRisk;
import com.ares.risk.RiskAssessment;
import com.ares.risk.RiskLevel;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * Flat, display-ready rows for the dashboard's tables. Text is formatted here (times in the given zone,
 * scores to one decimal) so the UI only binds columns. Rows keep the snapshot's order.
 */
public final class TableModels {

    private TableModels() {
    }

    public record AlertRow(long timestamp, String time, Severity severity, String detector, String rule,
                           String entities, String description) {
    }

    /** @param riskScore display text, "-" if not assessed; {@code level} is null in that case */
    public record IncidentRow(String id, Severity severity, String riskScore, RiskLevel level, String target,
                              int alerts, String rules, boolean open, String lastSeen) {
    }

    public record AssetRiskRow(String entity, String score, RiskLevel level, int incidents) {
    }

    /** @param pending true if an operator can approve or reject it now */
    public record ResponseRow(String recordId, String incidentId, ActionType type, String target, Status status,
                              String detail, String time, boolean pending) {
    }

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.ROOT);

    public static String time(long epochMs, ZoneId zone) {
        return TIME.format(Instant.ofEpochMilli(epochMs).atZone(zone));
    }

    public static List<AlertRow> alerts(DashboardSnapshot s, ZoneId zone) {
        List<AlertRow> rows = new ArrayList<>();
        for (Alert a : s.alerts()) {
            rows.add(new AlertRow(a.timestamp(), time(a.timestamp(), zone), a.severity(), a.detector(), a.ruleId(),
                    new TreeMap<>(a.entities()).toString().replaceAll("^\\{|}$", ""), a.description()));
        }
        return rows;
    }

    public static List<IncidentRow> incidents(DashboardSnapshot s, ZoneId zone) {
        List<IncidentRow> rows = new ArrayList<>();
        for (IncidentView v : s.incidents()) {
            RiskAssessment r = v.risk();
            rows.add(new IncidentRow(v.incident().incidentId(), v.incident().severity(),
                    r == null ? "-" : String.format(Locale.ROOT, "%.1f", r.score()), r == null ? null : r.level(),
                    r == null || r.targetEntity().isEmpty() ? "-" : r.targetEntity(), v.incident().alertCount(),
                    String.join(", ", v.incident().ruleIds().stream().sorted().toList()), v.incident().open(),
                    time(v.incident().lastSeen(), zone)));
        }
        return rows;
    }

    public static List<AssetRiskRow> assetRisks(DashboardSnapshot s) {
        List<AssetRiskRow> rows = new ArrayList<>();
        for (AssetRisk r : s.assetRisks()) {
            rows.add(new AssetRiskRow(r.entity(), String.format(Locale.ROOT, "%.1f", r.score()), r.level(),
                    r.incidentIds().size()));
        }
        return rows;
    }

    /** @return the latest state of every response attempt; {@code pending} rows come from the snapshot's approval queue */
    public static List<ResponseRow> responses(DashboardSnapshot s, ZoneId zone) {
        Map<String, Boolean> pending = new TreeMap<>();
        s.pendingActions().forEach(r -> pending.put(r.recordId(), true));
        List<ResponseRow> rows = new ArrayList<>();
        for (ResponseRecord r : s.responses()) {
            rows.add(new ResponseRow(r.recordId(), r.incidentId(), r.type(), r.target(), r.status(), r.detail(),
                    time(r.timestamp(), zone), pending.containsKey(r.recordId())));
        }
        return rows;
    }

    /** @return every response state change, newest first; history rows are never actionable */
    public static List<ResponseRow> audit(DashboardSnapshot s, ZoneId zone) {
        List<ResponseRow> rows = new ArrayList<>();
        for (ResponseRecord r : s.audit()) {
            rows.add(new ResponseRow(r.recordId(), r.incidentId(), r.type(), r.target(), r.status(), r.detail(),
                    time(r.timestamp(), zone), false));
        }
        Collections.reverse(rows);
        return rows;
    }
}
