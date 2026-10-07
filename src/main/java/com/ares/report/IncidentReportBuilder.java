package com.ares.report;

import com.ares.dashboard.state.IncidentView;
import com.ares.detection.Alert;
import com.ares.detection.correlation.Incident;
import com.ares.graph.AttackPath;
import com.ares.graph.AttackStep;
import com.ares.report.IncidentReport.AffectedSystem;
import com.ares.report.IncidentReport.PathStage;
import com.ares.report.IncidentReport.TimelineEntry;
import com.ares.response.FeedbackService;
import com.ares.response.ResponseRecord;
import com.ares.response.ResponseRecord.Status;
import com.ares.risk.AssetInventory;
import com.ares.risk.RiskAssessment;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Turns an incident, its risk, attack path and response audit into an {@link IncidentReport}. Stateless. */
public class IncidentReportBuilder {

    private final AssetInventory inventory;

    public IncidentReportBuilder(AssetInventory inventory) {
        this.inventory = inventory;
    }

    /**
     * @param view  the incident with its latest assessment and attack path
     * @param audit the incident's response audit entries, oldest first
     * @param now   wall-clock time (ms) to stamp the report with
     */
    public IncidentReport build(IncidentView view, List<ResponseRecord> audit, long now) {
        Incident incident = view.incident();
        RiskAssessment risk = view.risk();
        AttackPath path = view.path();

        List<ResponseRecord> responses = latestPerAttempt(audit);
        List<PathStage> stages = new ArrayList<>();
        if (path != null) {
            for (AttackStep s : path.steps()) {
                stages.add(new PathStage(s.timestamp(), s.stage(), s.ruleId(), s.severity(), s.source(), s.target()));
            }
        }

        return new IncidentReport(incident.incidentId(), now, incident.severity(), incident.open(),
                incident.firstSeen(), incident.lastSeen(), incident.alertCount(),
                incident.ruleIds().stream().sorted().toList(),
                risk == null ? null : risk.score(), risk == null ? null : risk.level(),
                risk == null || risk.targetEntity().isEmpty() ? null : risk.targetEntity(),
                entryPoint(incident, path), affectedSystems(incident, risk, path), stages,
                timeline(incident, risk, audit), responses, statusOf(incident, responses, audit));
    }

    private static String entryPoint(Incident incident, AttackPath path) {
        if (path != null) {
            return path.first().source();
        }
        for (Alert a : incident.alerts()) { // oldest first
            for (String attribute : List.of("srcIp", "host", "user")) {
                String v = a.entities().get(attribute);
                if (v != null && !v.isBlank()) {
                    return attribute + ":" + v.trim();
                }
            }
        }
        return incident.entityKeys().stream().sorted().findFirst().orElse("unknown");
    }

    private List<AffectedSystem> affectedSystems(Incident incident, RiskAssessment risk, AttackPath path) {
        Set<String> entities = new LinkedHashSet<>();
        if (path != null) {
            for (AttackStep s : path.steps()) {
                entities.add(s.source());
                entities.add(s.target());
            }
        }
        incident.entityKeys().stream().sorted().forEach(entities::add);
        if (risk != null && !risk.targetEntity().isEmpty()) {
            entities.add(risk.targetEntity());
        }
        List<AffectedSystem> out = new ArrayList<>();
        for (String e : entities) {
            out.add(inventory.find(e)
                    .map(a -> new AffectedSystem(e, a.type(), a.criticality()))
                    .orElseGet(() -> new AffectedSystem(e, null, null)));
        }
        return out;
    }

    private static List<TimelineEntry> timeline(Incident incident, RiskAssessment risk, List<ResponseRecord> audit) {
        List<TimelineEntry> out = new ArrayList<>();
        for (Alert a : incident.alerts()) {
            out.add(new TimelineEntry(a.timestamp(), TimelineEntry.Kind.ALERT,
                    "[" + a.severity() + "] " + a.detector() + "/" + a.ruleId() + ": " + a.description()));
        }
        if (risk != null) {
            out.add(new TimelineEntry(risk.timestamp(), TimelineEntry.Kind.RISK, String.format(Locale.ROOT,
                    "Risk assessed at %.1f (%s) for %s", risk.score(), risk.level(), risk.targetEntity())));
        }
        for (ResponseRecord r : audit) {
            out.add(new TimelineEntry(r.timestamp(), TimelineEntry.Kind.RESPONSE,
                    r.status() + " " + r.type() + " on " + r.target() + (r.detail().isEmpty() ? "" : ": " + r.detail())));
        }
        out.sort(Comparator.comparingLong(TimelineEntry::timestamp).thenComparing(TimelineEntry::kind));
        return out;
    }

    private static List<ResponseRecord> latestPerAttempt(List<ResponseRecord> audit) {
        Map<String, ResponseRecord> latest = new LinkedHashMap<>();
        for (ResponseRecord r : audit) {
            latest.put(r.recordId(), r);
        }
        return new ArrayList<>(latest.values());
    }

    private static FinalStatus statusOf(Incident incident, List<ResponseRecord> responses, List<ResponseRecord> audit) {
        // the rollback and any declined approvals carry the false-positive reason as their detail prefix
        if (audit.stream().anyMatch(r -> r.detail().startsWith(FeedbackService.FALSE_POSITIVE_REASON))) {
            return FinalStatus.FALSE_POSITIVE;
        }
        if (anyLatest(responses, Status.FAILED, Status.ROLLBACK_FAILED)) {
            return FinalStatus.ATTENTION_REQUIRED;
        }
        if (anyLatest(responses, Status.PENDING_APPROVAL)) {
            return FinalStatus.AWAITING_APPROVAL;
        }
        if (anyLatest(responses, Status.EXECUTED)) {
            return FinalStatus.CONTAINED;
        }
        if (anyLatest(responses, Status.ROLLED_BACK)) {
            return FinalStatus.ROLLED_BACK;
        }
        return incident.open() ? FinalStatus.OPEN : FinalStatus.CLOSED;
    }

    private static boolean anyLatest(List<ResponseRecord> responses, Status... statuses) {
        for (ResponseRecord r : responses) {
            for (Status s : statuses) {
                if (r.status() == s) {
                    return true;
                }
            }
        }
        return false;
    }
}
