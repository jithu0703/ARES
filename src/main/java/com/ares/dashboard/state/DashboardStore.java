package com.ares.dashboard.state;

import com.ares.dashboard.DashboardConfig;
import com.ares.detection.Alert;
import com.ares.detection.DetectionEngine;
import com.ares.detection.correlation.Incident;
import com.ares.graph.AttackPath;
import com.ares.response.ResponseRecord;
import com.ares.risk.RiskAssessment;
import com.ares.risk.RiskConfig;
import com.ares.risk.RiskEngine;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * The dashboard's view of the system: a bounded, thread-safe store fed by the detection, risk and response
 * layers, read by the UI through immutable {@link DashboardSnapshot}s.
 *
 * <p>It is a {@link DetectionEngine.Listener} (alerts and incidents), and offers {@link #recordAssessment}
 * and {@link #recordResponse} for the risk engine's and the orchestrator's sinks. Register it <em>before</em>
 * the risk engine so an incident is known by the time its assessment arrives. The attack path of an
 * assessment must be captured by the caller on the thread that owns the attack graph (the graph is not
 * thread-safe); the store never touches the graph. Every mutation is quick and none blocks on I/O, so the
 * detection actor can call it freely.
 */
public class DashboardStore implements DetectionEngine.Listener {

    private static final class Entry {
        Incident incident;
        RiskAssessment risk;
        AttackPath path;

        Entry(Incident incident) {
            this.incident = incident;
        }
    }

    private final DashboardConfig config;
    private final RiskConfig riskConfig;

    private final Deque<Alert> alerts = new ArrayDeque<>();              // oldest first
    private final Map<String, Entry> incidents = new LinkedHashMap<>();  // oldest-touched first
    private final Map<String, ResponseRecord> responses = new LinkedHashMap<>(); // latest per attempt, oldest first
    private final Deque<ResponseRecord> audit = new ArrayDeque<>();      // every state change, oldest first
    private long version;
    private long alertsSeen;
    private long incidentsSeen;

    public DashboardStore(DashboardConfig config, RiskConfig riskConfig) {
        this.config = config;
        this.riskConfig = riskConfig;
    }

    @Override
    public synchronized void onAlert(Alert alert) {
        alerts.addLast(alert);
        while (alerts.size() > config.maxHistoryPoints()) {
            alerts.removeFirst();
        }
        alertsSeen++;
        version++;
    }

    @Override
    public synchronized void onIncident(Incident incident) {
        Entry entry = incidents.remove(incident.incidentId()); // re-insert so the stalest incident is evicted first
        if (entry == null) {
            entry = new Entry(incident);
            incidentsSeen++;
        } else {
            entry.incident = incident;
        }
        incidents.put(incident.incidentId(), entry);
        while (incidents.size() > config.maxIncidents()) {
            incidents.remove(incidents.keySet().iterator().next());
        }
        version++;
    }

    /**
     * Records the latest risk assessment of an incident.
     *
     * @param path the incident's best attack path as of the assessment, or null; read from the graph by the caller
     */
    public synchronized void recordAssessment(RiskAssessment assessment, AttackPath path) {
        Entry entry = incidents.get(assessment.incidentId());
        if (entry == null) {
            return; // the incident was evicted or never reported here
        }
        entry.risk = assessment;
        entry.path = path;
        version++;
    }

    /** @return a sink for {@code RiskEngine} that stores each assessment with the path {@code pathOf} finds for it */
    public Consumer<RiskAssessment> riskSink(Function<String, Optional<AttackPath>> pathOf) {
        return a -> recordAssessment(a, pathOf.apply(a.incidentId()).orElse(null));
    }

    /** Records one response audit entry (the orchestrator's sink). */
    public synchronized void recordResponse(ResponseRecord record) {
        audit.addLast(record);
        while (audit.size() > config.maxResponseRecords()) {
            audit.removeFirst();
        }
        responses.remove(record.recordId()); // re-insert so the stalest attempt is evicted first
        responses.put(record.recordId(), record);
        while (responses.size() > config.maxResponseRecords()) {
            responses.remove(responses.keySet().iterator().next());
        }
        version++;
    }

    /** @return a counter that changes whenever the content does, so a UI can skip redundant refreshes */
    public synchronized long version() {
        return version;
    }

    public synchronized Optional<IncidentView> incident(String incidentId) {
        Entry e = incidents.get(incidentId);
        return e == null ? Optional.empty() : Optional.of(view(e));
    }

    /** @return the incident's response audit entries, oldest first */
    public synchronized List<ResponseRecord> auditOf(String incidentId) {
        List<ResponseRecord> out = new ArrayList<>();
        for (ResponseRecord r : audit) {
            if (r.incidentId().equals(incidentId)) {
                out.add(r);
            }
        }
        return out;
    }

    public synchronized DashboardSnapshot snapshot() {
        List<Alert> newestAlerts = new ArrayList<>(alerts);
        Collections.reverse(newestAlerts);

        List<IncidentView> views = new ArrayList<>();
        List<RiskAssessment> assessments = new ArrayList<>();
        for (Entry e : incidents.values()) {
            views.add(view(e));
            if (e.risk != null) {
                assessments.add(e.risk);
            }
        }
        views.sort(Comparator.comparingLong((IncidentView v) -> v.incident().lastSeen()).reversed());

        List<ResponseRecord> latest = new ArrayList<>(responses.values());
        List<ResponseRecord> pending = new ArrayList<>();
        for (ResponseRecord r : latest) {
            if (r.status() == ResponseRecord.Status.PENDING_APPROVAL) {
                pending.add(r);
            }
        }
        Collections.reverse(latest);

        return new DashboardSnapshot(version, newestAlerts, views, RiskEngine.rollUp(assessments, riskConfig), latest,
                pending, new ArrayList<>(audit), alertsSeen, incidentsSeen);
    }

    private static IncidentView view(Entry e) {
        return new IncidentView(e.incident, e.risk, e.path);
    }
}
