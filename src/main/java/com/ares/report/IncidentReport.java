package com.ares.report;

import com.ares.detection.Severity;
import com.ares.graph.AttackStage;
import com.ares.response.ResponseRecord;
import com.ares.risk.RiskLevel;

import java.util.List;

/**
 * Everything a post-incident report says, as data. Rendering to Markdown or HTML is separate.
 *
 * @param incidentId      the incident
 * @param generatedAt     wall-clock time (ms) the report was built
 * @param severity        incident severity
 * @param open            whether the incident was still open when the report was built
 * @param firstSeen       earliest alert time (ms)
 * @param lastSeen        latest alert time (ms)
 * @param alertCount      alerts correlated into the incident
 * @param ruleIds         rules that fired, sorted
 * @param riskScore       0-100 risk, or null if the incident was never assessed
 * @param riskLevel       band of the score, or null
 * @param riskTarget      the most exposed entity, or null
 * @param entryPoint      where the attack came from: the first step of the attack path, else the earliest alert's source
 * @param affectedSystems entities involved, with what is known of them
 * @param attackPath      the attack path through the incident, oldest first; empty if none was found
 * @param timeline        alerts, risk assessment and response events in time order
 * @param responses       the latest state of every response attempt, oldest first
 * @param status          where the incident stands
 */
public record IncidentReport(String incidentId,
                             long generatedAt,
                             Severity severity,
                             boolean open,
                             long firstSeen,
                             long lastSeen,
                             int alertCount,
                             List<String> ruleIds,
                             Double riskScore,
                             RiskLevel riskLevel,
                             String riskTarget,
                             String entryPoint,
                             List<AffectedSystem> affectedSystems,
                             List<PathStage> attackPath,
                             List<TimelineEntry> timeline,
                             List<ResponseRecord> responses,
                             FinalStatus status) {

    public IncidentReport {
        ruleIds = List.copyOf(ruleIds);
        affectedSystems = List.copyOf(affectedSystems);
        attackPath = List.copyOf(attackPath);
        timeline = List.copyOf(timeline);
        responses = List.copyOf(responses);
    }

    /**
     * @param entity      canonical entity key
     * @param assetType   node type if the entity is a known asset, else null
     * @param criticality asset criticality if known, else null
     */
    public record AffectedSystem(String entity, String assetType, Double criticality) {
    }

    /** One step of the attack path. */
    public record PathStage(long timestamp, AttackStage stage, String ruleId, Severity severity, String source,
                            String target) {
    }

    /** One line of the incident timeline. */
    public record TimelineEntry(long timestamp, Kind kind, String text) {

        /** Declaration order breaks ties between entries with the same timestamp. */
        public enum Kind { ALERT, RISK, RESPONSE }
    }
}
