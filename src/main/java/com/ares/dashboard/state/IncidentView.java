package com.ares.dashboard.state;

import com.ares.detection.correlation.Incident;
import com.ares.graph.AttackPath;
import com.ares.risk.RiskAssessment;

/**
 * An incident as the dashboard shows it: the latest snapshot plus what the risk engine made of it.
 *
 * @param incident latest snapshot
 * @param risk     latest assessment, or null if none has arrived yet
 * @param path     best attack path through the incident as of that assessment, or null
 */
public record IncidentView(Incident incident, RiskAssessment risk, AttackPath path) {
}
