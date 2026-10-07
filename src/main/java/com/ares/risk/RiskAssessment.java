package com.ares.risk;

import com.ares.detection.Severity;

/**
 * The risk of one incident, taken at the most exposed entity along its attack path.
 *
 * @param incidentId     the assessed incident
 * @param timestamp      time (ms) of the incident's latest alert
 * @param score          risk on a 0-100 scale: {@code 100 x likelihood x impact}
 * @param level          qualitative band of the score
 * @param targetEntity   entity key at which the risk is highest
 * @param cvss           CVSS base score used for that entity (worst known finding, or the unknown default)
 * @param criticality    asset criticality used for that entity, in [0, 1]
 * @param severity       the incident's severity
 * @param pathLength     number of steps in the attack path the incident belongs to
 * @param pathConfidence geometric-mean link posterior of that path (1.0 for a single step)
 * @param likelihood     severity and path-strength driven likelihood, in [0, 1]
 * @param impact         CVSS and criticality driven impact, in [0, 1]
 */
public record RiskAssessment(String incidentId,
                             long timestamp,
                             double score,
                             RiskLevel level,
                             String targetEntity,
                             double cvss,
                             double criticality,
                             Severity severity,
                             int pathLength,
                             double pathConfidence,
                             double likelihood,
                             double impact) {
}
