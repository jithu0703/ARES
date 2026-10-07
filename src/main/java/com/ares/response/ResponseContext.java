package com.ares.response;

import com.ares.detection.Severity;
import com.ares.graph.AttackStage;
import com.ares.risk.RiskLevel;

import java.util.Set;

/**
 * The facts a policy is evaluated against: one risk-assessed incident and the entity it peaks at.
 *
 * @param incidentId     the incident
 * @param riskScore      0-100 risk of the incident
 * @param riskLevel      qualitative band of the score
 * @param severity       the incident's severity
 * @param ruleIds        rule / feature ids that contributed to the incident
 * @param stages         kill-chain stages of the incident's alerts
 * @param pathLength     steps in the attack path the incident belongs to
 * @param pathConfidence confidence of that path, in [0, 1]
 * @param targetEntity   canonical key of the most exposed entity (e.g. {@code asset:srv-1}, {@code ip:1.2.3.4})
 * @param assetType      node type of the target ({@code SERVER}, ...), or null when it is not a known asset
 * @param criticality    asset criticality of the target, in [0, 1]
 */
public record ResponseContext(String incidentId,
                              double riskScore,
                              RiskLevel riskLevel,
                              Severity severity,
                              Set<String> ruleIds,
                              Set<AttackStage> stages,
                              int pathLength,
                              double pathConfidence,
                              String targetEntity,
                              String assetType,
                              double criticality) {

    public ResponseContext {
        ruleIds = Set.copyOf(ruleIds);
        stages = Set.copyOf(stages);
    }

    /** @return the kind of the target entity: the part of its key before the colon ({@code asset}, {@code ip}, ...) */
    public String targetKind() {
        int i = targetEntity.indexOf(':');
        return i < 0 ? targetEntity : targetEntity.substring(0, i);
    }
}
