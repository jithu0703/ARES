package com.ares.response;

import com.ares.detection.Severity;
import com.ares.graph.AttackStage;
import com.ares.risk.RiskLevel;

import java.util.Collections;
import java.util.Set;

/**
 * The "when" of a policy. Every condition that is set must hold; an unset condition (null, empty set or
 * zero) matches anything. Set-valued conditions hold when the context shares at least one member.
 *
 * @param minRiskLevel      lowest risk level, or null
 * @param minScore          lowest risk score
 * @param minSeverity       lowest incident severity, or null
 * @param ruleIds           incident must include one of these rule ids
 * @param stages            incident must include one of these kill-chain stages
 * @param minPathLength     shortest attack path
 * @param minPathConfidence lowest attack-path confidence
 * @param targetKinds       target entity kind must be one of these ({@code asset}, {@code ip}, {@code host}, {@code user})
 * @param assetTypes        target must be an asset of one of these node types
 * @param minCriticality    lowest target criticality
 * @param maxCriticality    highest target criticality, or 1 for no limit
 */
public record PolicyCondition(RiskLevel minRiskLevel,
                              double minScore,
                              Severity minSeverity,
                              Set<String> ruleIds,
                              Set<AttackStage> stages,
                              int minPathLength,
                              double minPathConfidence,
                              Set<String> targetKinds,
                              Set<String> assetTypes,
                              double minCriticality,
                              double maxCriticality) {

    /** A condition that matches everything. */
    public static final PolicyCondition ANY = new PolicyCondition(null, 0, null, Set.of(), Set.of(), 0, 0,
            Set.of(), Set.of(), 0, 1);

    public PolicyCondition {
        ruleIds = Set.copyOf(ruleIds);
        stages = Set.copyOf(stages);
        targetKinds = Set.copyOf(targetKinds);
        assetTypes = Set.copyOf(assetTypes);
        if (minCriticality > maxCriticality) {
            throw new IllegalArgumentException("minCriticality must not exceed maxCriticality");
        }
    }

    public boolean matches(ResponseContext c) {
        return (minRiskLevel == null || c.riskLevel().compareTo(minRiskLevel) >= 0)
                && c.riskScore() >= minScore
                && (minSeverity == null || c.severity().atLeast(minSeverity))
                && (ruleIds.isEmpty() || !Collections.disjoint(ruleIds, c.ruleIds()))
                && (stages.isEmpty() || !Collections.disjoint(stages, c.stages()))
                && c.pathLength() >= minPathLength
                && c.pathConfidence() >= minPathConfidence
                && (targetKinds.isEmpty() || targetKinds.contains(c.targetKind()))
                && (assetTypes.isEmpty() || (c.assetType() != null && assetTypes.contains(c.assetType())))
                && c.criticality() >= minCriticality
                && c.criticality() <= maxCriticality;
    }
}
