package com.ares.risk;

import java.util.List;

/**
 * Risk rolled up per entity across incidents.
 *
 * @param entity      entity key
 * @param score       0-100 combined score (see {@link RiskEngine#assetRisks()})
 * @param level       qualitative band of the score
 * @param incidentIds incidents whose assessment peaks at this entity
 */
public record AssetRisk(String entity, double score, RiskLevel level, List<String> incidentIds) {

    public AssetRisk {
        incidentIds = List.copyOf(incidentIds);
    }
}
