package com.ares.dashboard.state;

import com.ares.detection.Alert;
import com.ares.response.ResponseRecord;
import com.ares.risk.AssetRisk;

import java.util.List;

/**
 * An immutable, consistent copy of everything the dashboard shows. Safe to hand to the UI thread.
 *
 * @param version        the store's change counter when the snapshot was taken; equal versions mean equal content
 * @param alerts         the most recent alerts, newest first
 * @param incidents      remembered incidents, most recently active first
 * @param assetRisks     per-entity risk, highest first
 * @param responses      the latest state of every response attempt, newest first
 * @param pendingActions responses waiting for an operator's approval, oldest first
 * @param audit          every response state change, oldest first
 * @param alertsSeen     alerts received since start (including those no longer kept)
 * @param incidentsSeen  distinct incidents received since start
 */
public record DashboardSnapshot(long version,
                                List<Alert> alerts,
                                List<IncidentView> incidents,
                                List<AssetRisk> assetRisks,
                                List<ResponseRecord> responses,
                                List<ResponseRecord> pendingActions,
                                List<ResponseRecord> audit,
                                long alertsSeen,
                                long incidentsSeen) {

    public DashboardSnapshot {
        alerts = List.copyOf(alerts);
        incidents = List.copyOf(incidents);
        assetRisks = List.copyOf(assetRisks);
        responses = List.copyOf(responses);
        pendingActions = List.copyOf(pendingActions);
        audit = List.copyOf(audit);
    }
}
