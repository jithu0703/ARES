package com.ares.dashboard;

import com.ares.dashboard.control.OperatorActions;
import com.ares.dashboard.state.DashboardStore;
import com.ares.dashboard.view.TopologyViewModel;

import java.time.ZoneId;
import java.util.Objects;

/**
 * Everything the dashboard window needs from the rest of the system.
 *
 * @param store    read through snapshots on the FX thread
 * @param config   refresh interval and history sizes
 * @param topology the laid-out network
 * @param actions  what the operator can do (approve, reject, roll back, false positive, reports)
 * @param zone     zone for displayed times
 * @param onClose  run once when the window closes (typically shuts ARES down); must be idempotent
 */
public record DashboardContext(DashboardStore store, DashboardConfig config, TopologyViewModel topology,
                               OperatorActions actions, ZoneId zone, Runnable onClose) {

    public DashboardContext {
        Objects.requireNonNull(store, "store");
        Objects.requireNonNull(config, "config");
        Objects.requireNonNull(topology, "topology");
        Objects.requireNonNull(actions, "actions");
        Objects.requireNonNull(zone, "zone");
        Objects.requireNonNull(onClose, "onClose");
    }
}
