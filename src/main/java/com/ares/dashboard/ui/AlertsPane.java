package com.ares.dashboard.ui;

import com.ares.dashboard.state.DashboardSnapshot;
import com.ares.dashboard.view.Palette;
import com.ares.dashboard.view.TableModels;
import com.ares.dashboard.view.TableModels.AlertRow;
import javafx.scene.Node;
import javafx.scene.control.TableView;

import java.time.ZoneId;
import java.util.List;

/** Live alert feed, newest first. */
final class AlertsPane implements DashboardApp.DashboardPane {

    private final ZoneId zone;
    private final TableView<AlertRow> table = Tables.table("No alerts yet");

    AlertsPane(ZoneId zone) {
        this.zone = zone;
        table.getColumns().addAll(List.of(
                Tables.column("Time", AlertRow::time, 80),
                Tables.coloured("Severity", AlertRow::severity, r -> Palette.severity(r.severity()), 80),
                Tables.column("Detector", AlertRow::detector, 90),
                Tables.column("Rule", AlertRow::rule, 110),
                Tables.column("Entities", AlertRow::entities, 300),
                Tables.column("Description", AlertRow::description, 420)));
    }

    @Override
    public Node node() {
        return table;
    }

    @Override
    public void update(DashboardSnapshot snapshot) {
        Tables.replace(table, TableModels.alerts(snapshot, zone), r -> r);
    }
}
