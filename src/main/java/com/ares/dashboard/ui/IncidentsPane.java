package com.ares.dashboard.ui;

import com.ares.dashboard.state.DashboardSnapshot;
import com.ares.dashboard.view.Palette;
import com.ares.dashboard.view.TableModels;
import com.ares.dashboard.view.TableModels.AssetRiskRow;
import com.ares.dashboard.view.TableModels.IncidentRow;
import javafx.geometry.Orientation;
import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TableView;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.time.ZoneId;
import java.util.List;
import java.util.Objects;

/** Incidents with their risk (most recently active first) above the per-asset risk roll-up (highest first). */
final class IncidentsPane implements DashboardApp.DashboardPane {

    private final ZoneId zone;
    private final TableView<IncidentRow> incidents = Tables.table("No incidents yet");
    private final TableView<AssetRiskRow> assets = Tables.table("No assets at risk");
    private final SplitPane root;

    IncidentsPane(ZoneId zone) {
        this.zone = zone;
        incidents.getColumns().addAll(List.of(
                Tables.column("Incident", IncidentRow::id, 160),
                Tables.coloured("Severity", IncidentRow::severity, r -> Palette.severity(r.severity()), 80),
                Tables.coloured("Risk", IncidentRow::riskScore, r -> Palette.level(r.level()), 60),
                Tables.coloured("Level", r -> Objects.toString(r.level(), "-"), r -> Palette.level(r.level()), 80),
                Tables.column("Target", IncidentRow::target, 170),
                Tables.column("Alerts", IncidentRow::alerts, 60),
                Tables.column("Rules", IncidentRow::rules, 260),
                Tables.column("State", r -> r.open() ? "open" : "closed", 70),
                Tables.column("Last seen", IncidentRow::lastSeen, 80)));
        assets.getColumns().addAll(List.of(
                Tables.column("Asset / entity", AssetRiskRow::entity, 260),
                Tables.coloured("Risk", AssetRiskRow::score, r -> Palette.level(r.level()), 80),
                Tables.coloured("Level", AssetRiskRow::level, r -> Palette.level(r.level()), 100),
                Tables.column("Incidents", AssetRiskRow::incidents, 80)));

        root = new SplitPane(section("Incidents", incidents), section("Risk by asset", assets));
        root.setOrientation(Orientation.VERTICAL);
        root.setDividerPositions(0.6);
    }

    static VBox section(String title, Node content) {
        Label heading = new Label(title);
        heading.getStyleClass().add("section-title");
        VBox box = new VBox(4, heading, content);
        VBox.setVgrow(content, Priority.ALWAYS);
        box.getStyleClass().add("section");
        return box;
    }

    /** @return the selected incident's id, or null */
    String selectedIncident() {
        IncidentRow r = incidents.getSelectionModel().getSelectedItem();
        return r == null ? null : r.id();
    }

    @Override
    public Node node() {
        return root;
    }

    @Override
    public void update(DashboardSnapshot snapshot) {
        Tables.replace(incidents, TableModels.incidents(snapshot, zone), IncidentRow::id);
        Tables.replace(assets, TableModels.assetRisks(snapshot), AssetRiskRow::entity);
    }
}
