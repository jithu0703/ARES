package com.ares.dashboard.ui;

import com.ares.dashboard.control.OperatorActions;
import com.ares.dashboard.state.DashboardSnapshot;
import com.ares.dashboard.view.Palette;
import com.ares.dashboard.view.TableModels;
import com.ares.dashboard.view.TableModels.AssetRiskRow;
import com.ares.dashboard.view.TableModels.IncidentRow;
import javafx.beans.binding.Bindings;
import javafx.beans.binding.BooleanBinding;
import javafx.beans.value.ObservableBooleanValue;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TableView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.time.ZoneId;
import java.util.List;
import java.util.Objects;

/**
 * Incidents with their risk (most recently active first) above the per-asset risk roll-up (highest first). The
 * toolbar acts on the selected incident: roll back its response, report it as a false positive, or export its
 * report; or exports reports for every remembered incident.
 */
final class IncidentsPane implements DashboardApp.DashboardPane {

    private final ZoneId zone;
    private final TableView<IncidentRow> incidents = Tables.table("No incidents yet");
    private final TableView<AssetRiskRow> assets = Tables.table("No assets at risk");
    private final SplitPane root;

    IncidentsPane(ZoneId zone, OperatorConsole console) {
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

        BooleanBinding unavailable = Bindings.or(console.busy(),
                incidents.getSelectionModel().selectedItemProperty().isNull());
        Button rollback = button("Roll back response", unavailable, () -> {
            String id = selectedIncident();
            if (console.confirm("Roll back", "Roll back incident " + id + "?", "Every action taken for this incident "
                    + "is undone, its pending actions are declined, and it gets no further automated response.")) {
                console.run("Rolling back " + id, a -> a.rollback(id));
            }
        });
        Button falsePositive = button("Mark false positive", unavailable, () -> {
            String id = selectedIncident();
            console.askNote("False positive", "Report incident " + id + " as a false positive?",
                            "Note (optional):")
                    .ifPresent(note -> console.run("Reporting " + id + " as a false positive",
                            a -> a.markFalsePositive(id, note)));
        });
        Button export = button("Export report", unavailable, () -> {
            String id = selectedIncident();
            console.run("Writing the report for " + id, a -> a.exportReport(id));
        });
        Button exportAll = button("Export all reports", console.busy(),
                () -> console.run("Writing all reports", OperatorActions::exportAll));
        HBox toolbar = new HBox(8, rollback, falsePositive, export, exportAll);
        toolbar.setAlignment(Pos.CENTER_LEFT);

        VBox top = section("Incidents", incidents);
        top.getChildren().add(1, toolbar);
        root = new SplitPane(top, section("Risk by asset", assets));
        root.setOrientation(Orientation.VERTICAL);
        root.setDividerPositions(0.6);
    }

    static Button button(String text, ObservableBooleanValue disabled, Runnable onClick) {
        Button b = new Button(text);
        b.disableProperty().bind(disabled);
        b.setOnAction(e -> onClick.run());
        return b;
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
