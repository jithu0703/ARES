package com.ares.dashboard.ui;

import com.ares.dashboard.state.DashboardSnapshot;
import com.ares.dashboard.view.Palette;
import com.ares.dashboard.view.TableModels;
import com.ares.dashboard.view.TableModels.ResponseRow;
import javafx.beans.binding.Bindings;
import javafx.beans.binding.BooleanBinding;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;

import java.time.ZoneId;
import java.util.List;

/**
 * Response actions (latest state per attempt, newest first) above the full audit trail. The toolbar approves or
 * rejects the selected action while it is awaiting approval.
 */
final class ResponsePane implements DashboardApp.DashboardPane {

    private final ZoneId zone;
    private final TableView<ResponseRow> actions = Tables.table("No response actions yet");
    private final TableView<ResponseRow> audit = Tables.table("No audit entries yet");
    private final SplitPane root;

    ResponsePane(ZoneId zone, OperatorConsole console) {
        this.zone = zone;
        actions.getColumns().addAll(columns());
        actions.getColumns().add(Tables.column("Awaiting approval", r -> r.pending() ? "yes" : "", 110));
        audit.getColumns().addAll(columns());

        BooleanBinding notPending = Bindings.createBooleanBinding(() -> {
            ResponseRow r = selectedAction();
            return console.busy().get() || r == null || !r.pending();
        }, console.busy(), actions.getSelectionModel().selectedItemProperty());
        Button approve = IncidentsPane.button("Approve", notPending, () -> {
            ResponseRow r = selectedAction();
            if (console.confirm("Approve", "Run " + r.type() + " on " + r.target() + "?",
                    "Incident " + r.incidentId() + ". " + r.detail())) {
                console.run("Approving " + r.type() + " on " + r.target(), a -> a.approve(r.recordId()));
            }
        });
        Button reject = IncidentsPane.button("Reject", notPending, () -> {
            ResponseRow r = selectedAction();
            console.run("Rejecting " + r.type() + " on " + r.target(), a -> a.reject(r.recordId()));
        });
        HBox toolbar = new HBox(8, approve, reject);
        toolbar.setAlignment(Pos.CENTER_LEFT);

        VBox top = IncidentsPane.section("Response actions", actions);
        top.getChildren().add(1, toolbar);
        root = new SplitPane(top, IncidentsPane.section("Audit trail", audit));
        root.setOrientation(Orientation.VERTICAL);
        root.setDividerPositions(0.55);
    }

    private static List<TableColumn<ResponseRow, ?>> columns() {
        return List.of(
                Tables.column("Time", ResponseRow::time, 70),
                Tables.column("Incident", ResponseRow::incidentId, 150),
                Tables.column("Action", ResponseRow::type, 140),
                Tables.column("Target", ResponseRow::target, 140),
                Tables.coloured("Status", ResponseRow::status, r -> Palette.status(r.status()), 130),
                Tables.column("Detail", ResponseRow::detail, 380));
    }

    /** @return the selected action, or null */
    ResponseRow selectedAction() {
        return actions.getSelectionModel().getSelectedItem();
    }

    @Override
    public Node node() {
        return root;
    }

    @Override
    public void update(DashboardSnapshot snapshot) {
        Tables.replace(actions, TableModels.responses(snapshot, zone), ResponseRow::recordId);
        Tables.replace(audit, TableModels.audit(snapshot, zone), r -> r);
    }
}
