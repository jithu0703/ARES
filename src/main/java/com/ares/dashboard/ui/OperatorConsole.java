package com.ares.dashboard.ui;

import com.ares.dashboard.control.OperatorActions;
import com.ares.dashboard.control.OperatorActions.Outcome;
import com.ares.dashboard.view.Palette;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyBooleanProperty;
import javafx.beans.property.ReadOnlyBooleanWrapper;
import javafx.geometry.Insets;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.TextInputDialog;
import javafx.stage.Window;

import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Function;

/**
 * Runs operator actions off the FX thread, one at a time, and reports each outcome in a status bar. While an
 * action runs, {@link #busy()} is true so the panes can disable their buttons. Also offers styled
 * confirmation and note dialogs.
 */
final class OperatorConsole {

    private final OperatorActions actions;
    private final Runnable afterAction;
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "dashboard-operator");
        t.setDaemon(true);
        return t;
    });
    private final ReadOnlyBooleanWrapper busy = new ReadOnlyBooleanWrapper(false);
    private final Label status = new Label("Select an incident or a pending action to act on it");
    private final String stylesheet;
    private Window owner;

    /** @param afterAction run on the FX thread after every action, e.g. to refresh the views at once */
    OperatorConsole(OperatorActions actions, Runnable afterAction, String stylesheet) {
        this.actions = actions;
        this.afterAction = afterAction;
        this.stylesheet = stylesheet;
        status.getStyleClass().add("status-bar");
        status.setMaxWidth(Double.MAX_VALUE);
        status.setPadding(new Insets(6, 12, 6, 12));
    }

    void setOwner(Window owner) {
        this.owner = owner;
    }

    Node statusBar() {
        return status;
    }

    ReadOnlyBooleanProperty busy() {
        return busy.getReadOnlyProperty();
    }

    /** Starts the action on the worker thread; must be called on the FX thread. */
    void run(String busyText, Function<OperatorActions, Outcome> action) {
        busy.set(true);
        show(busyText + " ...", Palette.MUTED);
        CompletableFuture.supplyAsync(() -> action.apply(actions), worker)
                .whenComplete((outcome, error) -> Platform.runLater(() -> {
                    busy.set(false);
                    if (error != null) {
                        show(busyText + " failed: " + error.getMessage(), Palette.ATTACK);
                    } else {
                        show(outcome.message(), outcome.success() ? Palette.SUCCESS : Palette.ATTACK);
                    }
                    afterAction.run();
                }));
    }

    private void show(String text, String colour) {
        status.setText(text);
        status.setStyle("-fx-text-fill: " + colour + ";");
    }

    /** @return true if the operator confirmed */
    boolean confirm(String title, String header, String text) {
        Alert alert = new Alert(Alert.AlertType.CONFIRMATION, text, ButtonType.OK, ButtonType.CANCEL);
        alert.setTitle(title);
        alert.setHeaderText(header);
        style(alert);
        return alert.showAndWait().filter(ButtonType.OK::equals).isPresent();
    }

    /** @return the note entered (possibly empty), or empty if the operator cancelled */
    Optional<String> askNote(String title, String header, String prompt) {
        TextInputDialog dialog = new TextInputDialog();
        dialog.setTitle(title);
        dialog.setHeaderText(header);
        dialog.setContentText(prompt);
        style(dialog);
        return dialog.showAndWait();
    }

    private void style(Dialog<?> dialog) {
        if (owner != null) {
            dialog.initOwner(owner);
        }
        dialog.getDialogPane().getStylesheets().add(stylesheet);
    }

    void shutdown() {
        worker.shutdownNow();
    }
}
