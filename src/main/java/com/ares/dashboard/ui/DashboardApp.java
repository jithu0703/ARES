package com.ares.dashboard.ui;

import com.ares.dashboard.DashboardContext;
import com.ares.dashboard.state.DashboardSnapshot;
import com.ares.dashboard.view.TableModels;
import com.ares.risk.RiskLevel;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Application;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.stage.Stage;
import javafx.util.Duration;

import java.util.List;
import java.util.Objects;

/**
 * The dashboard window: a status header over five tabs. Every {@code refreshIntervalMs} it checks the store's
 * version and, only if something changed, takes one snapshot and hands it to every tab. All of this runs on the
 * FX thread and only reads the store, so the detection actor is never held up by the UI. Operator actions run on
 * the {@link OperatorConsole}'s worker thread and report back in the status bar.
 *
 * <p>Start it through {@link DashboardLauncher}, never directly.
 */
public class DashboardApp extends Application {

    /** A tab's content, refreshed from snapshots. */
    interface DashboardPane {
        Node node();

        void update(DashboardSnapshot snapshot);
    }

    private DashboardContext ctx;
    private List<DashboardPane> panes;
    private Label stats;
    private Timeline refresher;
    private OperatorConsole console;
    private long shownVersion = -1;

    @Override
    public void start(Stage stage) {
        ctx = DashboardLauncher.context();

        String css = Objects.requireNonNull(DashboardApp.class.getResource("/dashboard/dashboard.css")).toExternalForm();
        console = new OperatorConsole(ctx.actions(), this::refresh, css);

        TopologyPane topology = new TopologyPane(ctx.topology());
        AlertsPane alerts = new AlertsPane(ctx.zone());
        IncidentsPane incidents = new IncidentsPane(ctx.zone(), console);
        AttackPathPane paths = new AttackPathPane(ctx.zone());
        ResponsePane responses = new ResponsePane(ctx.zone(), console);
        panes = List.of(topology, alerts, incidents, paths, responses);

        TabPane tabs = new TabPane(
                tab("Topology", topology),
                tab("Alerts", alerts),
                tab("Incidents & Risk", incidents),
                tab("Attack Paths", paths),
                tab("Response", responses));
        tabs.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);

        Label title = new Label("ARES");
        title.getStyleClass().add("title");
        Label subtitle = new Label("Autonomous Response & Enterprise Security");
        subtitle.getStyleClass().add("subtitle");
        stats = new Label("Waiting for data");
        stats.getStyleClass().add("stats");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        HBox header = new HBox(10, title, subtitle, spacer, stats);
        header.setAlignment(Pos.CENTER_LEFT);
        header.getStyleClass().add("header");

        BorderPane root = new BorderPane(tabs);
        root.setTop(header);
        root.setBottom(console.statusBar());
        Scene scene = new Scene(root, 1280, 800);
        scene.getStylesheets().add(css);
        console.setOwner(stage);

        stage.setTitle("ARES Dashboard");
        stage.setScene(scene);
        stage.show();

        refresh();
        refresher = new Timeline(new KeyFrame(Duration.millis(ctx.config().refreshIntervalMs()), e -> refresh()));
        refresher.setCycleCount(Timeline.INDEFINITE);
        refresher.play();
    }

    private static Tab tab(String name, DashboardPane pane) {
        return new Tab(name, pane.node());
    }

    private void refresh() {
        if (ctx.store().version() == shownVersion) {
            return;
        }
        DashboardSnapshot s = ctx.store().snapshot();
        shownVersion = s.version();
        for (DashboardPane p : panes) {
            p.update(s);
        }
        long atRisk = s.assetRisks().stream().filter(r -> r.level().compareTo(RiskLevel.HIGH) >= 0).count();
        stats.setText(String.format("Alerts %d   |   Incidents %d   |   High-risk assets %d   |   Pending approvals %d"
                        + "   |   Updated %s", s.alertsSeen(), s.incidentsSeen(), atRisk, s.pendingActions().size(),
                TableModels.time(System.currentTimeMillis(), ctx.zone())));
    }

    @Override
    public void stop() {
        if (refresher != null) {
            refresher.stop();
        }
        if (console != null) {
            console.shutdown();
        }
        if (ctx != null) {
            ctx.onClose().run();
        }
    }
}
