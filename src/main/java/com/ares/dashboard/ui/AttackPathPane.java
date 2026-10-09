package com.ares.dashboard.ui;

import com.ares.dashboard.state.DashboardSnapshot;
import com.ares.dashboard.view.AttackPathTimeline;
import com.ares.dashboard.view.AttackPathTimeline.Event;
import com.ares.dashboard.view.AttackPathTimeline.Lane;
import com.ares.dashboard.view.Palette;
import com.ares.dashboard.view.TableModels;
import com.ares.graph.AttackStage;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.geometry.VPos;
import javafx.scene.Node;
import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import javafx.scene.text.Font;
import javafx.scene.text.TextAlignment;

import java.time.ZoneId;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The attack paths of all remembered incidents on one time axis: a lane per entity, a dot where a step leaves
 * (filled) or lands (ring), and a vertical connector from the source lane to the target lane, coloured by
 * kill-chain stage. Hovering a dot describes its step underneath.
 */
final class AttackPathPane implements DashboardApp.DashboardPane {

    private static final double LABEL_W = 200;
    private static final double RIGHT = 40;
    private static final double TOP = 40;
    private static final double LANE_H = 38;
    private static final double DOT = 6;

    private final ZoneId zone;
    private final Canvas canvas = new Canvas();
    private final ScrollPane scroll = new ScrollPane(canvas);
    private final Label detail = new Label("Hover a step for details");
    private final BorderPane root = new BorderPane();
    private AttackPathTimeline timeline = AttackPathTimeline.of(List.of());

    AttackPathPane(ZoneId zone) {
        this.zone = zone;
        scroll.getStyleClass().add("canvas");
        scroll.setFitToWidth(true);
        scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scroll.viewportBoundsProperty().addListener((o, a, b) -> redraw());
        canvas.setOnMouseMoved(e -> hover(e.getX(), e.getY()));

        FlowPane legend = new FlowPane(12, 4);
        legend.getStyleClass().add("legend");
        legend.setPadding(new Insets(6, 10, 6, 10));
        legend.setAlignment(Pos.CENTER_LEFT);
        for (AttackStage s : AttackStage.values()) {
            legend.getChildren().add(new Label(s.name().toLowerCase(Locale.ROOT).replace('_', ' '),
                    new Circle(5, Color.web(Palette.stage(s)))));
        }
        detail.getStyleClass().add("detail");
        detail.setPadding(new Insets(6, 10, 6, 10));
        detail.setMaxWidth(Double.MAX_VALUE);

        root.setTop(legend);
        root.setCenter(scroll);
        root.setBottom(detail);
    }

    @Override
    public Node node() {
        return root;
    }

    @Override
    public void update(DashboardSnapshot snapshot) {
        timeline = AttackPathTimeline.of(snapshot.incidents());
        redraw();
    }

    private double x(long t) {
        return LABEL_W + timeline.fraction(t) * (canvas.getWidth() - LABEL_W - RIGHT);
    }

    private static double y(int lane) {
        return TOP + lane * LANE_H + LANE_H / 2;
    }

    private void redraw() {
        double w = Math.max(400, scroll.getViewportBounds().getWidth());
        double h = Math.max(scroll.getViewportBounds().getHeight() - 2, TOP + timeline.lanes().size() * LANE_H + 20);
        canvas.setWidth(w);
        canvas.setHeight(h);
        GraphicsContext g = canvas.getGraphicsContext2D();
        g.setFill(Color.web(Palette.BACKGROUND));
        g.fillRect(0, 0, w, h);
        g.setTextBaseline(VPos.CENTER);

        if (timeline.isEmpty()) {
            g.setFill(Color.web(Palette.MUTED));
            g.setFont(Font.font(14));
            g.setTextAlign(TextAlignment.CENTER);
            g.fillText("No attack paths yet", w / 2, 80);
            return;
        }

        // time axis
        g.setFont(Font.font(11));
        g.setStroke(Color.web(Palette.GRID));
        g.setLineWidth(1);
        g.setFill(Color.web(Palette.MUTED));
        int ticks = timeline.start() == timeline.end() ? 0 : 4;
        for (int i = 0; i <= ticks; i++) {
            long t = ticks == 0 ? timeline.start() : timeline.start() + (timeline.end() - timeline.start()) * i / ticks;
            double x = x(t);
            g.strokeLine(x, TOP - 8, x, h - 10);
            g.setTextAlign(i == 0 && ticks > 0 ? TextAlignment.LEFT : i == ticks && ticks > 0 ? TextAlignment.RIGHT
                    : TextAlignment.CENTER);
            g.fillText(TableModels.time(t, zone), x, TOP - 20);
        }

        List<Lane> lanes = timeline.lanes();
        Map<String, Integer> laneOf = new HashMap<>();
        for (int i = 0; i < lanes.size(); i++) {
            laneOf.put(lanes.get(i).entity(), i);
            double y = y(i);
            g.setStroke(Color.web(Palette.GRID));
            g.strokeLine(LABEL_W, y, w - RIGHT, y);
            String entity = lanes.get(i).entity();
            g.setFill(Color.web(entity.startsWith("ip:") ? Palette.EXTERNAL : Palette.TEXT));
            g.setTextAlign(TextAlignment.RIGHT);
            g.setFont(Font.font(12));
            g.fillText(entity, LABEL_W - 12, y);
        }

        // connectors first, so the dots sit on top of them
        g.setLineWidth(2);
        for (int i = 0; i < lanes.size(); i++) {
            for (Event e : lanes.get(i).events()) {
                Integer to = laneOf.get(e.peer());
                if (e.outgoing() && to != null && to != i) {
                    double x = x(e.timestamp());
                    double y1 = y(i);
                    double y2 = y(to);
                    double dir = Math.signum(y2 - y1);
                    g.setStroke(Color.web(Palette.stage(e.stage()), 0.8));
                    g.strokeLine(x, y1, x, y2 - dir * (DOT + 2));
                    g.setFill(Color.web(Palette.stage(e.stage())));
                    double tipY = y2 - dir * (DOT + 1);
                    g.fillPolygon(new double[]{x, x - 4, x + 4}, new double[]{tipY, tipY - dir * 7, tipY - dir * 7}, 3);
                }
            }
        }
        g.setLineWidth(2);
        for (int i = 0; i < lanes.size(); i++) {
            double y = y(i);
            for (Event e : lanes.get(i).events()) {
                double x = x(e.timestamp());
                Color c = Color.web(Palette.stage(e.stage()));
                if (e.outgoing()) {
                    g.setFill(c);
                    g.fillOval(x - DOT, y - DOT, 2 * DOT, 2 * DOT);
                } else {
                    g.setFill(Color.web(Palette.BACKGROUND));
                    g.fillOval(x - DOT, y - DOT, 2 * DOT, 2 * DOT);
                    g.setStroke(c);
                    g.strokeOval(x - DOT, y - DOT, 2 * DOT, 2 * DOT);
                }
            }
        }
    }

    private void hover(double mx, double my) {
        List<Lane> lanes = timeline.lanes();
        int lane = (int) Math.floor((my - TOP) / LANE_H);
        if (lane < 0 || lane >= lanes.size()) {
            return;
        }
        Event best = null;
        double bestD = DOT + 4;
        for (Event e : lanes.get(lane).events()) {
            double d = Math.hypot(x(e.timestamp()) - mx, y(lane) - my);
            if (d <= bestD) {
                bestD = d;
                best = e;
            }
        }
        if (best != null) {
            String self = lanes.get(lane).entity();
            String from = best.outgoing() ? self : best.peer();
            String to = best.outgoing() ? best.peer() : self;
            detail.setText(String.format(Locale.ROOT, "%s   %s   %s [%s]   %s -> %s   incident %s",
                    TableModels.time(best.timestamp(), zone), best.stage(), best.ruleId(), best.severity(), from, to,
                    best.incidentId()));
        }
    }
}
