package com.ares.dashboard.ui;

import com.ares.dashboard.state.DashboardSnapshot;
import com.ares.dashboard.view.Palette;
import com.ares.dashboard.view.TopologyViewModel;
import com.ares.dashboard.view.TopologyViewModel.AttackEdge;
import com.ares.dashboard.view.TopologyViewModel.ExternalView;
import com.ares.dashboard.view.TopologyViewModel.Health;
import com.ares.dashboard.view.TopologyViewModel.NodeView;
import com.ares.network.NetworkTopologyGenerator.NodeType;
import javafx.geometry.Insets;
import javafx.geometry.Point2D;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Pane;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import javafx.scene.shape.Line;
import javafx.scene.shape.Polygon;
import javafx.scene.shape.Rectangle;
import javafx.scene.shape.Shape;
import javafx.scene.text.Font;
import javafx.scene.text.Text;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;

/**
 * The network: internal nodes where the force layout put them, coloured by risk; attacking addresses in a column
 * on the left; attack-path steps as red arrows. Isolated hosts get a dashed ring and blocked addresses are greyed
 * and struck through. Hover anything for details. Redrawn from scratch on each new snapshot and on resize.
 */
final class TopologyPane implements DashboardApp.DashboardPane {

    private static final double PAD = 30;
    private static final double EXTERNAL_COLUMN = 170;

    private final TopologyViewModel model;
    private final Pane canvas = new Pane();
    private final BorderPane root = new BorderPane();
    private TopologyViewModel.View view;

    TopologyPane(TopologyViewModel model) {
        this.model = model;
        canvas.getStyleClass().add("canvas");
        canvas.setMinSize(0, 0);
        canvas.widthProperty().addListener((o, a, b) -> redraw());
        canvas.heightProperty().addListener((o, a, b) -> redraw());
        root.setCenter(canvas);
        root.setBottom(legend());
    }

    private static FlowPane legend() {
        FlowPane legend = new FlowPane(14, 4);
        legend.setPadding(new Insets(6, 10, 6, 10));
        legend.setAlignment(Pos.CENTER_LEFT);
        legend.getStyleClass().add("legend");
        for (Health h : Health.values()) {
            legend.getChildren().add(swatch(new Circle(6, Color.web(Palette.health(h))),
                    h == Health.NORMAL ? "no risk" : h.name().toLowerCase(Locale.ROOT) + " risk"));
        }
        Circle isolated = new Circle(6, Color.TRANSPARENT);
        isolated.setStroke(Color.WHITE);
        isolated.getStrokeDashArray().addAll(3.0, 3.0);
        isolated.setStrokeWidth(2);
        legend.getChildren().add(swatch(isolated, "isolated"));
        legend.getChildren().add(swatch(diamond(0, 0, 7, Palette.EXTERNAL), "external address"));
        legend.getChildren().add(swatch(diamond(0, 0, 7, Palette.MUTED), "blocked"));
        Line attack = new Line(0, 0, 18, 0);
        attack.setStroke(Color.web(Palette.ATTACK));
        attack.setStrokeWidth(2.5);
        legend.getChildren().add(swatch(attack, "attack step"));
        return legend;
    }

    private static Label swatch(Shape shape, String text) {
        Label l = new Label(text, shape);
        l.setGraphicTextGap(6);
        return l;
    }

    @Override
    public Node node() {
        return root;
    }

    @Override
    public void update(DashboardSnapshot snapshot) {
        view = model.view(snapshot);
        redraw();
    }

    private void redraw() {
        canvas.getChildren().clear();
        double w = canvas.getWidth();
        double h = canvas.getHeight();
        if (view == null || w < 50 || h < 50) {
            return;
        }
        List<ExternalView> externals = view.externals();
        double left = externals.isEmpty() ? PAD : EXTERNAL_COLUMN + PAD;
        double plotW = Math.max(1, w - left - PAD);
        double plotH = Math.max(1, h - 2 * PAD);

        Map<String, Point2D> at = new HashMap<>();
        for (NodeView n : view.nodes()) {
            at.put("asset:" + n.id(), new Point2D(left + n.x() * plotW, PAD + n.y() * plotH));
        }
        for (int i = 0; i < externals.size(); i++) {
            double y = PAD + (i + 1) * plotH / (externals.size() + 1);
            at.put("ip:" + externals.get(i).address(), new Point2D(PAD + 40, y));
        }

        Map<String, NodeView> byId = new HashMap<>();
        view.nodes().forEach(n -> byId.put(n.id(), n));
        for (TopologyViewModel.EdgeView e : view.edges()) {
            Point2D a = at.get("asset:" + e.a());
            Point2D b = at.get("asset:" + e.b());
            Line line = new Line(a.getX(), a.getY(), b.getX(), b.getY());
            line.setStroke(Color.web(Palette.LINK));
            canvas.getChildren().add(line);
        }

        if (!externals.isEmpty()) {
            Line divider = new Line(EXTERNAL_COLUMN, PAD / 2, EXTERNAL_COLUMN, h - PAD / 2);
            divider.setStroke(Color.web(Palette.GRID));
            divider.getStrokeDashArray().addAll(4.0, 4.0);
            Text caption = text("outside the network", 10, PAD / 2 + 4, Palette.MUTED, 11);
            canvas.getChildren().addAll(divider, caption);
        }

        drawAttackEdges(at);

        for (ExternalView x : externals) {
            Point2D p = at.get("ip:" + x.address());
            Polygon d = diamond(p.getX(), p.getY(), 10, x.blocked() ? Palette.MUTED : Palette.EXTERNAL);
            Text label = text(x.address(), p.getX() - 30, p.getY() + 24, x.blocked() ? Palette.MUTED : Palette.TEXT, 11);
            label.setStrikethrough(x.blocked());
            String tip = x.address() + (x.blocked() ? "  (blocked)" : "") + "\nincidents: " + String.join(", ", x.incidentIds());
            Tooltip.install(d, new Tooltip(tip));
            canvas.getChildren().addAll(d, label);
        }

        for (NodeView n : view.nodes()) {
            Point2D p = at.get("asset:" + n.id());
            Shape s = nodeShape(n.type(), p.getX(), p.getY());
            s.setFill(Color.web(Palette.health(n.health())));
            s.setStroke(Color.web(Palette.BACKGROUND));
            s.setStrokeWidth(1.5);
            canvas.getChildren().add(s);
            if (n.isolated()) {
                Circle ring = new Circle(p.getX(), p.getY(), 17, Color.TRANSPARENT);
                ring.setStroke(Color.WHITE);
                ring.setStrokeWidth(2);
                ring.getStrokeDashArray().addAll(4.0, 3.0);
                ring.setMouseTransparent(true);
                canvas.getChildren().add(ring);
            }
            canvas.getChildren().add(text(n.hostname(), p.getX() - 24, p.getY() + 24, Palette.MUTED, 10));
            StringBuilder tip = new StringBuilder()
                    .append(n.hostname()).append("  (").append(n.id()).append(")\n")
                    .append(n.type()).append(" in ").append(n.segment()).append('\n')
                    .append(String.format(Locale.ROOT, "risk %.1f", n.riskScore()));
            if (n.isolated()) {
                tip.append("\nISOLATED");
            }
            if (!n.incidentIds().isEmpty()) {
                tip.append("\nincidents: ").append(String.join(", ", n.incidentIds()));
            }
            Tooltip.install(s, new Tooltip(tip.toString()));
        }
    }

    /** One arrow per (source, target) pair; the tooltip lists the stages and incidents behind it. */
    private void drawAttackEdges(Map<String, Point2D> at) {
        Map<String, List<AttackEdge>> grouped = new LinkedHashMap<>();
        for (AttackEdge e : view.attackEdges()) {
            if (at.containsKey(e.from()) && at.containsKey(e.to())) {
                grouped.computeIfAbsent(e.from() + "\u0000" + e.to(), k -> new java.util.ArrayList<>()).add(e);
            }
        }
        for (List<AttackEdge> group : grouped.values()) {
            AttackEdge first = group.get(0);
            Point2D a = at.get(first.from());
            Point2D b = at.get(first.to());
            Point2D dir = b.subtract(a);
            double len = dir.magnitude();
            if (len < 1) {
                continue;
            }
            dir = dir.multiply(1 / len);
            Point2D tip = b.subtract(dir.multiply(16)); // stop at the node's edge
            Line line = new Line(a.getX(), a.getY(), tip.getX(), tip.getY());
            line.setStroke(Color.web(Palette.ATTACK));
            line.setStrokeWidth(2.5);
            line.setOpacity(0.85);
            Point2D normal = new Point2D(-dir.getY(), dir.getX());
            Point2D back = tip.subtract(dir.multiply(10));
            Polygon head = new Polygon(tip.getX(), tip.getY(),
                    back.getX() + normal.getX() * 5, back.getY() + normal.getY() * 5,
                    back.getX() - normal.getX() * 5, back.getY() - normal.getY() * 5);
            head.setFill(Color.web(Palette.ATTACK));

            TreeSet<String> stages = new TreeSet<>();
            TreeSet<String> incidents = new TreeSet<>();
            group.forEach(e -> {
                stages.add(e.stage().name());
                incidents.add(e.incidentId());
            });
            Tooltip tip2 = new Tooltip(first.from() + " -> " + first.to() + "\nstages: " + String.join(", ", stages)
                    + "\nincidents: " + String.join(", ", incidents));
            Tooltip.install(line, tip2);
            Tooltip.install(head, tip2);
            canvas.getChildren().addAll(line, head);
        }
    }

    /** Infrastructure is square, data stores are larger circles, workstations are small circles. */
    private static Shape nodeShape(NodeType type, double x, double y) {
        return switch (type) {
            case ROUTER, SWITCH, FIREWALL, NETWORK_DEVICE -> new Rectangle(x - 8, y - 8, 16, 16);
            case SERVER, DATABASE -> new Circle(x, y, 11);
            case WORKSTATION -> new Circle(x, y, 7);
        };
    }

    private static Polygon diamond(double x, double y, double r, String colour) {
        Polygon d = new Polygon(x, y - r, x + r, y, x, y + r, x - r, y);
        d.setFill(Color.web(colour));
        return d;
    }

    private static Text text(String s, double x, double y, String colour, double size) {
        Text t = new Text(x, y, s);
        t.setFill(Color.web(colour));
        t.setFont(Font.font(size));
        t.setMouseTransparent(true);
        return t;
    }
}
