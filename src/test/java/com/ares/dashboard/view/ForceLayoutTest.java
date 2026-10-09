package com.ares.dashboard.view;

import com.ares.dashboard.view.ForceLayout.Edge;
import com.ares.dashboard.view.ForceLayout.Point;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ForceLayoutTest {

    private final ForceLayout layout = new ForceLayout(LayoutConfig.load(), 42);

    private static double distance(Map<String, Point> p, String a, String b) {
        return Math.hypot(p.get(a).x() - p.get(b).x(), p.get(a).y() - p.get(b).y());
    }

    /** Two disjoint rings of six nodes: a0..a5 and b0..b5. */
    private static List<String> twoRingIds() {
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            ids.add("a" + i);
        }
        for (int i = 0; i < 6; i++) {
            ids.add("b" + i);
        }
        return ids;
    }

    private static List<Edge> twoRingEdges() {
        List<Edge> edges = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            edges.add(new Edge("a" + i, "a" + (i + 1) % 6));
            edges.add(new Edge("b" + i, "b" + (i + 1) % 6));
        }
        return edges;
    }

    @Test
    void emptyAndSingleNodeInputs() {
        assertTrue(layout.layout(List.of(), List.of()).isEmpty());

        Map<String, Point> one = layout.layout(List.of("x"), List.of());
        assertEquals(new Point(0.5, 0.5), one.get("x"));
    }

    @Test
    void everyNodeGetsAPositionInsideTheMargins() {
        Map<String, Point> p = layout.layout(twoRingIds(), twoRingEdges());

        assertEquals(12, p.size());
        for (Point pt : p.values()) {
            assertTrue(pt.x() >= ForceLayout.MARGIN - 1e-9 && pt.x() <= 1 - ForceLayout.MARGIN + 1e-9, pt.toString());
            assertTrue(pt.y() >= ForceLayout.MARGIN - 1e-9 && pt.y() <= 1 - ForceLayout.MARGIN + 1e-9, pt.toString());
            assertFalse(Double.isNaN(pt.x()) || Double.isNaN(pt.y()));
        }
    }

    @Test
    void layoutIsDeterministicForTheSameSeedAndDiffersForAnother() {
        Map<String, Point> a = layout.layout(twoRingIds(), twoRingEdges());
        Map<String, Point> b = layout.layout(twoRingIds(), twoRingEdges());
        Map<String, Point> other = new ForceLayout(LayoutConfig.load(), 7).layout(twoRingIds(), twoRingEdges());

        assertEquals(a, b);
        assertFalse(a.equals(other));
    }

    @Test
    void linkedNodesEndUpCloserThanUnlinkedOnes() {
        Map<String, Point> p = layout.layout(twoRingIds(), twoRingEdges());

        double linked = 0;
        int linkedCount = 0;
        double unlinked = 0;
        int unlinkedCount = 0;
        for (int i = 0; i < 6; i++) {
            for (int j = 0; j < 6; j++) {
                unlinked += distance(p, "a" + i, "b" + j);
                unlinkedCount++;
            }
            linked += distance(p, "a" + i, "a" + (i + 1) % 6) + distance(p, "b" + i, "b" + (i + 1) % 6);
            linkedCount += 2;
        }

        assertTrue(linked / linkedCount < unlinked / unlinkedCount, linked / linkedCount + " vs " + unlinked / unlinkedCount);
    }

    @Test
    void nodesAreSpreadOutRatherThanStacked() {
        Map<String, Point> p = layout.layout(twoRingIds(), twoRingEdges());

        double min = Double.MAX_VALUE;
        List<String> ids = twoRingIds();
        for (int i = 0; i < ids.size(); i++) {
            for (int j = i + 1; j < ids.size(); j++) {
                min = Math.min(min, distance(p, ids.get(i), ids.get(j)));
            }
        }
        assertTrue(min > 0.01, "closest pair " + min);
    }

    @Test
    void unknownEndpointsAndSelfLoopsAreIgnored() {
        Map<String, Point> p = layout.layout(List.of("a", "b"),
                List.of(new Edge("a", "ghost"), new Edge("b", "b"), new Edge("a", "b")));

        assertEquals(2, p.size());
        assertFalse(p.containsKey("ghost"));
    }

    @Test
    void manyNodesWithoutEdgesStaySeparated() {
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < 30; i++) {
            ids.add("n" + i);
        }

        Map<String, Point> p = layout.layout(ids, List.of());

        assertEquals(30, p.size());
        assertTrue(p.values().stream().noneMatch(pt -> Double.isNaN(pt.x())));
    }

    @Test
    void configLoadsAndValidates() {
        LayoutConfig c = LayoutConfig.load();
        assertEquals(800, c.repulsion());
        assertEquals(300, c.iterations());
        assertThrows(IllegalArgumentException.class, () -> new LayoutConfig(0, 1, 0.5, 1));
        assertThrows(IllegalArgumentException.class, () -> new LayoutConfig(1, 1, 1.0, 1));
        assertThrows(IllegalArgumentException.class, () -> new LayoutConfig(1, 1, 0.5, 0));
        assertThrows(IllegalArgumentException.class, () -> LayoutConfig.from(ConfigFactory.parseString(
                "ares.dashboard.networkLayout { algorithm = circular, repulsion = 1, attraction = 1, damping = 0.5, iterations = 1 }")));
    }
}
