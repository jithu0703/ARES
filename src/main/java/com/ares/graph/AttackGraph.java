package com.ares.graph;

import com.ares.detection.Severity;
import org.apache.tinkerpop.gremlin.structure.Direction;
import org.apache.tinkerpop.gremlin.structure.Edge;
import org.apache.tinkerpop.gremlin.structure.T;
import org.apache.tinkerpop.gremlin.structure.Vertex;
import org.apache.tinkerpop.gremlin.tinkergraph.structure.TinkerGraph;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Temporal attack graph backed by an in-memory TinkerGraph. Vertices are entities (canonical keys such as
 * {@code asset:srv-01}, {@code ip:1.2.3.4}, {@code user:alice}); every edge is one {@link AttackStep},
 * directed from the acting entity to the affected one and stamped with its time.
 *
 * <p>Steps are unique per alert id, so re-adding the steps of an incident snapshot is harmless.
 * TinkerGraph itself is not thread-safe; all access here is synchronized.
 */
public class AttackGraph {

    static final String ENTITY = "entity";
    static final String STEP = "step";

    private final TinkerGraph graph = TinkerGraph.open();
    private final Map<String, Vertex> vertices = new HashMap<>();
    private final Set<String> alertIds = new HashSet<>();
    /** Every step in time order (equal times in arrival order); kept in step with the edges so reads need no traversal. */
    private final List<AttackStep> ordered = new ArrayList<>();

    /** @return true if the step was added, false if a step for the same alert already existed */
    public synchronized boolean addStep(AttackStep step) {
        if (!alertIds.add(step.alertId())) {
            return false;
        }
        Vertex from = vertex(step.source());
        Vertex to = vertex(step.target());
        from.addEdge(STEP, to,
                "alertId", step.alertId(),
                "incidentId", step.incidentId(),
                "timestamp", step.timestamp(),
                "ruleId", step.ruleId(),
                "stage", step.stage().name(),
                "severity", step.severity().name());
        insertOrdered(step);
        return true;
    }

    /**
     * Removes steps older than {@code cutoff} (ms) and any entity left without steps.
     *
     * @return the number of steps removed
     */
    public synchronized int pruneBefore(long cutoff) {
        List<Edge> stale = new ArrayList<>();
        for (Iterator<Edge> it = graph.edges(); it.hasNext(); ) {
            Edge e = it.next();
            if (e.<Long>value("timestamp") < cutoff) {
                stale.add(e);
            }
        }
        for (Edge e : stale) {
            alertIds.remove(e.<String>value("alertId"));
            e.remove();
        }
        ordered.removeIf(step -> step.timestamp() < cutoff);
        List<Vertex> orphans = new ArrayList<>();
        for (Iterator<Vertex> it = graph.vertices(); it.hasNext(); ) {
            Vertex v = it.next();
            if (!v.edges(Direction.BOTH).hasNext()) {
                orphans.add(v);
            }
        }
        for (Vertex v : orphans) {
            vertices.remove(v.<String>value("key"));
            v.remove();
        }
        return stale.size();
    }

    /** @return all steps in time order (equal times in arrival order) */
    public synchronized List<AttackStep> steps() {
        return new ArrayList<>(ordered);
    }

    /** @return the steps of one incident in time order */
    public synchronized List<AttackStep> stepsOf(String incidentId) {
        List<AttackStep> out = new ArrayList<>();
        for (AttackStep s : steps()) {
            if (s.incidentId().equals(incidentId)) {
                out.add(s);
            }
        }
        return out;
    }

    public synchronized boolean hasEntity(String key) {
        return vertices.containsKey(key);
    }

    public synchronized int entityCount() {
        return vertices.size();
    }

    public synchronized int stepCount() {
        return alertIds.size();
    }

    /** Escape hatch for traversals (linking, path finding). Callers must synchronize on the graph. */
    TinkerGraph raw() {
        return graph;
    }

    /** Steps nearly always arrive in time order, so this is an append; a late one is inserted after its equals. */
    private void insertOrdered(AttackStep step) {
        int at = ordered.size();
        while (at > 0 && ordered.get(at - 1).timestamp() > step.timestamp()) {
            at--;
        }
        ordered.add(at, step);
    }

    private Vertex vertex(String key) {
        return vertices.computeIfAbsent(key, k -> graph.addVertex(T.label, ENTITY, "key", k));
    }
}
