package com.ares.dashboard.view;

import com.ares.dashboard.state.DashboardSnapshot;
import com.ares.dashboard.state.IncidentView;
import com.ares.dashboard.view.ForceLayout.Edge;
import com.ares.dashboard.view.ForceLayout.Point;
import com.ares.graph.AttackPath;
import com.ares.graph.AttackStage;
import com.ares.graph.AttackStep;
import com.ares.network.NetworkTopologyGenerator.NetworkLink;
import com.ares.network.NetworkTopologyGenerator.NetworkNode;
import com.ares.network.NetworkTopologyGenerator.NetworkSegment;
import com.ares.network.NetworkTopologyGenerator.NodeType;
import com.ares.response.ActionType;
import com.ares.response.ResponseRecord;
import com.ares.risk.AssetRisk;
import com.ares.risk.RiskLevel;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * What the topology view shows. The network is laid out once, when the model is built; {@link #view} then
 * overlays the live state (risk per node, isolated hosts, attacking addresses, attack-path edges) from a
 * snapshot. Pure data: the JavaFX layer only maps it to shapes and colours.
 */
public class TopologyViewModel {

    /** Visual health of a node. */
    public enum Health { NORMAL, LOW, MEDIUM, HIGH, CRITICAL }

    /**
     * @param id          topology node id; its entity key is {@code asset:<id>}
     * @param x           horizontal position in [0, 1]
     * @param y           vertical position in [0, 1]
     * @param riskScore   combined 0-100 risk at this node, 0 if none
     * @param isolated    an isolate-host response is in effect
     * @param incidentIds incidents whose risk peaks here
     */
    public record NodeView(String id, String hostname, NodeType type, NetworkSegment segment, double x, double y,
                           Health health, double riskScore, boolean isolated, List<String> incidentIds) {
    }

    /** A physical link between two nodes (the generator's two directions merged). */
    public record EdgeView(String a, String b) {
    }

    /**
     * An address outside the topology that took part in an attack.
     *
     * @param address     IP address
     * @param blocked     a block-IP response is in effect
     * @param incidentIds incidents it appears in
     */
    public record ExternalView(String address, boolean blocked, List<String> incidentIds) {
    }

    /** One step of an attack path, between entity keys ({@code asset:<id>} or {@code ip:<address>}). */
    public record AttackEdge(String from, String to, AttackStage stage, String incidentId) {
    }

    public record View(List<NodeView> nodes, List<EdgeView> edges, List<ExternalView> externals,
                       List<AttackEdge> attackEdges) {
    }

    private final List<NetworkNode> nodes;
    private final List<EdgeView> edges;
    private final Map<String, Point> positions;

    /**
     * @param topology a topology from {@code NetworkTopologyGenerator.generateTopology()}
     * @param layout   used once, here, to place the nodes
     */
    public TopologyViewModel(Map<String, Object> topology, ForceLayout layout) {
        List<NetworkNode> ns = new ArrayList<>();
        if (topology.get("nodes") instanceof List<?> list) {
            for (Object o : list) {
                if (o instanceof NetworkNode n) {
                    ns.add(n);
                }
            }
        }
        Set<String> ids = new LinkedHashSet<>();
        ns.forEach(n -> ids.add(n.getId()));

        Set<EdgeView> merged = new LinkedHashSet<>();
        if (topology.get("links") instanceof List<?> list) {
            for (Object o : list) {
                if (o instanceof NetworkLink l && ids.contains(l.getSourceId()) && ids.contains(l.getTargetId())
                        && !l.getSourceId().equals(l.getTargetId())) {
                    boolean ordered = l.getSourceId().compareTo(l.getTargetId()) < 0;
                    merged.add(ordered ? new EdgeView(l.getSourceId(), l.getTargetId())
                            : new EdgeView(l.getTargetId(), l.getSourceId()));
                }
            }
        }
        this.nodes = List.copyOf(ns);
        this.edges = List.copyOf(merged);
        List<Edge> layoutEdges = new ArrayList<>();
        edges.forEach(e -> layoutEdges.add(new Edge(e.a(), e.b())));
        this.positions = layout.layout(new ArrayList<>(ids), layoutEdges);
    }

    /** @return the topology overlaid with the live state of the snapshot */
    public View view(DashboardSnapshot snapshot) {
        Map<String, AssetRisk> riskByEntity = new LinkedHashMap<>();
        snapshot.assetRisks().forEach(r -> riskByEntity.put(r.entity(), r));

        Set<String> isolated = new LinkedHashSet<>();
        Set<String> blocked = new LinkedHashSet<>();
        for (ResponseRecord r : snapshot.responses()) { // latest state per attempt
            // a failed rollback leaves the action in effect
            if (r.status() == ResponseRecord.Status.EXECUTED || r.status() == ResponseRecord.Status.ROLLBACK_FAILED) {
                if (r.type() == ActionType.ISOLATE_HOST) {
                    isolated.add(r.target());
                } else if (r.type() == ActionType.BLOCK_IP) {
                    blocked.add(r.target());
                }
            }
        }

        List<NodeView> nodeViews = new ArrayList<>();
        for (NetworkNode n : nodes) {
            AssetRisk risk = riskByEntity.get("asset:" + n.getId());
            Point p = positions.get(n.getId());
            nodeViews.add(new NodeView(n.getId(), n.getHostname(), n.getType(), n.getSegment(), p.x(), p.y(),
                    risk == null ? Health.NORMAL : healthOf(risk.level()), risk == null ? 0 : risk.score(),
                    isolated.contains(n.getId()), risk == null ? List.of() : risk.incidentIds()));
        }

        Map<String, Set<String>> externalIncidents = new TreeMap<>();
        Set<AttackEdge> attackEdges = new LinkedHashSet<>();
        for (IncidentView v : snapshot.incidents()) {
            String incidentId = v.incident().incidentId();
            for (String key : v.incident().entityKeys()) {
                addExternal(externalIncidents, key, incidentId);
            }
            AttackPath path = v.path();
            if (path == null) {
                continue;
            }
            for (AttackStep s : path.steps()) {
                addExternal(externalIncidents, s.source(), incidentId);
                addExternal(externalIncidents, s.target(), incidentId);
                if (!s.source().equals(s.target())) {
                    attackEdges.add(new AttackEdge(s.source(), s.target(), s.stage(), incidentId));
                }
            }
        }
        List<ExternalView> externals = new ArrayList<>();
        externalIncidents.forEach((address, incidents) ->
                externals.add(new ExternalView(address, blocked.contains(address), new ArrayList<>(incidents))));

        return new View(nodeViews, edges, externals, new ArrayList<>(attackEdges));
    }

    /** Entities the resolver recognised as assets are {@code asset:} keys; any {@code ip:} key is outside the topology. */
    private static void addExternal(Map<String, Set<String>> into, String key, String incidentId) {
        if (key.startsWith("ip:")) {
            into.computeIfAbsent(key.substring(3), k -> new LinkedHashSet<>()).add(incidentId);
        }
    }

    static Health healthOf(RiskLevel level) {
        return switch (level) {
            case LOW -> Health.LOW;
            case MEDIUM -> Health.MEDIUM;
            case HIGH -> Health.HIGH;
            case CRITICAL -> Health.CRITICAL;
        };
    }
}
