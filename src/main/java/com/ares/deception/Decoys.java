package com.ares.deception;

import com.ares.network.NetworkTopologyGenerator.NetworkLink;
import com.ares.network.NetworkTopologyGenerator.NetworkNode;
import com.ares.network.NetworkTopologyGenerator.NodeType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Plants decoy machines in a topology. A decoy is an ordinary {@code SERVER} node marked with the
 * {@value #ATTRIBUTE} attribute and a very low criticality, linked to a switch if the network has one. Marking
 * the node (rather than keeping a separate list) means the entity resolver, asset inventory, risk engine and
 * dashboard all treat it as the machine it pretends to be.
 */
public final class Decoys {

    /** Node attribute that marks a decoy. */
    public static final String ATTRIBUTE = "decoy";

    private static final Logger logger = LoggerFactory.getLogger(Decoys.class);

    private Decoys() {
    }

    /** @return true if the node is a decoy */
    public static boolean isDecoy(NetworkNode node) {
        return Boolean.TRUE.equals(node.getAttributes().get(ATTRIBUTE));
    }

    /**
     * @return a copy of the topology with the configured decoys added after the real nodes (so the first server,
     *         database and workstation stay the real ones). A decoy whose id, host name or address is already in use
     *         is skipped. The original topology is not modified. With deception disabled the input is returned as is.
     */
    public static Map<String, Object> plant(Map<String, Object> topology, DeceptionConfig config) {
        if (!config.enabled() || config.decoys().isEmpty()) {
            return topology;
        }
        List<NetworkNode> nodes = new ArrayList<>();
        List<NetworkLink> links = new ArrayList<>();
        if (topology.get("nodes") instanceof List<?> existing) {
            existing.stream().filter(NetworkNode.class::isInstance).map(NetworkNode.class::cast).forEach(nodes::add);
        }
        if (topology.get("links") instanceof List<?> existing) {
            existing.stream().filter(NetworkLink.class::isInstance).map(NetworkLink.class::cast).forEach(links::add);
        }

        Set<String> ids = new HashSet<>();
        Set<String> hosts = new HashSet<>();
        Set<String> ips = new HashSet<>();
        for (NetworkNode n : nodes) {
            ids.add(n.getId());
            hosts.add(n.getHostname().toLowerCase());
            ips.add(n.getIpAddress());
        }
        String uplink = nodes.stream().filter(n -> n.getType() == NodeType.SWITCH).map(NetworkNode::getId)
                .findFirst().orElse(null);

        for (DeceptionConfig.Decoy d : config.decoys()) {
            if (!ids.add(d.id()) || !hosts.add(d.hostname().toLowerCase()) || !ips.add(d.ip())) {
                logger.warn("Decoy {} skipped: its id, host name or address is already used", d.id());
                continue;
            }
            NetworkNode node = new NetworkNode(d.id(), NodeType.SERVER, d.segment(), d.hostname(), d.ip());
            node.setAttribute(ATTRIBUTE, true);
            node.setAttribute("criticality", config.criticality());
            nodes.add(node);
            if (uplink != null) {
                links.add(new NetworkLink(uplink, d.id(), 1000, 0.5));
            }
        }
        Map<String, Object> out = new HashMap<>(topology);
        out.put("nodes", nodes);
        out.put("links", links);
        return out;
    }
}
