package com.ares.network;

import com.ares.network.NetworkTopologyGenerator.NetworkLink;
import com.ares.network.NetworkTopologyGenerator.NetworkNode;
import com.ares.network.NetworkTopologyGenerator.NodeType;
import com.ares.network.NetworkTopologyGenerator.NetworkSegment;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetworkTopologyGeneratorTest {

    private static Config config;
    private static int expectedServers;
    private static int expectedWorkstations;
    private static int expectedDatabases;
    private static int expectedNetworkDevices;

    @BeforeAll
    static void loadConfig() {
        config = ConfigFactory.load();
        expectedServers = config.getInt("ares.network.topology.servers");
        expectedWorkstations = config.getInt("ares.network.topology.workstations");
        expectedDatabases = config.getInt("ares.network.topology.databases");
        expectedNetworkDevices = config.getInt("ares.network.topology.networkDevices");
    }

    @SuppressWarnings("unchecked")
    private static List<NetworkNode> nodesOf(Map<String, Object> topology) {
        return (List<NetworkNode>) topology.get("nodes");
    }

    @SuppressWarnings("unchecked")
    private static List<NetworkLink> linksOf(Map<String, Object> topology) {
        return (List<NetworkLink>) topology.get("links");
    }

    /**
     * Regression test for the core-link generator, whose inner loop never
     * incremented its counter: generation looped forever, appending links until
     * the JVM died with OutOfMemoryError.
     * <p>
     * A full regression of that kind never reaches an assertion - it exhausts the
     * forked JVM's heap and surefire fails the build with "Java heap space", which
     * is the signal this test exists to produce. The timeout catches a generator
     * that became merely pathologically slow, and the link bound catches a partial
     * regression that still terminates. SEPARATE_THREAD is required for the
     * timeout to preempt at all; the default SAME_THREAD mode only reports once
     * the test method has already returned.
     */
    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    @DisplayName("topology generation terminates and emits a bounded number of links")
    void generateTopologyTerminatesWithBoundedLinks() {
        Map<String, Object> topology = new NetworkTopologyGenerator().generateTopology();

        List<NetworkNode> nodes = nodesOf(topology);
        List<NetworkLink> links = linksOf(topology);

        assertNotNull(links, "links collection must be present in the topology");

        // Each core node links to at most 3 successors, each workstation to exactly
        // one access device, and every link is mirrored. 8 per node is comfortably
        // above that ceiling while still catching an unbounded loop.
        int ceiling = nodes.size() * 8;
        assertTrue(links.size() <= ceiling,
                "expected at most " + ceiling + " links for " + nodes.size() + " nodes, got " + links.size());
        assertFalse(links.isEmpty(), "a topology with servers and workstations must have links");
    }

    @Test
    @DisplayName("node counts match the configured topology")
    void generatesConfiguredNodeCounts() {
        List<NetworkNode> nodes = nodesOf(new NetworkTopologyGenerator().generateTopology());

        Map<NodeType, Integer> byType = new HashMap<>();
        for (NetworkNode node : nodes) {
            byType.merge(node.getType(), 1, Integer::sum);
        }

        // Network devices are split across FIREWALL/ROUTER/SWITCH/NETWORK_DEVICE at
        // random, so they are counted together rather than per concrete type.
        int networkDeviceCount = nodes.size() - byType.getOrDefault(NodeType.SERVER, 0)
                - byType.getOrDefault(NodeType.WORKSTATION, 0)
                - byType.getOrDefault(NodeType.DATABASE, 0);

        assertAll(
                () -> assertEquals(expectedServers + expectedWorkstations + expectedDatabases + expectedNetworkDevices,
                        nodes.size(), "total node count"),
                () -> assertEquals(expectedServers, byType.getOrDefault(NodeType.SERVER, 0), "servers"),
                () -> assertEquals(expectedWorkstations, byType.getOrDefault(NodeType.WORKSTATION, 0), "workstations"),
                () -> assertEquals(expectedDatabases, byType.getOrDefault(NodeType.DATABASE, 0), "databases"),
                () -> assertEquals(expectedNetworkDevices, networkDeviceCount, "network devices"));
    }

    @Test
    @DisplayName("every link is bidirectional and references real nodes")
    void linksAreBidirectionalAndResolvable() {
        Map<String, Object> topology = new NetworkTopologyGenerator().generateTopology();
        List<NetworkNode> nodes = nodesOf(topology);
        List<NetworkLink> links = linksOf(topology);

        Set<String> nodeIds = new HashSet<>();
        for (NetworkNode node : nodes) {
            nodeIds.add(node.getId());
        }

        Set<String> pairs = new HashSet<>();
        for (NetworkLink link : links) {
            pairs.add(link.getSourceId() + "->" + link.getTargetId());
        }

        for (NetworkLink link : links) {
            assertTrue(nodeIds.contains(link.getSourceId()), "unknown source node: " + link.getSourceId());
            assertTrue(nodeIds.contains(link.getTargetId()), "unknown target node: " + link.getTargetId());
            assertTrue(pairs.contains(link.getTargetId() + "->" + link.getSourceId()),
                    "missing reverse link for " + link);
        }
    }

    @Test
    @DisplayName("node IP addresses fall inside their segment's subnet")
    void ipAddressesMatchSegment() {
        Map<NetworkSegment, String> expectedPrefix = Map.of(
                NetworkSegment.DMZ, "10.0.10.",
                NetworkSegment.INTERNAL, "10.0.20.",
                NetworkSegment.PCI_DSS, "10.0.30.",
                NetworkSegment.HR, "10.0.40.",
                NetworkSegment.FINANCE, "10.0.50.",
                NetworkSegment.MANAGEMENT, "10.0.60.",
                NetworkSegment.GUEST_WIFI, "10.0.70.");

        for (NetworkNode node : nodesOf(new NetworkTopologyGenerator().generateTopology())) {
            String prefix = expectedPrefix.get(node.getSegment());
            assertNotNull(prefix, "unmapped segment: " + node.getSegment());
            assertTrue(node.getIpAddress().startsWith(prefix),
                    node.getId() + " in " + node.getSegment() + " had IP " + node.getIpAddress());
        }
    }

    @Test
    @DisplayName("every node carries a criticality score in [0,1]")
    void nodesCarryCriticality() {
        for (NetworkNode node : nodesOf(new NetworkTopologyGenerator().generateTopology())) {
            Object criticality = node.getAttributes().get("criticality");
            assertNotNull(criticality, node.getId() + " is missing a criticality attribute");
            double value = (Double) criticality;
            assertTrue(value >= 0.0 && value <= 1.0, node.getId() + " criticality out of range: " + value);
        }
    }

    @Test
    @DisplayName("a topology without any network device still generates, and workstations are simply unattached")
    void generatesWithoutNetworkDevices() {
        Config noDevices = ConfigFactory.parseString("ares.network.topology.networkDevices = 0").withFallback(config);

        Map<String, Object> topology = new NetworkTopologyGenerator(noDevices).generateTopology();

        assertTrue(nodesOf(topology).stream().noneMatch(n -> n.getType() == NodeType.SWITCH));
        assertTrue(nodesOf(topology).stream().anyMatch(n -> n.getType() == NodeType.WORKSTATION));
    }
}
