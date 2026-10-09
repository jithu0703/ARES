package com.ares.network;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * Generates realistic enterprise network topology for simulation.
 * Creates nodes representing servers, workstations, databases, and network devices
 * with appropriate interconnections and network segments.
 */
public class NetworkTopologyGenerator {

    private static final Logger logger = LoggerFactory.getLogger(NetworkTopologyGenerator.class);
    private final Config config;
    private final Random random = new Random();

    // Network node types
    public enum NodeType {
        SERVER, WORKSTATION, DATABASE, NETWORK_DEVICE, FIREWALL, ROUTER, SWITCH
    }

    // Network segments/zones
    public enum NetworkSegment {
        DMZ, INTERNAL, PCI_DSS, HR, FINANCE, MANAGEMENT, GUEST_WIFI
    }

    /**
     * Represents a node in the network topology
     */
    public static class NetworkNode {
        private final String id;
        private final NodeType type;
        private final NetworkSegment segment;
        private final String hostname;
        private final String ipAddress;
        private final Map<String, Object> attributes;

        public NetworkNode(String id, NodeType type, NetworkSegment segment, String hostname, String ipAddress) {
            this.id = id;
            this.type = type;
            this.segment = segment;
            this.hostname = hostname;
            this.ipAddress = ipAddress;
            this.attributes = new HashMap<>();
        }

        public String getId() { return id; }
        public NodeType getType() { return type; }
        public NetworkSegment getSegment() { return segment; }
        public String getHostname() { return hostname; }
        public String getIpAddress() { return ipAddress; }
        public Map<String, Object> getAttributes() { return attributes; }

        public void setAttribute(String key, Object value) {
            attributes.put(key, value);
        }

        @Override
        public String toString() {
            return String.format("NetworkNode{id='%s', type=%s, segment=%s, hostname='%s', ip='%s'}",
                    id, type, segment, hostname, ipAddress);
        }
    }

    /**
     * Represents a connection/link between two network nodes
     */
    public static class NetworkLink {
        private final String sourceId;
        private final String targetId;
        private final int bandwidthMbps; // Bandwidth in Mbps
        private final double latencyMs; // Latency in milliseconds

        public NetworkLink(String sourceId, String targetId, int bandwidthMbps, double latencyMs) {
            this.sourceId = sourceId;
            this.targetId = targetId;
            this.bandwidthMbps = bandwidthMbps;
            this.latencyMs = latencyMs;
        }

        public String getSourceId() { return sourceId; }
        public String getTargetId() { return targetId; }
        public int getBandwidthMbps() { return bandwidthMbps; }
        public double getLatencyMs() { return latencyMs; }

        @Override
        public String toString() {
            return String.format("NetworkLink{%s -> %s, bw=%dMbps, lat=%.1fms}",
                    sourceId, targetId, bandwidthMbps, latencyMs);
        }
    }

    public NetworkTopologyGenerator() {
        this(ConfigFactory.load());
    }

    /** @param config a configuration containing the {@code ares.network.topology} subtree */
    public NetworkTopologyGenerator(Config config) {
        this.config = config;
    }

    /**
     * Generates a complete network topology based on configuration
     * @return Map containing nodes and links
     */
    public Map<String, Object> generateTopology() {
        logger.info("Generating network topology...");

        int serverCount = config.getInt("ares.network.topology.servers");
        int workstationCount = config.getInt("ares.network.topology.workstations");
        int databaseCount = config.getInt("ares.network.topology.databases");
        int networkDeviceCount = config.getInt("ares.network.topology.networkDevices");

        List<NetworkNode> nodes = new ArrayList<>();
        List<NetworkLink> links = new ArrayList<>();

        // Generate nodes for each type
        nodes.addAll(generateServers(serverCount));
        nodes.addAll(generateWorkstations(workstationCount));
        nodes.addAll(generateDatabases(databaseCount));
        nodes.addAll(generateNetworkDevices(networkDeviceCount));

        // Generate links between nodes
        links.addAll(generateCoreLinks(nodes));
        links.addAll(generateAccessLinks(nodes));

        logger.info("Generated topology with {} nodes and {} links", nodes.size(), links.size());

        Map<String, Object> topology = new HashMap<>();
        topology.put("nodes", nodes);
        topology.put("links", links);
        topology.put("segments", NetworkSegment.values());

        return topology;
    }

    private List<NetworkNode> generateServers(int count) {
        List<NetworkNode> servers = new ArrayList<>();
        String[] serverTypes = {"WEB", "APP", "DB", "MAIL", "DNS", "AD", "FILE"};
        NetworkSegment[] segments = {NetworkSegment.DMZ, NetworkSegment.INTERNAL, NetworkSegment.PCI_DSS};

        for (int i = 0; i < count; i++) {
            String id = "srv-" + String.format("%03d", i);
            String type = serverTypes[random.nextInt(serverTypes.length)];
            NetworkSegment segment = segments[random.nextInt(segments.length)];
            String hostname = type.toLowerCase() + "-srv-" + String.format("%02d", i + 1);
            String ipAddress = generateIpAddress(segment, 10 + (i % 10));

            NetworkNode server = new NetworkNode(id, NodeType.SERVER, segment, hostname, ipAddress);
            server.setAttribute("osType", random.nextBoolean() ? "Linux" : "Windows");
            server.setAttribute("purpose", type);
            server.setAttribute("criticality", 0.8 + random.nextDouble() * 0.2); // 0.8-1.0

            servers.add(server);
        }
        return servers;
    }

    private List<NetworkNode> generateWorkstations(int count) {
        List<NetworkNode> workstations = new ArrayList<>();
        String[] osTypes = {"Windows 10", "Windows 11", "Ubuntu 20.04", "macOS"};
        NetworkSegment[] segments = {NetworkSegment.INTERNAL, NetworkSegment.HR, NetworkSegment.FINANCE};

        for (int i = 0; i < count; i++) {
            String id = "ws-" + String.format("%03d", i);
            String osType = osTypes[random.nextInt(osTypes.length)];
            NetworkSegment segment = segments[random.nextInt(segments.length)];
            String hostname = osType.replaceAll("[^a-zA-Z0-9]", "-").toLowerCase() + "-ws-" + String.format("%03d", i + 1);
            String ipAddress = generateIpAddress(segment, 20 + (i % 20));

            NetworkNode workstation = new NetworkNode(id, NodeType.WORKSTATION, segment, hostname, ipAddress);
            workstation.setAttribute("osType", osType);
            workstation.setAttribute("userCount", 1 + random.nextInt(3)); // 1-3 users
            workstation.setAttribute("criticality", 0.4 + random.nextDouble() * 0.4); // 0.4-0.8

            workstations.add(workstation);
        }
        return workstations;
    }

    private List<NetworkNode> generateDatabases(int count) {
        List<NetworkNode> databases = new ArrayList<>();
        String[] dbTypes = {"MySQL", "PostgreSQL", "Oracle", "SQL Server", "MongoDB"};
        NetworkSegment[] segments = {NetworkSegment.PCI_DSS, NetworkSegment.INTERNAL};

        for (int i = 0; i < count; i++) {
            String id = "db-" + String.format("%03d", i);
            String type = dbTypes[random.nextInt(dbTypes.length)];
            NetworkSegment segment = segments[random.nextInt(segments.length)];
            String hostname = type.toLowerCase() + "-db-" + String.format("%02d", i + 1);
            String ipAddress = generateIpAddress(segment, 30 + (i % 10));

            NetworkNode database = new NetworkNode(id, NodeType.DATABASE, segment, hostname, ipAddress);
            database.setAttribute("dbType", type);
            database.setAttribute("sizeGB", 50 + random.nextInt(950)); // 50-1000 GB
            database.setAttribute("criticality", 0.9 + random.nextDouble() * 0.1); // 0.9-1.0

            databases.add(database);
        }
        return databases;
    }

    private List<NetworkNode> generateNetworkDevices(int count) {
        List<NetworkNode> devices = new ArrayList<>();
        String[] deviceTypes = {"Router", "Switch", "Firewall", "LoadBalancer", "IDS"};
        NetworkSegment[] segments = {NetworkSegment.DMZ, NetworkSegment.INTERNAL};

        for (int i = 0; i < count; i++) {
            String id = "net-" + String.format("%03d", i);
            String type = deviceTypes[random.nextInt(deviceTypes.length)];
            NetworkSegment segment = segments[random.nextInt(segments.length)];
            String hostname = type.toLowerCase() + "-net-" + String.format("%02d", i + 1);
            String ipAddress = generateIpAddress(segment, 1 + (i % 10)); // .1-.10 range

            NetworkNode device = new NetworkNode(id,
                    type.equalsIgnoreCase("Firewall") ? NodeType.FIREWALL :
                            type.equalsIgnoreCase("Router") ? NodeType.ROUTER :
                                    type.equalsIgnoreCase("Switch") ? NodeType.SWITCH :
                                            NodeType.NETWORK_DEVICE,
                    segment, hostname, ipAddress);
            device.setAttribute("deviceType", type);
            device.setAttribute("model", "Model-" + (100 + random.nextInt(900)));
            device.setAttribute("criticality", 0.7 + random.nextDouble() * 0.3); // 0.7-1.0

            devices.add(device);
        }
        return devices;
    }

    private List<NetworkLink> generateCoreLinks(List<NetworkNode> nodes) {
        List<NetworkLink> links = new ArrayList<>();
        // Connect core infrastructure (servers, databases, network devices) with high bandwidth
        List<NetworkNode> coreNodes = nodes.stream()
                .filter(n -> n.getType() == NodeType.SERVER ||
                             n.getType() == NodeType.DATABASE ||
                             n.getType() == NodeType.NETWORK_DEVICE ||
                             n.getType() == NodeType.FIREWALL ||
                             n.getType() == NodeType.ROUTER)
                .toList();

        // Create a partially meshed core network
        for (int i = 0; i < coreNodes.size(); i++) {
            // Connect each node to up to 3 others
            for (int j = i + 1; j < Math.min(i + 4, coreNodes.size()); j++) {
                NetworkNode source = coreNodes.get(i);
                NetworkNode target = coreNodes.get(j);
                int bandwidth = 1000 + random.nextInt(9000); // 1Gbps-10Gbps
                double latency = 0.1 + random.nextDouble() * 0.9; // 0.1ms-1.0ms

                links.add(new NetworkLink(source.getId(), target.getId(), bandwidth, latency));
                links.add(new NetworkLink(target.getId(), source.getId(), bandwidth, latency)); // Bidirectional
            }
        }
        return links;
    }

    private List<NetworkLink> generateAccessLinks(List<NetworkNode> nodes) {
        List<NetworkLink> links = new ArrayList<>();
        // Connect workstations to access switches/routers
        List<NetworkNode> workstations = nodes.stream()
                .filter(n -> n.getType() == NodeType.WORKSTATION)
                .toList();
        List<NetworkNode> accessDevices = nodes.stream()
                .filter(n -> n.getType() == NodeType.SWITCH || n.getType() == NodeType.ROUTER)
                .toList();

        if (accessDevices.isEmpty()) {
            // If no switches/routers, use the first other network devices (the random device mix may hold only
            // firewalls, or none at all)
            accessDevices = nodes.stream()
                    .filter(n -> n.getType() == NodeType.NETWORK_DEVICE || n.getType() == NodeType.FIREWALL)
                    .limit(2)
                    .toList();
        }
        if (accessDevices.isEmpty()) {
            return links; // nothing to attach workstations to
        }

        for (NetworkNode workstation : workstations) {
            // Connect each workstation to a random access device
            NetworkNode accessDevice = accessDevices.get(random.nextInt(accessDevices.size()));
            int bandwidth = 100 + random.nextInt(900); // 100Mbps-1Gbps
            double latency = 1.0 + random.nextDouble() * 4.0; // 1ms-5ms

            links.add(new NetworkLink(workstation.getId(), accessDevice.getId(), bandwidth, latency));
            links.add(new NetworkLink(accessDevice.getId(), workstation.getId(), bandwidth, latency)); // Bidirectional
        }
        return links;
    }

    private String generateIpAddress(NetworkSegment segment, int base) {
        // Generate IP addresses based on network segment
        switch (segment) {
            case DMZ: return "10.0.10." + base;
            case INTERNAL: return "10.0.20." + base;
            case PCI_DSS: return "10.0.30." + base;
            case HR: return "10.0.40." + base;
            case FINANCE: return "10.0.50." + base;
            case MANAGEMENT: return "10.0.60." + base;
            case GUEST_WIFI: return "10.0.70." + base;
            default: return "10.0.0." + base;
        }
    }

    // For testing/demo purposes
    public static void main(String[] args) {
        NetworkTopologyGenerator generator = new NetworkTopologyGenerator();
        Map<String, Object> topology = generator.generateTopology();

        @SuppressWarnings("unchecked")
        List<NetworkNode> nodes = (List<NetworkNode>) topology.get("nodes");
        @SuppressWarnings("unchecked")
        List<NetworkLink> links = (List<NetworkLink>) topology.get("links");

        System.out.println("=== Generated Network Topology ===");
        System.out.println("Nodes: " + nodes.size());
        System.out.println("Links: " + links.size());

        // Print sample nodes
        System.out.println("\nSample Nodes:");
        nodes.stream().limit(5).forEach(System.out::println);

        // Print sample links
        System.out.println("\nSample Links:");
        links.stream().limit(5).forEach(System.out::println);
    }
}