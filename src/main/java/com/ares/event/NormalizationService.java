package com.ares.event;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.pcap4j.packet.IcmpV4CommonPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV6Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;

import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Normalizes disparate event formats (packet events, log events) into a common format.
 * Converts events to a standardized JSON-like structure for further processing.
 */
public class NormalizationService {

    private static final Logger logger = LoggerFactory.getLogger(NormalizationService.class);
    private final Config config;
    /** Longest text kept per event field; longer text is cut (the raw log message and packet dump included). */
    private final int maxTextLength;
    /** Most structured fields kept from one log event. */
    private final int maxFields;

    private static final Pattern USER_PATTERN = Pattern.compile("\\buser=([\\w.\\-\\\\$]+)");
    private static final Pattern SRC_IP_PATTERN = Pattern.compile("\\bfrom (\\d{1,3}(?:\\.\\d{1,3}){3})\\b");
    private static final Pattern SYSLOG_HOST_PATTERN = Pattern.compile("^<\\d+>(\\S+)\\s");
    private static final Pattern WINDOWS_HOST_PATTERN = Pattern.compile("\\bon (\\S+) user=");

    // Common Event Format (CEF) like structure
    public static class NormalizedEvent {
        private final String eventId; // Unique identifier for this event
        private final long timestamp; // Unix timestamp in milliseconds
        private final String source; // Original source (packet, windows_event_log, syslog, etc.)
        private final String type; // Event type (network_packet, security_log, etc.)
        private final String severity; // Normalized severity (low, medium, high, critical)
        private final Map<String, Object> attributes; // Event-specific attributes
        private final String rawData; // Original raw data for reference

        public NormalizedEvent(String eventId, long timestamp, String source, String type,
                               String severity, Map<String, Object> attributes, String rawData) {
            this.eventId = eventId;
            this.timestamp = timestamp;
            this.source = source;
            this.type = type;
            this.severity = severity;
            this.attributes = attributes;
            this.rawData = rawData;
        }

        public String getEventId() { return eventId; }
        public long getTimestamp() { return timestamp; }
        public String getSource() { return source; }
        public String getType() { return type; }
        public String getSeverity() { return severity; }
        public Map<String, Object> getAttributes() { return attributes; }
        public String getRawData() { return rawData; }

        @Override
        public String toString() {
            return String.format("NormalizedEvent{id='%s', ts=%d, src='%s', type='%s', severity='%s', attrs=%s}",
                    eventId, timestamp, source, type, severity, attributes);
        }
    }

    public NormalizationService() {
        this(ConfigFactory.load());
    }

    /** @param config a configuration that may contain {@code ares.event.normalization} (limits default if absent) */
    public NormalizationService(Config config) {
        this.config = config;
        this.maxTextLength = limit(config, "ares.event.normalization.maxTextLength", 4096);
        this.maxFields = limit(config, "ares.event.normalization.maxFields", 32);
    }

    private static int limit(Config config, String path, int fallback) {
        int value = config.hasPath(path) ? config.getInt(path) : fallback;
        if (value < 1) {
            throw new IllegalArgumentException("Invalid config: " + path + " must be positive");
        }
        return value;
    }

    /** Cuts event text to the configured length; null stays null. */
    private String cap(String text) {
        return text == null || text.length() <= maxTextLength ? text : text.substring(0, maxTextLength);
    }

    /**
     * Normalizes a packet capture event.
     * @param packetEvent The raw packet event from Pcap4J
     * @return Normalized event in common format
     */
    public NormalizedEvent normalizePacketEvent(PacketCaptureAgent.PacketEvent packetEvent) {
        long timestamp = packetEvent.getTimestamp();
        // In a real implementation, we would extract actual packet details
        // For now, we'll create a simplified representation

        String eventId = "pkt_" + timestamp + "_" + Math.abs(packetEvent.getPacket().hashCode());

        Map<String, Object> attributes = new HashMap<>();
        attributes.put("packetLength", packetEvent.getPacket().length());
        attributes.put("packetDataAvailable", true);

        // Hand-built or truncated packets may lack some layers; whatever is present is extracted
        try {
            extractPacketHeaders(packetEvent.getPacket(), attributes);
            attributes.put("hasPacketData", true);
        } catch (Exception e) {
            logger.debug("Could not parse packet details", e);
            attributes.put("hasPacketData", false);
        }

        String severity = determinePacketSeverity(packetEvent.getPacket());

        return new NormalizedEvent(
                eventId,
                timestamp,
                "packet_capture",
                "network_packet",
                severity,
                attributes,
                cap(packetEvent.getPacket().toString())
        );
    }

    /**
     * Normalizes a system log event.
     * @param logEvent The raw log event from SystemLogCollector
     * @return Normalized event in common format
     */
    public NormalizedEvent normalizeLogEvent(SystemLogCollector.LogEvent logEvent) {
        long timestamp = logEvent.getTimestamp();
        String eventId = "log_" + timestamp + "_" + Math.abs(logEvent.getMessage().hashCode());

        Map<String, Object> attributes = new HashMap<>();
        attributes.put("source", cap(logEvent.getSource()));
        attributes.put("facilityOrLogType", cap(logEvent.getFacilityOrLogType()));
        attributes.put("severityOrEventLevel", cap(logEvent.getSeverityOrEventLevel()));
        attributes.put("eventId", cap(logEvent.getEventId()));
        attributes.putAll(extractLogEntities(logEvent));

        // Determine normalized severity based on source
        String severity = determineLogSeverity(logEvent.getSource(), logEvent.getSeverityOrEventLevel(), cap(logEvent.getMessage()));
        attributes.put("normalizedSeverity", severity);

        return new NormalizedEvent(
                eventId,
                timestamp,
                cap(logEvent.getSource()),
                "system_log",
                severity,
                attributes,
                cap(logEvent.getMessage())
        );
    }

    /**
     * Adds srcIp/dstIp/srcPort/dstPort/protocol (and TCP SYN/ACK flags) when the
     * corresponding layers are present. Absent layers simply leave their keys unset.
     */
    private void extractPacketHeaders(Packet packet, Map<String, Object> attributes) {
        IpV4Packet ipv4 = packet.get(IpV4Packet.class);
        IpV6Packet ipv6 = ipv4 == null ? packet.get(IpV6Packet.class) : null;
        if (ipv4 != null) {
            attributes.put("srcIp", ipv4.getHeader().getSrcAddr().getHostAddress());
            attributes.put("dstIp", ipv4.getHeader().getDstAddr().getHostAddress());
        } else if (ipv6 != null) {
            attributes.put("srcIp", ipv6.getHeader().getSrcAddr().getHostAddress());
            attributes.put("dstIp", ipv6.getHeader().getDstAddr().getHostAddress());
        }

        TcpPacket tcp = packet.get(TcpPacket.class);
        UdpPacket udp = packet.get(UdpPacket.class);
        if (tcp != null) {
            attributes.put("protocol", "TCP");
            attributes.put("srcPort", tcp.getHeader().getSrcPort().valueAsInt());
            attributes.put("dstPort", tcp.getHeader().getDstPort().valueAsInt());
            attributes.put("tcpSyn", tcp.getHeader().getSyn());
            attributes.put("tcpAck", tcp.getHeader().getAck());
        } else if (udp != null) {
            attributes.put("protocol", "UDP");
            attributes.put("srcPort", udp.getHeader().getSrcPort().valueAsInt());
            attributes.put("dstPort", udp.getHeader().getDstPort().valueAsInt());
        } else if (packet.contains(IcmpV4CommonPacket.class)) {
            attributes.put("protocol", "ICMP");
        } else if (ipv4 != null || ipv6 != null) {
            attributes.put("protocol", "OTHER");
        }
    }

    /**
     * Resolves host/user/srcIp for a log event. Structured fields supplied by the
     * collector win; otherwise they are recovered from the message text.
     */
    private Map<String, String> extractLogEntities(SystemLogCollector.LogEvent logEvent) {
        Map<String, String> entities = new HashMap<>();
        String message = logEvent.getMessage() == null ? "" : cap(logEvent.getMessage());

        Matcher m = USER_PATTERN.matcher(message);
        if (m.find()) {
            entities.put("user", m.group(1));
        }
        m = SRC_IP_PATTERN.matcher(message);
        if (m.find()) {
            entities.put("srcIp", m.group(1));
        }
        m = "syslog".equals(canonicalSource(logEvent.getSource()))
                ? SYSLOG_HOST_PATTERN.matcher(message) : WINDOWS_HOST_PATTERN.matcher(message);
        if (m.find()) {
            entities.put("host", m.group(1));
        }

        int kept = 0;
        for (Map.Entry<String, String> field : logEvent.getFields().entrySet()) {
            if (kept++ == maxFields) {
                logger.debug("Dropping log fields beyond the first {}", maxFields);
                break;
            }
            entities.put(cap(field.getKey()), cap(field.getValue()));
        }
        return entities;
    }

    private String determinePacketSeverity(Packet packet) {
        // Simplified packet severity determination
        // In reality, this would inspect packet contents for malicious patterns
        int length = packet.length();
        if (length > 1500) { // Jumbo frames might be suspicious
            return "medium";
        } else if (length < 64) { // Runt frames
            return "low";
        }
        return "low"; // Most packets are low severity by default
    }

    /**
     * Reduces a source label to a stable key, so that display forms such as
     * "Windows Event Log" and wire forms such as "windows_event_log" both match.
     */
    private static String canonicalSource(String source) {
        if (source == null) {
            return "";
        }
        return source.trim().toLowerCase().replaceAll("[^a-z0-9]+", "_");
    }

    private String determineLogSeverity(String source, String severityLevel, String message) {
        String lowerMessage = message.toLowerCase();
        String lowerSeverity = severityLevel == null ? "" : severityLevel.toLowerCase();
        String sourceKey = canonicalSource(source);

        // Windows Event Log severity mapping
        if ("windows_event_log".equals(sourceKey)) {
            switch (lowerSeverity) {
                case "critical":
                case "error":
                    return "high";
                case "warning":
                    return "medium";
                case "information":
                case "verbose":
                    return "low";
                default:
                    // Check message content for severity indicators
                    if (lowerMessage.contains("failed") || lowerMessage.contains("error") ||
                            lowerMessage.contains("attack") || lowerMessage.contains("malware")) {
                        return "high";
                    } else if (lowerMessage.contains("warning") || lowerMessage.contains("suspicious")) {
                        return "medium";
                    }
                    return "low";
            }
        }

        // Syslog severity mapping
        if ("syslog".equals(sourceKey)) {
            switch (lowerSeverity) {
                case "emerg":
                case "alert":
                case "crit":
                    return "high";
                case "err":
                case "warning":
                    return "medium";
                case "notice":
                case "info":
                case "debug":
                    return "low";
                default:
                    return "low";
            }
        }

        // Default fallback
        if (lowerMessage.contains("failed") || lowerMessage.contains("error") ||
                lowerMessage.contains("attack") || lowerMessage.contains("malware") ||
                lowerMessage.contains("breach") || lowerMessage.contains("intrusion")) {
            return "high";
        } else if (lowerMessage.contains("warning") || lowerMessage.contains("suspicious") ||
                lowerMessage.contains("attempt") || lowerMessage.contains("unauthorized")) {
            return "medium";
        }
        return "low";
    }

    // For testing/demo purposes
    public static void main(String[] args) {
        NormalizationService normalizer = new NormalizationService();

        // Example packet event (simulated)
        System.out.println("=== Normalization Service Demo ===");
        System.out.println("Note: This is a demo - actual packet parsing would require Pcap4J");
        System.out.println();

        // Example log event
        SystemLogCollector.LogEvent logEvent = new SystemLogCollector.LogEvent(
                System.currentTimeMillis(),
                "Windows Event Log",
                "Security",
                "Error",
                "4625",
                "An account failed to log on."
        );

        NormalizedEvent normalizedLog = normalizer.normalizeLogEvent(logEvent);
        System.out.println("Normalized Log Event:");
        System.out.println(normalizedLog);
        System.out.println();

        // Example packet event would go here in a real implementation
        System.out.println("Normalization service ready for processing events.");
    }
}