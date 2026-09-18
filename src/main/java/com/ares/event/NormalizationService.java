package com.ares.event;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.pcap4j.packet.Packet;

import java.util.HashMap;
import java.util.Map;

/**
 * Normalizes disparate event formats (packet events, log events) into a common format.
 * Converts events to a standardized JSON-like structure for further processing.
 */
public class NormalizationService {

    private static final Logger logger = LoggerFactory.getLogger(NormalizationService.class);
    private final Config config;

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
        this.config = ConfigFactory.load();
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

        // Try to extract some basic info if possible
        try {
            // In a full implementation, we would parse Ethernet, IP, TCP/UDP headers
            // For now, we'll just note that we have a packet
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
                packetEvent.getPacket().toString()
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
        attributes.put("source", logEvent.getSource());
        attributes.put("facilityOrLogType", logEvent.getFacilityOrLogType());
        attributes.put("severityOrEventLevel", logEvent.getSeverityOrEventLevel());
        attributes.put("eventId", logEvent.getEventId());

        // Determine normalized severity based on source
        String severity = determineLogSeverity(logEvent.getSource(), logEvent.getSeverityOrEventLevel(), logEvent.getMessage());
        attributes.put("normalizedSeverity", severity);

        return new NormalizedEvent(
                eventId,
                timestamp,
                logEvent.getSource(),
                "system_log",
                severity,
                attributes,
                logEvent.getMessage()
        );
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