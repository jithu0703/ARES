package com.ares.detection;

import com.ares.event.NormalizationService.NormalizedEvent;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/** Builders for synthetic normalized events used across detection tests. */
public final class TestEvents {

    public static final long T0 = 1_700_000_000_000L;
    private static final AtomicLong IDS = new AtomicLong();

    private TestEvents() {
    }

    public static NormalizedEvent log(long ts, String eventId, String message, Map<String, Object> extra) {
        Map<String, Object> attrs = new HashMap<>(extra);
        attrs.put("eventId", eventId);
        return new NormalizedEvent("log_" + IDS.incrementAndGet(), ts, "Windows Event Log", "system_log",
                "low", attrs, message);
    }

    public static NormalizedEvent windowsLog(long ts, String eventId, String srcIp, String user) {
        Map<String, Object> attrs = new HashMap<>();
        if (srcIp != null) {
            attrs.put("srcIp", srcIp);
        }
        if (user != null) {
            attrs.put("user", user);
        }
        return log(ts, eventId, "Simulated event " + eventId, attrs);
    }

    public static NormalizedEvent syslog(long ts, String message, String srcIp, String host) {
        Map<String, Object> attrs = new HashMap<>();
        attrs.put("eventId", "-1");
        if (srcIp != null) {
            attrs.put("srcIp", srcIp);
        }
        if (host != null) {
            attrs.put("host", host);
        }
        return new NormalizedEvent("log_" + IDS.incrementAndGet(), ts, "Syslog", "system_log", "medium",
                attrs, message);
    }

    public static NormalizedEvent tcp(long ts, String srcIp, String dstIp, int dstPort, boolean syn, boolean ack,
                                      int length) {
        Map<String, Object> attrs = new HashMap<>();
        attrs.put("srcIp", srcIp);
        attrs.put("dstIp", dstIp);
        attrs.put("srcPort", 40000);
        attrs.put("dstPort", dstPort);
        attrs.put("protocol", "TCP");
        attrs.put("tcpSyn", syn);
        attrs.put("tcpAck", ack);
        attrs.put("packetLength", length);
        return new NormalizedEvent("pkt_" + IDS.incrementAndGet(), ts, "packet_capture", "network_packet",
                "low", attrs, "tcp");
    }

    public static NormalizedEvent udp(long ts, String srcIp, String dstIp, int dstPort, int length) {
        Map<String, Object> attrs = new HashMap<>();
        attrs.put("srcIp", srcIp);
        attrs.put("dstIp", dstIp);
        attrs.put("dstPort", dstPort);
        attrs.put("protocol", "UDP");
        attrs.put("packetLength", length);
        return new NormalizedEvent("pkt_" + IDS.incrementAndGet(), ts, "packet_capture", "network_packet",
                "low", attrs, "udp");
    }
}
