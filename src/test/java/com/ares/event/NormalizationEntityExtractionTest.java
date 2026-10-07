package com.ares.event;

import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.event.SystemLogCollector.LogEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
import org.pcap4j.packet.UnknownPacket;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.namednumber.IpVersion;
import org.pcap4j.packet.namednumber.TcpPort;
import org.pcap4j.packet.namednumber.UdpPort;
import org.pcap4j.packet.IpV4Rfc791Tos;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Covers the structured entity/header attributes that detection depends on. */
class NormalizationEntityExtractionTest {

    private final NormalizationService service = new NormalizationService();

    private static Inet4Address ip(String addr) throws Exception {
        return (Inet4Address) InetAddress.getByName(addr);
    }

    private static Packet tcpPacket(String src, String dst, int srcPort, int dstPort,
                                    boolean syn, boolean ack) throws Exception {
        Inet4Address s = ip(src);
        Inet4Address d = ip(dst);
        TcpPacket.Builder tcp = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) srcPort))
                .dstPort(TcpPort.getInstance((short) dstPort))
                .sequenceNumber(1).acknowledgmentNumber(0)
                .dataOffset((byte) 5).reserved((byte) 0)
                .urg(false).ack(ack).psh(false).rst(false).syn(syn).fin(false)
                .window((short) 1024).urgentPointer((short) 0)
                .srcAddr(s).dstAddr(d)
                .correctChecksumAtBuild(true).correctLengthAtBuild(true).paddingAtBuild(true);
        return ipv4(s, d, IpNumber.TCP, tcp);
    }

    private static Packet udpPacket(String src, String dst, int srcPort, int dstPort) throws Exception {
        Inet4Address s = ip(src);
        Inet4Address d = ip(dst);
        UdpPacket.Builder udp = new UdpPacket.Builder()
                .srcPort(UdpPort.getInstance((short) srcPort))
                .dstPort(UdpPort.getInstance((short) dstPort))
                .srcAddr(s).dstAddr(d)
                .payloadBuilder(new UnknownPacket.Builder().rawData(new byte[]{1, 2, 3}))
                .correctChecksumAtBuild(true).correctLengthAtBuild(true);
        return ipv4(s, d, IpNumber.UDP, udp);
    }

    private static Packet ipv4(Inet4Address src, Inet4Address dst, IpNumber proto, Packet.Builder payload) {
        return new IpV4Packet.Builder()
                .version(IpVersion.IPV4).tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .identification((short) 1).dontFragmentFlag(true).moreFragmentFlag(false)
                .fragmentOffset((short) 0).ttl((byte) 64).protocol(proto)
                .srcAddr(src).dstAddr(dst)
                .payloadBuilder(payload)
                .correctChecksumAtBuild(true).correctLengthAtBuild(true).paddingAtBuild(true)
                .build();
    }

    private NormalizedEvent normalize(Packet packet) {
        return service.normalizePacketEvent(new PacketCaptureAgent.PacketEvent(1_700_000_000_000L, packet));
    }

    @Test
    @DisplayName("TCP packets expose addresses, ports, protocol and SYN/ACK flags")
    void extractsTcpHeaders() throws Exception {
        Map<String, Object> a = normalize(tcpPacket("10.0.0.5", "10.0.1.9", 40000, 445, true, false)).getAttributes();

        assertAll(
                () -> assertEquals("10.0.0.5", a.get("srcIp")),
                () -> assertEquals("10.0.1.9", a.get("dstIp")),
                () -> assertEquals(40000, a.get("srcPort")),
                () -> assertEquals(445, a.get("dstPort")),
                () -> assertEquals("TCP", a.get("protocol")),
                () -> assertEquals(true, a.get("tcpSyn")),
                () -> assertEquals(false, a.get("tcpAck")),
                () -> assertEquals(true, a.get("hasPacketData")));
    }

    @Test
    @DisplayName("UDP packets expose addresses, ports and protocol")
    void extractsUdpHeaders() throws Exception {
        Map<String, Object> a = normalize(udpPacket("10.0.0.7", "10.0.0.2", 5353, 53)).getAttributes();

        assertAll(
                () -> assertEquals("UDP", a.get("protocol")),
                () -> assertEquals("10.0.0.7", a.get("srcIp")),
                () -> assertEquals(53, a.get("dstPort")),
                () -> assertFalse(a.containsKey("tcpSyn")));
    }

    @Test
    @DisplayName("collector-supplied fields become log attributes")
    void usesStructuredLogFields() {
        LogEvent log = new LogEvent(1L, "Windows Event Log", "Security", "Error", "4625",
                "An account failed to log on.",
                Map.of("host", "dc-01", "user", "alice", "srcIp", "10.0.2.15"));
        Map<String, Object> a = service.normalizeLogEvent(log).getAttributes();

        assertAll(
                () -> assertEquals("dc-01", a.get("host")),
                () -> assertEquals("alice", a.get("user")),
                () -> assertEquals("10.0.2.15", a.get("srcIp")));
    }

    @Test
    @DisplayName("entities are recovered from a Windows message when no fields are supplied")
    void parsesWindowsMessageFallback() {
        LogEvent log = new LogEvent(1L, "Windows Event Log", "Security", "Error", "4625",
                "Simulated Security event from source X with ID 4625 on ws-user-01 user=bob from 10.0.1.77");
        Map<String, Object> a = service.normalizeLogEvent(log).getAttributes();

        assertAll(
                () -> assertEquals("ws-user-01", a.get("host")),
                () -> assertEquals("bob", a.get("user")),
                () -> assertEquals("10.0.1.77", a.get("srcIp")));
    }

    @Test
    @DisplayName("entities are recovered from a syslog line when no fields are supplied")
    void parsesSyslogMessageFallback() {
        LogEvent log = new LogEvent(1L, "Syslog", "auth", "err", "-1",
                "<35>web-server-01 auth err: Failed password attempt for user=carol from 10.0.3.4");
        Map<String, Object> a = service.normalizeLogEvent(log).getAttributes();

        assertAll(
                () -> assertEquals("web-server-01", a.get("host")),
                () -> assertEquals("carol", a.get("user")),
                () -> assertEquals("10.0.3.4", a.get("srcIp")));
    }

    @Test
    @DisplayName("messages without entities leave the entity attributes unset")
    void noEntitiesNoAttributes() {
        LogEvent log = new LogEvent(1L, "custom", "n/a", "n/a", "1", "Heartbeat ok");
        Map<String, Object> a = service.normalizeLogEvent(log).getAttributes();

        assertAll(
                () -> assertNull(a.get("user")),
                () -> assertNull(a.get("srcIp")),
                () -> assertNull(a.get("host")));
    }
}
