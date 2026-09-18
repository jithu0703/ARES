package com.ares.event;

import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.event.SystemLogCollector.LogEvent;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.pcap4j.packet.Packet;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class NormalizationServiceTest {

    private NormalizationService service;

    @BeforeEach
    void setUp() {
        service = new NormalizationService();
    }

    private static LogEvent windowsEvent(String level, String message) {
        return new LogEvent(1_700_000_000_000L, "Windows Event Log", "Security", level, "4625", message);
    }

    private static LogEvent syslogEvent(String severity, String message) {
        return new LogEvent(1_700_000_000_000L, "Syslog", "auth", severity, "-1", message);
    }

    /**
     * Regression test. SystemLogCollector emits the source as "Windows Event Log",
     * but determineLogSeverity compared it against "windows_event_log", so the
     * Windows branch never ran and every Windows event fell through to the
     * keyword-matching fallback.
     */
    @ParameterizedTest
    @CsvSource({
            "Critical,    high",
            "Error,       high",
            "Warning,     medium",
            "Information, low",
            "Verbose,     low"
    })
    @DisplayName("Windows event levels map to normalized severities")
    void mapsWindowsEventLevels(String level, String expectedSeverity) {
        NormalizedEvent event = service.normalizeLogEvent(windowsEvent(level, "Routine activity recorded."));
        assertEquals(expectedSeverity, event.getSeverity());
    }

    /**
     * The sharpest form of the regression above: an informational Windows event
     * whose text happens to contain "failed". Under the old code the Windows
     * branch was skipped and the fallback's keyword match escalated this to
     * "high". The level must win over the message text.
     */
    @Test
    @DisplayName("Windows level takes precedence over keywords in the message")
    void windowsLevelBeatsMessageKeywords() {
        NormalizedEvent event = service.normalizeLogEvent(
                windowsEvent("Information", "An account failed to log on."));
        assertEquals("low", event.getSeverity(),
                "an Information-level event must not be escalated by message keywords");
    }

    @Test
    @DisplayName("snake_case source labels are accepted alongside display labels")
    void acceptsCanonicalSourceSpelling() {
        LogEvent wireForm = new LogEvent(1L, "windows_event_log", "Security", "Error", "4625", "n/a");
        assertEquals("high", service.normalizeLogEvent(wireForm).getSeverity());
    }

    @ParameterizedTest
    @CsvSource({
            "emerg,   high",
            "alert,   high",
            "crit,    high",
            "err,     medium",
            "warning, medium",
            "notice,  low",
            "info,    low",
            "debug,   low"
    })
    @DisplayName("syslog severities map to normalized severities")
    void mapsSyslogSeverities(String severity, String expectedSeverity) {
        NormalizedEvent event = service.normalizeLogEvent(syslogEvent(severity, "Service started"));
        assertEquals(expectedSeverity, event.getSeverity());
    }

    @Test
    @DisplayName("unknown sources fall back to keyword heuristics")
    void unknownSourceUsesKeywordFallback() {
        LogEvent intrusion = new LogEvent(1L, "custom-appliance", "n/a", "n/a", "1", "Possible intrusion detected");
        LogEvent attempt = new LogEvent(1L, "custom-appliance", "n/a", "n/a", "2", "Unauthorized attempt logged");
        LogEvent routine = new LogEvent(1L, "custom-appliance", "n/a", "n/a", "3", "Heartbeat ok");

        assertAll(
                () -> assertEquals("high", service.normalizeLogEvent(intrusion).getSeverity()),
                () -> assertEquals("medium", service.normalizeLogEvent(attempt).getSeverity()),
                () -> assertEquals("low", service.normalizeLogEvent(routine).getSeverity()));
    }

    @Test
    @DisplayName("normalized log events preserve identity and raw data")
    void preservesLogEventMetadata() {
        LogEvent source = windowsEvent("Error", "An account failed to log on.");
        NormalizedEvent event = service.normalizeLogEvent(source);

        assertAll(
                () -> assertNotNull(event.getEventId()),
                () -> assertTrue(event.getEventId().startsWith("log_"), "id was " + event.getEventId()),
                () -> assertEquals(source.getTimestamp(), event.getTimestamp()),
                () -> assertEquals("Windows Event Log", event.getSource()),
                () -> assertEquals("system_log", event.getType()),
                () -> assertEquals(source.getMessage(), event.getRawData()),
                () -> assertEquals("Security", event.getAttributes().get("facilityOrLogType")),
                () -> assertEquals("4625", event.getAttributes().get("eventId")));
    }

    @ParameterizedTest
    @CsvSource({
            "1600, medium",
            "1501, medium",
            "1500, low",
            "800,  low",
            "32,   low"
    })
    @DisplayName("packet severity is derived from frame length")
    void mapsPacketSeverityByLength(int length, String expectedSeverity) {
        Packet packet = mock(Packet.class);
        when(packet.length()).thenReturn(length);

        PacketCaptureAgent.PacketEvent packetEvent =
                new PacketCaptureAgent.PacketEvent(1_700_000_000_000L, packet);

        NormalizedEvent event = service.normalizePacketEvent(packetEvent);

        assertAll(
                () -> assertEquals(expectedSeverity, event.getSeverity()),
                () -> assertEquals("packet_capture", event.getSource()),
                () -> assertEquals("network_packet", event.getType()),
                () -> assertEquals(length, event.getAttributes().get("packetLength")),
                () -> assertTrue(event.getEventId().startsWith("pkt_"), "id was " + event.getEventId()));
    }
}
