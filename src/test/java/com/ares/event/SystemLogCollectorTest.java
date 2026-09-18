package com.ares.event;

import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.event.SystemLogCollector.LogEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SystemLogCollectorTest {

    private static final Set<String> WINDOWS_LEVELS = Set.of("Information", "Warning", "Error", "Critical");
    private static final Set<String> WINDOWS_LOG_TYPES = Set.of("Security", "System", "Application");

    /** Collects whatever the collector emits on its first polling pass. */
    private List<LogEvent> collectFirstPass(int maxEvents) throws InterruptedException {
        SystemLogCollector collector = new SystemLogCollector();
        List<LogEvent> events = new ArrayList<>();
        try {
            collector.start();
            for (int i = 0; i < maxEvents; i++) {
                LogEvent event = collector.getLogEvent(5000);
                if (event == null) {
                    break;
                }
                events.add(event);
            }
        } finally {
            collector.stop();
        }
        return events;
    }

    /**
     * Regression test. collectWindowsEventLogs passed the event provider name
     * (e.g. "Microsoft-Windows-Security-Auditing") in the severity/event-level
     * argument, so every Windows event carried a provider string where its level
     * belonged and normalization had no real severity to work from.
     */
    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("Windows events carry an event level, not a provider name")
    void windowsEventsCarryAnEventLevel() throws InterruptedException {
        List<LogEvent> events = collectFirstPass(2);
        assertFalse(events.isEmpty(), "collector produced no events");

        LogEvent windows = events.stream()
                .filter(e -> "Windows Event Log".equals(e.getSource()))
                .findFirst()
                .orElse(null);
        assertNotNull(windows, "no Windows Event Log entry was collected");

        String level = windows.getSeverityOrEventLevel();
        assertAll(
                () -> assertTrue(WINDOWS_LEVELS.contains(level),
                        "expected a Windows event level, got: " + level),
                () -> assertFalse(level.startsWith("Microsoft-Windows-"),
                        "provider name leaked into the event level field: " + level),
                () -> assertTrue(WINDOWS_LOG_TYPES.contains(windows.getFacilityOrLogType()),
                        "unexpected log type: " + windows.getFacilityOrLogType()),
                () -> assertTrue(windows.getMessage().contains("Microsoft-Windows-"),
                        "the provider should still be visible in the message: " + windows.getMessage()));
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("collected Windows events normalize to a valid severity")
    void collectedWindowsEventsNormalize() throws InterruptedException {
        List<LogEvent> events = collectFirstPass(2);
        LogEvent windows = events.stream()
                .filter(e -> "Windows Event Log".equals(e.getSource()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("no Windows Event Log entry was collected"));

        NormalizedEvent normalized = new NormalizationService().normalizeLogEvent(windows);

        assertAll(
                () -> assertTrue(Set.of("low", "medium", "high").contains(normalized.getSeverity()),
                        "unexpected severity: " + normalized.getSeverity()),
                () -> assertEquals("system_log", normalized.getType()),
                () -> assertEquals(windows.getTimestamp(), normalized.getTimestamp()));
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("syslog entries are emitted in RFC 3164 priority form")
    void syslogEntriesUsePriorityForm() throws InterruptedException {
        List<LogEvent> events = collectFirstPass(2);

        LogEvent syslog = events.stream()
                .filter(e -> "Syslog".equals(e.getSource()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("no syslog entry was collected"));

        assertAll(
                () -> assertTrue(syslog.getMessage().matches("^<\\d+>.*"),
                        "expected a <priority> prefix, got: " + syslog.getMessage()),
                () -> assertEquals("-1", syslog.getEventId()));
    }

    @Test
    @DisplayName("stop() is safe before the collector has ever started")
    void stopBeforeStartIsSafe() {
        new SystemLogCollector().stop();
    }

    @Test
    @DisplayName("LogEvent exposes the values it was constructed with")
    void logEventRoundTripsItsFields() {
        LogEvent event = new LogEvent(42L, "Syslog", "auth", "crit", "-1", "Failed password attempt");

        assertAll(
                () -> assertEquals(42L, event.getTimestamp()),
                () -> assertEquals("Syslog", event.getSource()),
                () -> assertEquals("auth", event.getFacilityOrLogType()),
                () -> assertEquals("crit", event.getSeverityOrEventLevel()),
                () -> assertEquals("-1", event.getEventId()),
                () -> assertEquals("Failed password attempt", event.getMessage()));
    }

    @Test
    @DisplayName("LogEvent.toString truncates long messages")
    void logEventToStringTruncatesLongMessages() {
        String longMessage = "x".repeat(120);
        LogEvent event = new LogEvent(1L, "Syslog", "kern", "info", "-1", longMessage);

        String rendered = event.toString();
        assertAll(
                () -> assertTrue(rendered.contains("..."), "expected truncation marker in: " + rendered),
                () -> assertFalse(rendered.contains(longMessage), "full message should not be rendered"));
    }
}
