package com.ares.event;

import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.event.SystemLogCollector.LogEvent;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NormalizationLimitsTest {

    private static NormalizationService service(int maxText, int maxFields) {
        return new NormalizationService(ConfigFactory.parseString(
                "ares.event.normalization { maxTextLength = " + maxText + ", maxFields = " + maxFields + " }")
                .withFallback(ConfigFactory.load()));
    }

    @Test
    @DisplayName("oversized log text is cut everywhere it is kept, and entities are still read from the head")
    void longTextIsCapped() {
        String message = "failed logon user=alice from 203.0.113.5 " + "x".repeat(10_000);
        LogEvent log = new LogEvent(1L, "Syslog", "auth", "err", "e".repeat(500), message,
                Map.of("note", "n".repeat(500)));

        NormalizedEvent event = service(100, 32).normalizeLogEvent(log);

        assertAll(
                () -> assertEquals(100, event.getRawData().length()),
                () -> assertEquals(100, ((String) event.getAttributes().get("eventId")).length()),
                () -> assertEquals(100, ((String) event.getAttributes().get("note")).length()),
                () -> assertEquals("alice", event.getAttributes().get("user")),
                () -> assertEquals("203.0.113.5", event.getAttributes().get("srcIp")));
    }

    @Test
    @DisplayName("an address that sits past the cap is not read from the message")
    void textPastTheCapIsNotParsed() {
        LogEvent log = new LogEvent(1L, "Syslog", "auth", "err", "1", "x".repeat(200) + " from 203.0.113.5");

        assertTrue(!service(100, 32).normalizeLogEvent(log).getAttributes().containsKey("srcIp"));
    }

    @Test
    @DisplayName("only the first maxFields structured fields are kept")
    void fieldCountIsCapped() {
        Map<String, String> fields = new LinkedHashMap<>();
        for (int i = 0; i < 100; i++) {
            fields.put("k" + i, "v");
        }
        LogEvent log = new LogEvent(1L, "Syslog", "auth", "info", "1", "hello", fields);

        long kept = service(4096, 5).normalizeLogEvent(log).getAttributes().keySet().stream()
                .filter(k -> k.startsWith("k") && Character.isDigit(k.charAt(1))).count();

        assertEquals(5, kept);
    }

    @Test
    @DisplayName("normal events pass through unchanged under the default limits, and bad limits are rejected")
    void defaultsAndValidation() {
        LogEvent log = new LogEvent(1L, "Syslog", "auth", "info", "1", "user=bob ok");
        assertEquals("user=bob ok", new NormalizationService().normalizeLogEvent(log).getRawData());
        assertThrows(IllegalArgumentException.class, () -> service(0, 5));
    }
}
