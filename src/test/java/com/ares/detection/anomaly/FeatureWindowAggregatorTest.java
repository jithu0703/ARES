package com.ares.detection.anomaly;

import com.ares.detection.TestEvents;
import com.ares.event.NormalizationService.NormalizedEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static com.ares.detection.TestEvents.T0;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FeatureWindowAggregatorTest {

    /** Window length 60s; T0 is aligned to 60s so window boundaries are easy to reason about. */
    private final FeatureWindowAggregator aggregator = new FeatureWindowAggregator(60);

    private static final long W0 = (T0 / 60_000L) * 60_000L;

    @Test
    @DisplayName("a window stays open until an event from a later window arrives")
    void closesOnLaterEvent() {
        assertTrue(aggregator.add(TestEvents.tcp(W0 + 1_000, "10.0.0.1", "10.0.1.1", 80, false, true, 100)).isEmpty());
        assertTrue(aggregator.add(TestEvents.tcp(W0 + 59_000, "10.0.0.1", "10.0.1.1", 80, false, true, 100)).isEmpty());

        List<FeatureVector> closed = aggregator.add(
                TestEvents.tcp(W0 + 61_000, "10.0.0.1", "10.0.1.1", 80, false, true, 100));

        assertAll(
                () -> assertEquals(1, closed.size()),
                () -> assertEquals(W0, closed.get(0).windowStart()),
                () -> assertEquals(W0 + 60_000, closed.get(0).windowEnd()),
                () -> assertEquals(2.0, closed.get(0).value(FeatureVector.EVENT_COUNT)));
    }

    @Test
    @DisplayName("quiet entities are flushed when any other entity advances the clock")
    void flushesQuietEntities() {
        aggregator.add(TestEvents.tcp(W0 + 1_000, "10.0.0.1", "10.0.1.1", 80, false, true, 100));
        List<FeatureVector> closed = aggregator.add(
                TestEvents.tcp(W0 + 125_000, "10.0.0.2", "10.0.1.1", 80, false, true, 100));

        assertEquals(1, closed.size());
        assertEquals("10.0.0.1", closed.get(0).entity());
    }

    @Test
    @DisplayName("packet features: counts, bytes, distinct destinations/ports and SYN-only probes")
    void packetFeatures() {
        aggregator.add(TestEvents.tcp(W0 + 1, "10.0.0.1", "10.0.1.1", 22, true, false, 60));
        aggregator.add(TestEvents.tcp(W0 + 2, "10.0.0.1", "10.0.1.1", 80, true, false, 60));
        aggregator.add(TestEvents.tcp(W0 + 3, "10.0.0.1", "10.0.1.2", 80, true, true, 1000));
        aggregator.add(TestEvents.udp(W0 + 4, "10.0.0.1", "10.0.1.2", 53, 200));

        FeatureVector v = aggregator.flushAll().get(0);

        assertAll(
                () -> assertEquals("srcIp", v.entityType()),
                () -> assertEquals(4.0, v.value(FeatureVector.EVENT_COUNT)),
                () -> assertEquals(4.0, v.value(FeatureVector.PACKET_COUNT)),
                () -> assertEquals(1320.0, v.value(FeatureVector.BYTES)),
                () -> assertEquals(2.0, v.value(FeatureVector.DISTINCT_DST_IPS)),
                () -> assertEquals(3.0, v.value(FeatureVector.DISTINCT_DST_PORTS)),
                () -> assertEquals(2.0, v.value(FeatureVector.SYN_COUNT), "SYN+ACK is not a probe"),
                () -> assertEquals(0.0, v.value(FeatureVector.LOG_COUNT)));
    }

    @Test
    @DisplayName("log features: log count, distinct users and high-severity events")
    void logFeatures() {
        NormalizedEvent high = new NormalizedEvent("e1", W0 + 1, "Windows Event Log", "system_log", "high",
                Map.of("srcIp", "10.0.0.1", "user", "alice"), "x");
        NormalizedEvent low = new NormalizedEvent("e2", W0 + 2, "Windows Event Log", "system_log", "low",
                Map.of("srcIp", "10.0.0.1", "user", "bob"), "x");
        aggregator.add(high);
        aggregator.add(low);
        aggregator.add(TestEvents.windowsLog(W0 + 3, "4624", "10.0.0.1", "alice"));

        FeatureVector v = aggregator.flushAll().get(0);

        assertAll(
                () -> assertEquals(3.0, v.value(FeatureVector.LOG_COUNT)),
                () -> assertEquals(2.0, v.value(FeatureVector.DISTINCT_USERS)),
                () -> assertEquals(1.0, v.value(FeatureVector.HIGH_SEVERITY_COUNT)),
                () -> assertEquals(0.0, v.value(FeatureVector.PACKET_COUNT)));
    }

    @Test
    @DisplayName("entity falls back from srcIp to host to user; events with none are skipped")
    void entityFallback() {
        aggregator.add(TestEvents.syslog(W0 + 1, "m", null, "web-01"));
        aggregator.add(TestEvents.windowsLog(W0 + 2, "1", null, "alice"));
        aggregator.add(TestEvents.windowsLog(W0 + 3, "1", null, null));

        List<FeatureVector> vectors = aggregator.flushAll();

        assertAll(
                () -> assertEquals(2, vectors.size()),
                () -> assertEquals("host", vectors.get(0).entityType()),
                () -> assertEquals("web-01", vectors.get(0).entity()),
                () -> assertEquals("user", vectors.get(1).entityType()));
    }

    @Test
    @DisplayName("late events are dropped and counted, not folded into a newer window")
    void lateEventsDropped() {
        aggregator.add(TestEvents.tcp(W0 + 130_000, "10.0.0.1", "10.0.1.1", 80, false, true, 100));
        List<FeatureVector> closed = aggregator.add(
                TestEvents.tcp(W0 + 10_000, "10.0.0.1", "10.0.1.1", 80, false, true, 100));

        assertAll(
                () -> assertTrue(closed.isEmpty()),
                () -> assertEquals(1, aggregator.lateEventsDropped()),
                () -> assertEquals(1.0, aggregator.flushAll().get(0).value(FeatureVector.EVENT_COUNT)));
    }

    @Test
    @DisplayName("flushAll empties the aggregator")
    void flushAllEmpties() {
        aggregator.add(TestEvents.tcp(W0 + 1, "10.0.0.1", "10.0.1.1", 80, false, true, 100));
        assertEquals(1, aggregator.flushAll().size());
        assertTrue(aggregator.flushAll().isEmpty());
    }

    @Test
    @DisplayName("evidence ids are sampled and capped")
    void sampleIdsCapped() {
        List<NormalizedEvent> events = new ArrayList<>();
        for (int i = 0; i < 50; i++) {
            events.add(TestEvents.tcp(W0 + i, "10.0.0.1", "10.0.1.1", 80, false, true, 100));
            aggregator.add(events.get(i));
        }
        FeatureVector v = aggregator.flushAll().get(0);

        assertEquals(FeatureWindowAggregator.MAX_SAMPLE_IDS, v.sampleEventIds().size());
        assertEquals(events.get(0).getEventId(), v.sampleEventIds().get(0));
    }

    @Test
    @DisplayName("the distinct-value sets are capped")
    void distinctSetsCapped() {
        for (int port = 0; port < FeatureWindowAggregator.MAX_DISTINCT + 1000; port++) {
            aggregator.add(TestEvents.tcp(W0 + 1, "10.0.0.1", "10.0.1.1", port, true, false, 60));
        }
        assertEquals((double) FeatureWindowAggregator.MAX_DISTINCT,
                aggregator.flushAll().get(0).value(FeatureVector.DISTINCT_DST_PORTS));
    }

    @Test
    @DisplayName("invalid window lengths and malformed vectors are rejected")
    void validation() {
        assertAll(
                () -> assertThrows(IllegalArgumentException.class, () -> new FeatureWindowAggregator(0)),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> new FeatureVector("srcIp", "x", 0, 1, new double[2], List.of())),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> Vectors.events("x", 0, 1).value("nope")));
    }
}
