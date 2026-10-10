package com.ares.detection.sequence;

import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.ares.event.NormalizationService.NormalizedEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.ares.detection.TestEvents.T0;
import static com.ares.detection.TestEvents.tcp;
import static com.ares.detection.TestEvents.windowsLog;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SequenceAnomalyDetectorTest {

    private static SequenceConfig config(long minTransitions) {
        return new SequenceConfig(true, 4, 7.0, minTransitions, 0.1, 0.1, 500, 1000, 300);
    }

    /** A client that habitually does web (443) then mail (25) then web again. */
    private static List<NormalizedEvent> routine(String client, long start, int rounds) {
        List<NormalizedEvent> out = new ArrayList<>();
        long t = start;
        for (int i = 0; i < rounds; i++) {
            out.add(tcp(t += 100, client, "10.0.10.5", 443, true, false, 60));
            out.add(tcp(t += 100, client, "10.0.10.6", 25, true, false, 60));
        }
        return out;
    }

    private static List<Alert> feed(SequenceAnomalyDetector d, List<NormalizedEvent> events) {
        List<Alert> out = new ArrayList<>();
        events.forEach(e -> out.addAll(d.process(e)));
        return out;
    }

    @Test
    @DisplayName("habitual behaviour, however often repeated, raises nothing")
    void routineIsQuiet() {
        SequenceAnomalyDetector d = new SequenceAnomalyDetector(config(100));

        assertTrue(feed(d, routine("10.0.20.5", T0, 500)).isEmpty());
        assertTrue(d.learned() > 900);
    }

    @Test
    @DisplayName("an entity that suddenly walks through an order of services nobody uses alerts once")
    void unusualOrderAlerts() {
        SequenceAnomalyDetector d = new SequenceAnomalyDetector(config(100));
        feed(d, routine("10.0.20.5", T0, 300));
        feed(d, routine("10.0.20.6", T0, 300));

        List<NormalizedEvent> odd = new ArrayList<>();
        int[] ports = {3389, 22, 445, 23, 135, 139, 88, 389, 3306, 1433, 5432, 21};
        long t = T0 + 10_000_000;
        for (int p : ports) {
            odd.add(tcp(t += 100, "203.0.113.50", "10.0.10.9", p, true, false, 60));
        }
        List<Alert> alerts = feed(d, odd);

        assertEquals(1, alerts.size(), "one alert, then the cooldown holds");
        Alert a = alerts.get(0);
        assertAll(
                () -> assertEquals("SEQ-001", a.ruleId()),
                () -> assertEquals("sequence", a.detector()),
                () -> assertEquals("203.0.113.50", a.entities().get("srcIp")),
                () -> assertTrue(a.score() >= 7.0),
                () -> assertTrue(a.severity().atLeast(Severity.MEDIUM)));
    }

    @Test
    @DisplayName("nothing alerts before the model has learned enough")
    void coldModelStaysQuiet() {
        SequenceAnomalyDetector d = new SequenceAnomalyDetector(config(100_000));
        feed(d, routine("10.0.20.5", T0, 50));

        List<NormalizedEvent> odd = new ArrayList<>();
        long t = T0 + 1_000_000;
        for (int p : new int[]{3389, 22, 445, 23, 135, 139, 88, 389}) {
            odd.add(tcp(t += 100, "203.0.113.50", "10.0.10.9", p, true, false, 60));
        }
        assertTrue(feed(d, odd).isEmpty());
    }

    @Test
    @DisplayName("an intruder's sequence is learned only slowly: it is still flagged when repeated a few times")
    void repetitionDoesNotLaunderAnAttack() {
        SequenceAnomalyDetector d = new SequenceAnomalyDetector(config(100));
        feed(d, routine("10.0.20.5", T0, 400));

        long t = T0 + 10_000_000;
        int alerted = 0;
        for (int round = 0; round < 5; round++) {
            t += 400_000; // past the cooldown
            for (int p : new int[]{3389, 22, 445, 23, 135, 139}) {
                alerted += d.process(tcp(t += 100, "203.0.113.50", "10.0.10.9", p, true, false, 60)).size();
            }
        }
        assertTrue(alerted >= 2, "still flagged on repetition, alerts: " + alerted);
    }

    @Test
    @DisplayName("log events are sequenced by event id, per user when there is no address")
    void logSequences() {
        SequenceAnomalyDetector d = new SequenceAnomalyDetector(config(50));
        long t = T0;
        for (int i = 0; i < 200; i++) {
            d.process(windowsLog(t += 100, "4624", null, "alice"));
            d.process(windowsLog(t += 100, "4634", null, "alice"));
        }
        List<Alert> alerts = new ArrayList<>();
        for (String id : new String[]{"4698", "4720", "4728", "1102", "4688", "4672", "4648"}) {
            alerts.addAll(d.process(windowsLog(t += 100, id, null, "mallory")));
        }
        assertEquals(1, alerts.size());
        assertEquals("mallory", alerts.get(0).entities().get("user"));
    }

    @Test
    @DisplayName("events with no entity are ignored")
    void noEntityIgnored() {
        SequenceAnomalyDetector d = new SequenceAnomalyDetector(config(1));
        assertTrue(d.process(windowsLog(T0, "4624", null, null)).isEmpty());
        assertEquals(0, d.learned());
    }

    @Test
    @DisplayName("symbols and tracked entities are bounded")
    void memoryIsBounded() {
        MarkovModel model = new MarkovModel(0.1, 5);
        for (int i = 0; i < 100; i++) {
            model.intern("sym" + i);
        }
        assertEquals(5, model.symbolCount());
        assertEquals(MarkovModel.OVERFLOW, model.intern("brand-new"));

        SequenceConfig tiny = new SequenceConfig(true, 4, 7.0, 1, 0.1, 0.1, 10, 2, 300);
        SequenceAnomalyDetector d = new SequenceAnomalyDetector(tiny);
        for (int i = 0; i < 50; i++) {
            d.process(tcp(T0 + i, "10.0.0." + i, "10.0.10.5", 443, true, false, 60));
            d.process(tcp(T0 + i, "10.0.0." + i, "10.0.10.5", 25, true, false, 60));
        }
        assertTrue(d.symbolCount() <= 10);
    }

    @Test
    @DisplayName("surprisal is low for habitual transitions and high for unseen ones")
    void surprisal() {
        MarkovModel m = new MarkovModel(0.1, 100);
        for (int i = 0; i < 1000; i++) {
            m.learn(m.intern("a"), m.intern("b"), 1);
        }
        m.intern("c");
        assertAll(
                () -> assertTrue(m.surprisal("a", "b") < 0.1),
                () -> assertTrue(m.surprisal("a", "c") > 10),
                () -> assertTrue(m.surprisal("never-seen", "b") > 6, "an unknown predecessor tells nothing"));
    }

    @Test
    @DisplayName("config is validated and loads from the default configuration (off)")
    void configValidation() {
        assertTrue(!SequenceConfig.load().enabled());
        assertThrows(IllegalArgumentException.class, () -> new SequenceConfig(true, 0, 6, 1, 0.1, 0.1, 10, 10, 0));
        assertThrows(IllegalArgumentException.class, () -> new SequenceConfig(true, 4, 6, 1, 0.1, 2, 10, 10, 0));
        assertThrows(IllegalArgumentException.class, () -> new SequenceConfig(true, 4, 6, 1, 0.1, 0.1, 1, 10, 0));
    }
}
