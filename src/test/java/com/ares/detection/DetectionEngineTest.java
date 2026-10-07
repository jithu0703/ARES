package com.ares.detection;

import com.ares.detection.correlation.AlertCorrelator;
import com.ares.detection.correlation.EntityResolver;
import com.ares.detection.correlation.Incident;
import com.ares.detection.rule.Condition;
import com.ares.detection.rule.Rule;
import com.ares.detection.rule.RuleDetector;
import com.ares.event.NormalizationService.NormalizedEvent;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.ares.detection.TestEvents.T0;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DetectionEngineTest {

    private static final class Recorder implements DetectionEngine.Listener {
        final List<Alert> alerts = new ArrayList<>();
        final List<Incident> incidents = new ArrayList<>();

        @Override
        public void onAlert(Alert alert) {
            alerts.add(alert);
        }

        @Override
        public void onIncident(Incident incident) {
            incidents.add(incident);
        }
    }

    private static DetectionConfig config(String overrides) {
        return DetectionConfig.from(ConfigFactory.parseString(overrides).withFallback(ConfigFactory.load()));
    }

    @Test
    @DisplayName("related alerts from different detectors are correlated into an incident")
    void endToEndCorrelation() {
        Recorder recorder = new Recorder();
        DetectionEngine engine = DetectionEngine.fromConfig(config(""), new EntityResolver(), recorder);

        for (int i = 0; i < 5; i++) {
            engine.process(TestEvents.windowsLog(T0 + i * 1000L, "4625", "10.0.0.9", "alice"));
        }
        engine.process(TestEvents.windowsLog(T0 + 10_000, "4720", "10.0.0.9", "alice"));

        assertAll(
                () -> assertEquals(2, recorder.alerts.size(), "AUTH-001 burst and HOST-002"),
                () -> assertFalse(recorder.incidents.isEmpty()),
                () -> assertEquals(2, recorder.incidents.get(recorder.incidents.size() - 1).alertCount()),
                () -> assertEquals(Severity.HIGH, recorder.incidents.get(0).severity()),
                () -> assertEquals(6, engine.stats().events()),
                () -> assertEquals(2, engine.stats().alerts()),
                () -> assertEquals(1, engine.stats().incidentUpdates()));
    }

    @Test
    @DisplayName("the rule and anomaly switches in the configuration are honoured")
    void switchesHonoured() {
        DetectionEngine noRules = DetectionEngine.fromConfig(
                config("ares.detection.rule.enabled = false"), new EntityResolver(), new Recorder());
        DetectionEngine noAnomaly = DetectionEngine.fromConfig(
                config("ares.detection.anomaly.enabled = false"), new EntityResolver(), new Recorder());

        assertAll(
                () -> assertEquals(0, noRules.stats().enabledRules()),
                () -> assertTrue(noRules.process(TestEvents.windowsLog(T0, "4720", "10.0.0.1", "a")).isEmpty()),
                () -> assertFalse(noRules.reloadRules()),
                () -> assertTrue(noAnomaly.stats().enabledRules() > 0),
                () -> assertEquals(1, noAnomaly.process(TestEvents.windowsLog(T0, "4720", "10.0.0.1", "a")).size()));
    }

    @Test
    @DisplayName("a throwing listener does not stop alert processing or correlation")
    void listenerFailureIsolated() {
        List<Incident> incidents = new ArrayList<>();
        DetectionEngine.Listener bad = new DetectionEngine.Listener() {
            @Override
            public void onAlert(Alert alert) {
                throw new IllegalStateException("boom");
            }

            @Override
            public void onIncident(Incident incident) {
                incidents.add(incident);
            }
        };
        DetectionEngine engine = DetectionEngine.fromConfig(config(""), new EntityResolver(), bad);

        engine.process(TestEvents.windowsLog(T0, "4720", "10.0.0.1", "alice"));
        engine.process(TestEvents.windowsLog(T0 + 1000, "4719", "10.0.0.1", "alice"));

        assertAll(
                () -> assertEquals(2, engine.stats().alerts()),
                () -> assertEquals(1, incidents.size(), "correlation still ran"));
    }

    @Test
    @DisplayName("a throwing detector is isolated and later events still work")
    void detectorFailureIsolated() {
        Rule rule = new Rule("R", "r", "", Severity.LOW, List.of(), true,
                List.of(new Condition("type", Condition.Op.EQ, "system_log")), null);
        int[] calls = {0};
        RuleDetector flaky = new RuleDetector(List.of(rule)) {
            @Override
            public List<Alert> process(NormalizedEvent event) {
                if (calls[0]++ == 0) {
                    throw new IllegalStateException("bad event");
                }
                return super.process(event);
            }
        };
        Recorder recorder = new Recorder();
        DetectionConfig cfg = config("");
        DetectionEngine engine = new DetectionEngine(cfg, flaky, null,
                AlertCorrelator.fromConfig(cfg, new EntityResolver()), recorder);

        assertTrue(engine.process(TestEvents.windowsLog(T0, "1", "10.0.0.1", "a")).isEmpty());
        assertEquals(1, engine.process(TestEvents.windowsLog(T0 + 1, "1", "10.0.0.1", "a")).size());
        assertEquals(2, engine.stats().events());
    }

    @Test
    @DisplayName("a failed rule reload keeps the previous rules")
    void failedReloadKeepsRules() {
        Rule rule = new Rule("R", "r", "", Severity.LOW, List.of(), true,
                List.of(new Condition("type", Condition.Op.EQ, "system_log")), null);
        DetectionConfig cfg = config("ares.detection.rule.rulesResource = \"rules/does-not-exist.conf\"");
        DetectionEngine engine = new DetectionEngine(cfg, new RuleDetector(List.of(rule)), null,
                AlertCorrelator.fromConfig(cfg, new EntityResolver()), new Recorder());

        assertFalse(engine.reloadRules());
        assertEquals(1, engine.stats().enabledRules());
        assertEquals(1, engine.process(TestEvents.windowsLog(T0, "1", "10.0.0.1", "a")).size());
    }

    @Test
    @DisplayName("a successful reload applies the configured rule resource")
    void reloadApplies() {
        DetectionConfig cfg = config("");
        Rule only = new Rule("ONLY", "o", "", Severity.LOW, List.of(), true,
                List.of(new Condition("type", Condition.Op.EQ, "system_log")), null);
        DetectionEngine engine = new DetectionEngine(cfg, new RuleDetector(List.of(only)), null,
                AlertCorrelator.fromConfig(cfg, new EntityResolver()), new Recorder());
        assertEquals(1, engine.stats().enabledRules());

        assertTrue(engine.reloadRules());
        assertTrue(engine.stats().enabledRules() > 1, "default rule set is larger than the single test rule");
    }

    @Test
    @DisplayName("flush publishes alerts from the still-open anomaly window")
    void flushPublishes() {
        DetectionConfig cfg = config("""
                ares.detection.anomaly.windowSize = 10
                ares.detection.anomaly.warmupWindows = 5
                ares.detection.rule.enabled = false
                """);
        Recorder recorder = new Recorder();
        DetectionEngine engine = DetectionEngine.fromConfig(cfg, new EntityResolver(), recorder);

        long w0 = (T0 / 10_000L) * 10_000L;
        for (int w = 0; w < 8; w++) {
            for (int p = 0; p < 4 + w % 2; p++) {
                engine.process(TestEvents.tcp(w0 + w * 10_000L + p, "10.0.0.5", "10.0.1.1", 80, false, true, 500));
            }
        }
        for (int p = 0; p < 400; p++) {
            engine.process(TestEvents.tcp(w0 + 8 * 10_000L + p, "10.0.0.5", "10.0.1.1", 1000 + p, true, false, 60));
        }
        assertTrue(recorder.alerts.isEmpty());

        assertFalse(engine.flush().isEmpty());
        assertFalse(recorder.alerts.isEmpty());
        assertTrue(engine.flush().isEmpty());
    }
}
