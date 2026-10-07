package com.ares.detection;

import com.ares.detection.correlation.Incident;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CompositeListenerTest {

    private static Incident incident() {
        return new Incident("inc", Set.of("ip:x"), 0, 1, Severity.LOW, List.of(), 0, Set.of(), Set.of(), true);
    }

    private static Alert alert() {
        return Alert.create(0, "rule", "R", Severity.LOW, 1, "d", Map.of(), List.of());
    }

    private static DetectionEngine.Listener recording(String name, List<String> log) {
        return new DetectionEngine.Listener() {
            @Override
            public void onAlert(Alert a) {
                log.add(name + ":alert");
            }

            @Override
            public void onIncident(Incident i) {
                log.add(name + ":incident");
            }
        };
    }

    @Test
    @DisplayName("listeners are called in the given order")
    void callsInOrder() {
        List<String> log = new ArrayList<>();
        CompositeListener composite = new CompositeListener(recording("a", log), recording("b", log));

        composite.onAlert(alert());
        composite.onIncident(incident());

        assertEquals(List.of("a:alert", "b:alert", "a:incident", "b:incident"), log);
    }

    @Test
    @DisplayName("a throwing listener does not stop the ones after it")
    void failureIsolated() {
        List<String> log = new ArrayList<>();
        DetectionEngine.Listener bad = new DetectionEngine.Listener() {
            @Override
            public void onAlert(Alert a) {
                throw new IllegalStateException("boom");
            }

            @Override
            public void onIncident(Incident i) {
                throw new IllegalStateException("boom");
            }
        };
        CompositeListener composite = new CompositeListener(recording("a", log), bad, recording("c", log));

        composite.onAlert(alert());
        composite.onIncident(incident());

        assertEquals(List.of("a:alert", "c:alert", "a:incident", "c:incident"), log);
    }
}
