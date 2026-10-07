package com.ares.detection;

import akka.actor.testkit.typed.javadsl.ActorTestKit;
import akka.actor.testkit.typed.javadsl.TestProbe;
import akka.actor.typed.ActorRef;
import com.ares.detection.correlation.EntityResolver;
import com.ares.detection.correlation.Incident;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static com.ares.detection.TestEvents.T0;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs the pipeline in a real actor system. This is also the first test to exercise Akka's own
 * {@code reference.conf} on the classpath, i.e. proof the actor system boots in this project.
 */
class DetectionPipelineTest {

    private static final ActorTestKit testKit = ActorTestKit.create();

    @AfterAll
    static void tearDown() {
        testKit.shutdownTestKit();
    }

    private static final class Recorder implements DetectionEngine.Listener {
        final List<Alert> alerts = new CopyOnWriteArrayList<>();
        final List<Incident> incidents = new CopyOnWriteArrayList<>();

        @Override
        public void onAlert(Alert alert) {
            alerts.add(alert);
        }

        @Override
        public void onIncident(Incident incident) {
            incidents.add(incident);
        }
    }

    private static DetectionEngine.Stats stats(ActorRef<DetectionPipeline.Command> pipeline,
                                               TestProbe<DetectionEngine.Stats> probe) {
        pipeline.tell(new DetectionPipeline.GetStats(probe.getRef()));
        return probe.receiveMessage();
    }

    @Test
    @DisplayName("events sent to the actor are analysed in order and reported to the listener")
    void analysesEvents() {
        Recorder recorder = new Recorder();
        ActorRef<DetectionPipeline.Command> pipeline = testKit.spawn(
                DetectionPipeline.create(DetectionConfig.load(), new EntityResolver(), recorder));
        TestProbe<DetectionEngine.Stats> probe = testKit.createTestProbe();

        for (int i = 0; i < 5; i++) {
            pipeline.tell(new DetectionPipeline.Ingest(
                    TestEvents.windowsLog(T0 + i * 1000L, "4625", "10.0.0.9", "alice")));
        }
        pipeline.tell(new DetectionPipeline.Ingest(TestEvents.windowsLog(T0 + 6000, "4720", "10.0.0.9", "alice")));

        // GetStats is queued behind the Ingest messages, so the reply reflects all of them.
        DetectionEngine.Stats stats = stats(pipeline, probe);

        assertAll(
                () -> assertEquals(6, stats.events()),
                () -> assertEquals(2, stats.alerts()),
                () -> assertEquals(2, recorder.alerts.size()),
                () -> assertEquals(1, recorder.incidents.size()),
                () -> assertTrue(stats.enabledRules() > 0));
    }

    @Test
    @DisplayName("Flush and ReloadRules are handled and leave the actor running")
    void controlMessages() {
        ActorRef<DetectionPipeline.Command> pipeline = testKit.spawn(
                DetectionPipeline.create(DetectionConfig.load(), new EntityResolver(), new Recorder()));
        TestProbe<DetectionEngine.Stats> probe = testKit.createTestProbe();

        pipeline.tell(new DetectionPipeline.ReloadRules());
        pipeline.tell(new DetectionPipeline.Flush());

        assertTrue(stats(pipeline, probe).enabledRules() > 0);
    }

    @Test
    @DisplayName("rule reloading is only scheduled when rule detection is enabled")
    void bootsWithRulesDisabled() {
        DetectionConfig cfg = DetectionConfig.from(com.typesafe.config.ConfigFactory
                .parseString("ares.detection.rule.enabled = false")
                .withFallback(com.typesafe.config.ConfigFactory.load()));
        ActorRef<DetectionPipeline.Command> pipeline = testKit.spawn(
                DetectionPipeline.create(cfg, new EntityResolver(), new Recorder()));
        TestProbe<DetectionEngine.Stats> probe = testKit.createTestProbe();

        assertEquals(0, stats(pipeline, probe).enabledRules());
    }
}
