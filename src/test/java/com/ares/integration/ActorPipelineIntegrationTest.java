package com.ares.integration;

import akka.actor.typed.ActorSystem;
import com.ares.demo.DemoScenario;
import com.ares.detection.DetectionPipeline;
import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.response.ActionType;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The same story through the Akka actor that hosts detection in the running application. */
class ActorPipelineIntegrationTest {

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(15).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(20);
        }
    }

    @Test
    void storyThroughTheActorContainsTheIntrusion() throws Exception {
        Harness h = new Harness();
        ActorSystem<DetectionPipeline.Command> system = ActorSystem.create(h.pipeline.behavior(), "ares-it");
        try {
            for (NormalizedEvent e : h.story(Harness.T0)) {
                system.tell(new DetectionPipeline.Ingest(e));
            }
            system.tell(new DetectionPipeline.Flush());

            await(() -> h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.ATTACKER), "the attacker to be blocked");
            await(() -> h.pipeline.store().snapshot().incidents().size() == 2, "both incidents");

            assertTrue(h.pipeline.responder().pending().stream().anyMatch(r -> r.type() == ActionType.ISOLATE_HOST));
            assertEquals(2, h.pipeline.store().snapshot().incidents().size());
        } finally {
            system.terminate();
            system.getWhenTerminated().toCompletableFuture().get();
        }
    }
}
