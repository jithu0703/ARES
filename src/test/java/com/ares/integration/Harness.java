package com.ares.integration;

import com.ares.AresPipeline;
import com.ares.deception.Decoys;
import com.ares.deception.DeceptionConfig;
import com.ares.demo.DemoScenario;
import com.ares.demo.DemoScenario.Cast;
import com.ares.detection.DetectionEngine;
import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.network.NetworkTopologyGenerator;
import com.ares.response.ResponseRecord;
import com.ares.response.ResponseRecord.Status;
import com.ares.response.ActionType;
import com.ares.response.action.SimulatedEnvironment;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/** The shipped pipeline ({@link AresPipeline}) over a generated topology, driven synchronously and deterministically. */
final class Harness {

    static final long T0 = 1_700_000_000_000L;

    final Map<String, Object> topology;
    final Cast cast;
    final SimulatedEnvironment env = new SimulatedEnvironment();
    final AtomicLong clock = new AtomicLong(T0);
    final AresPipeline pipeline;
    final DetectionEngine engine;

    Harness() {
        this(ConfigFactory.load());
    }

    Harness(Config config) {
        topology = Decoys.plant(new NetworkTopologyGenerator().generateTopology(), DeceptionConfig.from(config));
        cast = DemoScenario.cast(topology);
        pipeline = new AresPipeline(config, topology, clock::get, env, new DetectionEngine.Listener() { }, a -> { });
        engine = pipeline.engine();
    }

    /** Overrides single settings of the default configuration, e.g. {@code "ares.response.dryRun=true"}. */
    static Config with(String... overrides) {
        return ConfigFactory.parseString(String.join("\n", overrides)).withFallback(ConfigFactory.load()).resolve();
    }

    void play(List<NormalizedEvent> events) {
        events.forEach(engine::process);
    }

    List<NormalizedEvent> story(long t0) {
        return DemoScenario.script(cast, t0).stream().flatMap(p -> p.events().stream()).toList();
    }

    void playStory() {
        play(story(T0));
    }

    List<ResponseRecord> auditWith(Status status) {
        return pipeline.responder().audit().stream().filter(r -> r.status() == status).toList();
    }

    boolean executed(ActionType type) {
        return pipeline.responder().audit().stream().anyMatch(r -> r.type() == type && r.status() == Status.EXECUTED);
    }
}
