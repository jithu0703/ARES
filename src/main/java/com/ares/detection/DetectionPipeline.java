package com.ares.detection;

import akka.actor.typed.ActorRef;
import akka.actor.typed.Behavior;
import akka.actor.typed.javadsl.AbstractBehavior;
import akka.actor.typed.javadsl.ActorContext;
import akka.actor.typed.javadsl.Behaviors;
import akka.actor.typed.javadsl.Receive;
import akka.actor.typed.javadsl.TimerScheduler;
import com.ares.detection.correlation.EntityResolver;
import com.ares.event.NormalizationService.NormalizedEvent;

import java.time.Duration;
import java.util.List;
import java.util.function.Supplier;

/**
 * Akka Typed actor that owns a {@link DetectionEngine}. Funnelling every event through one mailbox
 * gives the stateful detectors the single-threaded access they require, while producers (packet and log
 * collectors) stay decoupled from detection speed.
 *
 * <p>When rule detection is enabled the actor reloads the rule set every
 * {@code ares.detection.rule.ruleUpdateIntervalHours}.
 */
public final class DetectionPipeline extends AbstractBehavior<DetectionPipeline.Command> {

    /** Messages understood by the pipeline. */
    public interface Command {
    }

    /** A normalized event to analyse. */
    public record Ingest(NormalizedEvent event) implements Command {
    }

    /** Close open anomaly windows now (e.g. before shutdown). */
    public record Flush() implements Command {
    }

    /** Re-read the rule resource. Also sent by the periodic timer. */
    public record ReloadRules() implements Command {
    }

    /** Ask for running totals. */
    public record GetStats(ActorRef<DetectionEngine.Stats> replyTo) implements Command {
    }

    private final DetectionEngine engine;
    private final ActorContext<Command> context;

    /**
     * @param listener receives alerts and incidents on the actor's thread; must not block
     */
    public static Behavior<Command> create(DetectionConfig config, EntityResolver resolver,
                                           DetectionEngine.Listener listener) {
        return create(config, resolver, listener, List::of);
    }

    /** @param extraDetectors builds the further detectors, once, when the actor starts */
    public static Behavior<Command> create(DetectionConfig config, EntityResolver resolver,
                                           DetectionEngine.Listener listener,
                                           Supplier<List<Detector>> extraDetectors) {
        return Behaviors.setup(ctx -> Behaviors.withTimers(timers -> {
            DetectionEngine engine = DetectionEngine.fromConfig(config, resolver, listener, extraDetectors.get());
            scheduleRuleReload(config, timers);
            ctx.getLog().info("Detection pipeline started: {} enabled rules, anomaly detection {}",
                    engine.stats().enabledRules(), config.anomalyEnabled() ? "on" : "off");
            return new DetectionPipeline(ctx, engine);
        }));
    }

    /** Variant for callers that build their own engine (e.g. tests). */
    public static Behavior<Command> create(DetectionEngine engine) {
        return Behaviors.setup(ctx -> new DetectionPipeline(ctx, engine));
    }

    private static void scheduleRuleReload(DetectionConfig config, TimerScheduler<Command> timers) {
        if (config.ruleEnabled()) {
            timers.startTimerWithFixedDelay(new ReloadRules(), Duration.ofHours(config.ruleUpdateIntervalHours()));
        }
    }

    private DetectionPipeline(ActorContext<Command> context, DetectionEngine engine) {
        super(context);
        this.context = context;
        this.engine = engine;
    }

    @Override
    public Receive<Command> createReceive() {
        return newReceiveBuilder()
                .onMessage(Ingest.class, msg -> {
                    engine.process(msg.event());
                    return this;
                })
                .onMessage(Flush.class, msg -> {
                    engine.flush();
                    return this;
                })
                .onMessage(ReloadRules.class, msg -> {
                    if (engine.reloadRules()) {
                        context.getLog().info("Rules reloaded");
                    }
                    return this;
                })
                .onMessage(GetStats.class, msg -> {
                    msg.replyTo().tell(engine.stats());
                    return this;
                })
                .build();
    }
}
