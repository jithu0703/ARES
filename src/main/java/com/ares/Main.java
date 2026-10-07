package com.ares;

import akka.actor.typed.ActorSystem;
import com.ares.detection.Alert;
import com.ares.detection.DetectionConfig;
import com.ares.detection.DetectionEngine;
import com.ares.detection.DetectionPipeline;
import com.ares.detection.correlation.EntityResolver;
import com.ares.detection.correlation.Incident;
import com.ares.event.NormalizationService;
import com.ares.event.PacketCaptureAgent;
import com.ares.event.SystemLogCollector;
import com.ares.network.NetworkTopologyGenerator;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Main entry point for the ARES platform.
 * Initializes the system and starts the simulation and processing pipelines.
 *
 * <p>Runs until interrupted (Ctrl+C), or for {@code --run-seconds N} seconds, which is handy for smoke
 * tests of the packaged JAR.
 */
public class Main {

    private static final Logger logger = LoggerFactory.getLogger(Main.class);

    public static void main(String[] args) throws Exception {
        logger.info("Starting ARES - Autonomous Response & Enterprise Security System");

        // Load configuration
        Config config = ConfigFactory.load();
        logger.info("Configuration loaded: {}", config.getString("ares.network.topology.servers") + " servers configured");
        long runSeconds = parseRunSeconds(args);

        // Network simulation: the topology doubles as the asset inventory for entity resolution
        EntityResolver resolver = EntityResolver.fromTopology(new NetworkTopologyGenerator().generateTopology());

        // Detection engine, hosted in an actor so every detector is driven from a single thread
        ActorSystem<DetectionPipeline.Command> system = ActorSystem.create(
                DetectionPipeline.create(DetectionConfig.load(), resolver, new LoggingListener()), "ares");
        NormalizationService normalizer = new NormalizationService();

        // Event collection
        SystemLogCollector logCollector = new SystemLogCollector();
        logCollector.start();
        Thread logPump = startPump("log-pump", () -> {
            SystemLogCollector.LogEvent e = logCollector.getLogEvent(1000);
            if (e != null) {
                system.tell(new DetectionPipeline.Ingest(normalizer.normalizeLogEvent(e)));
            }
        });

        PacketCaptureAgent packetAgent = startPacketCapture();
        Thread packetPump = packetAgent == null ? null : startPump("packet-pump", () -> {
            PacketCaptureAgent.PacketEvent e = packetAgent.getPacket(1000);
            if (e != null) {
                system.tell(new DetectionPipeline.Ingest(normalizer.normalizePacketEvent(e)));
            }
        });

        // TODO: Start dashboard

        AtomicBoolean stopped = new AtomicBoolean();
        Runnable shutdown = () -> {
            if (!stopped.compareAndSet(false, true)) {
                return;
            }
            logger.info("Shutting down ARES");
            logCollector.stop();
            if (packetAgent != null) {
                packetAgent.stop();
            }
            logPump.interrupt();
            if (packetPump != null) {
                packetPump.interrupt();
            }
            system.tell(new DetectionPipeline.Flush());
            system.terminate();
        };
        Runtime.getRuntime().addShutdownHook(new Thread(shutdown, "ares-shutdown"));

        logger.info("ARES initialization complete. System ready.");

        if (runSeconds > 0) {
            logger.info("Will stop after {} seconds", runSeconds);
            TimeUnit.SECONDS.sleep(runSeconds);
            shutdown.run();
        }
        system.getWhenTerminated().toCompletableFuture().get();
    }

    private static long parseRunSeconds(String[] args) {
        for (int i = 0; i < args.length - 1; i++) {
            if ("--run-seconds".equals(args[i])) {
                try {
                    return Long.parseLong(args[i + 1]);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("--run-seconds expects a whole number, got: " + args[i + 1]);
                }
            }
        }
        return 0;
    }

    /** Packet capture needs Npcap/libpcap and a real interface name; its absence is not fatal. */
    private static PacketCaptureAgent startPacketCapture() {
        try {
            PacketCaptureAgent agent = new PacketCaptureAgent();
            agent.start();
            return agent;
        } catch (RuntimeException | LinkageError e) {
            logger.warn("Packet capture unavailable, continuing with log collection only: {}", e.getMessage());
            return null;
        }
    }

    @FunctionalInterface
    private interface PumpStep {
        void run() throws InterruptedException;
    }

    private static Thread startPump(String name, PumpStep step) {
        Thread t = new Thread(() -> {
            try {
                while (!Thread.currentThread().isInterrupted()) {
                    step.run();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }, name);
        t.setDaemon(true);
        t.start();
        return t;
    }

    /** Logs detections; later milestones will feed the attack graph and response engine instead. */
    private static final class LoggingListener implements DetectionEngine.Listener {
        @Override
        public void onAlert(Alert a) {
            logger.warn("ALERT [{}] {}/{} {} - {}", a.severity(), a.detector(), a.ruleId(), a.entities(), a.description());
        }

        @Override
        public void onIncident(Incident i) {
            logger.warn("INCIDENT {} [{}] {} alerts across {} on {}", i.incidentId(), i.severity(), i.alertCount(),
                    i.ruleIds(), i.entityKeys());
        }
    }
}
