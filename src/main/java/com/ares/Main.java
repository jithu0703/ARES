package com.ares;

import akka.actor.typed.ActorSystem;
import com.ares.dashboard.DashboardContext;
import com.ares.dashboard.control.OperatorActions;
import com.ares.dashboard.ui.DashboardLauncher;
import com.ares.dashboard.view.ForceLayout;
import com.ares.dashboard.view.LayoutConfig;
import com.ares.dashboard.view.TopologyViewModel;
import com.ares.deception.Decoys;
import com.ares.deception.DeceptionConfig;
import com.ares.demo.DemoScenario;
import com.ares.detection.Alert;
import com.ares.detection.DetectionEngine;
import com.ares.detection.DetectionPipeline;
import com.ares.detection.correlation.Incident;
import com.ares.event.NormalizationService;
import com.ares.event.PacketCaptureAgent;
import com.ares.event.SystemLogCollector;
import com.ares.network.NetworkTopologyGenerator;
import com.ares.report.IncidentReportBuilder;
import com.ares.report.ReportConfig;
import com.ares.report.ReportService;
import com.ares.response.ResponseConfig;
import com.ares.response.ResponseOrchestrator;
import com.ares.response.action.SimulatedEnvironment;
import com.ares.risk.RiskAssessment;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.ZoneId;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Main entry point for the ARES platform.
 * Initializes the system and starts the simulation and processing pipelines.
 *
 * <p>Runs until interrupted (Ctrl+C), or for {@code --run-seconds N} seconds, which is handy for smoke
 * tests of the packaged JAR. {@code --ui} opens the JavaFX dashboard; closing its window stops ARES.
 * {@code --demo} plays a scripted intrusion through the pipeline (see {@link DemoScenario}).
 */
public class Main {

    private static final Logger logger = LoggerFactory.getLogger(Main.class);

    public static void main(String[] args) throws Exception {
        logger.info("Starting ARES - Autonomous Response & Enterprise Security System");

        // Load configuration
        Config config = ConfigFactory.load();
        logger.info("Configuration loaded: {}", config.getString("ares.network.topology.servers") + " servers configured");
        long runSeconds = parseRunSeconds(args);
        boolean ui = Arrays.asList(args).contains("--ui");
        boolean demo = Arrays.asList(args).contains("--demo");

        // Network simulation: the topology doubles as the asset inventory for entity resolution and risk
        Map<String, Object> topology = Decoys.plant(new NetworkTopologyGenerator().generateTopology(),
                DeceptionConfig.from(config));

        // Graph, risk, response and dashboard state; see AresPipeline for the wiring and its thread rules
        AresPipeline pipeline = new AresPipeline(topology, System::currentTimeMillis, new SimulatedEnvironment(),
                new LoggingListener(), Main::logRisk);
        ResponseOrchestrator responder = pipeline.responder();
        ResponseConfig responseConfig = pipeline.responseConfig();
        ScheduledExecutorService expiry = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "response-expiry");
            t.setDaemon(true);
            return t;
        });
        expiry.scheduleWithFixedDelay(responder::sweep, 30, 30, TimeUnit.SECONDS);
        logger.info("Autonomous response {} ({})", responseConfig.enabled() ? "enabled" : "disabled",
                responseConfig.dryRun() ? "dry run" : "simulated actions");

        // Detection engine, hosted in an actor so every detector is driven from a single thread
        ActorSystem<DetectionPipeline.Command> system = ActorSystem.create(pipeline.behavior(), "ares");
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

        // Scripted intrusion, fed through the same actor as the collectors
        Thread demoPlayer = demo ? DemoScenario.start(DemoScenario.cast(topology), topology,
                e -> system.tell(new DetectionPipeline.Ingest(e))) : null;

        AtomicBoolean stopped = new AtomicBoolean();
        Runnable shutdown = () -> {
            if (!stopped.compareAndSet(false, true)) {
                return;
            }
            logger.info("Shutting down ARES");
            DashboardLauncher.stop();
            expiry.shutdownNow();
            logCollector.stop();
            if (packetAgent != null) {
                packetAgent.stop();
            }
            logPump.interrupt();
            if (demoPlayer != null) {
                demoPlayer.interrupt();
            }
            if (packetPump != null) {
                packetPump.interrupt();
            }
            system.tell(new DetectionPipeline.Flush());
            system.terminate();
        };
        Runtime.getRuntime().addShutdownHook(new Thread(shutdown, "ares-shutdown"));

        if (ui) {
            TopologyViewModel topologyView = new TopologyViewModel(topology, new ForceLayout(LayoutConfig.load(), 42));
            ReportConfig reportConfig = ReportConfig.load();
            ReportService reports = new ReportService(pipeline.store(), new IncidentReportBuilder(pipeline.inventory()),
                    reportConfig, System::currentTimeMillis);
            OperatorActions actions = new OperatorActions(responder, pipeline.feedback(), reports,
                    reportConfig.directory(), ZoneId.systemDefault());
            DashboardLauncher.start(new DashboardContext(pipeline.store(), pipeline.dashboardConfig(), topologyView, actions,
                    ZoneId.systemDefault(), shutdown));
            logger.info("Dashboard started");
        }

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

    private static void logRisk(RiskAssessment r) {
        logger.warn("RISK incident {} = {} [{}] at {} (cvss {}, criticality {}, path {} steps @ {})", r.incidentId(),
                String.format("%.1f", r.score()), r.level(), r.targetEntity(), r.cvss(),
                String.format("%.2f", r.criticality()), r.pathLength(), String.format("%.2f", r.pathConfidence()));
    }

    /** Logs detections; the attack graph and risk engine run alongside it. */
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
