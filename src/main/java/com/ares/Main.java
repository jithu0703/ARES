package com.ares;

import akka.actor.typed.ActorSystem;
import com.ares.dashboard.DashboardConfig;
import com.ares.dashboard.DashboardContext;
import com.ares.dashboard.control.OperatorActions;
import com.ares.dashboard.state.DashboardStore;
import com.ares.dashboard.ui.DashboardLauncher;
import com.ares.dashboard.view.ForceLayout;
import com.ares.dashboard.view.LayoutConfig;
import com.ares.dashboard.view.TopologyViewModel;
import com.ares.demo.DemoScenario;
import com.ares.detection.Alert;
import com.ares.detection.CompositeListener;
import com.ares.detection.DetectionConfig;
import com.ares.detection.DetectionEngine;
import com.ares.detection.DetectionPipeline;
import com.ares.detection.correlation.EntityResolver;
import com.ares.detection.correlation.Incident;
import com.ares.event.NormalizationService;
import com.ares.event.PacketCaptureAgent;
import com.ares.event.SystemLogCollector;
import com.ares.graph.AttackGraph;
import com.ares.graph.AttackGraphBuilder;
import com.ares.graph.AttackPathFinder;
import com.ares.graph.BayesianLinker;
import com.ares.graph.GraphConfig;
import com.ares.graph.LinkingConfig;
import com.ares.network.NetworkTopologyGenerator;
import com.ares.report.IncidentReportBuilder;
import com.ares.report.ReportConfig;
import com.ares.report.ReportService;
import com.ares.response.FeedbackConfig;
import com.ares.response.FeedbackService;
import com.ares.response.PolicyEngine;
import com.ares.response.PolicyLoader;
import com.ares.response.ResponseConfig;
import com.ares.response.ResponseOrchestrator;
import com.ares.response.action.ActionCatalog;
import com.ares.response.action.SimulatedEnvironment;
import com.ares.risk.AssetInventory;
import com.ares.risk.RiskAssessment;
import com.ares.risk.RiskConfig;
import com.ares.risk.RiskEngine;
import com.ares.risk.VulnerabilityCatalog;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.ZoneId;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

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
        Map<String, Object> topology = new NetworkTopologyGenerator().generateTopology();
        EntityResolver resolver = EntityResolver.fromTopology(topology);

        // Attack graph and risk scoring; they run on the detection actor's thread, graph builder first
        RiskConfig riskConfig = RiskConfig.load();
        AttackGraph graph = new AttackGraph();
        AttackGraphBuilder graphBuilder = new AttackGraphBuilder(graph, GraphConfig.load(), resolver);
        AttackPathFinder pathFinder = new AttackPathFinder(new BayesianLinker(LinkingConfig.load()));
        AssetInventory inventory = AssetInventory.fromTopology(topology, riskConfig);

        // Dashboard state: fed by detection, risk and response. The risk sink runs on the actor thread, which
        // owns the graph, so that is where each assessment's attack path is captured for the store.
        DashboardConfig dashboardConfig = DashboardConfig.load();
        DashboardStore store = new DashboardStore(dashboardConfig, riskConfig);
        Consumer<RiskAssessment> storeRisk = store.riskSink(id -> pathFinder.bestPathForIncident(graph, id));

        RiskEngine riskEngine = new RiskEngine(graph, pathFinder,
                inventory, VulnerabilityCatalog.load(), riskConfig,
                a -> {
                    logRisk(a);
                    storeRisk.accept(a);
                });

        // Autonomous response: policies decide, simulated actions act. Registered after the risk engine, whose
        // assessments it reads. The feedback service hooks itself into the orchestrator as a veto.
        ResponseConfig responseConfig = ResponseConfig.load();
        ResponseOrchestrator responder = new ResponseOrchestrator(
                new PolicyEngine(PolicyLoader.loadResource(responseConfig.policiesResource())),
                ActionCatalog.simulated(new SimulatedEnvironment()), GraphConfig.load(),
                inventory, resolver, responseConfig,
                riskEngine::assessmentOf, List.of(), System::currentTimeMillis, store::recordResponse);
        FeedbackService feedback = new FeedbackService(responder, FeedbackConfig.load(), System::currentTimeMillis);
        ScheduledExecutorService expiry = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "response-expiry");
            t.setDaemon(true);
            return t;
        });
        expiry.scheduleWithFixedDelay(responder::sweep, 30, 30, TimeUnit.SECONDS);
        logger.info("Autonomous response {} ({})", responseConfig.enabled() ? "enabled" : "disabled",
                responseConfig.dryRun() ? "dry run" : "simulated actions");

        // Detection engine, hosted in an actor so every detector is driven from a single thread
        ActorSystem<DetectionPipeline.Command> system = ActorSystem.create(
                DetectionPipeline.create(DetectionConfig.load(), resolver,
                        new CompositeListener(new LoggingListener(), graphBuilder, store, riskEngine, responder)), "ares");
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
        Thread demoPlayer = demo ? DemoScenario.start(DemoScenario.cast(topology),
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
            ReportService reports = new ReportService(store, new IncidentReportBuilder(inventory), reportConfig,
                    System::currentTimeMillis);
            OperatorActions actions = new OperatorActions(responder, feedback, reports, reportConfig.directory(),
                    ZoneId.systemDefault());
            DashboardLauncher.start(new DashboardContext(store, dashboardConfig, topologyView, actions,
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
