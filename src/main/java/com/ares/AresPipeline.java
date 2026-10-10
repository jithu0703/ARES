package com.ares;

import akka.actor.typed.Behavior;
import com.ares.dashboard.DashboardConfig;
import com.ares.dashboard.state.DashboardStore;
import com.ares.deception.DecoyDetector;
import com.ares.deception.DeceptionConfig;
import com.ares.detection.CompositeListener;
import com.ares.detection.DetectionConfig;
import com.ares.detection.DetectionEngine;
import com.ares.detection.DetectionPipeline;
import com.ares.detection.Detector;
import com.ares.detection.sequence.SequenceAnomalyDetector;
import com.ares.detection.sequence.SequenceConfig;
import com.ares.detection.correlation.EntityResolver;
import com.ares.graph.AttackGraph;
import com.ares.graph.AttackGraphBuilder;
import com.ares.graph.AttackPathFinder;
import com.ares.graph.BayesianLinker;
import com.ares.graph.GraphConfig;
import com.ares.graph.LinkingConfig;
import com.ares.intel.FileThreatIntelFeed;
import com.ares.intel.ThreatIntelConfig;
import com.ares.intel.ThreatIntelDetector;
import com.ares.intel.ThreatIntelProvider;
import com.ares.response.AdaptiveConfig;
import com.ares.response.EffectivenessTracker;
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

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/**
 * The analysis and response chain behind the collectors: entity resolution, the attack graph, risk scoring,
 * autonomous response and the dashboard store, wired in the one order that works (graph builder, store, risk
 * engine, orchestrator). {@link Main} and the integration tests both build it here, so what the tests exercise is
 * what ships.
 *
 * <p>Everything but the dashboard store and the feedback service runs on the detection thread: either the actor
 * from {@link #behavior()} or the caller of {@link #engine()}'s {@code process}.
 */
public final class AresPipeline {

    private final Map<String, Object> topology;
    private final EntityResolver resolver;
    private final RiskConfig riskConfig;
    private final DashboardConfig dashboardConfig;
    private final ResponseConfig responseConfig;
    private final DetectionConfig detectionConfig;
    private final AssetInventory inventory;
    private final AttackGraph graph = new AttackGraph();
    private final AttackPathFinder pathFinder;
    private final SimulatedEnvironment environment;
    private final DashboardStore store;
    private final RiskEngine riskEngine;
    private final ResponseOrchestrator responder;
    private final FeedbackService feedback;
    private final EffectivenessTracker effectiveness;
    private final CompositeListener listener;
    private final DeceptionConfig deceptionConfig;
    private final ThreatIntelConfig intelConfig;
    private final SequenceConfig sequenceConfig;
    private final ThreatIntelProvider intelFeed; // null when threat intelligence is off

    /**
     * @param topology      from {@code NetworkTopologyGenerator.generateTopology()}; also the asset inventory
     * @param clock         time source for the response engine and feedback (expiry, suppression)
     * @param environment   what response actions act on
     * @param observer      sees alerts and incidents before the rest of the chain
     * @param riskObserver  sees each risk assessment after the dashboard store has recorded it
     */
    public AresPipeline(Map<String, Object> topology, LongSupplier clock, SimulatedEnvironment environment,
                        DetectionEngine.Listener observer, Consumer<RiskAssessment> riskObserver) {
        this(ConfigFactory.load(), topology, clock, environment, observer, riskObserver);
    }

    /** As above, reading every {@code ares.*} subtree from {@code config} (tests override single settings). */
    public AresPipeline(Config config, Map<String, Object> topology, LongSupplier clock,
                        SimulatedEnvironment environment, DetectionEngine.Listener observer,
                        Consumer<RiskAssessment> riskObserver) {
        this.pathFinder = new AttackPathFinder(new BayesianLinker(LinkingConfig.from(config)));
        this.topology = topology;
        this.environment = environment;
        this.resolver = EntityResolver.fromTopology(topology);
        this.riskConfig = RiskConfig.from(config);
        this.dashboardConfig = DashboardConfig.from(config);
        this.responseConfig = ResponseConfig.from(config);
        this.detectionConfig = DetectionConfig.from(config);
        this.deceptionConfig = DeceptionConfig.from(config);
        this.intelConfig = ThreatIntelConfig.from(config);
        this.sequenceConfig = SequenceConfig.from(config);
        this.intelFeed = intelConfig.enabled() ? new FileThreatIntelFeed(intelConfig, clock) : null;
        this.inventory = AssetInventory.fromTopology(topology, riskConfig);

        AttackGraphBuilder graphBuilder = new AttackGraphBuilder(graph, GraphConfig.from(config), resolver);
        this.store = new DashboardStore(dashboardConfig, riskConfig);
        // The risk sink runs on the detection thread, which owns the graph, so each assessment's attack path is
        // captured for the store there (TinkerGraph is not thread-safe).
        Consumer<RiskAssessment> storeRisk = store.riskSink(id -> pathFinder.bestPathForIncident(graph, id));
        this.riskEngine = new RiskEngine(graph, pathFinder, inventory, VulnerabilityCatalog.from(config), riskConfig, a -> {
            storeRisk.accept(a);
            riskObserver.accept(a);
        });
        this.responder = new ResponseOrchestrator(
                new PolicyEngine(PolicyLoader.loadResource(responseConfig.policiesResource())),
                ActionCatalog.simulated(environment), GraphConfig.from(config), inventory, resolver, responseConfig,
                riskEngine::assessmentOf, List.of(), clock::getAsLong, store::recordResponse);
        this.effectiveness = new EffectivenessTracker(AdaptiveConfig.from(config));
        if (effectiveness.enabled()) {
            responder.setAdaptive(effectiveness);
        }
        this.feedback = new FeedbackService(responder, FeedbackConfig.from(config), clock::getAsLong);
        this.listener = new CompositeListener(observer, graphBuilder, store, riskEngine, responder);
    }

    /** A pipeline with the system clock, a fresh simulated environment and no observers. */
    public static AresPipeline create(Map<String, Object> topology) {
        return new AresPipeline(topology, System::currentTimeMillis, new SimulatedEnvironment(),
                new DetectionEngine.Listener() { }, a -> { });
    }

    /** @return a synchronous detection engine feeding the chain; the caller's thread is the detection thread */
    public DetectionEngine engine() {
        return DetectionEngine.fromConfig(detectionConfig, resolver, listener, extraDetectors());
    }

    /** @return the actor hosting the detection engine, for {@code ActorSystem.create} */
    public Behavior<DetectionPipeline.Command> behavior() {
        return DetectionPipeline.create(detectionConfig, resolver, listener, this::extraDetectors);
    }

    /**
     * The detectors beyond rules and window anomalies: sequence anomalies (when enabled), threat intelligence, and decoy
     * watching when the topology holds decoys (see {@code Decoys.plant}). Each engine gets its own, because detectors keep state.
     */
    private List<Detector> extraDetectors() {
        List<Detector> detectors = new ArrayList<>();
        if (sequenceConfig.enabled()) {
            detectors.add(new SequenceAnomalyDetector(sequenceConfig));
        }
        if (intelFeed != null) {
            detectors.add(new ThreatIntelDetector(intelFeed, intelConfig));
        }
        if (deceptionConfig.enabled()) {
            DecoyDetector decoys = new DecoyDetector(topology, deceptionConfig);
            if (decoys.decoyCount() > 0) {
                detectors.add(decoys);
            }
        }
        return detectors;
    }

    public Map<String, Object> topology() {
        return topology;
    }

    public EntityResolver resolver() {
        return resolver;
    }

    public RiskConfig riskConfig() {
        return riskConfig;
    }

    public DashboardConfig dashboardConfig() {
        return dashboardConfig;
    }

    public ResponseConfig responseConfig() {
        return responseConfig;
    }

    public AssetInventory inventory() {
        return inventory;
    }

    public AttackGraph graph() {
        return graph;
    }

    public SimulatedEnvironment environment() {
        return environment;
    }

    public DashboardStore store() {
        return store;
    }

    public RiskEngine riskEngine() {
        return riskEngine;
    }

    public ResponseOrchestrator responder() {
        return responder;
    }

    /** @return what the response engine has learned about its policies (empty unless adaptive policies are on) */
    public EffectivenessTracker effectiveness() {
        return effectiveness;
    }

    public FeedbackService feedback() {
        return feedback;
    }
}
