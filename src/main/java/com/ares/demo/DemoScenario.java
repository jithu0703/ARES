package com.ares.demo;

import com.ares.deception.Decoys;
import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.network.NetworkTopologyGenerator.NetworkNode;
import com.ares.network.NetworkTopologyGenerator.NodeType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/**
 * A scripted intrusion for demonstrations. The simulated collectors raise no alerts in a short run, so
 * {@code --demo} plays these events through the real pipeline instead: detection, correlation, the attack graph,
 * risk and response all react to them exactly as they would to live traffic.
 *
 * <p>The story, against nodes of the generated topology:
 * <ol>
 *   <li>reconnaissance: {@value #ATTACKER} SYN-scans the first database;</li>
 *   <li>credential access: SSH password guessing against the database;</li>
 *   <li>persistence: a scheduled task is created on the database;</li>
 *   <li>lateral movement: the database logs on to the first server with explicit credentials;</li>
 *   <li>separately, {@value #SCANNER} scans a workstation and tries telnet: a smaller incident, handy for
 *       trying the false-positive button.</li>
 * </ol>
 * Default policies block the attacker at once and hold isolating the database for approval.
 */
public final class DemoScenario {

    private static final Logger logger = LoggerFactory.getLogger(DemoScenario.class);

    public static final String ATTACKER = "203.0.113.9";
    public static final String SCANNER = "198.51.100.7";
    /** An outside address that wanders onto a decoy. */
    public static final String PROBER = "203.0.113.77";
    /** An address on the default threat-intelligence feed. */
    public static final String LISTED = "192.0.2.66";
    public static final String ACCOUNT = "svc-backup";

    /** A named stretch of the story; its events carry absolute timestamps. */
    public record Phase(String description, List<NormalizedEvent> events) {
        public Phase {
            events = List.copyOf(events);
        }
    }

    /** The nodes the story is played against. */
    public record Cast(NetworkNode database, NetworkNode server, NetworkNode workstation) {
    }

    /** Waits; injectable so the player can be tested without real time passing. */
    @FunctionalInterface
    public interface Sleeper {
        void sleep(long millis) throws InterruptedException;
    }

    private static final AtomicLong IDS = new AtomicLong();

    private DemoScenario() {
    }

    /**
     * @param topology a topology from {@code NetworkTopologyGenerator.generateTopology()}
     * @throws IllegalArgumentException if it lacks a database, a server or a workstation
     */
    public static Cast cast(Map<String, Object> topology) {
        return new Cast(first(topology, NodeType.DATABASE), first(topology, NodeType.SERVER),
                first(topology, NodeType.WORKSTATION));
    }

    private static NetworkNode first(Map<String, Object> topology, NodeType type) {
        if (topology.get("nodes") instanceof List<?> nodes) {
            for (Object o : nodes) {
                if (o instanceof NetworkNode n && n.getType() == type) {
                    return n;
                }
            }
        }
        throw new IllegalArgumentException("The demo needs a " + type + " node in the topology");
    }

    /** @return the whole story, starting at {@code t0} (ms) and lasting about 40 seconds */
    public static List<Phase> script(Cast cast, long t0) {
        NetworkNode db = cast.database();
        NetworkNode srv = cast.server();
        NetworkNode ws = cast.workstation();
        List<Phase> phases = new ArrayList<>();

        List<NormalizedEvent> scan = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            scan.add(tcp(t0 + i * 100L, ATTACKER, db.getIpAddress(), 1430 + i));
        }
        phases.add(new Phase("Reconnaissance: " + ATTACKER + " port-scans " + db.getHostname(), scan));

        List<NormalizedEvent> guess = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            guess.add(syslog(t0 + 6_000 + i * 800L, "sshd: Failed password for " + ACCOUNT + " from " + ATTACKER
                    + " port " + (51000 + i) + " ssh2", ATTACKER, db.getHostname()));
        }
        phases.add(new Phase("Credential access: SSH password guessing against " + db.getHostname(), guess));

        Map<String, Object> task = new HashMap<>();
        task.put("srcIp", ATTACKER);
        task.put("host", db.getHostname());
        task.put("user", ACCOUNT);
        phases.add(new Phase("Persistence: scheduled task created on " + db.getHostname(), List.of(
                windowsLog(t0 + 15_000, "4698", "A scheduled task was created: \\Microsoft\\Windows\\SyncHelper",
                        task))));

        List<NormalizedEvent> lateral = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            Map<String, Object> logon = new HashMap<>();
            logon.put("srcIp", db.getIpAddress());
            logon.put("host", srv.getHostname());
            logon.put("user", ACCOUNT);
            lateral.add(windowsLog(t0 + 22_000 + i * 1500L, "4648",
                    "A logon was attempted using explicit credentials: " + ACCOUNT + " to " + srv.getHostname(),
                    logon));
        }
        phases.add(new Phase("Lateral movement: " + db.getHostname() + " logs on to " + srv.getHostname(), lateral));

        List<NormalizedEvent> noise = new ArrayList<>();
        for (int i = 0; i < 16; i++) {
            noise.add(tcp(t0 + 32_000 + i * 100L, SCANNER, ws.getIpAddress(), 8000 + i));
        }
        noise.add(tcp(t0 + 36_000, SCANNER, ws.getIpAddress(), 23));
        phases.add(new Phase("Separate incident: " + SCANNER + " scans " + ws.getHostname() + " and tries telnet",
                noise));
        return phases;
    }

    /**
     * Plays the script in real time from now on the calling thread: each event is delivered when the clock
     * reaches its timestamp.
     *
     * @throws InterruptedException if interrupted; the rest of the story is skipped
     */
    public static void play(Cast cast, Consumer<NormalizedEvent> sink, LongSupplier clock, Sleeper sleeper)
            throws InterruptedException {
        play(script(cast, clock.getAsLong()), sink, clock, sleeper);
    }

    /** Plays the given phases in real time; each event is delivered when the clock reaches its timestamp. */
    public static void play(List<Phase> phases, Consumer<NormalizedEvent> sink, LongSupplier clock, Sleeper sleeper)
            throws InterruptedException {
        for (int i = 0; i < phases.size(); i++) {
            Phase phase = phases.get(i);
            boolean announced = false;
            for (NormalizedEvent e : phase.events()) {
                long wait = e.getTimestamp() - clock.getAsLong();
                if (wait > 0) {
                    sleeper.sleep(wait);
                }
                if (!announced) {
                    logger.info("DEMO {}/{} {}", i + 1, phases.size(), phase.description());
                    announced = true;
                }
                sink.accept(e);
            }
        }
        logger.info("DEMO finished: approve or reject the pending actions, or mark an incident as a false positive");
    }

    /**
     * The deception and threat-intelligence episodes that follow the main story (from {@code t0 + 45 s}):
     * an outside address touches a decoy, and a listed address ({@value #LISTED}) knocks on a workstation.
     * Each is skipped when the topology has no decoy / the default feed is not in use, so this is safe to append.
     *
     * @param topology a topology from {@code Decoys.plant}
     */
    public static List<Phase> deceptionPhases(Map<String, Object> topology, Cast cast, long t0) {
        List<Phase> phases = new ArrayList<>();
        if (topology.get("nodes") instanceof List<?> nodes) {
            for (Object o : nodes) {
                if (o instanceof NetworkNode n && Decoys.isDecoy(n)) {
                    List<NormalizedEvent> touch = new ArrayList<>();
                    for (int i = 0; i < 3; i++) {
                        touch.add(tcp(t0 + 45_000 + i * 300L, PROBER, n.getIpAddress(), 445 + i));
                    }
                    phases.add(new Phase("Deception: " + PROBER + " touches the decoy " + n.getHostname(), touch));
                    break;
                }
            }
        }
        phases.add(new Phase("Threat intelligence: listed address " + LISTED + " knocks on " + cast.workstation().getHostname(),
                List.of(tcp(t0 + 50_000, LISTED, cast.workstation().getIpAddress(), 3389))));
        return phases;
    }

    /** Starts {@link #play} on a daemon thread named "demo", with the system clock. */
    public static Thread start(Cast cast, Consumer<NormalizedEvent> sink) {
        return start(clock -> script(cast, clock), sink);
    }

    /** As above, playing {@code script(cast, now)} followed by {@code more(cast, now)}. */
    public static Thread start(Cast cast, Map<String, Object> topology, Consumer<NormalizedEvent> sink) {
        return start(now -> {
            List<Phase> all = new ArrayList<>(script(cast, now));
            all.addAll(deceptionPhases(topology, cast, now));
            return all;
        }, sink);
    }

    private static Thread start(java.util.function.LongFunction<List<Phase>> story, Consumer<NormalizedEvent> sink) {
        Thread t = new Thread(() -> {
            try {
                play(story.apply(System.currentTimeMillis()), sink, System::currentTimeMillis, Thread::sleep);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }, "demo");
        t.setDaemon(true);
        t.start();
        return t;
    }

    private static NormalizedEvent tcp(long ts, String srcIp, String dstIp, int dstPort) {
        Map<String, Object> a = new HashMap<>();
        a.put("srcIp", srcIp);
        a.put("dstIp", dstIp);
        a.put("srcPort", 40000 + dstPort % 1000);
        a.put("dstPort", dstPort);
        a.put("protocol", "TCP");
        a.put("tcpSyn", true);
        a.put("tcpAck", false);
        a.put("packetLength", 60);
        return new NormalizedEvent("demo_pkt_" + IDS.incrementAndGet(), ts, "packet_capture", "network_packet", "low",
                a, "TCP SYN " + srcIp + " -> " + dstIp + ":" + dstPort);
    }

    private static NormalizedEvent syslog(long ts, String message, String srcIp, String host) {
        Map<String, Object> a = new HashMap<>();
        a.put("eventId", "-1");
        a.put("srcIp", srcIp);
        a.put("host", host);
        return new NormalizedEvent("demo_log_" + IDS.incrementAndGet(), ts, "Syslog", "system_log", "medium", a,
                message);
    }

    private static NormalizedEvent windowsLog(long ts, String eventId, String message, Map<String, Object> attrs) {
        Map<String, Object> a = new HashMap<>(attrs);
        a.put("eventId", eventId);
        return new NormalizedEvent("demo_log_" + IDS.incrementAndGet(), ts, "Windows Event Log", "system_log",
                "medium", a, message);
    }
}
