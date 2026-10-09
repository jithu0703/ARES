package com.ares.perf;

import com.ares.AresPipeline;
import com.ares.detection.DetectionEngine;
import com.ares.detection.TestEvents;
import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.network.NetworkTopologyGenerator;
import com.ares.response.action.SimulatedEnvironment;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Profiles the whole chain (detection, graph, risk, response, dashboard store) on synthetic traffic: background
 * noise from many internal hosts with a steady trickle of scanners and brute-forcers mixed in.
 *
 * <p>Opt-in ({@code mvn test -Pperf}): the numbers depend on the machine, so the assertions are deliberately far
 * below what a laptop achieves and only catch order-of-magnitude regressions. Results go to stdout and to
 * {@code target/perf-report.txt}.
 */
@Tag("perf")
class PipelinePerformanceTest {

    private static final long T0 = 1_700_000_000_000L;
    private static final int EVENTS = Integer.getInteger("ares.perf.events", 50_000);

    /** Time-ordered mixed traffic at about 500 events per simulated second. */
    private static List<NormalizedEvent> traffic(List<String> targets, int n, long seed) {
        Random rnd = new Random(seed);
        List<NormalizedEvent> out = new ArrayList<>(n);
        long ts = T0;
        for (int i = 0; i < n; i++) {
            ts += 2;
            String dst = targets.get(rnd.nextInt(targets.size()));
            int roll = rnd.nextInt(1000);
            if (roll < 4) {
                String scanner = "198.51.100." + (1 + rnd.nextInt(200));
                out.add(TestEvents.tcp(ts, scanner, dst, 1 + rnd.nextInt(60_000), true, false, 60));
            } else if (roll < 6) {
                String attacker = "203.0.113." + (1 + rnd.nextInt(200));
                out.add(TestEvents.syslog(ts, "sshd: Failed password for admin from " + attacker, attacker, "db-srv"));
            } else {
                out.add(TestEvents.tcp(ts, "10.0." + rnd.nextInt(8) + "." + (2 + rnd.nextInt(250)), dst, 443, true,
                        true, 300 + rnd.nextInt(900)));
            }
        }
        return out;
    }

    @Test
    void sustainedMixedTraffic() throws IOException {
        Map<String, Object> topology = new NetworkTopologyGenerator().generateTopology();
        AresPipeline pipeline = new AresPipeline(topology, () -> T0, new SimulatedEnvironment(),
                new DetectionEngine.Listener() { }, a -> { });
        DetectionEngine engine = pipeline.engine();
        List<String> targets = List.of("10.0.5.5", "10.0.5.6", "10.0.2.10");
        List<NormalizedEvent> events = traffic(targets, EVENTS, 42);

        // warm-up so the JIT is not part of the measurement
        List<NormalizedEvent> warm = traffic(targets, Math.min(20_000, EVENTS / 2), 7);
        AresPipeline warmPipeline = new AresPipeline(topology, () -> T0, new SimulatedEnvironment(),
                new DetectionEngine.Listener() { }, a -> { });
        DetectionEngine warmEngine = warmPipeline.engine();
        warm.forEach(warmEngine::process);

        long[] nanos = new long[events.size()];
        System.gc();
        long heapBefore = usedHeap();
        long start = System.nanoTime();
        for (int i = 0; i < events.size(); i++) {
            long t = System.nanoTime();
            engine.process(events.get(i));
            nanos[i] = System.nanoTime() - t;
        }
        double seconds = (System.nanoTime() - start) / 1e9;
        System.gc();
        long heapAfter = usedHeap();

        long[] sorted = nanos.clone();
        Arrays.sort(sorted);
        double throughput = events.size() / seconds;
        double p50 = sorted[sorted.length / 2] / 1e3;
        double p99 = sorted[(int) (sorted.length * 0.99)] / 1e3;
        double p999 = sorted[(int) (sorted.length * 0.999)] / 1e3;
        double max = sorted[sorted.length - 1] / 1e3;

        String report = String.format(java.util.Locale.ROOT,
                "events=%d seconds=%.2f throughput=%.0f ev/s%nper-event us: p50=%.1f p99=%.1f p99.9=%.1f max=%.1f%n"
                        + "heap delta=%d MB, graph steps=%d entities=%d, incidents=%d, alerts seen=%d, audit=%d%n",
                events.size(), seconds, throughput, p50, p99, p999, max, (heapAfter - heapBefore) >> 20,
                pipeline.graph().stepCount(), pipeline.graph().entityCount(),
                pipeline.store().snapshot().incidents().size(), pipeline.store().snapshot().alertsSeen(),
                pipeline.responder().audit().size());
        System.out.println(report);
        Files.writeString(Path.of("target", "perf-report.txt"), report);

        assertTrue(throughput > 2_000, "throughput regressed: " + throughput + " events/s");
        assertTrue(p99 < 50_000, "p99 per-event latency regressed: " + p99 + " us");
    }

    private static long usedHeap() {
        Runtime r = Runtime.getRuntime();
        return r.totalMemory() - r.freeMemory();
    }
}
