package com.ares.detection.anomaly;

import com.ares.event.NormalizationService.NormalizedEvent;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Groups events into per-entity tumbling windows (aligned to multiples of the window length, in event
 * time) and summarises each closed window as a {@link FeatureVector}.
 *
 * <p>A window closes when an event from a later window arrives anywhere in the stream, so quiet
 * entities are still flushed. Events older than the newest window seen are late and are dropped
 * (counted in {@link #lateEventsDropped()}). Windows in which an entity produced no events yield no
 * vector. Memory is bounded: at most {@link #MAX_ENTITIES} entities are tracked per window and each
 * distinct-value set is capped, so spoofed-source floods degrade accuracy rather than exhaust the heap.
 */
public class FeatureWindowAggregator {

    static final int MAX_ENTITIES = 50_000;
    static final int MAX_DISTINCT = 4096;
    static final int MAX_SAMPLE_IDS = 10;
    private static final List<String> ENTITY_KEYS = List.of("srcIp", "host", "user");

    private static final class Accumulator {
        final String entityType;
        final String entity;
        final long window;
        double events;
        double packets;
        double bytes;
        double syns;
        double logs;
        double highSeverity;
        final Set<String> dstIps = new HashSet<>();
        final Set<String> dstPorts = new HashSet<>();
        final Set<String> users = new HashSet<>();
        final List<String> sampleIds = new ArrayList<>();

        Accumulator(String entityType, String entity, long window) {
            this.entityType = entityType;
            this.entity = entity;
            this.window = window;
        }
    }

    private final long windowMillis;
    private final Map<String, Accumulator> open = new LinkedHashMap<>();
    private long newestWindow = Long.MIN_VALUE;
    private long lateDropped;
    private long overflowDropped;

    public FeatureWindowAggregator(int windowSeconds) {
        if (windowSeconds <= 0) {
            throw new IllegalArgumentException("windowSeconds must be positive");
        }
        this.windowMillis = windowSeconds * 1000L;
    }

    /**
     * Adds an event.
     *
     * @return vectors for any windows this event caused to close, ordered by window then arrival
     */
    public List<FeatureVector> add(NormalizedEvent event) {
        long window = Math.floorDiv(event.getTimestamp(), windowMillis);
        List<FeatureVector> closed = new ArrayList<>();

        if (window > newestWindow) {
            for (Iterator<Accumulator> it = open.values().iterator(); it.hasNext(); ) {
                Accumulator acc = it.next();
                if (acc.window < window) {
                    closed.add(toVector(acc));
                    it.remove();
                }
            }
            newestWindow = window;
        } else if (window < newestWindow) {
            lateDropped++;
            return closed;
        }

        String entityType = null;
        String entity = null;
        for (String key : ENTITY_KEYS) {
            Object v = event.getAttributes().get(key);
            if (v != null && !v.toString().isBlank()) {
                entityType = key;
                entity = v.toString();
                break;
            }
        }
        if (entity == null) {
            return closed;
        }

        String mapKey = entityType + "=" + entity;
        Accumulator acc = open.get(mapKey);
        if (acc == null) {
            if (open.size() >= MAX_ENTITIES) {
                overflowDropped++;
                return closed;
            }
            acc = new Accumulator(entityType, entity, window);
            open.put(mapKey, acc);
        }
        accumulate(acc, event);
        return closed;
    }

    /** Closes and returns every open window, e.g. at shutdown or end of a batch. */
    public List<FeatureVector> flushAll() {
        List<FeatureVector> closed = new ArrayList<>();
        for (Accumulator acc : open.values()) {
            closed.add(toVector(acc));
        }
        open.clear();
        return closed;
    }

    public long lateEventsDropped() {
        return lateDropped;
    }

    public long overflowEventsDropped() {
        return overflowDropped;
    }

    private static void accumulate(Accumulator acc, NormalizedEvent event) {
        acc.events++;
        if (acc.sampleIds.size() < MAX_SAMPLE_IDS) {
            acc.sampleIds.add(event.getEventId());
        }
        String severity = event.getSeverity();
        if ("high".equalsIgnoreCase(severity) || "critical".equalsIgnoreCase(severity)) {
            acc.highSeverity++;
        }

        Map<String, Object> attrs = event.getAttributes();
        if ("network_packet".equals(event.getType())) {
            acc.packets++;
            Object len = attrs.get("packetLength");
            if (len instanceof Number) {
                acc.bytes += ((Number) len).doubleValue();
            }
            addCapped(acc.dstIps, attrs.get("dstIp"));
            addCapped(acc.dstPorts, attrs.get("dstPort"));
            if (Boolean.TRUE.equals(attrs.get("tcpSyn")) && !Boolean.TRUE.equals(attrs.get("tcpAck"))) {
                acc.syns++;
            }
        } else {
            acc.logs++;
            addCapped(acc.users, attrs.get("user"));
        }
    }

    private static void addCapped(Set<String> set, Object value) {
        if (value != null && set.size() < MAX_DISTINCT) {
            set.add(value.toString());
        }
    }

    private FeatureVector toVector(Accumulator acc) {
        double[] v = new double[FeatureVector.SIZE];
        v[FeatureVector.NAMES.indexOf(FeatureVector.EVENT_COUNT)] = acc.events;
        v[FeatureVector.NAMES.indexOf(FeatureVector.PACKET_COUNT)] = acc.packets;
        v[FeatureVector.NAMES.indexOf(FeatureVector.BYTES)] = acc.bytes;
        v[FeatureVector.NAMES.indexOf(FeatureVector.DISTINCT_DST_IPS)] = acc.dstIps.size();
        v[FeatureVector.NAMES.indexOf(FeatureVector.DISTINCT_DST_PORTS)] = acc.dstPorts.size();
        v[FeatureVector.NAMES.indexOf(FeatureVector.SYN_COUNT)] = acc.syns;
        v[FeatureVector.NAMES.indexOf(FeatureVector.LOG_COUNT)] = acc.logs;
        v[FeatureVector.NAMES.indexOf(FeatureVector.HIGH_SEVERITY_COUNT)] = acc.highSeverity;
        v[FeatureVector.NAMES.indexOf(FeatureVector.DISTINCT_USERS)] = acc.users.size();
        long start = acc.window * windowMillis;
        return new FeatureVector(acc.entityType, acc.entity, start, start + windowMillis, v, acc.sampleIds);
    }
}
