package com.ares.detection.anomaly;

import java.util.List;
import java.util.Map;

/**
 * Behavioural summary of one entity over one tumbling time window.
 *
 * @param entityType     which attribute identifies the entity ("srcIp", "host" or "user")
 * @param entity         the entity value
 * @param windowStart    inclusive window start (ms, event time)
 * @param windowEnd      exclusive window end (ms, event time)
 * @param values         feature values, indexed as {@link #NAMES}
 * @param sampleEventIds up to a few ids of events in the window, kept as alert evidence
 */
public record FeatureVector(String entityType,
                            String entity,
                            long windowStart,
                            long windowEnd,
                            double[] values,
                            List<String> sampleEventIds) {

    public static final String EVENT_COUNT = "eventCount";
    public static final String PACKET_COUNT = "packetCount";
    public static final String BYTES = "bytes";
    public static final String DISTINCT_DST_IPS = "distinctDstIps";
    public static final String DISTINCT_DST_PORTS = "distinctDstPorts";
    public static final String SYN_COUNT = "synCount";
    public static final String LOG_COUNT = "logCount";
    public static final String HIGH_SEVERITY_COUNT = "highSeverityCount";
    public static final String DISTINCT_USERS = "distinctUsers";

    /** Feature names, in the order they appear in {@link #values()}. */
    public static final List<String> NAMES = List.of(EVENT_COUNT, PACKET_COUNT, BYTES, DISTINCT_DST_IPS,
            DISTINCT_DST_PORTS, SYN_COUNT, LOG_COUNT, HIGH_SEVERITY_COUNT, DISTINCT_USERS);

    public static final int SIZE = NAMES.size();

    public FeatureVector {
        if (values.length != SIZE) {
            throw new IllegalArgumentException("expected " + SIZE + " feature values, got " + values.length);
        }
        values = values.clone();
        sampleEventIds = List.copyOf(sampleEventIds);
    }

    /** Defensive copy, since records expose their array. */
    @Override
    public double[] values() {
        return values.clone();
    }

    public double value(String name) {
        int i = NAMES.indexOf(name);
        if (i < 0) {
            throw new IllegalArgumentException("unknown feature: " + name);
        }
        return values[i];
    }

    public Map<String, String> entities() {
        return Map.of(entityType, entity);
    }
}
