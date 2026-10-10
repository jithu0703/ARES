package com.ares.detection.sequence;

import com.ares.detection.Alert;
import com.ares.detection.Detector;
import com.ares.detection.EventEntities;
import com.ares.detection.Severity;
import com.ares.event.NormalizationService.NormalizedEvent;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Sequence anomaly detection: learns which event follows which, per kind of event, across all entities, and alerts when
 * one entity's recent behaviour is made of transitions the model finds surprising. It sees what the window-based
 * detectors cannot: not how much an entity does, but whether it does things in an order it never does.
 *
 * <p>An event is reduced to a symbol: protocol and destination service for packets ({@code TCP:22}, {@code UDP:high}),
 * the event id for logs ({@code log:4625}). For each entity (source address, else user, else host) the detector scores
 * the transition from its previous symbol, keeps the last {@code windowSize} scores, and alerts ({@value #RULE_ID}) when
 * their mean reaches {@code thresholdBits}, once the model has learned {@code minTransitions} transitions.
 *
 * <p>The model learns continuously, but a surprising transition is learned at only {@code novelWeight}, so an intruder's
 * unusual sequence does not become normal after a few repetitions, while a genuine change in routine does after enough.
 * Memory is bounded (symbols, entities). Not thread-safe; drive it from the detection thread.
 */
public final class SequenceAnomalyDetector implements Detector {

    public static final String RULE_ID = "SEQ-001";

    private static final class EntityState {
        String last;
        final Deque<Double> window = new ArrayDeque<>();
        double sum;
        long lastAlert = Long.MIN_VALUE;
    }

    private final SequenceConfig config;
    private final MarkovModel model;
    private final Map<String, EntityState> entities;

    public SequenceAnomalyDetector(SequenceConfig config) {
        this.config = config;
        this.model = new MarkovModel(config.smoothing(), config.maxSymbols());
        int bound = config.maxEntities();
        this.entities = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, EntityState> eldest) {
                return size() > bound;
            }
        };
    }

    @Override
    public String name() {
        return "sequence";
    }

    @Override
    public List<Alert> process(NormalizedEvent event) {
        Map<String, String> ids = EventEntities.of(event);
        String entity = firstOf(ids, "srcIp", "user", "host");
        if (entity == null) {
            return List.of();
        }
        String symbol = model.intern(symbolOf(event));
        EntityState st = entities.computeIfAbsent(entity, k -> new EntityState());
        String previous = st.last;
        st.last = symbol;
        if (previous == null) {
            return List.of();
        }

        double bits = model.surprisal(previous, symbol);
        st.window.addLast(bits);
        st.sum += bits;
        if (st.window.size() > config.windowSize()) {
            st.sum -= st.window.removeFirst();
        }
        double mean = st.sum / st.window.size();

        boolean warm = model.learned() >= config.minTransitions();
        boolean surprising = bits >= config.thresholdBits();
        model.learn(previous, symbol, warm && surprising ? config.novelWeight() : 1.0);

        long ts = event.getTimestamp();
        boolean coolingDown = st.lastAlert != Long.MIN_VALUE && Math.abs(ts - st.lastAlert) < config.cooldownSeconds() * 1000L;
        if (!warm || st.window.size() < config.windowSize() || mean < config.thresholdBits() || coolingDown) {
            return List.of();
        }
        st.lastAlert = ts;
        Severity severity = mean >= config.thresholdBits() * 1.5 ? Severity.HIGH : Severity.MEDIUM;
        return List.of(Alert.create(ts, name(), RULE_ID, severity, mean,
                String.format("Unusual event sequence for %s: mean surprisal %.1f bits over the last %d events (now %s after %s)",
                        entity, mean, st.window.size(), symbol, previous),
                ids, List.of(event.getEventId())));
    }

    /** @return the number of transitions' worth of weight the model has learned */
    public double learned() {
        return model.learned();
    }

    /** @return how many distinct event symbols the model knows */
    public int symbolCount() {
        return model.symbolCount();
    }

    private static String firstOf(Map<String, String> ids, String... keys) {
        for (String k : keys) {
            if (ids.containsKey(k)) {
                return k + ":" + ids.get(k);
            }
        }
        return null;
    }

    static String symbolOf(NormalizedEvent event) {
        Map<String, Object> a = event.getAttributes();
        if ("network_packet".equals(event.getType())) {
            Object protocol = a.get("protocol");
            Object port = a.get("dstPort");
            String service = "none";
            if (port instanceof Number n) {
                service = n.intValue() <= 1023 ? String.valueOf(n.intValue()) : "high";
            }
            return (protocol == null ? "?" : protocol) + ":" + service;
        }
        if ("system_log".equals(event.getType())) {
            Object id = a.get("eventId");
            return "log:" + (id != null ? id : event.getSource());
        }
        return String.valueOf(event.getType());
    }
}
