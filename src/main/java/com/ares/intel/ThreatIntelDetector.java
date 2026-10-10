package com.ares.intel;

import com.ares.detection.Alert;
import com.ares.detection.Detector;
import com.ares.detection.EventEntities;
import com.ares.event.NormalizationService.NormalizedEvent;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Raises an alert when traffic involves an address on the threat-intelligence feed:
 * <ul>
 *   <li>{@value #INBOUND}: the event's {@code srcIp} is listed (a known-hostile party reaching in);</li>
 *   <li>{@value #OUTBOUND}: the event's {@code dstIp} is listed (something inside is talking to a known-hostile party).</li>
 * </ul>
 * Each (rule, address) alerts at most once per {@code cooldownSeconds} of event time, so a scanner sending thousands of
 * packets is one alert, not thousands. Not thread-safe; drive it from the detection thread.
 */
public final class ThreatIntelDetector implements Detector {

    public static final String INBOUND = "TI-001";
    public static final String OUTBOUND = "TI-002";

    private final ThreatIntelProvider provider;
    private final long cooldownMs;
    private final Map<String, Long> lastAlert;

    public ThreatIntelDetector(ThreatIntelProvider provider, ThreatIntelConfig config) {
        this.provider = provider;
        this.cooldownMs = config.cooldownSeconds() * 1000L;
        int bound = config.maxTracked();
        this.lastAlert = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Long> eldest) {
                return size() > bound;
            }
        };
    }

    @Override
    public String name() {
        return "threat-intel";
    }

    @Override
    public List<Alert> process(NormalizedEvent event) {
        Map<String, String> entities = EventEntities.of(event);
        if (entities.isEmpty()) {
            return List.of();
        }
        List<Alert> out = new ArrayList<>(1);
        check(INBOUND, "Traffic from known-hostile address", entities.get("srcIp"), event, entities, out);
        check(OUTBOUND, "Traffic to known-hostile address", entities.get("dstIp"), event, entities, out);
        return out;
    }

    private void check(String ruleId, String what, String ip, NormalizedEvent event, Map<String, String> entities,
                       List<Alert> out) {
        if (ip == null) {
            return;
        }
        Optional<Indicator> hit = provider.lookup(ip);
        if (hit.isEmpty() || coolingDown(ruleId + "|" + ip, event.getTimestamp())) {
            return;
        }
        Indicator i = hit.get();
        String detail = i.description().isBlank() ? "" : ": " + i.description();
        out.add(Alert.create(event.getTimestamp(), name(), ruleId, i.severity(), 1,
                what + " " + i.ip() + " (" + i.source() + ")" + detail, entities, List.of(event.getEventId())));
    }

    private boolean coolingDown(String key, long timestamp) {
        Long last = lastAlert.get(key);
        if (last != null && Math.abs(timestamp - last) < cooldownMs) {
            return true;
        }
        lastAlert.put(key, timestamp);
        return false;
    }
}
