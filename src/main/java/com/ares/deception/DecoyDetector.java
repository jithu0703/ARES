package com.ares.deception;

import com.ares.detection.Alert;
import com.ares.detection.Detector;
import com.ares.detection.EventEntities;
import com.ares.detection.Severity;
import com.ares.event.NormalizationService.NormalizedEvent;
import com.ares.network.NetworkTopologyGenerator.NetworkNode;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Turns any contact with a decoy into a high-confidence alert: nothing legitimate has a reason to touch a machine that
 * exists only to be found.
 * <ul>
 *   <li>{@value #TOUCHED}: something sent traffic to the decoy or logged events naming it. The visitor is the alert's
 *       source, so an external visitor can be blocked and an internal one shows up as a compromised machine.</li>
 *   <li>{@value #CALLED_OUT}: the decoy itself originated traffic, which means somebody took it over.</li>
 * </ul>
 * Each (rule, visitor, decoy) alerts at most once per {@code cooldownSeconds} of event time. Not thread-safe; drive it
 * from the detection thread.
 */
public final class DecoyDetector implements Detector {

    public static final String TOUCHED = "DECOY-001";
    public static final String CALLED_OUT = "DECOY-002";

    private final Map<String, NetworkNode> byIp = new HashMap<>();
    private final Map<String, NetworkNode> byHost = new HashMap<>();
    private final long cooldownMs;
    private final Map<String, Long> lastAlert;

    /** @param topology a topology from {@link Decoys#plant}; its decoy nodes are the ones watched */
    public DecoyDetector(Map<String, Object> topology, DeceptionConfig config) {
        if (topology.get("nodes") instanceof List<?> nodes) {
            for (Object o : nodes) {
                if (o instanceof NetworkNode n && Decoys.isDecoy(n)) {
                    byIp.put(n.getIpAddress(), n);
                    byHost.put(n.getHostname().toLowerCase(Locale.ROOT), n);
                }
            }
        }
        this.cooldownMs = config.cooldownSeconds() * 1000L;
        int bound = config.maxTracked();
        this.lastAlert = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Long> eldest) {
                return size() > bound;
            }
        };
    }

    /** @return how many decoys are being watched */
    public int decoyCount() {
        return byIp.size();
    }

    @Override
    public String name() {
        return "deception";
    }

    @Override
    public List<Alert> process(NormalizedEvent event) {
        if (byIp.isEmpty()) {
            return List.of();
        }
        Map<String, String> entities = EventEntities.of(event);
        String src = entities.get("srcIp");
        NetworkNode origin = src == null ? null : byIp.get(src);
        if (origin != null) {
            return alert(CALLED_OUT, origin, src, event, entities,
                    "Decoy " + origin.getHostname() + " originated traffic: it may be taken over");
        }
        NetworkNode visited = null;
        String dst = entities.get("dstIp");
        if (dst != null) {
            visited = byIp.get(dst);
        }
        String host = entities.get("host");
        if (visited == null && host != null) {
            visited = byHost.get(host.toLowerCase(Locale.ROOT));
        }
        if (visited == null) {
            return List.of();
        }
        String visitor = src != null ? src : String.valueOf(entities.getOrDefault("user", "unknown"));
        return alert(TOUCHED, visited, visitor, event, entities,
                "Contact with decoy " + visited.getHostname() + " from " + visitor);
    }

    private List<Alert> alert(String ruleId, NetworkNode decoy, String visitor, NormalizedEvent event,
                              Map<String, String> entities, String description) {
        String key = ruleId + "|" + visitor + "|" + decoy.getId();
        long ts = event.getTimestamp();
        Long last = lastAlert.get(key);
        if (last != null && Math.abs(ts - last) < cooldownMs) {
            return List.of();
        }
        lastAlert.put(key, ts);
        Map<String, String> alertEntities = new LinkedHashMap<>(entities);
        // dstIp names the decoy as the affected machine without linking every visitor of it into one incident
        alertEntities.putIfAbsent("dstIp", decoy.getIpAddress());
        return List.of(Alert.create(ts, name(), ruleId, Severity.CRITICAL, 1, description, alertEntities,
                List.of(event.getEventId())));
    }
}
