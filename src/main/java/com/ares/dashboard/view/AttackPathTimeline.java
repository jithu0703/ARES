package com.ares.dashboard.view;

import com.ares.dashboard.state.IncidentView;
import com.ares.detection.Severity;
import com.ares.graph.AttackPath;
import com.ares.graph.AttackStage;
import com.ares.graph.AttackStep;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The temporal attack graph as swim lanes: one lane per entity, time left to right, and an event wherever an
 * attack step starts from or lands on that entity. Each step therefore appears twice, once as an outgoing
 * event on its source's lane and once as an incoming event on its target's lane (once, if source and target are
 * the same entity). Pure data for the attack-path tab.
 */
public final class AttackPathTimeline {

    /**
     * @param alertId    the step's alert; identifies the step across its two lanes
     * @param outgoing   true on the source's lane, false on the target's
     * @param peer       the entity at the other end of the step
     */
    public record Event(String alertId, long timestamp, AttackStage stage, String ruleId, Severity severity,
                        String incidentId, boolean outgoing, String peer) {
    }

    /** All events on one entity, oldest first. */
    public record Lane(String entity, List<Event> events) {
    }

    private final List<Lane> lanes;
    private final long start;
    private final long end;

    private AttackPathTimeline(List<Lane> lanes, long start, long end) {
        this.lanes = lanes;
        this.start = start;
        this.end = end;
    }

    /**
     * Builds the timeline from the attack paths of the given incidents. A step shared by several paths is
     * shown once. Lanes are ordered by their first event, attackers first on a tie.
     */
    public static AttackPathTimeline of(List<IncidentView> incidents) {
        Map<String, List<Event>> byEntity = new LinkedHashMap<>();
        Set<String> seen = new HashSet<>();
        long min = Long.MAX_VALUE;
        long max = Long.MIN_VALUE;
        for (IncidentView v : incidents) {
            AttackPath path = v.path();
            if (path == null) {
                continue;
            }
            for (AttackStep s : path.steps()) {
                if (!seen.add(s.alertId())) {
                    continue;
                }
                min = Math.min(min, s.timestamp());
                max = Math.max(max, s.timestamp());
                byEntity.computeIfAbsent(s.source(), k -> new ArrayList<>()).add(event(s, true, s.target()));
                if (!s.target().equals(s.source())) {
                    byEntity.computeIfAbsent(s.target(), k -> new ArrayList<>()).add(event(s, false, s.source()));
                }
            }
        }
        List<Lane> lanes = new ArrayList<>();
        byEntity.forEach((entity, events) -> {
            events.sort(Comparator.comparingLong(Event::timestamp).thenComparing(Event::alertId));
            lanes.add(new Lane(entity, events));
        });
        // ties: a lane that starts by attacking goes above one that starts by being attacked
        lanes.sort(Comparator.comparingLong((Lane l) -> l.events().get(0).timestamp())
                .thenComparing(l -> !l.events().get(0).outgoing())
                .thenComparing(Lane::entity));
        return new AttackPathTimeline(List.copyOf(lanes), lanes.isEmpty() ? 0 : min, lanes.isEmpty() ? 0 : max);
    }

    private static Event event(AttackStep s, boolean outgoing, String peer) {
        return new Event(s.alertId(), s.timestamp(), s.stage(), s.ruleId(), s.severity(), s.incidentId(), outgoing, peer);
    }

    public List<Lane> lanes() {
        return lanes;
    }

    public boolean isEmpty() {
        return lanes.isEmpty();
    }

    /** @return time (ms) of the earliest event, or 0 if empty */
    public long start() {
        return start;
    }

    /** @return time (ms) of the latest event, or 0 if empty */
    public long end() {
        return end;
    }

    /** @return where on the horizontal axis a time falls: 0 at {@link #start()}, 1 at {@link #end()}, 0.5 if they coincide */
    public double fraction(long timestamp) {
        return end == start ? 0.5 : (double) (timestamp - start) / (end - start);
    }
}
