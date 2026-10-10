package com.ares.response;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Evaluates the policies against a context with a deny-overrides combining algorithm:
 * <ol>
 *   <li>every enabled policy whose condition matches is collected, highest priority first;</li>
 *   <li>actions of matching DENY policies are removed from everything else (an empty DENY list removes all);</li>
 *   <li>an action both permitted and escalated is escalated, the more cautious choice.</li>
 * </ol>
 * Stateless and thread-safe.
 */
public class PolicyEngine {

    private final List<Policy> policies;

    public PolicyEngine(List<Policy> policies) {
        List<Policy> sorted = new ArrayList<>(policies);
        sorted.sort(Comparator.comparingInt(Policy::priority).reversed()); // stable: file order breaks ties
        Set<String> ids = new HashSet<>();
        for (Policy p : sorted) {
            if (!ids.add(p.id())) {
                throw new IllegalArgumentException("Duplicate policy id: " + p.id());
            }
        }
        this.policies = List.copyOf(sorted);
    }

    public Decision evaluate(ResponseContext context) {
        Set<ActionType> permitted = new LinkedHashSet<>();
        Set<ActionType> escalated = new LinkedHashSet<>();
        Set<ActionType> denied = EnumSet.noneOf(ActionType.class);
        boolean denyAll = false;
        List<String> matched = new ArrayList<>();
        Map<ActionType, String> permitSource = new HashMap<>();
        Map<ActionType, String> escalateSource = new HashMap<>();

        for (Policy p : policies) {
            if (!p.enabled() || !p.condition().matches(context)) {
                continue;
            }
            matched.add(p.id());
            switch (p.effect()) {
                case PERMIT -> {
                    permitted.addAll(p.actions());
                    p.actions().forEach(a -> permitSource.putIfAbsent(a, p.id()));
                }
                case ESCALATE -> {
                    escalated.addAll(p.actions());
                    p.actions().forEach(a -> escalateSource.putIfAbsent(a, p.id()));
                }
                case DENY -> {
                    if (p.actions().isEmpty()) {
                        denyAll = true;
                    } else {
                        denied.addAll(p.actions());
                    }
                }
            }
        }
        permitted.removeAll(escalated);
        if (denyAll) {
            permitted.clear();
            escalated.clear();
        } else {
            permitted.removeAll(denied);
            escalated.removeAll(denied);
        }
        Map<ActionType, String> sources = new HashMap<>();
        permitted.forEach(a -> sources.put(a, permitSource.get(a)));
        escalated.forEach(a -> sources.put(a, escalateSource.get(a)));
        return new Decision(new ArrayList<>(permitted), new ArrayList<>(escalated), denied, denyAll, matched, sources);
    }

    /** @return the policies in evaluation order */
    public List<Policy> policies() {
        return policies;
    }
}
