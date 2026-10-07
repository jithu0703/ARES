package com.ares.response.action;

import com.ares.response.ActionType;

import java.util.EnumMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * The pretend network and hosts that simulated actions act on: firewall blocks, isolated hosts, rate
 * limits, killed processes, disabled accounts and forced password resets.
 *
 * <p>Every effect records which incidents hold it. An effect is lifted only when its last holder releases
 * it, so two incidents that both block one IP do not undo each other. Failures can be injected per action
 * type and target to exercise rollback paths. Thread-safe.
 */
public class SimulatedEnvironment {

    private final Map<ActionType, Map<String, Set<String>>> holders = new EnumMap<>(ActionType.class);
    private final Set<String> executeFailures = new HashSet<>();
    private final Set<String> rollbackFailures = new HashSet<>();

    /**
     * Records that the incident holds the effect.
     *
     * @return true if the effect is new, false if it was already in place (the incident is recorded either way)
     */
    public synchronized boolean apply(ActionType type, String target, String incidentId) {
        Set<String> owners = holders.computeIfAbsent(type, t -> new LinkedHashMap<>())
                .computeIfAbsent(target, t -> new LinkedHashSet<>());
        boolean isNew = owners.isEmpty();
        owners.add(incidentId);
        return isNew;
    }

    /**
     * Drops the incident's hold on the effect.
     *
     * @return {@link Release#NOT_HELD} if the incident held nothing, {@link Release#STILL_HELD} if other
     *         incidents keep the effect in place, {@link Release#LIFTED} if it is now gone
     */
    public synchronized Release release(ActionType type, String target, String incidentId) {
        Map<String, Set<String>> byTarget = holders.get(type);
        Set<String> owners = byTarget == null ? null : byTarget.get(target);
        if (owners == null || !owners.remove(incidentId)) {
            return Release.NOT_HELD;
        }
        if (owners.isEmpty()) {
            byTarget.remove(target);
            return Release.LIFTED;
        }
        return Release.STILL_HELD;
    }

    public enum Release { NOT_HELD, STILL_HELD, LIFTED }

    public synchronized boolean isApplied(ActionType type, String target) {
        Map<String, Set<String>> byTarget = holders.get(type);
        return byTarget != null && byTarget.containsKey(target);
    }

    /** @return the targets currently affected by the action type, in the order they were first affected */
    public synchronized Set<String> targets(ActionType type) {
        Map<String, Set<String>> byTarget = holders.get(type);
        return byTarget == null ? Set.of() : new LinkedHashSet<>(byTarget.keySet());
    }

    /** @return the incidents holding the effect (empty if it is not in place) */
    public synchronized Set<String> holdersOf(ActionType type, String target) {
        Map<String, Set<String>> byTarget = holders.get(type);
        Set<String> owners = byTarget == null ? null : byTarget.get(target);
        return owners == null ? Set.of() : new LinkedHashSet<>(owners);
    }

    /** Makes {@code execute} fail for the type and target; a null target fails every target. */
    public synchronized void failExecute(ActionType type, String target) {
        executeFailures.add(key(type, target));
    }

    /** Makes {@code rollback} fail for the type and target; a null target fails every target. */
    public synchronized void failRollback(ActionType type, String target) {
        rollbackFailures.add(key(type, target));
    }

    public synchronized void clearFailures() {
        executeFailures.clear();
        rollbackFailures.clear();
    }

    synchronized boolean executeFails(ActionType type, String target) {
        return executeFailures.contains(key(type, target)) || executeFailures.contains(key(type, null));
    }

    synchronized boolean rollbackFails(ActionType type, String target) {
        return rollbackFailures.contains(key(type, target)) || rollbackFailures.contains(key(type, null));
    }

    private static String key(ActionType type, String target) {
        return type + "|" + (target == null ? "*" : target);
    }
}
