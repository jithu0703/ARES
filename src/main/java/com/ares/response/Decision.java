package com.ares.response;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The outcome of evaluating the policies against one {@link ResponseContext}.
 *
 * @param permitted actions to run automatically, highest-priority policy first
 * @param escalated actions to propose for human approval
 * @param denied    actions forbidden by a matching DENY policy
 * @param denyAll   true when a matching DENY policy forbids every action
 * @param matched   ids of the matching policies, highest priority first
 * @param sources   for each permitted or escalated action, the id of the highest-priority policy that asked for it
 *                  (the escalating one if the action is escalated)
 */
public record Decision(List<ActionType> permitted,
                       List<ActionType> escalated,
                       Set<ActionType> denied,
                       boolean denyAll,
                       List<String> matched,
                       Map<ActionType, String> sources) {

    /** A decision with no recorded sources. */
    public Decision(List<ActionType> permitted, List<ActionType> escalated, Set<ActionType> denied, boolean denyAll,
                    List<String> matched) {
        this(permitted, escalated, denied, denyAll, matched, Map.of());
    }


    public enum Outcome { NOT_APPLICABLE, PERMIT, ESCALATE, DENY }

    public Decision {
        permitted = List.copyOf(permitted);
        escalated = List.copyOf(escalated);
        denied = Set.copyOf(denied);
        matched = List.copyOf(matched);
        sources = Map.copyOf(sources);
    }

    /** @return the same decision with the action moved from automatic to awaiting approval */
    public Decision escalating(ActionType type) {
        List<ActionType> nowPermitted = new ArrayList<>(permitted);
        nowPermitted.remove(type);
        List<ActionType> nowEscalated = new ArrayList<>(escalated);
        if (!nowEscalated.contains(type)) {
            nowEscalated.add(type);
        }
        return new Decision(nowPermitted, nowEscalated, denied, denyAll, matched, sources);
    }

    /** @return PERMIT if anything runs automatically, else ESCALATE if anything awaits approval, else DENY
     *          if a deny policy matched, else NOT_APPLICABLE */
    public Outcome outcome() {
        if (!permitted.isEmpty()) {
            return Outcome.PERMIT;
        }
        if (!escalated.isEmpty()) {
            return Outcome.ESCALATE;
        }
        return denyAll || !denied.isEmpty() ? Outcome.DENY : Outcome.NOT_APPLICABLE;
    }
}
