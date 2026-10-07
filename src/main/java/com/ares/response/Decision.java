package com.ares.response;

import java.util.List;
import java.util.Set;

/**
 * The outcome of evaluating the policies against one {@link ResponseContext}.
 *
 * @param permitted actions to run automatically, highest-priority policy first
 * @param escalated actions to propose for human approval
 * @param denied    actions forbidden by a matching DENY policy
 * @param denyAll   true when a matching DENY policy forbids every action
 * @param matched   ids of the matching policies, highest priority first
 */
public record Decision(List<ActionType> permitted,
                       List<ActionType> escalated,
                       Set<ActionType> denied,
                       boolean denyAll,
                       List<String> matched) {

    public enum Outcome { NOT_APPLICABLE, PERMIT, ESCALATE, DENY }

    public Decision {
        permitted = List.copyOf(permitted);
        escalated = List.copyOf(escalated);
        denied = Set.copyOf(denied);
        matched = List.copyOf(matched);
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
