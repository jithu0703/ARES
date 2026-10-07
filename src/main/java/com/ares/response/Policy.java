package com.ares.response;

import java.util.List;
import java.util.Objects;

/**
 * One response policy, in the spirit of an XACML rule: a target condition, an effect and the actions it
 * applies to.
 *
 * @param id          unique identifier
 * @param description human-readable summary
 * @param priority    higher runs first; decides the order of the resulting actions
 * @param effect      what a match asks for
 * @param condition   when the policy applies
 * @param actions     the actions concerned; for {@link PolicyEffect#DENY} an empty list means all actions
 * @param enabled     disabled policies are loaded but never evaluated
 */
public record Policy(String id,
                     String description,
                     int priority,
                     PolicyEffect effect,
                     PolicyCondition condition,
                     List<ActionType> actions,
                     boolean enabled) {

    public Policy {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(effect, "effect");
        Objects.requireNonNull(condition, "condition");
        description = description == null ? "" : description;
        actions = List.copyOf(actions);
        if (id.isBlank()) {
            throw new IllegalArgumentException("policy id must not be blank");
        }
        if (effect != PolicyEffect.DENY && actions.isEmpty()) {
            throw new IllegalArgumentException("a " + effect + " policy needs at least one action");
        }
    }
}
