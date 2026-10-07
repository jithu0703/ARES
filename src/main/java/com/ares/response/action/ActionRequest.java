package com.ares.response.action;

import com.ares.response.ActionType;

import java.util.Objects;

/**
 * One concrete action to take.
 *
 * @param incidentId the incident the action responds to; it "owns" the effect, so rolling back one incident
 *                   never undoes what another incident still needs
 * @param type       what to do
 * @param target     what to do it to: an IP address for {@code BLOCK_IP}/{@code RATE_LIMIT}, a host or asset id
 *                   for {@code ISOLATE_HOST}/{@code KILL_PROCESS}, a user name for the account actions
 */
public record ActionRequest(String incidentId, ActionType type, String target) {

    public ActionRequest {
        Objects.requireNonNull(incidentId, "incidentId");
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(target, "target");
        if (incidentId.isBlank()) {
            throw new IllegalArgumentException("incidentId must not be blank");
        }
        target = target.trim();
    }
}
