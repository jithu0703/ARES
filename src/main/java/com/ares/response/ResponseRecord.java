package com.ares.response;

import java.util.List;

/**
 * One entry of the audit trail. A response attempt keeps its {@code recordId} while it moves through
 * states (for example EXECUTED, then ROLLED_BACK), each state change being a new entry.
 *
 * @param recordId   identifies the attempt
 * @param incidentId the incident it responds to
 * @param type       the action
 * @param target     what it acts on ({@code -} when no target could be determined)
 * @param status     the state reached
 * @param detail     human-readable explanation
 * @param timestamp  wall-clock time (ms) of this entry
 * @param policyIds  policies that asked for the action
 */
public record ResponseRecord(String recordId,
                             String incidentId,
                             ActionType type,
                             String target,
                             Status status,
                             String detail,
                             long timestamp,
                             List<String> policyIds) {

    public enum Status {
        /** The action ran. */
        EXECUTED,
        /** The action ran but did not succeed. */
        FAILED,
        /** A previously executed action was undone. */
        ROLLED_BACK,
        /** Undoing the action failed; it is still in effect. */
        ROLLBACK_FAILED,
        /** Waiting for a human decision. */
        PENDING_APPROVAL,
        /** A human declined it, or its incident was rolled back before approval. */
        REJECTED,
        /** Deliberately not run: no target, a safeguard, a limit or a veto. */
        SKIPPED,
        /** Would have run, but dry-run mode is on. */
        DRY_RUN
    }

    public ResponseRecord {
        policyIds = List.copyOf(policyIds);
    }

    /** @return the same attempt in a new state */
    public ResponseRecord next(Status newStatus, String newDetail, long now) {
        return new ResponseRecord(recordId, incidentId, type, target, newStatus, newDetail, now, policyIds);
    }
}
