package com.ares.response.action;

/**
 * Outcome of executing or rolling back an action.
 *
 * @param status what happened
 * @param detail human-readable explanation, suitable for the audit trail
 */
public record ActionResult(Status status, String detail) {

    public enum Status {
        /** The effect was applied (or lifted). */
        SUCCESS,
        /** Nothing needed doing: already in the requested state, or nothing of this incident's to undo. */
        NO_OP,
        /** The action could not be completed. */
        FAILED
    }

    public static ActionResult success(String detail) {
        return new ActionResult(Status.SUCCESS, detail);
    }

    public static ActionResult noOp(String detail) {
        return new ActionResult(Status.NO_OP, detail);
    }

    public static ActionResult failed(String detail) {
        return new ActionResult(Status.FAILED, detail);
    }

    /** @return true unless the action failed */
    public boolean ok() {
        return status != Status.FAILED;
    }
}
