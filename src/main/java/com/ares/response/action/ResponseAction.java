package com.ares.response.action;

import com.ares.response.ActionType;

/**
 * A reversible response step. Implementations must not throw for operational failures; they report
 * {@link ActionResult#failed(String)} instead. Both operations are idempotent.
 */
public interface ResponseAction {

    ActionType type();

    /** Applies the action's effect on behalf of the request's incident. */
    ActionResult execute(ActionRequest request);

    /** Undoes what {@link #execute} did for the request's incident (and only that incident's share of it). */
    ActionResult rollback(ActionRequest request);
}
