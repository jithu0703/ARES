package com.ares.response.action;

import com.ares.response.ActionType;

import java.util.regex.Pattern;

/**
 * A response action carried out against a {@link SimulatedEnvironment}. One class serves every
 * {@link ActionType}: the types differ in what their target is and what they are called, not in how they
 * behave. Instances come from {@link ActionCatalog}.
 */
class SimulatedAction implements ResponseAction {

    private static final Pattern IPV4 = Pattern.compile(
            "((25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1?\\d?\\d)");
    private static final Pattern IPV6 = Pattern.compile("[0-9a-fA-F:]{2,39}");

    private final ActionType type;
    private final SimulatedEnvironment env;
    private final String applied;  // past participle, for messages: "blocked"
    private final String lifted;   // "unblocked"
    private final boolean ipTarget;

    SimulatedAction(ActionType type, SimulatedEnvironment env, String applied, String lifted, boolean ipTarget) {
        this.type = type;
        this.env = env;
        this.applied = applied;
        this.lifted = lifted;
        this.ipTarget = ipTarget;
    }

    @Override
    public ActionType type() {
        return type;
    }

    @Override
    public ActionResult execute(ActionRequest request) {
        String problem = check(request);
        if (problem != null) {
            return ActionResult.failed(problem);
        }
        String target = request.target();
        if (env.executeFails(type, target)) {
            return ActionResult.failed(type + " on " + target + " failed (injected)");
        }
        return env.apply(type, target, request.incidentId())
                ? ActionResult.success(target + " " + applied)
                : ActionResult.noOp(target + " already " + applied);
    }

    @Override
    public ActionResult rollback(ActionRequest request) {
        String problem = check(request);
        if (problem != null) {
            return ActionResult.failed(problem);
        }
        String target = request.target();
        if (env.rollbackFails(type, target)) {
            return ActionResult.failed("rollback of " + type + " on " + target + " failed (injected)");
        }
        return switch (env.release(type, target, request.incidentId())) {
            case LIFTED -> ActionResult.success(target + " " + lifted);
            case STILL_HELD -> ActionResult.noOp(target + " stays " + applied + " for other incidents");
            case NOT_HELD -> ActionResult.noOp(target + " was not " + applied + " by " + request.incidentId());
        };
    }

    private String check(ActionRequest request) {
        if (request.type() != type) {
            return "request for " + request.type() + " sent to the " + type + " action";
        }
        String target = request.target();
        if (target.isEmpty()) {
            return type + " needs a target";
        }
        if (ipTarget && !IPV4.matcher(target).matches() && !(target.contains(":") && IPV6.matcher(target).matches())) {
            return type + " needs an IP address target, got: " + target;
        }
        return null;
    }
}
