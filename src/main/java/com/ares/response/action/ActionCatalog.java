package com.ares.response.action;

import com.ares.response.ActionType;

import java.util.EnumMap;
import java.util.Map;

/** Builds the set of actions available to the orchestrator. */
public final class ActionCatalog {

    private ActionCatalog() {
    }

    /** @return one simulated action per {@link ActionType}, all acting on the given environment */
    public static Map<ActionType, ResponseAction> simulated(SimulatedEnvironment env) {
        Map<ActionType, ResponseAction> actions = new EnumMap<>(ActionType.class);
        // network level
        add(actions, new SimulatedAction(ActionType.BLOCK_IP, env, "blocked", "unblocked", true));
        add(actions, new SimulatedAction(ActionType.RATE_LIMIT, env, "rate-limited", "restored to full rate", true));
        add(actions, new SimulatedAction(ActionType.ISOLATE_HOST, env, "isolated", "reconnected", false));
        // host and identity level
        add(actions, new SimulatedAction(ActionType.KILL_PROCESS, env, "malicious processes killed",
                "processes restartable again", false));
        add(actions, new SimulatedAction(ActionType.DISABLE_ACCOUNT, env, "disabled", "re-enabled", false));
        add(actions, new SimulatedAction(ActionType.FORCE_PASSWORD_RESET, env, "password reset required",
                "password reset requirement cleared", false));
        return actions;
    }

    private static void add(Map<ActionType, ResponseAction> actions, ResponseAction action) {
        actions.put(action.type(), action);
    }
}
