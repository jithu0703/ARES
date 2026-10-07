package com.ares.response.action;

import com.ares.response.ActionType;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SimulatedActionTest {

    private final SimulatedEnvironment env = new SimulatedEnvironment();
    private final Map<ActionType, ResponseAction> actions = ActionCatalog.simulated(env);

    private ActionResult run(String incident, ActionType type, String target) {
        return actions.get(type).execute(new ActionRequest(incident, type, target));
    }

    private ActionResult undo(String incident, ActionType type, String target) {
        return actions.get(type).rollback(new ActionRequest(incident, type, target));
    }

    @Test
    void catalogCoversEveryActionType() {
        for (ActionType t : ActionType.values()) {
            assertEquals(t, actions.get(t).type());
        }
    }

    @Test
    void everyTypeExecutesAndRollsBack() {
        for (ActionType t : ActionType.values()) {
            String target = (t == ActionType.BLOCK_IP || t == ActionType.RATE_LIMIT) ? "10.0.0.5" : "host-1";

            assertEquals(ActionResult.Status.SUCCESS, run("i1", t, target).status(), t.name());
            assertTrue(env.isApplied(t, target), t.name());
            assertEquals(ActionResult.Status.SUCCESS, undo("i1", t, target).status(), t.name());
            assertFalse(env.isApplied(t, target), t.name());
        }
    }

    @Test
    void executeIsIdempotent() {
        run("i1", ActionType.BLOCK_IP, "203.0.113.9");

        ActionResult again = run("i1", ActionType.BLOCK_IP, "203.0.113.9");

        assertEquals(ActionResult.Status.NO_OP, again.status());
        assertEquals(Set.of("203.0.113.9"), env.targets(ActionType.BLOCK_IP));
    }

    @Test
    void rollbackIsIdempotent() {
        run("i1", ActionType.DISABLE_ACCOUNT, "alice");
        undo("i1", ActionType.DISABLE_ACCOUNT, "alice");

        assertEquals(ActionResult.Status.NO_OP, undo("i1", ActionType.DISABLE_ACCOUNT, "alice").status());
    }

    @Test
    void rollbackOfNeverExecutedActionIsANoOp() {
        assertEquals(ActionResult.Status.NO_OP, undo("i1", ActionType.ISOLATE_HOST, "ws-1").status());
    }

    @Test
    void sharedEffectSurvivesOneIncidentsRollback() {
        run("i1", ActionType.BLOCK_IP, "198.51.100.7");
        ActionResult second = run("i2", ActionType.BLOCK_IP, "198.51.100.7");
        assertEquals(ActionResult.Status.NO_OP, second.status());

        ActionResult first = undo("i1", ActionType.BLOCK_IP, "198.51.100.7");

        assertEquals(ActionResult.Status.NO_OP, first.status());
        assertTrue(env.isApplied(ActionType.BLOCK_IP, "198.51.100.7"));
        assertEquals(Set.of("i2"), env.holdersOf(ActionType.BLOCK_IP, "198.51.100.7"));

        assertEquals(ActionResult.Status.SUCCESS, undo("i2", ActionType.BLOCK_IP, "198.51.100.7").status());
        assertFalse(env.isApplied(ActionType.BLOCK_IP, "198.51.100.7"));
    }

    @Test
    void ipActionsRejectNonIpTargets() {
        assertEquals(ActionResult.Status.FAILED, run("i1", ActionType.BLOCK_IP, "not-an-ip").status());
        assertEquals(ActionResult.Status.FAILED, run("i1", ActionType.RATE_LIMIT, "999.1.1.1").status());
        assertEquals(ActionResult.Status.FAILED, run("i1", ActionType.BLOCK_IP, "").status());
        assertEquals(ActionResult.Status.SUCCESS, run("i1", ActionType.BLOCK_IP, "2001:db8::1").status());
        assertTrue(env.targets(ActionType.BLOCK_IP).contains("2001:db8::1"));
        assertFalse(env.isApplied(ActionType.BLOCK_IP, "not-an-ip"));
    }

    @Test
    void hostActionsAcceptNamesButNotBlank() {
        assertEquals(ActionResult.Status.SUCCESS, run("i1", ActionType.ISOLATE_HOST, "APP-SRV-03").status());
        assertEquals(ActionResult.Status.FAILED, run("i1", ActionType.ISOLATE_HOST, "  ").status());
    }

    @Test
    void mismatchedRequestTypeFails() {
        ActionResult r = actions.get(ActionType.BLOCK_IP)
                .execute(new ActionRequest("i1", ActionType.DISABLE_ACCOUNT, "alice"));

        assertEquals(ActionResult.Status.FAILED, r.status());
        assertFalse(r.ok());
    }

    @Test
    void injectedExecuteFailureLeavesNoEffect() {
        env.failExecute(ActionType.ISOLATE_HOST, "ws-1");

        assertEquals(ActionResult.Status.FAILED, run("i1", ActionType.ISOLATE_HOST, "ws-1").status());
        assertFalse(env.isApplied(ActionType.ISOLATE_HOST, "ws-1"));
        assertEquals(ActionResult.Status.SUCCESS, run("i1", ActionType.ISOLATE_HOST, "ws-2").status());
    }

    @Test
    void wildcardFailureHitsEveryTargetOfTheType() {
        env.failExecute(ActionType.DISABLE_ACCOUNT, null);

        assertEquals(ActionResult.Status.FAILED, run("i1", ActionType.DISABLE_ACCOUNT, "alice").status());
        assertEquals(ActionResult.Status.FAILED, run("i1", ActionType.DISABLE_ACCOUNT, "bob").status());
        assertEquals(ActionResult.Status.SUCCESS, run("i1", ActionType.KILL_PROCESS, "ws-1").status());
    }

    @Test
    void injectedRollbackFailureKeepsTheEffectUntilCleared() {
        run("i1", ActionType.DISABLE_ACCOUNT, "alice");
        env.failRollback(ActionType.DISABLE_ACCOUNT, "alice");

        assertEquals(ActionResult.Status.FAILED, undo("i1", ActionType.DISABLE_ACCOUNT, "alice").status());
        assertTrue(env.isApplied(ActionType.DISABLE_ACCOUNT, "alice"));

        env.clearFailures();
        assertEquals(ActionResult.Status.SUCCESS, undo("i1", ActionType.DISABLE_ACCOUNT, "alice").status());
    }

    @Test
    void requestValidatesItsFields() {
        assertThrows(NullPointerException.class, () -> new ActionRequest("i1", ActionType.BLOCK_IP, null));
        assertThrows(IllegalArgumentException.class, () -> new ActionRequest(" ", ActionType.BLOCK_IP, "1.1.1.1"));
        assertEquals("alice", new ActionRequest("i1", ActionType.DISABLE_ACCOUNT, " alice ").target());
    }
}
