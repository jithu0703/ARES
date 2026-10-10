package com.ares.response;

import com.ares.dashboard.control.OperatorActions;
import com.ares.response.ResponseRecord.Status;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EffectivenessTrackerTest {

    private static final AdaptiveConfig ON = new AdaptiveConfig(true, 4, 0.35, 2, 2, 200, 100);

    private final EffectivenessTracker tracker = new EffectivenessTracker(ON);
    private int ids;

    private static ResponseRecord record(String id, Status status, String detail) {
        return new ResponseRecord(id, "inc", ActionType.BLOCK_IP, "203.0.113.5", status, detail, 0L, List.of("P"));
    }

    /** Registers a response of P/BLOCK_IP and walks it through the given states. */
    private void respond(Object... states) {
        String id = "r" + ids++;
        tracker.register(id, "P", ActionType.BLOCK_IP);
        for (int i = 0; i < states.length; i += 2) {
            tracker.accept(record(id, (Status) states[i], (String) states[i + 1]));
        }
    }

    private void undoneByOperator() {
        respond(Status.EXECUTED, "ok", Status.ROLLED_BACK, OperatorActions.OPERATOR_ROLLBACK_REASON + "; undone");
    }

    private void keptUntilExpiry() {
        respond(Status.EXECUTED, "ok", Status.ROLLED_BACK, "expired after 3600s; undone");
    }

    @Test
    @DisplayName("a pair with no history starts neutral and is never escalated")
    void freshPairIsNeutral() {
        assertAll(
                () -> assertEquals(0.5, tracker.score("P", ActionType.BLOCK_IP)),
                () -> assertFalse(tracker.shouldEscalate("P", ActionType.BLOCK_IP)),
                () -> assertTrue(tracker.snapshot().isEmpty()));
    }

    @Test
    @DisplayName("a pair operators keep undoing is escalated once enough outcomes are in")
    void repeatedlyUndonePairIsEscalated() {
        for (int i = 0; i < 3; i++) {
            undoneByOperator();
        }
        assertFalse(tracker.shouldEscalate("P", ActionType.BLOCK_IP), "three outcomes are below minObservations=4");
        undoneByOperator();

        assertAll(
                () -> assertTrue(tracker.shouldEscalate("P", ActionType.BLOCK_IP)),
                () -> assertFalse(tracker.shouldEscalate("P", ActionType.RATE_LIMIT), "other actions are separate pairs"),
                () -> assertFalse(tracker.shouldEscalate("Q", ActionType.BLOCK_IP), "other policies are separate pairs"),
                () -> assertTrue(tracker.snapshot().get(0).escalating()));
    }

    @Test
    @DisplayName("actions that stood until they expired keep a pair trusted, even next to some failures")
    void effectivePairStaysTrusted() {
        keptUntilExpiry();
        keptUntilExpiry();
        keptUntilExpiry();
        undoneByOperator();
        undoneByOperator();

        assertAll(
                () -> assertEquals((3 + 2) / 9.0, tracker.score("P", ActionType.BLOCK_IP), 1e-9),
                () -> assertFalse(tracker.shouldEscalate("P", ActionType.BLOCK_IP)));
    }

    @Test
    @DisplayName("false-positive reports and operator rejections count against a pair; approvals count for it")
    void otherOutcomes() {
        respond(Status.EXECUTED, "ok", Status.ROLLED_BACK, FeedbackService.FALSE_POSITIVE_REASON + "; undone");
        respond(Status.PENDING_APPROVAL, "wait", Status.REJECTED, "rejected by operator");
        respond(Status.PENDING_APPROVAL, "wait", Status.REJECTED, FeedbackService.FALSE_POSITIVE_REASON);
        respond(Status.PENDING_APPROVAL, "wait", Status.EXECUTED, "approved and run");

        EffectivenessTracker.Stats s = tracker.snapshot().get(0);
        assertAll(() -> assertEquals(3, s.negative()), () -> assertEquals(1, s.positive()));
    }

    @Test
    @DisplayName("only the first outcome of a response counts, and neutral events count for nothing")
    void firstOutcomeWinsAndNeutralIgnored() {
        respond(Status.PENDING_APPROVAL, "wait", Status.EXECUTED, "approved", Status.ROLLED_BACK, "expired after 1s");
        respond(Status.EXECUTED, "ok", Status.ROLLED_BACK, "an action of the same decision failed; undone");
        respond(Status.FAILED, "boom");
        respond(Status.SKIPPED, "limit reached");
        respond(Status.DRY_RUN, "would run");
        respond(Status.PENDING_APPROVAL, "wait", Status.REJECTED, "incident was rolled back");
        tracker.accept(record("never-registered", Status.ROLLED_BACK, OperatorActions.OPERATOR_ROLLBACK_REASON));

        EffectivenessTracker.Stats s = tracker.snapshot().get(0);
        assertAll(() -> assertEquals(1, tracker.snapshot().size()), () -> assertEquals(1, s.positive()),
                () -> assertEquals(0, s.negative()));
    }

    @Test
    @DisplayName("a pair recovers once its proposals are approved")
    void recoversWhenApproved() {
        for (int i = 0; i < 4; i++) {
            undoneByOperator();
        }
        assertTrue(tracker.shouldEscalate("P", ActionType.BLOCK_IP));

        for (int i = 0; i < 4; i++) {
            respond(Status.PENDING_APPROVAL, "wait", Status.EXECUTED, "approved and run");
        }
        assertFalse(tracker.shouldEscalate("P", ActionType.BLOCK_IP));
    }

    @Test
    @DisplayName("old history fades: counts are halved past maxObservations")
    void oldHistoryFades() {
        EffectivenessTracker small = new EffectivenessTracker(new AdaptiveConfig(true, 2, 0.35, 2, 2, 10, 100));
        for (int i = 0; i < 11; i++) {
            small.register("n" + i, "P", ActionType.BLOCK_IP);
            small.accept(record("n" + i, Status.ROLLED_BACK, OperatorActions.OPERATOR_ROLLBACK_REASON));
        }
        EffectivenessTracker.Stats s = small.snapshot().get(0);

        assertEquals(5.5, s.negative());
    }

    @Test
    @DisplayName("disabled, it records and escalates nothing")
    void disabledDoesNothing() {
        EffectivenessTracker off = new EffectivenessTracker(AdaptiveConfig.DISABLED);
        for (int i = 0; i < 10; i++) {
            off.register("x" + i, "P", ActionType.BLOCK_IP);
            off.accept(record("x" + i, Status.ROLLED_BACK, OperatorActions.OPERATOR_ROLLBACK_REASON));
        }
        assertAll(() -> assertFalse(off.shouldEscalate("P", ActionType.BLOCK_IP)),
                () -> assertTrue(off.snapshot().isEmpty()));
    }

    @Test
    @DisplayName("the number of responses awaiting an outcome is bounded")
    void awaitingIsBounded() {
        EffectivenessTracker t = new EffectivenessTracker(new AdaptiveConfig(true, 1, 0.35, 2, 2, 200, 2));
        t.register("a", "P", ActionType.BLOCK_IP);
        t.register("b", "P", ActionType.BLOCK_IP);
        t.register("c", "P", ActionType.BLOCK_IP); // evicts a
        t.accept(record("a", Status.ROLLED_BACK, OperatorActions.OPERATOR_ROLLBACK_REASON));
        t.accept(record("c", Status.ROLLED_BACK, OperatorActions.OPERATOR_ROLLBACK_REASON));

        assertEquals(1, t.snapshot().get(0).negative());
    }

    @Test
    @DisplayName("config is validated and loads from the default configuration (off)")
    void config() {
        assertFalse(AdaptiveConfig.load().enabled());
        assertThrows(IllegalArgumentException.class, () -> new AdaptiveConfig(true, 0, 0.35, 2, 2, 200, 10));
        assertThrows(IllegalArgumentException.class, () -> new AdaptiveConfig(true, 5, 1.5, 2, 2, 200, 10));
        assertThrows(IllegalArgumentException.class, () -> new AdaptiveConfig(true, 5, 0.3, 0, 2, 200, 10));
        assertThrows(IllegalArgumentException.class, () -> new AdaptiveConfig(true, 5, 0.3, 2, 2, 5, 10));
    }
}
