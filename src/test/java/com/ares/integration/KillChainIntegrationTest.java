package com.ares.integration;

import com.ares.dashboard.state.DashboardSnapshot;
import com.ares.dashboard.state.IncidentView;
import com.ares.demo.DemoScenario;
import com.ares.graph.AttackStage;
import com.ares.response.ActionType;
import com.ares.response.ResponseRecord;
import com.ares.response.ResponseRecord.Status;
import com.ares.risk.RiskLevel;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Raw events to contained intrusion, end to end through the shipped wiring. */
class KillChainIntegrationTest {

    private final Harness h = new Harness();

    private IncidentView intrusion() {
        return h.pipeline.store().snapshot().incidents().stream()
                .filter(v -> v.incident().entityKeys().contains("ip:" + DemoScenario.ATTACKER)).findFirst()
                .orElseThrow();
    }

    @Test
    void fullKillChainIsDetectedScoredAndContained() {
        h.playStory();
        DashboardSnapshot s = h.pipeline.store().snapshot();
        IncidentView intrusion = intrusion();

        Set<AttackStage> stages = new TreeSet<>();
        intrusion.path().steps().forEach(st -> stages.add(st.stage()));
        assertTrue(stages.containsAll(Set.of(AttackStage.RECONNAISSANCE, AttackStage.CREDENTIAL_ACCESS,
                AttackStage.LATERAL_MOVEMENT)), stages.toString());
        assertTrue(intrusion.risk().level().compareTo(RiskLevel.HIGH) >= 0);
        assertEquals(2, s.incidents().size(), "the intrusion and the separate scanner");
        assertTrue(h.env.isApplied(ActionType.BLOCK_IP, DemoScenario.ATTACKER));
        assertTrue(h.pipeline.graph().stepCount() > 0);
    }

    @Test
    void isolatingTheDatabaseWaitsForAHumanAndRunsOnApproval() {
        h.playStory();
        String db = h.cast.database().getId();
        ResponseRecord pending = h.pipeline.responder().pending().stream()
                .filter(r -> r.type() == ActionType.ISOLATE_HOST && r.target().equals(db)).findFirst().orElseThrow();
        assertFalse(h.env.isApplied(ActionType.ISOLATE_HOST, db));

        assertEquals(Status.EXECUTED, h.pipeline.responder().approve(pending.recordId()).orElseThrow().status());

        assertTrue(h.env.isApplied(ActionType.ISOLATE_HOST, db));
        assertTrue(h.pipeline.responder().pending().stream().noneMatch(r -> r.recordId().equals(pending.recordId())));
    }

    @Test
    void dashboardAndAuditAgreeWithTheResponder() {
        h.playStory();
        DashboardSnapshot s = h.pipeline.store().snapshot();

        List<ResponseRecord> audit = h.pipeline.responder().audit();
        assertEquals(audit.size(), s.audit().size());
        assertEquals(h.pipeline.responder().pending().size(), s.pendingActions().size());
        assertTrue(s.alertsSeen() >= s.alerts().size());
    }
}
