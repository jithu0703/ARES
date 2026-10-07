package com.ares.response;

import com.ares.detection.Severity;
import com.ares.graph.AttackStage;
import com.ares.risk.RiskLevel;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PolicyEngineTest {

    private static ResponseContext ctx(RiskLevel level, String target, String assetType, Set<AttackStage> stages) {
        double score = switch (level) {
            case LOW -> 10;
            case MEDIUM -> 30;
            case HIGH -> 60;
            case CRITICAL -> 90;
        };
        return new ResponseContext("inc-1", score, level, Severity.HIGH, Set.of("AUTH-001"), stages, 2, 0.8,
                target, assetType, 0.6);
    }

    private static Policy policy(String id, int priority, PolicyEffect effect, PolicyCondition cond,
                                 ActionType... actions) {
        return new Policy(id, "", priority, effect, cond, List.of(actions), true);
    }

    private static PolicyCondition minLevel(RiskLevel level) {
        return new PolicyCondition(level, 0, null, Set.of(), Set.of(), 0, 0, Set.of(), Set.of(), 0, 1);
    }

    @Test
    void noMatchIsNotApplicable() {
        PolicyEngine engine = new PolicyEngine(List.of(
                policy("P1", 0, PolicyEffect.PERMIT, minLevel(RiskLevel.CRITICAL), ActionType.BLOCK_IP)));

        Decision d = engine.evaluate(ctx(RiskLevel.MEDIUM, "ip:1.2.3.4", null, Set.of()));

        assertEquals(Decision.Outcome.NOT_APPLICABLE, d.outcome());
        assertTrue(d.matched().isEmpty());
    }

    @Test
    void permitsActionsOrderedByPriority() {
        PolicyEngine engine = new PolicyEngine(List.of(
                policy("LOW", 10, PolicyEffect.PERMIT, PolicyCondition.ANY, ActionType.RATE_LIMIT),
                policy("HIGH", 90, PolicyEffect.PERMIT, PolicyCondition.ANY, ActionType.BLOCK_IP,
                        ActionType.RATE_LIMIT)));

        Decision d = engine.evaluate(ctx(RiskLevel.HIGH, "ip:1.2.3.4", null, Set.of()));

        assertEquals(Decision.Outcome.PERMIT, d.outcome());
        assertEquals(List.of(ActionType.BLOCK_IP, ActionType.RATE_LIMIT), d.permitted());
        assertEquals(List.of("HIGH", "LOW"), d.matched());
    }

    @Test
    void denyOverridesPermitForItsActions() {
        PolicyEngine engine = new PolicyEngine(List.of(
                policy("P", 10, PolicyEffect.PERMIT, PolicyCondition.ANY, ActionType.ISOLATE_HOST,
                        ActionType.BLOCK_IP),
                policy("D", 1, PolicyEffect.DENY, PolicyCondition.ANY, ActionType.ISOLATE_HOST)));

        Decision d = engine.evaluate(ctx(RiskLevel.HIGH, "asset:ws-1", "WORKSTATION", Set.of()));

        assertEquals(List.of(ActionType.BLOCK_IP), d.permitted());
        assertEquals(Set.of(ActionType.ISOLATE_HOST), d.denied());
    }

    @Test
    void denyWithNoActionsForbidsEverything() {
        PolicyEngine engine = new PolicyEngine(List.of(
                policy("P", 10, PolicyEffect.PERMIT, PolicyCondition.ANY, ActionType.BLOCK_IP),
                policy("E", 10, PolicyEffect.ESCALATE, PolicyCondition.ANY, ActionType.ISOLATE_HOST),
                policy("D", 1, PolicyEffect.DENY, PolicyCondition.ANY)));

        Decision d = engine.evaluate(ctx(RiskLevel.CRITICAL, "asset:fw-1", "FIREWALL", Set.of()));

        assertEquals(Decision.Outcome.DENY, d.outcome());
        assertTrue(d.denyAll());
        assertTrue(d.permitted().isEmpty());
        assertTrue(d.escalated().isEmpty());
    }

    @Test
    void escalationBeatsPermitForTheSameAction() {
        PolicyEngine engine = new PolicyEngine(List.of(
                policy("P", 10, PolicyEffect.PERMIT, PolicyCondition.ANY, ActionType.ISOLATE_HOST,
                        ActionType.BLOCK_IP),
                policy("E", 10, PolicyEffect.ESCALATE, PolicyCondition.ANY, ActionType.ISOLATE_HOST)));

        Decision d = engine.evaluate(ctx(RiskLevel.HIGH, "asset:srv-1", "SERVER", Set.of()));

        assertEquals(List.of(ActionType.BLOCK_IP), d.permitted());
        assertEquals(List.of(ActionType.ISOLATE_HOST), d.escalated());
    }

    @Test
    void onlyEscalationYieldsEscalateOutcome() {
        PolicyEngine engine = new PolicyEngine(List.of(
                policy("E", 10, PolicyEffect.ESCALATE, PolicyCondition.ANY, ActionType.ISOLATE_HOST)));

        assertEquals(Decision.Outcome.ESCALATE,
                engine.evaluate(ctx(RiskLevel.HIGH, "asset:srv-1", "SERVER", Set.of())).outcome());
    }

    @Test
    void disabledPoliciesAreIgnored() {
        Policy off = new Policy("OFF", "", 0, PolicyEffect.PERMIT, PolicyCondition.ANY,
                List.of(ActionType.BLOCK_IP), false);

        Decision d = new PolicyEngine(List.of(off)).evaluate(ctx(RiskLevel.HIGH, "ip:1.2.3.4", null, Set.of()));

        assertEquals(Decision.Outcome.NOT_APPLICABLE, d.outcome());
    }

    @Test
    void duplicateIdsAreRejected() {
        Policy p = policy("DUP", 0, PolicyEffect.PERMIT, PolicyCondition.ANY, ActionType.BLOCK_IP);

        assertThrows(IllegalArgumentException.class, () -> new PolicyEngine(List.of(p, p)));
    }

    @Test
    void conditionsAreAllRequiredAndSetsAreAnyOf() {
        PolicyCondition cond = new PolicyCondition(RiskLevel.HIGH, 0, Severity.MEDIUM, Set.of("AUTH-001", "NET-001"),
                Set.of(AttackStage.CREDENTIAL_ACCESS), 2, 0.5, Set.of("ip"), Set.of(), 0, 1);

        ResponseContext ok = ctx(RiskLevel.HIGH, "ip:9.9.9.9", null, Set.of(AttackStage.CREDENTIAL_ACCESS));
        assertTrue(cond.matches(ok));
        assertFalse(cond.matches(ctx(RiskLevel.MEDIUM, "ip:9.9.9.9", null, Set.of(AttackStage.CREDENTIAL_ACCESS))));
        assertFalse(cond.matches(ctx(RiskLevel.HIGH, "host:h", null, Set.of(AttackStage.CREDENTIAL_ACCESS))));
        assertFalse(cond.matches(ctx(RiskLevel.HIGH, "ip:9.9.9.9", null, Set.of(AttackStage.EXECUTION))));
    }

    @Test
    void assetTypeConditionRequiresAKnownAsset() {
        PolicyCondition cond = new PolicyCondition(null, 0, null, Set.of(), Set.of(), 0, 0, Set.of(),
                Set.of("SERVER"), 0, 1);

        assertTrue(cond.matches(ctx(RiskLevel.LOW, "asset:s", "SERVER", Set.of())));
        assertFalse(cond.matches(ctx(RiskLevel.LOW, "ip:1.1.1.1", null, Set.of())));
    }

    @Test
    void criticalityBoundsAreInclusive() {
        PolicyCondition cond = new PolicyCondition(null, 0, null, Set.of(), Set.of(), 0, 0, Set.of(), Set.of(),
                0.6, 0.6);

        assertTrue(cond.matches(ctx(RiskLevel.LOW, "asset:s", "SERVER", Set.of()))); // criticality 0.6
        assertThrows(IllegalArgumentException.class, () -> new PolicyCondition(null, 0, null, Set.of(), Set.of(),
                0, 0, Set.of(), Set.of(), 0.8, 0.2));
    }

    @Test
    void policyNeedsActionsUnlessDeny() {
        assertThrows(IllegalArgumentException.class,
                () -> policy("X", 0, PolicyEffect.PERMIT, PolicyCondition.ANY));
        policy("X", 0, PolicyEffect.DENY, PolicyCondition.ANY); // allowed
    }

    // ---- loader ----

    @Test
    void loaderParsesAFullPolicy() {
        List<Policy> loaded = PolicyLoader.fromConfig(ConfigFactory.parseString("""
                policies = [{
                  id = "T-1", description = "d", priority = 7, effect = permit
                  when { minRiskLevel = high, minSeverity = medium, ruleIds = [AUTH-001], stages = [lateral_movement]
                         minPathLength = 2, minPathConfidence = 0.4, targetKinds = [IP], assetTypes = [server]
                         minCriticality = 0.2, maxCriticality = 0.9, minScore = 12 }
                  actions = [block_ip, rate_limit]
                }]
                """));

        Policy p = loaded.get(0);
        assertEquals("T-1", p.id());
        assertEquals(7, p.priority());
        assertEquals(PolicyEffect.PERMIT, p.effect());
        assertEquals(List.of(ActionType.BLOCK_IP, ActionType.RATE_LIMIT), p.actions());
        PolicyCondition c = p.condition();
        assertEquals(RiskLevel.HIGH, c.minRiskLevel());
        assertEquals(Severity.MEDIUM, c.minSeverity());
        assertEquals(Set.of(AttackStage.LATERAL_MOVEMENT), c.stages());
        assertEquals(Set.of("ip"), c.targetKinds());
        assertEquals(Set.of("SERVER"), c.assetTypes());
        assertEquals(12, c.minScore());
        assertEquals(0.9, c.maxCriticality());
        assertTrue(p.enabled());
    }

    @Test
    void loaderRejectsBadEntriesNamingThePolicy() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> PolicyLoader.fromConfig(ConfigFactory.parseString(
                        "policies = [{ id = BAD, effect = PERMIT, actions = [NUKE_IT] }]")));
        assertTrue(e.getMessage().contains("BAD"), e.getMessage());

        assertThrows(IllegalArgumentException.class, () -> PolicyLoader.fromConfig(ConfigFactory.parseString(
                "policies = [{ id = NOACT, effect = PERMIT }]")));
        assertThrows(IllegalArgumentException.class, () -> PolicyLoader.fromConfig(ConfigFactory.parseString(
                "policies = [{ id = X, effect = PERMIT, actions = [BLOCK_IP], when { minRiskLevel = SEVERE } }]")));
    }

    @Test
    void missingPoliciesListYieldsNone() {
        assertTrue(PolicyLoader.fromConfig(ConfigFactory.empty()).isEmpty());
    }

    // ---- shipped defaults ----

    private final PolicyEngine defaults = new PolicyEngine(PolicyLoader.loadResource("policies/default-policies.conf"));

    @Test
    void defaultPoliciesLoad() {
        assertEquals(6, defaults.policies().size());
    }

    @Test
    void defaultsBlockAHighRiskScanner() {
        Decision d = defaults.evaluate(ctx(RiskLevel.HIGH, "ip:203.0.113.5", null, Set.of(AttackStage.RECONNAISSANCE)));

        assertTrue(d.permitted().contains(ActionType.BLOCK_IP));
    }

    @Test
    void defaultsEscalateInsteadOfIsolatingAServer() {
        Decision d = defaults.evaluate(ctx(RiskLevel.CRITICAL, "asset:srv-1", "SERVER",
                Set.of(AttackStage.LATERAL_MOVEMENT)));

        assertTrue(d.escalated().contains(ActionType.ISOLATE_HOST));
        assertFalse(d.permitted().contains(ActionType.ISOLATE_HOST));
        assertFalse(d.permitted().contains(ActionType.KILL_PROCESS));
    }

    @Test
    void defaultsNeverIsolateNetworkDevicesButStillBlockTheAttacker() {
        Decision d = defaults.evaluate(ctx(RiskLevel.CRITICAL, "asset:fw-1", "FIREWALL",
                Set.of(AttackStage.RECONNAISSANCE)));

        assertTrue(d.denied().containsAll(Set.of(ActionType.ISOLATE_HOST, ActionType.KILL_PROCESS)));
        assertFalse(d.permitted().contains(ActionType.ISOLATE_HOST));
        assertTrue(d.permitted().contains(ActionType.BLOCK_IP));
    }

    @Test
    void defaultsBlockTheAttackerWhateverTheVictim() {
        Decision d = defaults.evaluate(ctx(RiskLevel.HIGH, "asset:db-1", "DATABASE",
                Set.of(AttackStage.CREDENTIAL_ACCESS)));

        assertTrue(d.permitted().contains(ActionType.BLOCK_IP));
    }
}
