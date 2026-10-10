# ARES architecture and design decisions

ARES is a pipeline: raw events go in at one end, and risk-scored, policy-checked, reversible response actions come out
at the other. This document explains how the pieces fit, how each stage decides, and why it was built that way.

## 1. The pipeline

```
 collectors            normalization              detection                       correlation
┌────────────┐      ┌─────────────────┐      ┌─────────────────────────┐      ┌─────────────────┐
│ packets    │      │ common event    │      │ signature rules (HOCON) │      │ alerts sharing   │
│ (Pcap4J)   │─────▶│ format:         │─────▶│ Z-score / EWMA          │─────▶│ an entity within │
│ system logs│      │ srcIp, dstIp,   │      │ Isolation Forest        │      │ a time window    │
│ (simulated)│      │ ports, user,    │      │ threat-intel + decoys   │      │ become incidents │
└────────────┘      │ host, text caps │      │ sequence model (opt.)   │      └────────┬────────┘
                    └─────────────────┘      └─────────────────────────┘               │
                                                                                        ▼
   dashboard / reports ◀── response ◀── risk ◀── attack graph  ◀───────────── incident listeners
   (read snapshots)        (policies,     (CVSS ×     (TinkerPop, Bayesian         (run in a fixed order
                            approvals,     asset       linking, best path)          on the detection thread)
                            rollback)      criticality)
```

Everything from detection to response runs on **one thread**: the Akka Typed actor that hosts the `DetectionEngine`
(or the caller's thread in tests). That is deliberate. The detectors, the correlator, TinkerGraph and the response state
are all stateful and none of them is thread-safe; a single mailbox gives them single-threaded access without locks, while
the collectors stay decoupled from detection speed. The dashboard never touches that state: it reads immutable snapshots
from a bounded `DashboardStore`, and operator actions (approve, roll back, ...) run on a separate worker thread.

`AresPipeline` is the one place that wires the chain, in the order that works: **attack-graph builder → dashboard store →
risk engine → response orchestrator**. `Main` and the integration tests both use it, so the tests exercise exactly what ships.

## 2. Detection

| Detector | Idea | Where |
|---|---|---|
| Signature rules | HOCON rules with sliding-window and distinct-value thresholds (for example "15 distinct destination ports from one source in 10 s" is a port scan) | `detection/rule` |
| Z-score, EWMA | Per-entity, per-feature baselines learned online; alert when a window deviates | `detection/stat` |
| Isolation Forest | Plain-Java implementation over per-entity feature windows | `detection/ml` |
| Threat intelligence | Exact-match of source/destination IPs against an offline feed | `intel` |
| Decoys | Any contact with a decoy machine | `deception` |
| Sequence model (optional) | First-order Markov chain over which event follows which; alerts on sustained surprising sequences | `detection/sequence` |

The **correlator** groups alerts that share a resolved entity (source address, host or user) within a time window into an
**incident**; an alert bridging two incidents merges them. An incident is reported once it has `minAlerts` alerts (2), except
for rules marked *immediate* (threat-intel and decoy rules), where one alert is evidence enough. `EntityResolver` maps raw
identifiers (`10.0.20.15`, `APP-01.corp.local`, `CORP\alice`) onto canonical keys so that alerts about the same machine
are recognised as such. The destination address is deliberately *not* a linking key: linking on the victim side would merge
every alert that merely touched a busy server.

## 3. Attack graph and attack paths

Each alert of a reported incident becomes a **step**: an edge from the acting entity to the affected one, labelled with a
kill-chain stage (reconnaissance, credential access, ..., lateral movement). The graph is a TinkerGraph with a retention
window that prunes old steps.

Whether one step *continues* another is estimated by the `BayesianLinker`, in odds form:

```
posterior odds = prior odds(stage transition) × LR(time gap) × LR(shared entities)
```

- the **prior** comes from the kill chain: reconnaissance usually precedes credential access, not the other way round;
- the **time likelihood ratio** halves every `halfLifeSeconds` (10 minutes) down to a floor;
- the **entity likelihood ratio** rewards the strongest relation: the later actor *is* the earlier victim (lateral movement,
  the strongest), the same actor, or the same victim.

Links only point forward in time, so they form a DAG, and `AttackPathFinder` finds the best chain by dynamic programming
(largest total log-odds). A longer chain of well-supported links beats a short one, while a chain padded with weak links
gains almost nothing. All parameters are hand-tuned in configuration; nothing is learned.

## 4. Risk

Per incident: `risk = 100 × likelihood × impact`.

- `likelihood = severityFactor × ((1 − w) + w × pathStrength)`, so a confident multi-step attack path raises it
- `impact` is the weighted mean of the target's CVSS score (v3.0/3.1 calculator over a simulated vulnerability catalogue)
  and its business criticality

The target is the most exposed entity on the attack path. Scores map to LOW / MEDIUM / HIGH / CRITICAL bands.

## 5. Autonomous response

For each risk-assessed incident the `PolicyEngine` evaluates HOCON policies against a context (risk level, severity, rules,
stages, path length, target type and criticality). Effects are `PERMIT`, `DENY` and `ESCALATE`, combined **deny-overrides**: a
matching DENY removes the action from everything else, and an action both permitted and escalated is escalated.

The `ResponseOrchestrator` then resolves each action to concrete targets and passes it through safeguards, in order:

1. **dedupe**: an action on a target is attempted once per incident;
2. **guards**: false-positive suppression;
3. **approval**: escalated actions, and host isolation or process kills on assets at least `protectedCriticality` critical,
   wait for an operator;
4. **dry run**: audit without acting;
5. **limits**: concurrent actions and actions per time window (runaway-automation protection).

Actions are simulated, idempotent and reversible. If one action of a decision fails, the ones already done are rolled back in
reverse order. Actions expire automatically, and every state change goes to a bounded audit trail.

Two feedback loops close the circle:

- **False-positive feedback** rolls the incident back and suppresses the same rules on the same entities for a while.
- **Adaptive policies** (off by default) score each (policy, action) pair from what operators do with it: stood until expiry or
  approved is good; manual rollback, a false-positive report or a rejection is bad. A pair whose Beta-posterior score falls
  below a threshold, after enough observations, has its automatic actions held for approval instead. It **only tightens**: it
  never lifts a DENY, never relaxes an approval, and approves nothing by itself. Because an approved action counts as good,
  a pair recovers on its own when operators keep approving it.

## 6. Design decisions and why

| Decision | Why |
|---|---|
| One detection thread (Akka actor) | The stateful detectors, TinkerGraph and the response state are not thread-safe; a single mailbox avoids locks and keeps behaviour deterministic and testable. |
| Isolation Forest and the Markov model written in plain Java | Deeplearning4j is heavy (tens of MB, slow start) and the models are small. The code is readable and unit-testable, and the JAR stays lean. |
| Deny-overrides policies in HOCON | Safety rules ("never isolate a firewall") must win over helpful rules; plain text policies are reviewable and need no code change. |
| Response actions are simulated | An autonomous system that really blocks addresses is dangerous to demo. The same interface (`ResponseAction` with execute and rollback) could front a real firewall. |
| No DNS lookups, ever | Addresses in events are attacker-influenced. Block targets must be well-formed IP literals, never loopback, link-local, multicast, broadcast or on the operator's protected list, so event data cannot make ARES resolve a name or cut off its own network. |
| Bounded memory everywhere | Rule groups, baselines, incidents, graph steps, audit, suppressions, cooldowns, symbols, tracked responses: all have caps with oldest-first eviction. A flood of hostile input cannot exhaust memory. |
| Regex conditions have an input cap and a work budget | A backtracking-prone pattern on crafted text must not stall the single detection thread. |
| Threat intel offline and file-based | No network egress is needed and behaviour is reproducible. The `ThreatIntelProvider` interface allows a live feed later. |
| Decoys are ordinary marked topology nodes | The entity resolver, asset inventory, risk engine and dashboard then treat them as the machine they pretend to be, with no special cases. |
| Per-entity candidate index for path linking | Only steps that share an entity with the later step can link, *if* an unrelated pair can never reach the link threshold. That holds only because the default `unrelated` likelihood ratio was lowered from 0.2 to 0.1. The finder checks the condition at start-up and falls back to the full scan if a configuration breaks it, so results never change silently. A randomised test compares both versions. |
| Adaptive policies tighten only | A learning component that can loosen security controls can be steered by an attacker (by being "approved" repeatedly). One that can only ask for more approval fails safe. |
| Sequence model learns surprising transitions slowly | Otherwise an intruder could repeat an unusual sequence a few times and teach the model that it is normal. |
| No Testcontainers | ARES has no external services to containerise; integration tests run the real pipeline in-process. |

## 7. Testing

- **Unit tests** mirror every package (JUnit 5, Mockito where relevant).
- **Integration tests** (`com.ares.integration`) run raw events through the shipped wiring: the kill chain, operator flows
  (approve, reject, roll back, false positive), resilience (failing actions, dry run, limits, concurrent attackers), the Akka
  actor path, deception and threat intelligence, and adaptive learning.
- **Equivalence tests** guard optimisations: the indexed and full-scan path finders must agree on randomised, out-of-order graphs.
- **Evaluation run** (`EvaluationReportTest`) plays scripted scenarios and writes `target/eval-report.md`; see
  [EVALUATION.md](EVALUATION.md).
- **Opt-in profiles**: `mvn test -Pperf` (throughput and latency) and `mvn verify -Psmoke` (runs the packaged JAR with `--demo`).

## 8. Limitations

See [EVALUATION.md](EVALUATION.md#limitations) for the full list. In short: the environment, vulnerability data and response
actions are simulated; thresholds and priors are hand-tuned rather than learned from real traffic; the anomaly detectors are
noisy on synthetic traffic; and threat intelligence is IP-only.
