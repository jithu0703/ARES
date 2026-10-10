# Evaluation

Everything below is reproducible: `mvn test -Dtest=EvaluationReportTest` replays the scenarios (fixed random seeds, event
time only, no wall-clock dependence) and writes the numbers to `target/eval-report.md`. The test also *asserts* the outcomes
that matter, so a regression fails the build. Performance numbers come from `mvn test -Pperf -Dtest=PipelinePerformanceTest`
on a development laptop.

**What this is and is not.** The traffic is synthetic and the response environment is simulated. The results show that the
pipeline behaves as designed. They are not a measurement of detection accuracy on real networks.

## 1. Scripted kill chain

A 47-event story against nodes of a generated topology: `203.0.113.9` port-scans a database, guesses SSH passwords on it,
creates a scheduled task there and moves laterally to a server; separately `198.51.100.7` scans a workstation and tries telnet.

| Measure | Result |
|---|---|
| Alerts by rule | NET-001 ×2, AUTH-002, HOST-001, AUTH-003, NET-002 |
| First alert per rule (seconds into the story) | NET-001 1.4 s, AUTH-002 9.2 s, HOST-001 15.0 s, AUTH-003 25.0 s, NET-002 36.0 s |
| Incidents | 2 (the intrusion, and the separate scanner) |
| Stages recovered on the intrusion's attack path | reconnaissance → credential access → persistence → lateral movement |
| Attack-path length / confidence | 4 steps / 0.90 |
| Risk of the intrusion | CRITICAL (91/100) |
| Attacker blocked | yes |
| Actions executed / held for approval | 5 / 4 (isolating the database and killing its processes wait for an operator) |

Every stage of the story was detected within a few seconds of its first event, the four stages were joined into one attack
path from separate alerts, and the risk and response followed. Disruptive actions on the critical database were held back as designed.

## 2. Benign traffic: does ARES cry wolf?

20,000 events over two simulated hours: 40 clients doing web, mail, ssh and database traffic, ordinary logons, and the
occasional single failed logon (below every burst threshold).

| Configuration | Alerts | Incidents | Responses executed | Addresses blocked |
|---|---|---|---|---|
| Default (rules + Z-score/EWMA + Isolation Forest, contamination 0.1) | 2,761 | 179 | 0 | 0 |
| Isolation Forest contamination 0.01 | 1,705 | 177 | 0 | 0 |
| Signature rules only (anomaly detection off) | 0 | 0 | 0 | 0 |

- The **signature rules raised no false alarms**.
- The **anomaly detectors are noisy** on this traffic: about 175 low-grade incidents. The Isolation Forest is configured to
  flag the most unusual 10% of windows by construction, and lowering that to 1% did not help much because the Z-score and EWMA
  detectors on low-count features dominate the rest. The traffic is uniformly random, so there is nothing genuinely
  regular for a baseline to learn; real traffic with daily rhythms would behave differently, and this was not tested.
- Even so, **nothing was executed or blocked**: the anomaly incidents carry low severity and risk, and the policies
  require high risk and specific kill-chain stages before acting. The safety layers contain the detectors' noise.

## 3. Decoy touch and listed address hidden in benign traffic

2,000 benign events plus one touch of a decoy server by `203.0.113.77` and one packet from `192.0.2.66`, an address on the sample feed.

| Measure | Result |
|---|---|
| Hostile alerts raised | DECOY-001 ×1, TI-001 ×1 |
| Addresses blocked | exactly the two hostile ones; no benign client |

Both were reported as incidents from their first alert (one alert is enough for these rules) and blocked.

## 4. Operator feedback

An authorised scanner (`198.51.100.40`) scans a workstation, and the operator reports the incident as a false positive.

| Step | Scanner contained |
|---|---|
| First scan | yes (rate-limited / blocked by policy) |
| After the operator reports a false positive | no (the response is rolled back) |
| The same scanner scans again ten minutes later | no (held back by the suppression) |

## 5. Performance

Throughput and latency of the whole chain (detection, correlation, graph, risk, response), single detection thread:

| Run | Result |
|---|---|
| 50,000 mixed events | 6.4 s, about 7,800 events/s; per-event p50 111 µs, p99 263 µs, p99.9 589 µs; heap +7 MB |
| 200,000 events, ~8,700 attack-graph steps, before the entity index | 143 s (1,400 events/s); one event stalled 36 s |
| The same run with the entity index | 41 s (4,900 events/s); worst event 4.7 s |

The Milestone 7 profile showed that attack-path finding dominated: for each incident update it recomputed every pairwise link.
Caching the unchanged prefix of the time-ordered steps (Milestone 7) and then looking only at steps that share an entity with
the new one (Milestone 8) removed most of the cost. The index changes no result: a randomised test compares it with the full
scan on out-of-order graphs.

## Limitations

- **Simulated world.** The topology, collectors, vulnerability data and response actions are simulated; nothing blocks a real
  address. Live packet capture works but needs Npcap or libpcap and a real interface name.
- **Hand-tuned parameters.** Rule thresholds, linking priors, risk weights and anomaly settings are set by hand and not
  validated on real traffic. Section 2 shows what that costs on synthetic noise.
- **Anomaly detectors are noisy** on stationary random traffic (above); treat their alerts as leads, not verdicts. This is why
  they cannot trigger disruptive responses by themselves.
- **The sequence model is first-order and coarse** (protocol and service per packet, event id per log). It is a stand-in for
  an LSTM, which was the original plan; it is off by default and was tested only on synthetic sequences.
- **Threat intelligence is IP-only**: no domains, hashes or ranges. Traffic *to* a listed address (TI-002) raises an alert but has no response policy.
- **Adaptive policies** can only ask for more approval; they do not choose between alternative actions, and their thresholds are untuned.
- **Decoys** are simulated nodes without service emulation or honey credentials.
- **A residual stall** of a few seconds remains for a late, older step in a very busy run, because the path computation restarts from that step's position.
- **No automated UI tests**; the dashboard's logic lives in view models that are tested, the JavaFX layer is not.
- **No dependency vulnerability scan** was run (the NVD download is slow and rate-limited); unused dependencies were removed instead.

## Future work

Real log and packet sources with a replay harness over public datasets to tune thresholds; an LSTM or higher-order sequence
model once there is real data to learn from; richer threat-intel indicators (domains, CIDR ranges); a response policy for outbound
contact with listed addresses; removing the residual path-finding stall.
