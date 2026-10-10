# Demo walkthrough

About ten minutes, including questions. You need Java 17 and the built JAR (`mvn package`).

## Setup

```bash
mvn package
java -jar target/ARES-1.0.0-SNAPSHOT-shaded.jar --ui --demo
```

The simulated collectors raise nothing in a short run, so `--demo` plays a scripted story through the real pipeline.
Without a display, drop `--ui` and read the log: `ALERT`, `INCIDENT`, `RISK` and `RESPONSE` lines appear as it runs.

## The story (about 55 seconds)

| Time | What happens | What to point out |
|---|---|---|
| 0 s | `203.0.113.9` port-scans a database | **Signature rule** NET-001 fires after the 15th SYN (about 1.4 s in). The *Alerts* tab shows it. |
| 6 s | SSH password guessing on the same database | AUTH-002 joins the same **incident**: same source, within the window. |
| 15 s | A scheduled task is created on the database | HOST-001, persistence. The **Attack Paths** tab now shows several stages linked. |
| 22 s | The database logs on to a server with explicit credentials | AUTH-003, lateral movement. The linker rates it strongly because the *victim became the actor*. The risk jumps to CRITICAL. |
| As the risk reaches HIGH | `RESPONSE EXECUTED BLOCK_IP`, account disabled | **Policies** acted automatically. The *Response* tab shows each action and why. |
| same time | Isolating the database / killing its processes show as **pending** | Held for approval because the database is a critical asset. Click **Approve** or **Reject**. |
| 32 s | A second address, `198.51.100.7`, scans a workstation and tries telnet | A smaller, separate incident. Use it to demonstrate **Report false positive**: the response is rolled back, and the same scan later is held back. |
| 45 s | `203.0.113.77` touches a decoy server | **Deception**: `DECOY-001` opens an incident from a single alert and the visitor is blocked. |
| 50 s | `192.0.2.66`, listed on the sample threat feed, knocks on a workstation | **Threat intelligence**: `TI-001`, same handling. |

## Things worth showing

1. **Topology tab.** Nodes are coloured by risk, red arrows are attack steps, isolated hosts are ringed and blocked addresses are struck through. Hover for details. The decoys appear as two extra servers.
2. **Export a report.** Select the intrusion in *Incidents & Risk* and export it: Markdown and HTML land in `reports/`, covering the entry point, affected systems, timeline, attack path, response and final status.
3. **Rollback.** Roll the intrusion back by hand and show that every action is undone and further automated response to it stops.
4. **Safety rules.** Open `src/main/resources/policies/default-policies.conf`: servers and databases need approval before isolation, and network devices are never isolated automatically. A DENY always wins.
5. **Dry run.** Start with `-Dares.response.dryRun=true` to see what *would* run, audited as `DRY_RUN`, with nothing executed.

## Reproducing the numbers

```bash
mvn test                                              # all tests, including the evaluation run (target/eval-report.md)
mvn test -Pperf -Dtest=PipelinePerformanceTest        # throughput and latency
mvn verify -Psmoke                                    # runs the packaged JAR with --demo
```

Results are explained in [EVALUATION.md](EVALUATION.md); design reasoning is in [ARCHITECTURE.md](ARCHITECTURE.md).
