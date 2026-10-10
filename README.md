# ARES: Autonomous Response & Enterprise Security System

ARES is a modular, layered platform for autonomous cyber-defense and incident response. It simulates an enterprise network, collects and normalizes events, detects threats using rule-based and ML-based approaches, constructs attack graphs, assesses risk, and enables autonomous response actions.

## Overview

The project is organized into milestones, each delivering a set of capabilities. The implementation currently covers network simulation, event collection, normalization, and the core detection engine (signature rules, statistical and Isolation Forest anomaly detection, and alert correlation into incidents). A temporal attack graph (Apache TinkerPop) links incidents into attack paths with a Bayesian linking model, and a CVSS-based engine scores each incident's risk against asset criticality. A policy-driven response engine then acts on the risk-assessed incidents with simulated, reversible actions (block an IP, isolate a host, disable an account, ...), holds disruptive actions on critical assets for operator approval, and learns from false-positive reports. A JavaFX dashboard shows the network, alerts, incidents, risk and attack paths live and lets an operator approve, reject or roll back responses, report false positives and export Markdown/HTML incident reports; a scripted demo intrusion shows it all working end to end. Beyond the core pipeline, ARES also matches traffic against an offline threat-intelligence feed, plants decoy machines that turn any contact into a high-confidence alert, can learn from operator feedback which automated responses to hold for approval, and has an optional sequence-based anomaly detector.

More detail: [architecture and design decisions](docs/ARCHITECTURE.md), [evaluation results](docs/EVALUATION.md) and a [demo walkthrough](docs/DEMO.md).

## Architecture

| # | Layer | Status |
|---|-------|--------|
| 1 | **Network Simulation** — realistic enterprise topology generation | Implemented |
| 2 | **Event Collection & Ingestion** — packet capture and system logs | Implemented |
| 3 | **Feature Extraction & Normalization** — common event format | Implemented |
| 4 | **Threat Detection Engine** — rule-based and ML anomaly detection | Implemented |
| 5 | **Attack Graph Construction** — temporal attack progression graph | Implemented |
| 6 | **Risk Assessment Engine** — CVSS-based scoring with asset criticality | Implemented |
| 7 | **Autonomous Response Engine** — policy-driven response actions with rollback and false-positive feedback | Implemented |
| 8 | **Incident Management & Reporting** — audit logging and reports | Implemented |
| 9 | **Real-Time Visualization Dashboard** — topology and alert views | Implemented |

## Technology Stack

| Concern | Choice | In use today |
|---------|--------|--------------|
| Language | Java 17 LTS | Yes |
| Build | Maven 3.8+ | Yes |
| Logging | SLF4J 2.0.9 + Logback 1.4.5 | Yes |
| Configuration | Typesafe Config (HOCON) 1.4.2 | Yes |
| Packet capture | Pcap4J 1.8.2 | Yes |
| Testing | JUnit 5.9.2, Mockito 5.2.0 | Yes |
| Concurrency | Akka Typed Actors 2.8.0 | Yes (hosts the detection pipeline; graph, risk and response run on its thread) |
| Machine Learning | Deeplearning4j 1.0.0-beta7 | Declared, unused (Isolation Forest is implemented in plain Java) |
| Graph Processing | Apache TinkerPop 3.6.3 | Yes (attack graph) |
| Networking | Netty 4.1.82.Final | Declared, unused |
| Dependency Injection | Google Guice 5.1.0 | Declared, unused |
| Crypto | Bouncy Castle 1.76 | Declared, unused |
| UI | JavaFX 17.0.1 | Yes (dashboard) |

> Integration tests run the real pipeline in-process (`com.ares.integration`); Testcontainers is not used because ARES has no external services. Opt-in: `mvn test -Pperf` (throughput/latency profile) and `mvn verify -Psmoke` (runs the packaged JAR).

## Current Status

| Milestone | Name | Status |
|-----------|------|--------|
| 1 | Project Setup & Basic Simulation | Completed |
| 2 | Functional Event Ingestion Pipeline | Completed |
| 3 | Core Detection Engine | Completed |
| 4 | Attack Graph Construction & Risk Assessment | Completed |
| 5 | Autonomous Response System | Completed |
| 6 | Visualization & Reporting | Completed |
| 7 | Full System Integration Testing | Completed |
| 8 | Advanced Features & Performance Optimization | Completed |

## Getting Started

### Prerequisites
- Java 17 JDK
- Maven 3.8+
- **For live packet capture only:** [Npcap](https://npcap.com/) on Windows, or libpcap on Linux/macOS, plus the privileges to open an interface in promiscuous mode. Nothing else in the build or test suite requires it.

### Build
```bash
mvn clean compile
```

### Run tests
```bash
mvn test
```

### Package
```bash
mvn package
```
Produces two artifacts in `target/`:
- `ARES-1.0.0-SNAPSHOT.jar` — thin JAR, project classes only
- `ARES-1.0.0-SNAPSHOT-shaded.jar` — executable uber-JAR with all dependencies

### Run the application
```bash
java -jar target/ARES-1.0.0-SNAPSHOT-shaded.jar
```

`Main` generates the topology, starts the detection pipeline (an Akka actor), and feeds it from the log collector (and from packet capture when an interface is available). Detections are logged as `ALERT` and `INCIDENT` lines, followed by a `RISK` line per incident once the attack graph and CVSS scoring have run, and `RESPONSE` lines for every action the response engine takes, holds for approval or rolls back. Vulnerability data is simulated (`ares.risk.vulnerabilities`); the attack-linking priors are hand-tuned (`ares.graph.linking`); response actions only touch an in-memory simulation. It runs until interrupted. Options (combinable):

| Option | Effect |
|--------|--------|
| `--ui` | Opens the dashboard; closing its window stops ARES |
| `--demo` | Plays a scripted intrusion, then a decoy touch and a threat-intelligence hit, through the real pipeline (about 55 s) |
| `--run-seconds N` | Stops after N seconds |

The simulated collectors raise no alerts in a short run, so for a first look use both:

```bash
java -jar target/ARES-1.0.0-SNAPSHOT-shaded.jar --ui --demo
```

The demo story, against nodes of the generated topology: `203.0.113.9` port-scans a database, guesses SSH passwords on it, creates a scheduled task there and moves laterally to a server; separately, `198.51.100.7` scans a workstation and tries telnet. Watch the risk climb, the attacker get blocked and the account disabled, and the isolations wait for your approval. The demo then has `203.0.113.77` touch a decoy server and `192.0.2.66` (an address on the sample threat feed) knock on a workstation; each becomes an incident from its first alert and is blocked.

Two components have `main` methods you can run directly to see them work:

```bash
java -cp target/ARES-1.0.0-SNAPSHOT-shaded.jar com.ares.network.NetworkTopologyGenerator
java -cp target/ARES-1.0.0-SNAPSHOT-shaded.jar com.ares.event.NormalizationService
```

## Autonomous response

The response engine (`com.ares.response`) turns each risk-assessed incident into actions:

- **Policies** are HOCON, in [`policies/default-policies.conf`](src/main/resources/policies/default-policies.conf). Each has a condition (risk level, severity, rules, kill-chain stages, target asset type and criticality, attack-path length), an effect (`PERMIT`, `DENY` or `ESCALATE`) and actions, combined deny-overrides. Defaults block external scanners and brute-forcers, disable attacked accounts, contain non-critical workstations, require approval before isolating servers or databases, and never isolate network devices.
- **Actions** (`BLOCK_IP`, `RATE_LIMIT`, `ISOLATE_HOST`, `KILL_PROCESS`, `DISABLE_ACCOUNT`, `FORCE_PASSWORD_RESET`) are simulated and reversible. They expire after `ares.response.autoRollbackSeconds`, are rolled back automatically if another action of the same decision fails, and can be rolled back by hand.
- **Safeguards**: per-incident dedupe, concurrent and per-minute limits, approval for escalated actions and for host actions on assets at least `protectedCriticality` critical, and a `dryRun` switch that audits without acting.
- **False-positive feedback**: reporting an incident rolls back its response and suppresses the same rules on the same entities for `ares.response.feedback.suppressionSeconds`.

Approving, rejecting, rolling back and reporting false positives are done from the dashboard (or through `ResponseOrchestrator` and `FeedbackService` in code).

## Threat intelligence, deception and learning (Milestone 8)

- **Threat intelligence** (`com.ares.intel`): an offline, file-based feed of hostile IP addresses ([`intel/default-feed.conf`](src/main/resources/intel/default-feed.conf) is a sample using documentation addresses; point `ares.intel.feed.path` at your own file, which is re-read when it changes). Traffic from a listed address raises `TI-001`, traffic to one `TI-002`.
- **Deception** (`com.ares.deception`): decoy servers are added to the topology (`ares.deception.decoys`). Nothing legitimate talks to them, so contact raises `DECOY-001` and traffic *from* a decoy raises `DECOY-002`. Both threat-intel and decoy alerts open an incident from the first alert, and policy `RSP-007` blocks external sources.
- **Adaptive responses** (`ares.response.adaptive`, off by default): the engine scores each (policy, action) pair by what operators do with its responses; a pair that keeps being rolled back, reported as a false positive or rejected starts asking for approval. It only ever tightens, never lifts a DENY, and recovers when its proposals are approved.
- **Sequence anomaly detection** (`ares.detection.sequence`, off by default): a first-order Markov model of which event follows which, per entity, raising `SEQ-001` on sustained surprising sequences.
- **Safeguards**: `ares.response.protectedAddresses` lists IPs/CIDR ranges (DNS servers, gateways) that are never blocked; event text is length-capped in `NormalizationService`.

## Dashboard and reports

`--ui` opens a JavaFX window (`com.ares.dashboard`) that refreshes every `ares.dashboard.refreshIntervalMs`:

- **Topology**: the network laid out by a force-directed layout, nodes coloured by risk, attacking addresses on the left, attack steps as red arrows, isolated hosts ringed and blocked addresses struck through. Hover for details.
- **Alerts**: the live alert feed.
- **Incidents & Risk**: incidents with their risk score, level and target, and risk per asset. Buttons roll back an incident's response, report it as a false positive, or export its report.
- **Attack Paths**: every incident's attack path on one time axis, one lane per entity, coloured by kill-chain stage.
- **Response**: every response action with its latest state, and the full audit trail. Pending actions can be approved or rejected.

Reports (`com.ares.report`) are written as `incident-<id>.md` and `.html` to `ares.report.directory` (`reports/`, git-ignored). They cover the entry point, affected systems, timeline, severity and risk, the attack path, the response actions and the final status.

The dashboard only reads snapshots of a bounded store (`DashboardStore`) fed by the detection, risk and response layers, and runs operator actions on a worker thread, so it never holds up detection. The JavaFX layer has no automated tests; its logic lives in view models (`com.ares.dashboard.view`, `control`) that do.

## Configuration

All settings live in [`src/main/resources/application.conf`](src/main/resources/application.conf) (HOCON) and can be overridden with system properties or an alternative config file:

```bash
java -Dares.network.topology.servers=25 -jar target/ARES-1.0.0-SNAPSHOT-shaded.jar
java -Dconfig.file=/path/to/my.conf -jar target/ARES-1.0.0-SNAPSHOT-shaded.jar
```

> `ares.event.collection.packet.interface` defaults to `eth0`, which does not exist on Windows. Set it to a real adapter name before starting `PacketCaptureAgent`, or it will fail to open the interface.

## Project Structure

```
ARES/
├── src/
│   ├── main/
│   │   ├── java/com/ares/
│   │   │   ├── Main.java            # Entry point
│   │   │   ├── event/               # Packet capture, log collection, normalization
│   │   │   ├── detection/           # Rule, statistical, ML detection and correlation
│   │   │   ├── graph/               # Temporal attack graph, Bayesian linking, attack paths
│   │   │   ├── risk/                # CVSS scoring, asset inventory, risk engine
│   │   │   ├── response/            # Policies, orchestrator, simulated actions, false-positive feedback
│   │   │   ├── dashboard/           # Dashboard: state store, view models, operator actions, JavaFX UI
│   │   │   ├── intel/               # Offline threat-intelligence feed and detector
│   │   │   ├── deception/           # Decoy planting and decoy detector
│   │   │   ├── report/              # Incident reports (Markdown, HTML)
│   │   │   ├── demo/                # Scripted demo intrusion (--demo)
│   │   │   └── network/             # Network topology generation
│   │   └── resources/
│   │       ├── application.conf     # HOCON configuration
│   │       ├── rules/               # Signature rule sets (HOCON)
│   │       ├── policies/            # Response policies (HOCON)
│   │       ├── intel/               # Sample threat-intelligence feed (HOCON)
│   │       ├── dashboard/           # Dashboard stylesheet
│   │       └── logback.xml          # Logging configuration
│   └── test/
│       ├── java/com/ares/           # JUnit 5 tests mirroring the main packages
│       └── resources/
├── docs/                    # Architecture, evaluation, demo walkthrough
├── pom.xml
└── README.md
```

## License

Not yet chosen.

## Acknowledgements

Built on Pcap4J, Typesafe Config, Logback, and the Deeplearning4j / TinkerPop / Akka ecosystems.
