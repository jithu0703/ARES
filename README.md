# ARES: Autonomous Response & Enterprise Security System

ARES is a modular, layered platform for autonomous cyber-defense and incident response. It simulates an enterprise network, collects and normalizes events, detects threats using rule-based and ML-based approaches, constructs attack graphs, assesses risk, and enables autonomous response actions.

## Overview

The project is organized into milestones, each delivering a set of capabilities. The implementation currently covers network simulation, event collection, normalization, and the core detection engine (signature rules, statistical and Isolation Forest anomaly detection, and alert correlation into incidents). A temporal attack graph (Apache TinkerPop) links incidents into attack paths with a Bayesian linking model, and a CVSS-based engine scores each incident's risk against asset criticality. Response and dashboard layers are designed but not yet built.

## Architecture

| # | Layer | Status |
|---|-------|--------|
| 1 | **Network Simulation** — realistic enterprise topology generation | Implemented |
| 2 | **Event Collection & Ingestion** — packet capture and system logs | Implemented |
| 3 | **Feature Extraction & Normalization** — common event format | Implemented |
| 4 | **Threat Detection Engine** — rule-based and ML anomaly detection | Implemented |
| 5 | **Attack Graph Construction** — temporal attack progression graph | Implemented |
| 6 | **Risk Assessment Engine** — CVSS-based scoring with asset criticality | Implemented |
| 7 | **Autonomous Response Engine** — policy-driven response actions | Planned (M5) |
| 8 | **Incident Management & Reporting** — audit logging and reports | Planned (M6) |
| 9 | **Real-Time Visualization Dashboard** — topology and alert views | Planned (M6) |

## Technology Stack

| Concern | Choice | In use today |
|---------|--------|--------------|
| Language | Java 17 LTS | Yes |
| Build | Maven 3.8+ | Yes |
| Logging | SLF4J 2.0.9 + Logback 1.4.5 | Yes |
| Configuration | Typesafe Config (HOCON) 1.4.2 | Yes |
| Packet capture | Pcap4J 1.8.2 | Yes |
| Testing | JUnit 5.9.2, Mockito 5.2.0 | Yes |
| Concurrency | Akka Typed Actors 2.8.0 | Yes (detection pipeline) |
| Machine Learning | Deeplearning4j 1.0.0-beta7 | Declared, unused (Isolation Forest is implemented in plain Java) |
| Graph Processing | Apache TinkerPop 3.6.3 | Yes (attack graph) |
| Networking | Netty 4.1.82.Final | Declared, unused |
| Dependency Injection | Google Guice 5.1.0 | Declared, unused |
| Crypto | Bouncy Castle 1.76 | Declared, unused |
| UI | JavaFX 17.0.1 | Declared, unused until M6 |

> Integration testing with Testcontainers is planned for Milestone 7; the dependency will be added alongside the first test that needs it.

## Current Status

| Milestone | Name | Status |
|-----------|------|--------|
| 1 | Project Setup & Basic Simulation | Completed |
| 2 | Functional Event Ingestion Pipeline | Completed |
| 3 | Core Detection Engine | Completed |
| 4 | Attack Graph Construction & Risk Assessment | Completed |
| 5–8 | Autonomous response through advanced features | Not Started |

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

`Main` generates the topology, starts the detection pipeline (an Akka actor), and feeds it from the log collector (and from packet capture when an interface is available). Detections are logged as `ALERT` and `INCIDENT` lines, followed by a `RISK` line per incident once the attack graph and CVSS scoring have run. Vulnerability data is simulated (`ares.risk.vulnerabilities`); the attack-linking priors are hand-tuned (`ares.graph.linking`). It runs until interrupted; `--run-seconds N` stops it after N seconds. The dashboard is still a TODO. Two components have `main` methods you can run directly to see them work:

```bash
java -cp target/ARES-1.0.0-SNAPSHOT-shaded.jar com.ares.network.NetworkTopologyGenerator
java -cp target/ARES-1.0.0-SNAPSHOT-shaded.jar com.ares.event.NormalizationService
```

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
│   │   │   └── network/             # Network topology generation
│   │   └── resources/
│   │       ├── application.conf     # HOCON configuration
│   │       ├── rules/               # Signature rule sets (HOCON)
│   │       └── logback.xml          # Logging configuration
│   └── test/
│       ├── java/com/ares/           # JUnit 5 tests mirroring the main packages
│       └── resources/
├── pom.xml
└── README.md
```

## License

Not yet chosen.

## Acknowledgements

Built on Pcap4J, Typesafe Config, Logback, and the Deeplearning4j / TinkerPop / Akka ecosystems.
