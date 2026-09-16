# ARES: Autonomous Response & Enterprise Security System

ARES is a modular, layered architecture for autonomous cyber-defense and incident response. It simulates enterprise network traffic, collects and normalizes events, detects threats using rule-based and ML-based approaches, constructs attack graphs, assesses risk, and enables autonomous response actions.

## Overview

The project is organized into milestones, each delivering a set of capabilities. The current implementation focuses on the foundational components: network simulation, event collection, and normalization.

## Architecture

ARES follows a layered architecture:

1. **Network Simulation** - Generates realistic enterprise network topology
2. **Event Collection & Ingestion** - Captures network packets and system logs
3. **Feature Extraction & Normalization** - Converts raw events to Common Event Format
4. **Threat Detection Engine** - Rule-based and ML-based anomaly detection (planned)
5. **Attack Graph Construction** - Temporal graph representing attack progression (planned)
6. **Risk Assessment Engine** - CVSS-based scoring with asset criticality (planned)
7. **Autonomous Response Engine** - Policy-driven response actions (planned)
8. **Incident Management & Reporting** - Audit logging and incident reports (planned)
9. **Real-Time Visualization Dashboard** - Network topology and alert visualization (planned)

## Technology Stack

- **Language**: Java 17 LTS
- **Build**: Maven 3.8+
- **Concurrency**: Akka Typed Actors (planned)
- **Machine Learning**: Deeplearning4j (for anomaly detection)
- **Graph Processing**: Apache TinkerPop (for attack graphs)
- **Networking**: Netty (high-performance I/O), Pcap4J (packet capture)
- **Logging**: SLF4J with Logback
- **Configuration**: Typesafe Config (HOCON)
- **Dependency Injection**: Google Guice
- **Testing**: JUnit 5, Mockito, Testcontainers
- **UI**: JavaFX 17 (for dashboard)

## Current Status

See the `MILESTONES/` directory for detailed milestone status.

- **Milestone 1: Project Setup & Basic Simulation** - Completed
- **Milestone 2: Functional Event Ingestion Pipeline** - Completed
- **Milestone 3: Core Detection Engine** - Not Started
- **Milestones 4-8** - Not Started

## Getting Started

### Prerequisites
- Java 17 JDK
- Maven 3.8+

### Build
```bash
mvn clean compile
```

### Run Tests
```bash
mvn test
```

### Package
```bash
mvn package
```
Produces a shaded JAR: `target/ARES-1.0.0-SNAPSHOT-shaded.jar`

### Run the Application
```bash
java -jar target/ARES-1.0.0-SNAPSHOT-shaded.jar
```

## Project Structure
```
ARES/
├── .git/
├── MILESTONES/          # Milestone status files
├── src/
│   ├── main/
│   │   ├── java/
│   │   │   └── com/ares/
│   │   │       ├── Main.java
│   │   │       ├── event/        # Packet capture, log collection, normalization
│   │   │       └── network/      # Network topology generation
│   │   └── resources/
│   │       ├── application.conf  # HOCON configuration
│   │   └── logback.xml           # Logging configuration
│   └── test/
│       └── java/
└── pom.xml
```

## License

## Acknowledgements


---
*This README will be updated as the project progresses.*