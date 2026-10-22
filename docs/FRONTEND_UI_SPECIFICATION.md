# ARES Frontend UI / GUI Specification

> Complete design and implementation specification of the frontend GUI in **ARES (Autonomous Response & Enterprise Security)**.
> Use this document as a blueprint for UI/UX design, Figma mockups, or developing a next-generation web dashboard.

---

## 1. System Overview & Architecture

ARES currently features a desktop graphical dashboard built with **JavaFX 17**, styled using a custom cybersecurity dark theme (`src/main/resources/dashboard/dashboard.css` re-basing the JavaFX Modena theme).

### Viewport & Shell Layout
* **Default Window Dimensions**: `1280 x 800 px` (responsive, minimum canvas/table size `0 x 0` with dynamic scaling).
* **Root Container**: `javafx.scene.layout.BorderPane`.
  * **Top (`root.setTop`)**: Persistent header bar with branding and live metrics telemetry.
  * **Center (`root.setCenter`)**: Tabbed container (`javafx.scene.control.TabPane`) with 5 non-closable operational tabs.
  * **Bottom (`root.setBottom`)**: Asynchronous operator status bar with real-time feedback.
* **State & Refresh Model**:
  * Polling interval configured via `ares.dashboard.refreshIntervalMs` (default: **2000 ms**).
  * State is retrieved from `DashboardStore` as an immutable, consistent `DashboardSnapshot`.
  * Compares snapshot version against the displayed version (`shownVersion`) to eliminate redundant repaints.
* **Thread Model**:
  * Read-only snapshot consumption runs on the JavaFX application thread.
  * Operator interventions run asynchronously on a dedicated single-threaded executor (`dashboard-operator`), ensuring the UI never blocks.

```
+-------------------------------------------------------------------------------------------------------------------------+
| [ARES] Autonomous Response & Enterprise Security       Alerts 42  |  Incidents 3  |  High-risk 2  |  Pending 1  | 11:42:05 |
+-------------------------------------------------------------------------------------------------------------------------+
| [ Topology ]   [ Alerts ]   [ Incidents & Risk ]   [ Attack Paths ]   [ Response ]                                     |
+-------------------------------------------------------------------------------------------------------------------------+
|                                                                                                                         |
|                                                  ACTIVE TAB VIEWPORT                                                    |
|                                                                                                                         |
+-------------------------------------------------------------------------------------------------------------------------+
| Operator: Approved ISOLATE_HOST on asset:srv-db-01 executed successfully.                                               |
+-------------------------------------------------------------------------------------------------------------------------+
```

---

## 2. Design System & Visual Tokens

The user interface uses a consistent, high-contrast dark color palette defined in `com.ares.dashboard.view.Palette` and mirrored in `dashboard.css`.

### Surface & Background Tokens
| Token Name | Hex Code | Purpose / Application |
| :--- | :--- | :--- |
| `BACKGROUND` | `#1e2127` | Main canvas background, window workspace |
| `SURFACE` | `#262a31` | Cards, inner table backgrounds, text input fill |
| `SURFACE_ALT` | `#2a2e36` | Alternating table rows |
| `BASE` | `#2b2f36` | Dialog root base, popup controls |
| `CHROME` | `#16181d` | Header strip, bottom status bar, legends |
| `GRID` | `#3a3f48` | Border dividers, swimlane horizontal/vertical time grid lines |
| `LINK` | `#4a505b` | Network topology physical links |
| `TEXT_PRIMARY` | `#d7dae0` | Main content, data values, section headings |
| `TEXT_MUTED` | `#8b929e` | Labels, timestamps, column placeholders, subtitles |
| `ACCENT` | `#3d6ea8` | Button highlights, selections |
| `FOCUS` | `#5c9ded` | Focus rings, active inputs |
| `SELECTION_INACTIVE` | `#34445a` | Unfocused row selections |

---

### Universal Severity & Risk Color Ramp
Shared across **Node Health**, **Alert Severity**, and **Incident Risk Levels**:
| Level | Hex Code | Visual Tone | Meaning |
| :--- | :--- | :--- | :--- |
| `NORMAL` / `OK` | `#5c9ded` | Electric Blue | Healthy baseline, no detected risk |
| `LOW` | `#98c379` | Soft Emerald | Low severity alert, low risk exposure, success |
| `MEDIUM` | `#e5c07b` | Amber Gold | Suspicious activity, needs operator attention |
| `HIGH` | `#f0883e` | Tangerine Orange | Dangerous activity, probable intrusion |
| `CRITICAL` | `#ff5c5c` | Vibrant Red | Confirmed compromise, active lateral movement |

---

### MITRE Kill-Chain Stages Color Ramp (Attack Paths)
Ordered chronologically from initial probe to objective completion:
| Stage Name | Hex Code | Visual Tone | Typical Rule Types |
| :--- | :--- | :--- | :--- |
| `RECONNAISSANCE` | `#56b6c2` | Cyan | Port scans (`NET-001`), intel beacons (`TI-001`), honeypot touches (`DECOY-001`) |
| `CREDENTIAL_ACCESS` | `#5c9ded` | Blue | Brute-force (`AUTH-001`), SSH guessing (`AUTH-002`) |
| `INITIAL_ACCESS` | `#a48df0` | Lavender | Unauthorized ingress (`NET-002`) |
| `EXECUTION` | `#c678dd` | Violet | Suspicious child process (`HOST-004`), honeypot origin (`DECOY-002`) |
| `PERSISTENCE` | `#e5c07b` | Warm Gold | Scheduled tasks (`HOST-001`), service creation (`HOST-002`) |
| `DEFENSE_EVASION` | `#d19a66` | Sand Brown | Audit log tampering (`HOST-003`) |
| `LATERAL_MOVEMENT`| `#f0883e` | Vivid Orange | Credential reuse across hosts (`AUTH-003`) |
| `EXFILTRATION` | `#ff5c5c` | Bright Red | Outbound transfer to adversary C2 (`TI-002`) |
| `UNKNOWN` | `#8b929e` | Slate Grey | Unclassified statistical anomalies or new rules |

---

### Autonomous Response Status Colors
| Status | Hex Code | Display Color | Meaning |
| :--- | :--- | :--- | :--- |
| `EXECUTED` | `#98c379` | Green | Action enforced in environment |
| `PENDING_APPROVAL` | `#e5c07b` | Amber | Held for human operator sign-off |
| `FAILED` | `#ff5c5c` | Red | Enforcement action failed |
| `ROLLBACK_FAILED` | `#ff5c5c` | Red | Rollback failed; containment still active |
| `ROLLED_BACK` | `#8b929e` | Grey | Undone by policy expiry or operator |
| `REJECTED` | `#8b929e` | Grey | Declined by human operator |
| `SKIPPED` / `DRY_RUN` | `#8b929e` | Grey | Dry run evaluation or safety bypass |

---

## 3. Persistent Chrome & Layout

### Header Bar (`.header`)
* **Padding**: `8px 14px`.
* **Background**: `#16181d` with bottom border `#3a3f48`.
* **Components**:
  * **Brand Title (`.title`)**: `"ARES"`, `18px`, bold, `#ff5c5c`.
  * **Subtitle (`.subtitle`)**: `"Autonomous Response & Enterprise Security"`, `12px`, `#8b929e`.
  * **Spacer**: Flexible space filling horizontal gap.
  * **Live Metrics (`.stats`)**: Single dynamic telemetry line formatted as:
    ```text
    Alerts {alertsSeen}   |   Incidents {incidentsSeen}   |   High-risk assets {atRisk}   |   Pending approvals {pending}   |   Updated {HH:mm:ss}
    ```

### Bottom Status Bar (`.status-bar`)
* **Padding**: `6px 12px`.
* **Background**: `#16181d` with top border `#3a3f48`.
* **Feedback States**:
  * **Idle**: `"Select an incident or a pending action to act on it"` (`#8b929e`).
  * **In Progress**: `"{Action Description} ..."` (`#8b929e`).
  * **Success**: `"{Success description}"` (`#98c379`).
  * **Error**: `"{Error description}"` (`#ff5c5c`).

---

## 4. Operational Views (The 5 Tabs)

```
[ Tab 1: Topology ]  [ Tab 2: Alerts ]  [ Tab 3: Incidents & Risk ]  [ Tab 4: Attack Paths ]  [ Tab 5: Response ]
```

---

### Tab 1: Network Topology (`TopologyPane`)

Visualizes the enterprise network layout, perimeter boundaries, node health, active attack vectors, and autonomous containment actions.

#### 1. Canvas Layout & Partitioning
* **External Attacker Column (`170px` wide)**:
  * Placed at the far left edge of the canvas.
  * Delimited by a vertical dashed grid divider (`strokeWidth 1`, dash `[4.0, 4.0]`, color `#3a3f48`) and caption text `"outside the network"` (`11px`, `#8b929e`).
  * Contains external IP addresses (`ip:<address>`) participating in detected attacks.
* **Internal Network Area**:
  * Occupies the remaining canvas area with a `30px` padding margin.
  * Internal nodes are laid out deterministically via a force-directed layout:
    * Repulsion: inverse-square push between nodes (`800`).
    * Attraction: spring tension along links (`0.002`).
    * Central Gravity: weak pull toward center (`0.001`).
    * Damping: `0.85` velocity preservation across `300` iterations.
    * Normalized coordinate bounds: `[0.05, 0.95]`.

#### 2. Visual Entities & Glyphs
| Entity Type | Shape | Geometry | Fill Color | Border / Stroke |
| :--- | :--- | :--- | :--- | :--- |
| **Infrastructure** (`ROUTER`, `SWITCH`, `FIREWALL`, `NETWORK_DEVICE`) | Rectangle / Square | `16 x 16 px` (centered at `x-8, y-8`) | `Palette.health(health)` | 1.5px `#1e2127` |
| **Core Systems** (`SERVER`, `DATABASE`) | Circle | `radius = 11 px` | `Palette.health(health)` | 1.5px `#1e2127` |
| **Endpoints** (`WORKSTATION`) | Circle | `radius = 7 px` | `Palette.health(health)` | 1.5px `#1e2127` |
| **External Address** | Diamond (`Polygon`) | `radius = 10 px` | `#c678dd` (Purple) | None |
| **Blocked External Address** | Diamond (`Polygon`) | `radius = 10 px` | `#8b929e` (Grey) | None (label has strikethrough) |

#### 3. Overlay Indicators & Edges
* **Host Isolation Ring**:
  * Hosts under active `ISOLATE_HOST` response receive a surrounding white dashed ring (`radius = 17 px`, strokeWidth `2px`, dash `[4.0, 3.0]`).
* **Physical Links**:
  * Lines rendered between connected nodes with `#4a505b`.
* **Attack Step Arrows**:
  * Rendered in `#ff5c5c` (red), `strokeWidth = 2.5px`, opacity `0.85`.
  * Arrow tip stops `16px` before target node center to prevent clipping the node glyph.
  * Triangle arrowhead: `10px` length, `5px` half-width.
  * Directed from source actor to victim node.

#### 4. Interactive Tooltips
* **Internal Node Hover**:
  ```text
  {hostname}  ({nodeId})
  {nodeType} in {segment}
  risk {score 0.0 - 100.0}
  ISOLATED               <-- (appended if isolated)
  incidents: {id1, id2}   <-- (appended if involved)
  ```
* **External IP Hover**:
  ```text
  {ipAddress}  (blocked)   <-- ("(blocked)" appended if blocked)
  incidents: {id1, id2}
  ```
* **Attack Arrow Hover**:
  ```text
  {source} -> {target}
  stages: {STAGE1, STAGE2}
  incidents: {id1, id2}
  ```

#### 5. Legend Bar (`FlowPane`)
Located at the bottom of the topology view:
* `Circle(6)` swatches for **no risk**, **low risk**, **medium risk**, **high risk**, **critical risk**.
* `Circle(6)` dashed white outline for **isolated**.
* `Diamond(7)` purple for **external address**, muted grey for **blocked**.
* `Line(18)` red for **attack step**.

---

### Tab 2: Live Alerts Feed (`AlertsPane`)

Dense chronological feed of normalized security events across all detection engines (rule signatures, statistical anomalies, machine learning isolation forests, sequence models, threat intelligence, and decoy traps).

* **Sort Order**: Newest alerts first.
* **Empty Placeholder**: `"No alerts yet"`.

#### Table Columns
| Column Name | Width | Format / Styling | Content Description |
| :--- | :--- | :--- | :--- |
| **Time** | `80 px` | Regular text | `HH:mm:ss` timestamp in local timezone |
| **Severity** | `80 px` | **Bold**, colored by severity | `LOW` (green), `MEDIUM` (amber), `HIGH` (orange), `CRITICAL` (red) |
| **Detector** | `90 px` | Regular text | Engine: `rule`, `anomaly`, `ml`, `sequence`, `threat-intel`, `decoy` |
| **Rule** | `110 px` | Regular text | Rule ID, e.g. `AUTH-001`, `NET-001`, `TI-001`, `DECOY-001` |
| **Entities** | `300 px` | Regular text | Formatted key-value map: `dstIp=10.0.1.5, srcIp=192.168.1.100, user=admin` |
| **Description** | `420 px` | Regular text | Human-readable explanation of detected pattern |

---

### Tab 3: Incidents & Asset Risk (`IncidentsPane`)

Correlated master-detail security operations center view. Correlated incidents are shown above an aggregated asset risk roll-up.

* **Layout Structure**: Vertical `SplitPane` with `60% / 40%` divider.

#### Top Section: "Incidents" Table & Operator Toolbar
* **Section Heading**: `"Incidents"` (`.section-title`).
* **Operator Action Toolbar**:
  * **"Roll back response" Button**:
    * Enabled when an incident is selected and operator console is not busy.
    * Opens confirmation dialog:
      * Title: `"Roll back"`
      * Header: `"Roll back incident {id}?"`
      * Text: `"Every action taken for this incident is undone, its pending actions are declined, and it gets no further automated response."`
    * Reverts active firewall blocks / host isolations, declines pending actions, logs `OPERATOR rolled back by operator`.
  * **"Mark false positive" Button**:
    * Opens note prompt dialog:
      * Title: `"False positive"`
      * Header: `"Report incident {id} as a false positive?"`
      * Prompt: `"Note (optional):"`
    * Automatically rolls back responses and silences matching rule patterns on the involved entities for 24 hours (`86400s`).
  * **"Export report" Button**:
    * Compiles incident timeline, affected systems, CVSS vectors, and response actions into Markdown and HTML reports in `reports/` folder.
  * **"Export all reports" Button**:
    * Batch exports reports for all active incidents in memory.

#### Incidents Table Columns
| Column Name | Width | Styling | Description |
| :--- | :--- | :--- | :--- |
| **Incident** | `160 px` | Regular text | Unique incident identifier (e.g. `inc-f3a19b02`) |
| **Severity** | `80 px` | **Bold**, colored | Highest alert severity in the correlation cluster |
| **Risk** | `60 px` | **Bold**, colored | Aggregated 0.0 - 100.0 risk score (`-` if unassessed) |
| **Level** | `80 px` | **Bold**, colored | Risk level: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` (or `-`) |
| **Target** | `170 px` | Regular text | Primary target / victim entity (e.g. `asset:srv-finance-01`) |
| **Alerts** | `60 px` | Regular text | Total count of correlated alerts |
| **Rules** | `260 px` | Regular text | Sorted list of triggered rules (`AUTH-001, NET-002`) |
| **State** | `70 px` | Regular text | Correlator state: `"open"` or `"closed"` |
| **Last seen**| `80 px` | Regular text | `HH:mm:ss` timestamp of the latest alert |

#### Bottom Section: "Risk by asset" Table
* **Section Heading**: `"Risk by asset"` (`.section-title`).
* Aggregates threat impact across physical infrastructure entities, sorted **highest risk first**.

| Column Name | Width | Styling | Description |
| :--- | :--- | :--- | :--- |
| **Asset / entity** | `260 px` | Regular text | Entity key, e.g. `asset:db-001` or `asset:ws-042` |
| **Risk** | `80 px` | **Bold**, colored | Calculated aggregate risk score (`0.0 - 100.0`) |
| **Level** | `100 px`| **Bold**, colored | Risk level tier (`NORMAL` to `CRITICAL`) |
| **Incidents** | `80 px` | Regular text | Number of concurrent incidents impacting this asset |

---

### Tab 4: Attack Paths Timeline (`AttackPathPane`)

Temporal multi-entity attack progression canvas showing the kill-chain progression across network entities.

#### 1. Header Legend (`FlowPane`)
Flowing pills for the 9 kill-chain stages:
* `Circle(5)` with corresponding stage color next to lowercase label (e.g. `reconnaissance`, `lateral movement`, `exfiltration`).

#### 2. Temporal Swimlane Canvas (`ScrollPane`)
* **Horizontal Entity Lanes**:
  * Each participant entity (`ip:...` or `asset:...`) receives a horizontal lane (`height = 38 px`).
  * Attacker lanes (`ip:...`) are colored purple (`#c678dd`); internal hosts use `#d7dae0`.
  * Lanes are ordered by their first attack event; attacking entities take precedence on ties.
* **Time Axis (X-Axis)**:
  * Dynamic range spanning from the earliest recorded step (`start`) to the latest (`end`).
  * 4 evenly spaced vertical grid lines (`#3a3f48`) displaying timestamps `HH:mm:ss`.
* **Attack Connectors**:
  * When an attack moves from source entity to target entity, a vertical directional connector is drawn between their lanes.
  * Line and arrowhead are colored with the respective kill-chain stage color.
* **Step Nodes (Dots)**:
  * **Source / Outgoing Event**: **Solid filled dot** (`radius = 6 px`) colored with stage color.
  * **Target / Incoming Event**: **Open circular ring** with stage color stroke and background fill.

#### 3. Bottom Step Inspector (`.detail`)
* Default label: `"Hover a step for details"`.
* On hovering over any step dot:
  ```text
  {HH:mm:ss}   {STAGE}   {ruleId} [{SEVERITY}]   {fromEntity} -> {toEntity}   incident {incidentId}
  ```
  *(Example: `11:42:08   LATERAL_MOVEMENT   AUTH-003 [HIGH]   asset:db-000 -> asset:srv-000   incident inc-4892`)*

---

### Tab 5: Response & Audit (`ResponsePane`)

Displays autonomous containment actions, approval workflows for sensitive assets, and an immutable compliance audit trail.

* **Layout Structure**: Vertical `SplitPane` with `55% / 45%` divider.

#### Top Section: "Response actions" Table & Approval Toolbar
* **Section Heading**: `"Response actions"` (`.section-title`).
* **Operator Approval Toolbar**:
  * **"Approve" Button**:
    * Enabled only when the selected row is pending approval (`pending = true`) and the operator console is idle.
    * Opens confirmation dialog:
      * Title: `"Approve"`
      * Header: `"Run {ACTION_TYPE} on {TARGET}?"`
      * Text: `"Incident {incidentId}. {detail}"`
    * Executes containment action immediately.
  * **"Reject" Button**:
    * Declines execution, transitioning status to `REJECTED`.

#### Response Actions Table Columns
| Column Name | Width | Styling | Description |
| :--- | :--- | :--- | :--- |
| **Time** | `70 px` | Regular text | `HH:mm:ss` timestamp |
| **Incident** | `150 px`| Regular text | Associated incident ID |
| **Action** | `140 px`| Regular text | `BLOCK_IP`, `ISOLATE_HOST`, `RATE_LIMIT`, `KILL_PROCESS`, `DISABLE_ACCOUNT`, `FORCE_PASSWORD_RESET` |
| **Target** | `140 px`| Regular text | Target IP, host ID, username, or process ID |
| **Status** | `130 px`| **Bold**, colored | `EXECUTED` (green), `PENDING_APPROVAL` (amber), `FAILED` (red), `ROLLED_BACK` / `REJECTED` / `DRY_RUN` (grey) |
| **Detail** | `380 px`| Regular text | Policy name, dry-run note, or error message |
| **Awaiting approval** | `110 px` | Regular text | `"yes"` if awaiting human review; blank otherwise |

#### Bottom Section: "Audit trail" Table
* **Section Heading**: `"Audit trail"` (`.section-title`).
* Full chronological log of every response lifecycle change, newest first.
* Uses identical columns to the actions table above, excluding the "Awaiting approval" column.
* Completely immutable and read-only.

---

## 5. Modals & Dialog Workflows

All dialogs extend the custom dark theme with `-fx-base: #2b2f36` and `-fx-background: #1e2127`:

```
+-------------------------------------------------------------------+
|  Approve Action                                             [ X ] |
+-------------------------------------------------------------------+
|  Run ISOLATE_HOST on srv-db-finance-01?                           |
|                                                                   |
|  Incident inc-8201. Triggered by policy RSP-003: Critical server  |
|  lateral movement containment.                                    |
|                                                                   |
|                              [ Cancel ]  [ OK / Confirm ]         |
+-------------------------------------------------------------------+
```

1. **Confirmation Dialogs**:
   * Used for: Action Approval, Incident Rollback.
   * Action button labeled `OK` executes the call; `Cancel` aborts.
2. **Text Input Dialogs**:
   * Used for: Marking False Positives.
   * Provides single-line input field for analyst justification notes.
3. **Report Generation Feedback**:
   * Status bar displays direct filesystem path to created `.md` and `.html` files.

---

## 6. Real-World Domain Data & Reference Values

Use these actual project enumerations and rules when building realistic designs and mockups:

### Response Action Types (`ActionType`)
* **Network Level**: `BLOCK_IP`, `ISOLATE_HOST`, `RATE_LIMIT`
* **Host / Identity Level**: `KILL_PROCESS`, `DISABLE_ACCOUNT`, `FORCE_PASSWORD_RESET`

### Infrastructure Node Types (`NodeType`)
* `ROUTER`, `SWITCH`, `FIREWALL`, `NETWORK_DEVICE`, `SERVER`, `DATABASE`, `WORKSTATION`

### Network Segments (`NetworkSegment`)
* `DMZ`, `CORPORATE`, `DATA_CENTER`, `FINANCE`, `HR`

### Incident Final Statuses (`FinalStatus`)
* `FALSE_POSITIVE` ("False positive - response rolled back")
* `ATTENTION_REQUIRED` ("Attention required - an action or its rollback failed")
* `AWAITING_APPROVAL` ("Awaiting operator approval of a response action")
* `CONTAINED` ("Contained - response actions in effect")
* `ROLLED_BACK` ("Response rolled back")
* `OPEN` ("Open - no response taken yet")
* `CLOSED` ("Closed - no response taken")

### Representative Detection Rules
| Rule ID | Stage | Severity | Name / Behavior |
| :--- | :--- | :--- | :--- |
| `NET-001` | `RECONNAISSANCE` | `LOW` | TCP SYN port sweep across internal subnet |
| `NET-002` | `INITIAL_ACCESS` | `MEDIUM`| Direct connection to unauthorized internal port |
| `AUTH-001`| `CREDENTIAL_ACCESS` | `LOW` | Multiple failed authentication attempts |
| `AUTH-002`| `CREDENTIAL_ACCESS` | `MEDIUM`| Rapid SSH dictionary brute-force attack |
| `AUTH-003`| `LATERAL_MOVEMENT` | `HIGH` | Pass-the-hash / explicit credential reuse across hosts |
| `HOST-001`| `PERSISTENCE` | `MEDIUM`| Suspicious scheduled task creation |
| `HOST-002`| `PERSISTENCE` | `MEDIUM`| Unsigned service registration |
| `HOST-003`| `DEFENSE_EVASION` | `HIGH` | Windows Security event log cleared |
| `HOST-004`| `EXECUTION` | `HIGH` | Web server spawned interactive command shell |
| `TI-001` | `RECONNAISSANCE` | `HIGH` | Inbound traffic from threat intel indicator IP |
| `TI-002` | `EXFILTRATION` | `CRITICAL`| Outbound beacon to known C2 infrastructure |
| `DECOY-001`| `RECONNAISSANCE` | `HIGH` | Honeypot canary accessed by internal host |
| `DECOY-002`| `EXECUTION` | `CRITICAL`| Honeypot canary attempting outbound connections |

---

## 7. Next-Gen Web UI Design Opportunities

If you are designing a modern web frontend (e.g. Next.js, React, Vue, or Figma prototype), here are key areas where the UI can be significantly enhanced:

1. **Interactive WebGL / Canvas Topology Graph**:
   * Add smooth zoom, pan, and minimap controls.
   * Enable grouping / hulls for network segments (`DMZ`, `DATA_CENTER`, `CORP`).
   * Add particle animations along attack arrows to indicate active traffic and data exfiltration.
2. **Slide-Over Incident Inspector**:
   * Instead of a static table split, clicking any incident opens a slide-over drawer showing:
     * CVSS vector breakdown (`AV:N/AC:L/PR:N/...`).
     * Direct one-click response controls (`Approve`, `Rollback`, `Mark False Positive`).
     * Full attack graph visualization specific to that incident.
     * Raw event log timeline.
3. **Interactive Kill-Chain Matrix**:
   * A MITRE ATT&CK style matrix view showing which tactics are currently active across all incidents.
4. **Real-Time WebSockets**:
   * Replace the 2000ms polling model with a live WebSocket feed, animating new alerts as they arrive.
5. **Dark Mode Polish**:
   * Glassmorphism card surfaces (`rgba(38, 42, 49, 0.75)` with `backdrop-filter: blur(12px)`).
   * Subtle status glows using the severity ramp colors.
