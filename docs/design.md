# ARES Front-End Design Note

> System design tokens, typography, component inventory, and interaction patterns for the ARES SOC web dashboard.

---

## 1. Principles

1. **A quiet instrument panel**: Dense, calm, and breathable. Built for SOC analysts scanning 8+ hours a day. Low eye strain.
2. **Colour carries meaning only**: No decorative gradients, no ambient glows, no neon alerts, and no border animations. Neutral backgrounds and panels let colored security indicators stand out instantly.
3. **Never rely on colour alone**: Severity is always paired with clear text labels; isolated hosts carry dashed containment rings; blocked IPs carry a strikethrough.
4. **Low error risk on destructive actions**: Clear, unambiguous verbs on buttons ("Approve", "Run isolate host", "Roll back response"). Confirmations explicitly repeat the affected entity and impact before execution.

---

## 2. Color Tokens

All colors are implemented as CSS custom properties with complete light and dark theme parity, verified for WCAG AA contrast (≥ 4.5:1 for body text, ≥ 3:1 for large text/graph lines).

### Neutrals

| Token | Dark (Default) | Light | Usage |
| :--- | :--- | :--- | :--- |
| `--bg-app` | `#14171c` | `#f4f6f8` | Application canvas and window backdrop |
| `--bg-panel` | `#1b1f26` | `#ffffff` | Primary panel surface, cards, table backdrop |
| `--bg-raised` | `#232832` | `#ebeef2` | Input fills, hovered rows, active tabs, drawer header |
| `--line` | `#2c323d` | `#d0d6e0` | Borders, table row dividers, grid axes (1px only) |
| `--line-subtle` | `#222730` | `#e4e8ef` | Secondary subtle dividers |
| `--text` | `#e4e7ec` | `#181b20` | High-contrast primary body text, values, headings |
| `--text-muted` | `#8a93a1` | `#606875` | Captions, secondary labels, table headers, timestamps |

### Interface Accent

| Token | Dark | Light | Usage |
| :--- | :--- | :--- | :--- |
| `--accent` | `#6aa6f8` | `#2b6cb0` | Focus outlines, primary buttons, active rail item |
| `--accent-subtle` | `rgba(106, 166, 248, 0.12)` | `rgba(43, 108, 176, 0.10)` | Selected row background, subtle focus fills |
| `--brand-red` | `#ff6464` | `#d93838` | Wordmark accent ("ARES") only |

### Severity Ramp (Data Only)

Used strictly for data status and threat health—never for UI decoration.

| Token | Dark / Value | Light Equivalent | Meaning |
| :--- | :--- | :--- | :--- |
| `--sev-normal` | `#5c9ded` | `#2b6cb0` | Baseline normal, 0 risk |
| `--sev-low` | `#7fcf8e` | `#2e8540` | Low severity alert, low risk |
| `--sev-medium` | `#e8c273` | `#9c6500` | Medium severity alert, medium risk |
| `--sev-high` | `#f28c45` | `#b84e09` | High severity alert, high risk |
| `--sev-critical` | `#ff6464` | `#c52828` | Critical severity alert, critical risk |

### MITRE ATT&CK Kill-Chain Stages

| Token | Hex Value | Stage Name |
| :--- | :--- | :--- |
| `--stage-recon` | `#56b6c2` | Reconnaissance |
| `--stage-cred` | `#5c9ded` | Credential access |
| `--stage-init` | `#a48df0` | Initial access |
| `--stage-exec` | `#c678dd` | Execution |
| `--stage-persist` | `#e5c07b` | Persistence |
| `--stage-evasion` | `#d19a66` | Defense evasion |
| `--stage-lateral` | `#f0883e` | Lateral movement |
| `--stage-exfil` | `#ff6464` | Exfiltration |
| `--stage-unknown` | `#8a93a1` | Unknown / Anomaly |

### Domain Overlays

| Token | Hex Value | Usage |
| :--- | :--- | :--- |
| `--external-addr`| `#c58af0` | External attacker addresses (outside network) |

---

## 3. Typography Scale

* **Primary Font**: `IBM Plex Sans`, `-apple-system`, `BlinkMacSystemFont`, `Segoe UI`, `sans-serif`.
* **Monospace Font**: `IBM Plex Mono`, `ui-monospace`, `SFMono-Regular`, `Consolas`, `monospace` (strictly reserved for machine values: IP addresses, IDs, hashes, timestamps, and rule codes).
* **Weights**: `400` (Regular) and `500` (Medium) only.
* **Capitalization**: Sentence case everywhere.

| Scale Token | Font Size | Line Height | Weight | Applied To |
| :--- | :--- | :--- | :--- | :--- |
| `--font-xs` | `12px` | `16px` | 400 / 500 | Badges, table headers, tooltips, captions |
| `--font-sm` | `13px` | `18px` | 400 / 500 | Table cell content, compact controls, input text |
| `--font-base`| `14px` | `20px` | 400 / 500 | Default UI body, nav rail labels, buttons |
| `--font-md` | `16px` | `22px` | 500 | Modal titles, drawer headings, section headers |
| `--font-lg` | `20px` | `26px` | 500 | View titles, ARES brand wordmark |

---

## 4. Spacing, Borders & Elevation

### Spacing Scale
* `--space-1`: `4px`
* `--space-2`: `8px`
* `--space-3`: `12px`
* `--space-4`: `16px`
* `--space-5`: `20px`
* `--space-6`: `24px`
* `--space-8`: `32px`

### Border Radii
Strictly two corner radii across the entire system:
1. `--radius-control`: `4px` (buttons, form inputs, pills, select menus)
2. `--radius-panel`: `10px` (card containers, modal dialogs, slide-over drawer)

### Elevation & Lines
* Zero drop shadows on flat panels; containers and sections are bounded solely by `1px solid var(--line)`.
* **The sole exception**: The slide-over inspection drawer uses `box-shadow: -8px 0 24px rgba(0, 0, 0, 0.4)` to signify its top-layer overlay presence.

---

## 5. Component Inventory

1. **Navigation Rail (`NavRail`)**:
   * Desktop: Slim vertical rail (`200px` width) with concise navigation (Network, Alerts, Incidents, Response).
   * Mobile (< 760px): Transforms to a bottom fixed tab bar.
   * Action badges only where human intervention is required:
     * Response: count of pending approval actions.
     * Incidents: count of open critical incidents.
2. **Top Telemetry Bar (`TopBar`)**:
   * View title, live operational sentence ("2 actions waiting for approval"), key figures (Alerts, Incidents, High-risk assets), status heartbeat ("Live"), quiet timestamp, and light/dark theme toggle.
3. **Data Table (`DataTable`)**:
   * Open design (not framed inside heavy cards).
   * Sticky table header, `1px` row dividers, `40px` uniform row height.
   * Tabular mono numbers, right-aligned numeric metrics.
   * Full keyboard arrow navigation and Enter-to-inspect.
4. **Topology Map (`NetworkView`)**:
   * Soft labeled segment hulls (DMZ, Data center, Finance, HR, Corporate).
   * External attacker column to the left separated by a vertical dashed border.
   * SVG glyphs: square (infrastructure), large circle (servers/DBs), small circle (workstations), diamond (external IPs).
   * Attack progression drawn as curved arrows in MITRE stage colors.
   * Interactive zoom, pan, reset, collapsible legend, and text-table alternative.
5. **Slide-Over Drawer (`DetailDrawer`)**:
   * `480px` desktop width slide-out panel; full-screen sheet on mobile.
   * Contains incident summary, severity badge, risk meter, MITRE stage stepper, compact attack swimlane, correlated alerts, action log, and analyst response buttons.
6. **Attack Path Swimlane (`AttackPathSwimlane`)**:
   * Horizontal entity swimlanes with time progression on the X axis.
   * Solid dot (source), ring (target), and vertical directional connectors in stage colors.
   * Fixed inspection readout under the chart.
7. **Approval Queue & Modals (`ApprovalCard`, `ConfirmDialog`)**:
   * Explicit action confirmation naming the verb, target, and incident.
   * Primary button dynamically labeled with the executed verb ("Run isolate host", "Run block ip").
