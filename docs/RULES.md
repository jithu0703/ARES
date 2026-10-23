# ARES Detection Rules & Policies

This document lists all detection rules, operational policies, and safety rules implemented in ARES and referenced across the documentation.

---

## 1. Overview of Detection Rules

The following table outlines the representative detection rules configured across ARES detection engines:
- **Signature Rules (`rule`)**: Evaluated via sliding windows and pattern matches in HOCON configs (`default-rules.conf`).
- **Threat Intelligence (`threat-intel`)**: IP and domain IOC lookups against known threat indicators.
- **Decoys / Honeypots (`decoy`)**: Internal traps and canaries providing high-fidelity early breach signals.

### Rules Catalog

| Rule ID | Engine | MITRE ATT&CK Stage | Severity | Name / Behavior | Threshold / Trigger Condition |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`NET-001`** | `rule` | `RECONNAISSANCE` | `HIGH` / `LOW` | TCP SYN port scan | 15 distinct `dstPort` from one `srcIp` in 10s |
| **`NET-002`** | `rule` | `INITIAL_ACCESS` | `MEDIUM` | Cleartext Telnet traffic / Unauthorized internal port | Direct connection to TCP port 23 |
| **`AUTH-001`** | `rule` | `CREDENTIAL_ACCESS` | `HIGH` / `LOW` | Windows failed-logon burst | 5 failed logons (Event ID 4625) in 60s per `[srcIp, user]` |
| **`AUTH-002`** | `rule` | `CREDENTIAL_ACCESS` | `HIGH` / `MEDIUM` | Syslog failed-password burst / SSH brute-force | 5 failed password attempts in 60s per `[srcIp, user, host]` |
| **`AUTH-003`** | `rule` | `LATERAL_MOVEMENT` | `HIGH` / `MEDIUM` | Explicit-credential reuse / logons | 3 explicit logons (Event ID 4648) in 120s per `[user, srcIp]` |
| **`HOST-001`** | `rule` | `PERSISTENCE` | `MEDIUM` | Scheduled task creation | Immediate trigger on Event ID 4698 |
| **`HOST-002`** | `rule` | `PERSISTENCE` | `HIGH` / `MEDIUM` | User account created / Unsigned service registration | Immediate trigger on Event ID 4720 |
| **`HOST-003`** | `rule` | `DEFENSE_EVASION` | `HIGH` | Audit policy changed / Event log cleared | Immediate trigger on Event ID 4719 |
| **`HOST-004`** | `rule` | `EXECUTION` | `CRITICAL` / `HIGH` | Malware, breach keywords / Interactive web shell | Log regex matching `malware\|ransomware\|intrusion\|breach` |
| **`TI-001`** | `threat-intel` | `RECONNAISSANCE` | `HIGH` | Inbound traffic from threat intel indicator IP | Immediate match against known malicious IP list |
| **`TI-002`** | `threat-intel` | `EXFILTRATION` | `CRITICAL` | Outbound beacon to known C2 infrastructure | Immediate match against C2 indicators |
| **`DECOY-001`** | `decoy` | `RECONNAISSANCE` | `HIGH` | Honeypot canary accessed by internal host | Immediate access to decoy honeypot trap |
| **`DECOY-002`** | `decoy` | `EXECUTION` | `CRITICAL` | Honeypot canary attempting outbound connections | Decoy canary initiating outbound connection |

---

## 2. Operational & Safety Policy Rules

In addition to detection signatures, ARES enforces strict policy and containment safety rules:

1. **Safety First (Deny Overrides)**:
   - A `DENY` policy decision always overrides any `ALLOW` or containment action.
   - Core infrastructure such as firewalls, routers, and switches are strictly protected and never isolated automatically.

2. **Human Approval Safeguards**:
   - High-value servers and production databases require explicit SOC operator approval before host isolation or network quarantine can be executed.

3. **Immediate Escalation**:
   - Threat intelligence (`TI-*`) and honeypot canary (`DECOY-*`) alerts are marked *immediate* — a single alert is sufficient evidence to bypass multi-alert thresholds and promote directly to an incident.

4. **False-Positive Suppression Feedback**:
   - Marking an incident or alert as a false positive automatically rolls back active containment responses and silences matching rule patterns on the involved entities for 24 hours (`86,400s`).

5. **Bounded Resource Eviction**:
   - Rule groups, sliding-window state, and incident tracking operate with explicit memory caps and oldest-first eviction to prevent denial-of-service from flood attacks.
