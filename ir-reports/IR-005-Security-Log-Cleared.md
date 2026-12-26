# IR-005: Security Event Log Cleared

## Incident Summary

| Field | Details |
|---|---|
| **Incident ID** | IR-005 |
| **Sentinel Incident ID** | 10 |
| **Date** | 2026-06-11 |
| **Severity** | High |
| **Status** | Resolved |
| **Analyst** | Atharva Acharya |
| **MITRE ATT&CK Tactic** | Defense Evasion |
| **MITRE ATT&CK Technique** | T1070.001 - Indicator Removal: Clear Windows Event Logs |

> **Corrected December 2026.** The first version said event 1102 was captured before the log was wiped, that evidence preservation was guaranteed, and that System and Application logs showed no clearing. A recheck of the logs showed 1102 records the clearing itself, earlier events survived because they had already been sent to the workspace, and System and Application logs were not collected.

---

## Timeline

| Time (UTC) | Event |
|---|---|
| 22:56:43 | Windows Security event log cleared on `sentinel-win-vm` (Event ID 1102) |
| 23:01:00 | Microsoft Sentinel analytics rule triggered — High severity incident created |
| 23:02:00 | Analyst investigation initiated |
| 23:10:00 | Confirmed as deliberate log clearing, earlier events still in Sentinel workspace |

---

## Detection

**Detection Source:** Microsoft Sentinel — Scheduled Analytics Rule  
**Rule Name:** Security Event Log Cleared  
**Log Source:** Windows Security Events via Azure Monitor Agent  
**Event IDs:** 1102 (The audit log was cleared)

**KQL Query Used:**
```kql
SecurityEvent
| where EventID == 1102
| where TimeGenerated > ago(1h)
| project TimeGenerated, Account, Computer, Activity
```

**Query Results:**

| Time | Computer | Activity |
|---|---|---|
| 2026-06-11 22:56:43 | sentinel-win-vm | 1102 - The audit log was cleared |

---

## Investigation

### Affected Assets
- **Host:** sentinel-win-vm (Azure VM, West US 2)
- **Log Cleared:** Windows Security Event Log
- **Method:** `wevtutil cl Security` executed via PowerShell

### Analysis
At 22:56:43 UTC, the Windows Security event log was cleared on `sentinel-win-vm`. Event ID 1102 is written when the log is cleared, and the Azure Monitor Agent sent it to the workspace.

The log clearing occurred approximately 4 minutes after the reconnaissance activity identified in IR-004, which is consistent with an attacker completing their initial access objectives and attempting to remove forensic evidence before exiting or establishing persistence.

Key finding: **The events behind IR-001 to IR-004 were still in the Sentinel workspace after the log was cleared,** because they had already been sent there.

Any SIEM that had already received the logs would keep them. Events not yet sent when a log is cleared could be lost.

### Findings
- Security event log cleared at 22:56:43 UTC using `wevtutil cl Security`
- Log clearing occurred post-reconnaissance — consistent with attacker cleanup
- Earlier events (IR-001 through IR-004) still present in Sentinel workspace
- System and Application logs were not collected, so they were not checked for clearing
- Single Event ID 1102 recorded: one clearing of the Security log

---

## Response Actions

| Action | Status |
|---|---|
| Confirmed Event ID 1102 received in Sentinel | Complete |
| Verified all prior incident events preserved in Log Analytics workspace | Complete |
| Clearing of System and Application logs | Not collected, so not checked |
| Confirmed wevtutil execution via Event ID 4688 process creation logs | Complete |
| Correlated with full incident timeline IR-001 through IR-005 | Complete |

---

## MITRE ATT&CK Mapping

| Tactic | Technique | Sub-technique | Description |
|---|---|---|---|
| Defense Evasion | T1070 | T1070.001 - Clear Windows Event Logs | Clearing the Windows Security event log using wevtutil to destroy forensic evidence |

---

## Recommendations

1. Forward all event logs (Security, System, Application) to Sentinel — not just Security
2. Alert on clearing of any Windows event log, not just Security
3. Restrict `wevtutil` execution to SYSTEM account only via AppLocker policy
4. Implement tamper protection on log forwarding agent to prevent agent-level evidence destruction
5. Configure Log Analytics workspace data retention to 90 days minimum for forensic investigations

---

## Lessons Learned

Sending logs off the host as they are written matters: `wevtutil cl Security` did not remove the events already in the workspace. This is not a guarantee. It depends on the agent sending events before an attacker clears the log or stops the agent, and only the Security log was collected here.
