# IR-004: Suspicious Reconnaissance Commands Detected

## Incident Summary

| Field | Details |
|---|---|
| **Incident ID** | IR-004 |
| **Sentinel Incident ID** | 7 |
| **Date** | 2026-06-11 |
| **Severity** | Medium |
| **Status** | Resolved |
| **Analyst** | Atharva Acharya |
| **MITRE ATT&CK Tactic** | Discovery |
| **MITRE ATT&CK Technique** | T1082 - System Information Discovery |

> **Corrected December 2026.** The first version said five commands were confirmed in one second and that no suspicious network connections were found. A recheck of the logs showed rows for three commands (`whoami`, `ipconfig`, `systeminfo`) out of five run, and no network logs were collected.

---

## Timeline

| Time (UTC) | Event |
|---|---|
| 22:52:30 | `whoami.exe` executed by `labadmin` (Event ID 4688) |
| 22:52:30 | `ipconfig.exe` executed by `labadmin` (Event ID 4688) |
| 22:52:30 | `systeminfo.exe` executed by `labadmin` (Event ID 4688) |
| Not shown | `net user` and `net localgroup administrators` were also run in the lab, but are not in the query results |
| 22:57:00 | Microsoft Sentinel analytics rule triggered — incident created |
| 22:58:00 | Analyst investigation initiated |
| 23:05:00 | Confirmed as simulated reconnaissance activity |

---

## Detection

**Detection Source:** Microsoft Sentinel — Scheduled Analytics Rule  
**Rule Name:** Suspicious Reconnaissance Commands Detected  
**Log Source:** Windows Security Events via Azure Monitor Agent  
**Event IDs:** 4688 (A new process has been created)

**KQL Query Used:**
```kql
SecurityEvent
| where EventID == 4688
| where TimeGenerated > ago(1h)
| where CommandLine has_any ("whoami", "net user", "net localgroup", "ipconfig", "systeminfo")
| project TimeGenerated, Account, Computer, CommandLine, NewProcessName
```

**Query Results:**

| Time | Account | Process | Command |
|---|---|---|---|
| 22:52:30.734 | sentinel-win-vm\labadmin | C:\Windows\System32\systeminfo.exe | systeminfo |
| 22:52:30.671 | sentinel-win-vm\labadmin | C:\Windows\System32\ipconfig.exe | ipconfig /all |
| 22:52:30.560 | sentinel-win-vm\labadmin | C:\Windows\System32\whoami.exe | whoami |

---

## Investigation

### Affected Assets
- **Host:** sentinel-win-vm (Azure VM, West US 2)
- **Acting Account:** sentinel-win-vm\labadmin
- **Processes in query results:** whoami.exe, ipconfig.exe, systeminfo.exe

### Analysis
At 22:52:30 UTC, the logs show `whoami`, `ipconfig /all` and `systeminfo` running on `sentinel-win-vm` within one second. The lab simulation ran five commands: these three, plus `net user` and `net localgroup administrators`. The query results have no rows for the last two, and why was not checked. Host enumeration like this is consistent with an attacker looking around after gaining access.

The five commands return the following information (command output is not recorded in these logs):
- **whoami:** Current user context
- **net user:** Local user accounts
- **net localgroup administrators:** Members of the local Administrators group
- **ipconfig /all:** Network configuration, including IP addresses and DNS servers
- **systeminfo:** OS version, patch level, hardware details, domain membership

This information can help an attacker plan lateral movement and find unpatched software.

The sub-second timing suggests a script rather than manual typing. Both ordinary scripts and post-exploitation tools behave this way.

### Findings
- Three reconnaissance commands logged within one second (five were run in the lab), which suggests a script
- The commands run cover users, groups, network and OS details
- Data exfiltration and C2 traffic were not checked: no network logs were collected

---

## Response Actions

| Action | Status |
|---|---|
| Identified processes matching the rule's command list | Complete |
| Network connections after reconnaissance | Not checked, no network logs collected |
| Correlated with IR-002 and IR-003: same host and account | Complete |
| Incident marked as simulated lab activity | Complete |

---

## MITRE ATT&CK Mapping

| Tactic | Technique | Sub-technique | Description |
|---|---|---|---|
| Discovery | T1082 | — | System Information Discovery via systeminfo.exe and ipconfig.exe |
| Discovery | T1033 | — | System Owner/User Discovery via whoami.exe |
| Discovery | T1087 | T1087.001 - Local Account | Account Discovery via net user and net localgroup (run in the lab, not in the query results) |

---

## Recommendations

1. Restrict execution of `net.exe`, `whoami.exe`, and `systeminfo.exe` via AppLocker or WDAC policies for non-administrative users
2. Alert on execution of reconnaissance commands outside of approved maintenance windows
3. Implement script block logging to capture full PowerShell execution context
4. Deploy EDR solution to detect post-exploitation framework signatures
5. Monitor for rapid sequential execution of multiple discovery commands — this is a useful sign, though admin scripts can do the same

---

## Lessons Learned

Several reconnaissance commands within one second suggest a script. That alone does not show it is malicious. The current detection rule triggers on individual command names — consider adding a rule (not tested) that specifically detects rapid sequential execution (3+ discovery commands within 5 seconds from the same process parent) as this would reduce false positives from legitimate administrative activity while catching automated enumeration.
