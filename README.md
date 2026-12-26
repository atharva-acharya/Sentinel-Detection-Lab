# Microsoft Sentinel Detection Lab

## In 30 seconds

A personal Azure lab: I simulated five attacks on one Windows Server VM and wrote five KQL analytics rules in Microsoft Sentinel to catch them. This is lab work, not production monitoring.

**Question:** If someone on an Azure Windows server creates a backdoor admin account and then clears the Security log, does Microsoft Sentinel still catch it and keep the evidence?

**Finding:** In this personal Azure lab, 5 KQL analytics rules raised 14 incidents from five simulated attacks (many are repeats of the same events, because each rule looks back up to an hour every time it runs). The attacks included 20 failed logons in 10 seconds, and an Administrators group change 4 minutes 15 seconds after a new local account was created. The log clear (Event ID 1102) was recorded, and earlier events already sent to Sentinel stayed there. Investigation also found a gap: the account creation and the admin escalation fired as two separate incidents. All activity was simulated by me, so no true or false positive rate was measured.

**Recommendation:** Correlate account creation (4720) and Administrators group changes (4732) on the same host into one High incident, and alert on 3 or more discovery commands within 5 seconds rather than on single commands, to cut false positives. Forward System and Application logs as well as Security, alert on any log clear, and keep workspace data for at least 90 days.

| Rule | MITRE technique | What it caught | Report |
|---|---|---|---|
| Brute Force - Multiple Failed Logon Attempts | T1110 Brute Force | 20 failed logons (4625) against a non-existent account in 10 seconds | [IR-001](ir-reports/IR-001-Brute-Force-Failed-Logons.md) |
| New Local User Account Created | T1136.001 Local Account | `backdooruser` created by `labadmin` (4720) | [IR-002](ir-reports/IR-002-New-Local-User-Created.md) |
| User Added to Administrators Group | T1098 Account Manipulation | Member added to Administrators (4732) 4 min 15 s after `backdooruser` was created, as a separate incident (that it was `backdooruser` is inferred) | [IR-003](ir-reports/IR-003-User-Added-to-Administrators.md) |
| Suspicious Reconnaissance Commands | T1082 System Information Discovery | whoami, ipconfig and systeminfo logged within one second (4688); net commands were also run but are not in the query results | [IR-004](ir-reports/IR-004-Suspicious-Reconnaissance-Commands.md) |
| Security Event Log Cleared | T1070.001 Clear Windows Event Logs | `wevtutil cl Security` (1102); earlier events were already in the workspace | [IR-005](ir-reports/IR-005-Security-Log-Cleared.md) |

**Skills shown:** Microsoft Sentinel, KQL, Azure Monitor Agent, Log Analytics, Windows Security events, incident investigation and hunting, MITRE ATT&CK.

**Start here:** [IR-003 User Added to Administrators](ir-reports/IR-003-User-Added-to-Administrators.md), where a hunting query rebuilds the two-step persistence chain and exposes the correlation gap.

---

A cloud-based SIEM detection lab built on Microsoft Sentinel, demonstrating end-to-end threat detection across 5 attack techniques. Includes KQL analytics rules, automated incident generation, and IR reports mapped to MITRE ATT&CK.

![Analytics Rules](screenshots/analytics-rules.png)

---

## Lab Overview

| Component | Details |
|---|---|
| **SIEM Platform** | Microsoft Sentinel (Microsoft Defender XDR unified portal) |
| **Log Source** | Windows Security Events via Azure Monitor Agent (AMA) |
| **Target VM** | Windows Server 2022 Datacenter Azure Edition (Standard B2s v2) |
| **Attacks Simulated** | 5 techniques across 5 MITRE ATT&CK tactics |
| **KQL Rules Created** | 5 scheduled analytics rules, one per attack. A sixth, a watchlist match, was added on 12 June ([screenshot](screenshots/analytics-rules-final.png)) and has no report |
| **Incidents Generated** | 14 incidents from five simulated attacks, many of them repeats of the same events |
| **IR Reports** | 5 structured incident response reports |

---

## Architecture

```
Windows Server 2022 VM (Azure, West US 2)
        │
        │ Azure Monitor Agent (AMA)
        │ Windows Security Events
        ▼
Log Analytics Workspace (East US)
        │
        ▼
Microsoft Sentinel
        │
        ├── Analytics Rules (5 KQL rules)
        ├── Incidents (auto-generated)
        └── Investigation & IR Reports
```

---

## Attacks Simulated & Detections

| # | Attack | Event ID | MITRE Technique | Severity | IR Report |
|---|---|---|---|---|---|
| 1 | Brute Force - 20 Failed Logon Attempts | 4625 | T1110 - Brute Force | Medium | [IR-001](ir-reports/IR-001-Brute-Force-Failed-Logons.md) |
| 2 | New Local User Account Created | 4720 | T1136.001 - Local Account | Medium | [IR-002](ir-reports/IR-002-New-Local-User-Created.md) |
| 3 | User Added to Administrators Group | 4732 | T1098 - Account Manipulation | High | [IR-003](ir-reports/IR-003-User-Added-to-Administrators.md) |
| 4 | Suspicious Reconnaissance Commands | 4688 | T1082 - System Info Discovery | Medium | [IR-004](ir-reports/IR-004-Suspicious-Reconnaissance-Commands.md) |
| 5 | Security Event Log Cleared | 1102 | T1070.001 - Clear Event Logs | High | [IR-005](ir-reports/IR-005-Security-Log-Cleared.md) |

---

## KQL Detection Rules

### 1. Brute Force - Multiple Failed Logon Attempts
```kql
SecurityEvent
| where EventID == 4625
| where TimeGenerated > ago(30m)
| summarize FailedAttempts = count() by Account, IpAddress, Computer, bin(TimeGenerated, 30m)
| where FailedAttempts > 5
```

### 2. New Local User Account Created
```kql
SecurityEvent
| where EventID == 4720
| where TimeGenerated > ago(1h)
| project TimeGenerated, Account, TargetAccount, Computer, EventID
```

### 3. User Added to Administrators Group
```kql
SecurityEvent
| where EventID == 4732
| where TargetUserName == "Administrators"
| where TimeGenerated > ago(1h)
| project TimeGenerated, Account, TargetAccount, TargetUserName, Computer
```

### 4. Suspicious Reconnaissance Commands
```kql
SecurityEvent
| where EventID == 4688
| where TimeGenerated > ago(1h)
| where CommandLine has_any ("whoami", "net user", "net localgroup", "ipconfig", "systeminfo")
| project TimeGenerated, Account, Computer, CommandLine, NewProcessName
```

### 5. Security Event Log Cleared
```kql
SecurityEvent
| where EventID == 1102
| where TimeGenerated > ago(1h)
| project TimeGenerated, Account, Computer, Activity
```

---

## Screenshots

### Sentinel Overview - Active Incidents Dashboard
![Sentinel Overview](screenshots/sentinel-overview.png)

### Analytics Rules - All 5 Rules Active
![Analytics Rules](screenshots/analytics-rules.png)

### Incidents - 14 Incidents from Five Attacks, Including Repeats
![Incidents](screenshots/incidents.png)

### KQL Detection Results - All Event IDs Confirmed
![KQL Results](screenshots/kql-detection-results.png)

### Data Connectors - Windows Security Events via AMA
![Data Connectors](screenshots/data-connectors.png)

---

## MITRE ATT&CK Coverage

<!-- screenshots/mitre-navigator.png is not in the repo yet. Export it from ATT&CK Navigator, then restore:
![MITRE ATT&CK Navigator](screenshots/mitre-navigator.png) -->

Navigator layer file: [mitre-navigator-layer.json](mitre-navigator-layer.json)

| Tactic | Technique | Sub-technique |
|---|---|---|
| Credential Access | T1110 - Brute Force | T1110.001 - Password Guessing |
| Persistence | T1136 - Create Account | T1136.001 - Local Account |
| Privilege Escalation | T1098 - Account Manipulation | - |
| Discovery | T1082 - System Information Discovery | - |
| Discovery | T1033 - System Owner/User Discovery | - |
| Discovery | T1087 - Account Discovery | T1087.001 - Local Account |
| Defense Evasion | T1070 - Indicator Removal | T1070.001 - Clear Windows Event Logs |

---

## Incident Response Reports

| Report | Technique | Severity |
|---|---|---|
| [IR-001 - Brute Force Failed Logons](ir-reports/IR-001-Brute-Force-Failed-Logons.md) | T1110 | Medium |
| [IR-002 - New Local User Created](ir-reports/IR-002-New-Local-User-Created.md) | T1136.001 | Medium |
| [IR-003 - User Added to Administrators](ir-reports/IR-003-User-Added-to-Administrators.md) | T1098 | High |
| [IR-004 - Suspicious Reconnaissance Commands](ir-reports/IR-004-Suspicious-Reconnaissance-Commands.md) | T1082 | Medium |
| [IR-005 - Security Event Log Cleared](ir-reports/IR-005-Security-Log-Cleared.md) | T1070.001 | High |

Each IR report includes: incident timeline, detection query, investigation findings, response actions, MITRE ATT&CK mapping, and lessons learned.

---

## Lab Setup

### Prerequisites
- Azure free trial account ($200 credit)
- Microsoft Sentinel workspace
- Windows Server 2022 Azure VM

### Data Collection
- Windows Security Events via Azure Monitor Agent (AMA)
- Command line logging enabled via audit policy and registry
- All Security Events forwarded to Log Analytics workspace

### Attack Simulation
All attacks simulated via PowerShell on the target VM:

```powershell
# Attack 1 - Brute Force
1..20 | ForEach-Object {
    $credential = New-Object System.Management.Automation.PSCredential("fakeuser", (ConvertTo-SecureString "wrongpassword" -AsPlainText -Force))
    try { Start-Process cmd -Credential $credential -ErrorAction Stop } catch {}
}

# Attack 2 - New Local User
New-LocalUser -Name "backdooruser" -Password (ConvertTo-SecureString "TempPass123!" -AsPlainText -Force)

# Attack 3 - Privilege Escalation
Add-LocalGroupMember -Group "Administrators" -Member "backdooruser"

# Attack 4 - Reconnaissance
whoami; net user; net localgroup administrators; ipconfig /all; systeminfo

# Attack 5 - Log Clearing
wevtutil cl Security
```

---

## Key Findings

1. **Forwarded logs survive a local clear:** Events already sent to Sentinel stayed there after the Security log was cleared, and the clear itself was recorded (Event ID 1102). Events not yet sent could be lost.

2. **Sub-second reconnaissance:** Five discovery commands were run in the simulation. The log results show three of them (`whoami`, `ipconfig`, `systeminfo`) within one second, which suggests a script.

3. **Attack chain correlation:** IR-002 (account creation) and IR-003 (privilege escalation) happened 4 minutes 15 seconds apart on the same host. Taken together with the lab commands, they are a persistence chain that warrants a single High-severity incident.

---

## Related Projects

- [AD SOC Detection Lab](https://github.com/atharva-acharya/AD-SOC-Detection-Lab): on-premises Active Directory lab with 7 AD attacks, Elastic SIEM KQL rules, and IR reports
- [Splunk SIEM Investigation Lab](https://github.com/atharva-acharya/Splunk-SOC-Lab): Splunk SPL rules and IR reports tracing a web attack chain in the BOTS v3 dataset

---

## SC-200 Exam Objective Coverage

This lab directly covers the following Microsoft SC-200 (Security Operations Analyst) exam objectives:

| Objective                                   | Coverage                                                 |
| ------------------------------------------- | -------------------------------------------------------- |
| Configure Microsoft Sentinel workspace      | Deployed Log Analytics workspace, connected Sentinel     |
| Connect data sources using data connectors  | Windows Security Events via AMA                          |
| Configure analytics rules                   | 5 scheduled KQL analytics rules with entity mapping      |
| Investigate incidents in Microsoft Sentinel | Investigation graph, entity pages, hunting queries       |
| Identify threats using KQL                  | 5 detection queries across multiple MITRE ATT&CK tactics |
| Configure automated responses               | Alert grouping, incident creation settings               |

---

## Corrections

Corrected December 2026.

- The 14 incidents include repeats of the same events. They are not 14 separate attacks.
- Event 1102 records the log clear itself. It is not captured before the wipe, and System and Application logs were not collected.
- The Administrators group event does not name the added account. `backdooruser` is inferred from the lab command and timing.
- Reconnaissance: five commands were run, three appear in the query results, and network traffic was not checked.
- The time between an attack and its incident is not a detection time. The rule list shows each rule was last saved after its attack ([screenshot](screenshots/analytics-rules.png)), so detection speed was not measured.
- Sentinel incident numbers in the reports now match the incident list, and timing claims in IR-001 and IR-002 are fixed.

---

## Author

**Atharva Acharya**  
MSc Cyber Security Engineering, University of Warwick  
CDSA Certified (HackTheBox, June 2026)  
Microsoft SC-200 Certified (Security Operations Analyst Associate, 2026)  
[GitHub](https://github.com/atharva-acharya) | [LinkedIn](https://www.linkedin.com/in/atharva-acharya-cyber)
