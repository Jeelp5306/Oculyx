# Detection Rules

ATT&CK mappings use **Enterprise v19**. v19 replaced several older IDs (for example, T1070.001 became T1685.005), so recheck mappings when you upgrade.

## 1. Rule standard
Each rule is a version-controlled file with: ID, title, version, status (draft, testing, active, disabled), severity, ATT&CK ID, data source, logic, group-by key, time window, false positives, test and playbook.

A new rule goes: draft, then replay against sample logs, then `testing` for 7 days (alerts visible, no notifications), then `active`.

## 2. Common behaviour
- Detection ignores an `event_id` it has already counted, so agent retries cannot inflate counts.
- Windows use `event_time`, and must accept events that arrive late. Events delayed more than 24 hours are indexed and flagged `late`; they do not drive threshold rules in v1.
- Repeats with the same rule and group-by key join the open alert and raise its count. A new alert starts if the earlier one is Closed or has been quiet for 1 hour.
- A threshold rule raises the severity of the event that crosses the threshold and of later matches. Earlier events keep their level but are linked to the alert.
- Crown jewel assets: Medium becomes High, High becomes Critical.
- Compare usernames in lowercase.

## 3. Rules

### R001 Windows audit log cleared
| Item | Value |
|---|---|
| Severity | Critical |
| ATT&CK | T1685.005 Clear Windows Event Logs |
| Data | Windows Security channel |
| Logic | `source = Security AND event_code = 1102` |
| Group by | device |
| False positives | Approved maintenance, lab rebuilds |
| Test | A-01 |

### R002 Repeated failed logins
| Item | Value |
|---|---|
| Severity | High |
| ATT&CK | T1110.001 Password Guessing |
| Data | Windows 4625; Linux sshd |
| Logic | `action = logon_failed`, count >= 10 within 5 min |
| Group by | device + user |
| False positives | Saved old password in a script, service or phone |
| Test | A-02, T-08 |

Gaps: password spraying (one password, many users) is not caught. Add a rule grouped by `src_ip` counting distinct users. Domain controllers also need events 4771 and 4776.

### R003 Failed logins followed by success
| Item | Value |
|---|---|
| Severity | Critical |
| ATT&CK | T1110.001, T1078 Valid Accounts |
| Data | Same as R002, plus Windows 4624 and sshd "Accepted" |
| Logic | R002 fired, then `action = logon_success` within 10 min of it |
| Group by | device + user |
| False positives | User finally remembering a password |
| Test | A-03 |

### R004 Account created
| Item | Value |
|---|---|
| Severity | Medium |
| ATT&CK | T1136.001 Local Account (T1136.002 for domain accounts) |
| Data | Windows 4720; Linux `useradd` "new user" |
| Logic | `action = account_created` |
| Group by | device + target_user |
| False positives | Onboarding, software that creates service accounts |
| Test | A-04 |

### R005 Account added to a privileged group
| Item | Value |
|---|---|
| Severity | High |
| ATT&CK | T1098.007 Additional Local or Domain Groups |
| Data | Windows 4732, 4728, 4756; Linux `usermod` or `gpasswd` |
| Logic | Windows: group SID is `S-1-5-32-544`, or ends `-512` or `-519`. Linux: group is `sudo`, `wheel` or `admin` |
| Group by | device + target_user + group |
| False positives | Approved IT changes |
| Test | A-04 |

Match on SID, not group name: names differ by language. In these Windows events the added member may appear only as a SID.

### R006 PowerShell encoded command
| Item | Value |
|---|---|
| Severity | High |
| ATT&CK | T1059.001 PowerShell, T1027.010 Command Obfuscation |
| Data | Windows 4688 with command line, or Sysmon 1 |
| Logic | `process.command_line` matches the pattern below |
| Group by | device + user |
| False positives | Management and deployment tools. Allow-list by exact parent process and command hash, never by user alone |
| Test | A-05 |

```regex
(?i)(powershell|pwsh)(\.exe)?\b.*?\s[-/–—―]e(c|n(c(o(d(e(d(c(o(m(m(a(n(d)?)?)?)?)?)?)?)?)?)?)?)?)?\s+["']?[A-Za-z0-9+/=]{16,}
```

This is a basic signal and can be evaded. Script block logging (4104) is a useful second source.

### R007 New service or scheduled task
| Item | Value |
|---|---|
| Severity | Medium |
| ATT&CK | T1543.003 Windows Service, T1053.005 Scheduled Task |
| Data | Windows System 7045; Security 4698 |
| Logic | `action IN (service_installed, task_created)` |
| Group by | device + object_name |
| False positives | Software installs and updates |
| Test | A-06 |

### R008 Device stopped reporting
| Item | Value |
|---|---|
| Severity | Medium |
| ATT&CK | Possible T1685 Disable or Modify Tools (a health signal, not proof) |
| Data | Heartbeats |
| Logic | Server: no heartbeat for 5 min. Laptop: 24 h. Phone: 24 h |
| Group by | device |
| False positives | Shutdown, sleep, network outage |
| Test | A-07, T-12 |

The laptop and phone limits are starting values. Tune them.

## 4. Suppression
Every suppression needs an owner, reason, narrow match and expiry date (30 days maximum before review). Suppressed events are still stored.

## 5. Next rules to consider
Password spraying, Linux audit logging disabled, Linux logs cleared, new CA certificate on Android, ADB shell on a managed phone.

## 6. Rule template
```yaml
id: R000
title: Short name
version: 1
status: draft
severity: medium
attack: []
data_source: []
condition: ""
group_by: []
window: null
false_positives: []
test: ""
playbook: ""
```
