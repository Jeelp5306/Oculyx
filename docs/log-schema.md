# Log Schema v1.0

One normalised format for every OS, modelled loosely on OCSF (not claimed to be compliant).

## 1. Fields

| Field | Type | Required | Notes |
|---|---|---|---|
| event_id | string | Yes | SHA-256, see section 4 |
| schema_version | string | Yes | "1.0" |
| event_time | UTC timestamp | Yes | When it happened on the device |
| ingest_time | UTC timestamp | Yes | Set by server |
| device.id | string | Yes | **From the client certificate only** |
| device.hostname | string | Yes | From enrolment record |
| device.os | enum | Yes | windows, linux, macos, android |
| source | string | Yes | Channel or program: Security, System, sshd |
| event_code | string | No | Windows event ID, Android tag |
| category | enum | Yes | authentication, account, process, persistence, audit, system, network, other |
| action | enum | Yes | See section 2; `unknown` if unmapped |
| user | string | No | Login events: account being logged into. Changes: who did it |
| target_user | string | No | Account that was changed |
| group | object | No | `name`, `sid` |
| src_ip | IP | No | Omit if absent or "-" |
| process.command_line | string | No | Max 32 KB |
| object_name | string | No | Service or task name |
| severity | enum | Yes | critical, high, medium, low |
| rule_ids | string[] | Yes | Empty if none |
| flags | string[] | No | late, clock_skew, host_mismatch, truncated |
| message | string | Yes | Max 8 KB |
| raw | string | Yes | Original record, max 64 KB |

## 2. Actions

| Action | Category |
|---|---|
| logon_success, logon_failed | authentication |
| account_created, group_member_added | account |
| process_started | process |
| service_installed, task_created | persistence |
| audit_log_cleared | audit |
| system_start, system_stop | system |
| unknown | other |

## 3. Source mapping

### Windows
| Event | Action | Key source fields |
|---|---|---|
| 4624 | logon_success | TargetUserName, IpAddress, LogonType |
| 4625 | logon_failed | TargetUserName, IpAddress, LogonType |
| 4720 | account_created | SubjectUserName to user, TargetUserName to target_user |
| 4728, 4732, 4756 | group_member_added | MemberSid to target_user; TargetUserName and TargetSid are the **group** |
| 4688 | process_started | CommandLine, SubjectUserName |
| Sysmon 1 | process_started | CommandLine, User |
| 4698 | task_created | TaskName |
| 7045 (System) | service_installed | ServiceName |
| 1102 | audit_log_cleared | Actor is in UserData, not EventData |

Check `source` or provider together with the event ID. The same number can mean different things in different channels.

### Linux
| Log text | Action |
|---|---|
| `Failed password for [invalid user] X from IP` | logon_failed |
| `Accepted password\|publickey for X from IP` | logon_success |
| `new user: name=X` | account_created |
| `add 'X' to group 'Y'` | group_member_added |

Match the program `sshd` or `sshd-session` (newer OpenSSH). Take it from journald metadata, not from the message text, because any local user can write a look-alike message.

### macOS
Source fields: `timestamp`, `process`, `subsystem`, `eventMessage`. Message wording changes between releases, so build the parser from samples captured on your versions. Unmapped events stay `unknown`.

### Android
| Security log tag | Action |
|---|---|
| TAG_KEYGUARD_DISMISS_AUTH_ATTEMPT | logon_success or logon_failed (result field) |
| TAG_APP_PROCESS_START | process_started |
| TAG_OS_STARTUP, TAG_OS_SHUTDOWN | system_start, system_stop |
| Others (ADB, certificate, package) | unknown until rules need them |

## 4. event_id
`SHA-256(device_id | source | key | event_time)` where `key` is:
- Windows: EventRecordID
- Android: security event ID
- Others: the raw record

## 5. Samples

Raw Linux line:
```text
Failed password for invalid user admin from 203.0.113.7 port 51522 ssh2
```

Parser pattern:
```regex
^Failed password for (?:invalid user )?(?P<user>.*) from (?P<src_ip>[0-9a-fA-F:.]+) port \d+ ssh2$
```

Normalised:
```json
{
  "event_id": "9f2c0b...",
  "schema_version": "1.0",
  "event_time": "2026-12-08T06:35:00Z",
  "ingest_time": "2026-12-08T06:35:02Z",
  "device": { "id": "dev-0007", "hostname": "web-01", "os": "linux" },
  "source": "sshd",
  "category": "authentication",
  "action": "logon_failed",
  "user": "admin",
  "src_ip": "203.0.113.7",
  "severity": "low",
  "rule_ids": [],
  "message": "Failed password for invalid user admin from 203.0.113.7 port 51522 ssh2",
  "raw": "<original journald record>"
}
```

Normalised Windows example:
```json
{
  "event_id": "41ab7e...",
  "schema_version": "1.0",
  "event_time": "2026-12-08T06:40:11Z",
  "ingest_time": "2026-12-08T06:40:13Z",
  "device": { "id": "dev-0042", "hostname": "pc-lab-01", "os": "windows" },
  "source": "Security",
  "event_code": "4720",
  "category": "account",
  "action": "account_created",
  "user": "itadmin",
  "target_user": "testuser",
  "severity": "medium",
  "rule_ids": ["R004"],
  "message": "A user account was created.",
  "raw": "<original record>"
}
```

## 6. Parser rules
- Never drop an event silently. Unparseable records go to the dead-letter queue.
- Treat every value as untrusted. Enforce length limits and flag `truncated`.
- Flag `clock_skew` if `event_time` is more than 5 minutes in the future.
- Adding an optional field raises the minor version; renaming or removing raises the major version.
