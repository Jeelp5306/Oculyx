# Incident Response Playbooks

An **alert** is a signal. An **incident** is a confirmed or strongly suspected compromise. v1 has no automated response, so all actions are manual.

## 1. Roles and contacts (fill in)
| Role | Name | Contact |
|---|---|---|
| Analyst on duty | | |
| Incident lead | | |
| System owner | | |
| Legal / privacy | | |
| Management | | |

Keep a copy outside the systems that could be compromised.

## 2. Times
| Severity | Acknowledge | Escalate |
|---|---|---|
| Critical | 15 minutes | Incident lead immediately |
| High | 1 hour | Incident lead if confirmed |
| Medium | 1 business day | If linked to other alerts |
| Low | None | None |

Critical alerts outside working hours need a named on-call person. Without one, the 15-minute target is not real.

## 3. Standard process
1. **Triage:** acknowledge; check device, user, time and raw log.
2. **Verify:** confirm with the owner by phone or in person, not through a possibly compromised account.
3. **Scope:** search the same user, IP and device for 24 hours either side.
4. **Preserve:** export events, record hashes, capture memory and disk if needed. Do not wipe or reboot first.
5. **Contain:** isolate the device, disable accounts, block addresses.
6. **Eradicate and recover:** remove persistence, reset credentials, rebuild if unsure, watch closely.
7. **Review:** within 5 working days; update rules and playbooks.

## 4. Playbooks

### R001 Audit log cleared (Critical)
- Who cleared it (actor in the event)? Is there an approved change?
- Review events **before** the clear in the SIEM.
- If unapproved: isolate the host, preserve evidence, disable the actor account, search other hosts for the same account.

### R003 Login after repeated failures (Critical)
- Ask the user whether it was them. Check source IP, login type and time.
- If not them: end their sessions, disable the account, reset the password from a clean device, enforce MFA, block the source.
- Review everything the account did after the successful login.

### R002 Repeated failed logins (High)
- Is the source internal or external? One user or many?
- Look for a stale saved password.
- Block hostile sources; check that no login succeeded.

### R005 Privileged group change (High)
- Match to a change ticket and confirm with the named administrator.
- If unapproved: remove the member, disable both the added account and the actor, check for other changes.

### R006 Encoded PowerShell (High)
- Decode **as text only**. Never run it. Windows uses Base64 of UTF-16LE:
```sh
echo 'BASE64' | base64 -d | iconv -f UTF-16LE -t UTF-8
```
- Check parent process, user and network connections.
- If malicious: isolate, collect the files, search for the same command elsewhere.

### R004 and R007 New account, service or task (Medium)
- Match to an approved install or onboarding.
- Check file path and signer. Escalate if it runs from a temporary or user-writable folder.

### R008 Device silent (Medium)
- Is it powered off or offline? If it should be up, check the agent from another channel.
- Escalate if a server went silent after other suspicious alerts.

### Crown jewel escalation
A Medium or High alert raised one level follows the response times of its new level.

## 5. Suspected compromise of the SIEM
Use a separate communication channel, restrict access, preserve logs and archives, rotate secrets and agent certificates, and verify archive hashes.

## 6. Reporting
- **India:** CERT-In's 2022 directions require covered incidents to be reported within **6 hours of noticing** them. Start the clock at detection, notify legal at once, and do not wait for the full investigation.
- Take the current reporting form, contact details and incident categories from the official CERT-In website. Fill them in here: ________
- Personal data breaches may carry separate duties under data protection law. Ask legal.
- Other countries have their own deadlines.

## 7. Incident record template
```text
Incident ID:
Alert IDs:
Detected at (UTC and local):
Severity:
Devices and accounts:
What happened (timeline):
Evidence collected (location, hash):
Actions taken (who, when):
Reported to (who, when):
Root cause:
Follow-up actions (owner, date):
```

## 8. Closing an alert
Close only with a written reason. Use "False positive" when the activity did not happen as the rule claims or is confirmed harmless, and open a tuning task.
