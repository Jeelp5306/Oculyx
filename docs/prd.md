# Product Requirements Document: Hybrid SIEM Dashboard

Version 0.1 (draft) | 8 December 2026

## 1. Problem
Organisations run Windows, macOS, Linux and Android devices. Each logs differently, so analysts cannot see threats in one place or tell what to handle first.

## 2. Goal
Collect logs from all devices through a log forwarder, normalise them, assign a severity, and show them on one dashboard for investigation.

## 3. Assumptions (change if wrong)
- Single organisation, self-hosted, built by a small team (1 to 4 people).
- v1 scale: up to 100 devices, 500 events per second (EPS) sustained, 2,000 EPS burst.
- Devices are owned or managed by the organisation, with user notice of monitoring.

## 4. Users
| Role | Needs |
|---|---|
| SOC analyst | Triage alerts, search logs, close incidents |
| Security admin | Enrol devices, manage rules and users |
| Auditor / manager | Read-only reports and audit trail |

## 5. Platform scope

| Platform | Log sources | Collector | Limits |
|---|---|---|---|
| Windows | Security, System, Application, PowerShell, Sysmon | Fluent Bit | Audit policy and Sysmon must be configured |
| Linux | journald, auth logs, auditd | Fluent Bit | auditd rules must be configured |
| macOS | Unified logging | Helper script + Fluent Bit | Deep telemetry needs Apple's Endpoint Security entitlement (out of scope) |
| Android | Security and network logs, app and device state | Custom Kotlin agent | A normal app cannot read system-wide logs. Security logs need a managed device (device owner) |
| Network devices (later) | Syslog | Syslog receiver | Phase 2 product |
| iOS (later) | MDM inventory only | MDM integration | No general system log access |

## 6. Severity model
Four levels. Severity is decided by **the server's rules**, not copied from the OS. Many serious Windows events are logged by the OS as merely "Information".

| Level | Meaning | Examples | Target response |
|---|---|---|---|
| Critical | Likely active compromise | Audit log cleared; brute force followed by successful login | 15 minutes |
| High | Strong suspicious signal | New admin account; repeated failed logins; encoded PowerShell | 1 hour |
| Medium | Needs review | New service or scheduled task; agent silent | 1 business day |
| Low | Routine or informational | Successful login; single failed login | No action, searchable |

## 7. Functional requirements
Priority: P0 = must have for v1, P1 = should have, P2 = later.

| ID | Requirement | Priority |
|---|---|---|
| FR-01 | Enrol a device with a one-time token and issue it a unique certificate; allow revocation | P0 |
| FR-02 | Forward logs from Windows and Linux | P0 |
| FR-03 | Forward logs from macOS | P1 |
| FR-04 | Forward logs from managed Android devices | P1 |
| FR-05 | Buffer logs on the device when offline and resend | P0 |
| FR-06 | Normalise all events into one common schema and keep the raw log | P0 |
| FR-07 | Assign Critical, High, Medium or Low to every event | P0 |
| FR-08 | Detect single-event and threshold or sequence patterns | P0 |
| FR-09 | Create alerts, group duplicates, and track status (New, Acknowledged, Closed, False positive) | P0 |
| FR-10 | Dashboard with counts per severity, trends, top devices and device health | P0 |
| FR-11 | Search and filter by time, severity, device, OS, user, IP and text | P0 |
| FR-12 | Alert when a device stops sending logs | P0 |
| FR-13 | Role-based access control and multi-factor login | P0 |
| FR-14 | Audit trail of all user actions | P0 |
| FR-15 | Notify by email or webhook for Critical and High | P1 |
| FR-16 | Add and edit detection rules (Sigma-style), with MITRE ATT&CK tags | P1 |
| FR-17 | Export reports (CSV, PDF) | P2 |

## 8. Non-functional requirements
| ID | Requirement |
|---|---|
| NFR-01 | 95% of events searchable within 10 seconds of being received |
| NFR-02 | Sustain 500 EPS; survive a 2,000 EPS burst for 5 minutes without loss |
| NFR-03 | Typical search over 24 hours returns in under 3 seconds |
| NFR-04 | All traffic encrypted; agents use mutual TLS |
| NFR-05 | Retention is configurable; default 180 days |
| NFR-06 | No accepted event is lost if a processing service restarts |
| NFR-07 | Agent uses under 5% average CPU and under 150 MB RAM on desktops and servers |
| NFR-08 | All devices and servers synchronise time (NTP); timestamps stored in UTC |

## 9. Compliance and privacy
- If deployed for an organisation in India, check the CERT-In Directions of 2022: 180 days of logs kept within Indian jurisdiction, and incident reporting within 6 hours. Confirm applicability and current text with a legal adviser.
- Review the Digital Personal Data Protection Act and Rules, since logs contain usernames and IP addresses.
- Collect only security-relevant data. No keystrokes, message content or browsing page content.

## 10. Out of scope for v1
Automated response (SOAR), machine-learning anomaly detection, multi-tenancy, packet capture, antivirus or EDR features.

## 11. Success measures
- At least 95% of enrolled devices reporting at any time.
- Every scripted attack scenario in `test.md` raises the expected alert.
- Under 20% of High and Critical alerts marked false positive after one month of tuning.
- Median time to acknowledge a Critical alert under 15 minutes.
