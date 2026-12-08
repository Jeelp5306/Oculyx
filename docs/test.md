# Test Plan: Hybrid SIEM

## 1. Levels
| Level | Scope | Tools |
|---|---|---|
| Unit | Parsers, rules, severity logic | pytest |
| Integration | Gateway to queue to store | pytest, Docker Compose |
| End to end | Real device to dashboard | Test VMs, Android test device, Playwright |
| Load | Throughput and latency | k6 or Locust |
| Security | The SIEM itself | OWASP ZAP, Semgrep, Trivy, Gitleaks |

Run all attack simulations only on isolated lab machines you own or are authorised to test.

## 2. Functional tests
| ID | Test | Expected | Requirement |
|---|---|---|---|
| T-01 | Enrol with valid token, then reuse it; revoke device | First works, reuse rejected, revoked device rejected | FR-01 |
| T-02 | Generate a marked event on Windows and Linux | Appears in dashboard | FR-02 |
| T-03 | Same on macOS | Appears | FR-03 |
| T-04 | Same on managed Android | Appears when the platform releases the log batch | FR-04 |
| T-05 | Disconnect network 30 min, create events, reconnect | All arrive, no duplicates | FR-05 |
| T-06 | Feed sample logs per OS, including malformed ones | Correct fields; bad ones go to dead-letter | FR-06 |
| T-07 | Feed events with known expected severity | 100% match; every event has a level | FR-07 |
| T-08 | 9 then 10 failed logins in 5 min | No R002 alert, then one alert | FR-08 |
| T-09 | Repeat the same condition 50 times; change status | One grouped alert with count; history kept | FR-09 |
| T-10 | Compare dashboard counts with store queries | Match | FR-10 |
| T-11 | Combine search filters | Only matching results | FR-11 |
| T-12 | Stop an agent | Silent-device alert | FR-12 |
| T-13 | Auditor tries admin API; login without MFA | Both refused | FR-13 |
| T-14 | Perform admin actions | All in audit trail; cannot be edited | FR-14 |
| T-15 | Trigger Critical alert | Notification sent once | FR-15 |
| T-16 | Add a rule and replay sample events | Fires as written | FR-16 |
| T-17 | Export report | File matches filters | FR-17 |

## 3. Attack scenarios (lab only)
| ID | Safe simulation | Expected |
|---|---|---|
| A-01 | Clear the Security log on a test Windows VM | R001, Critical |
| A-02 | Repeated wrong passwords on a test account | R002, High |
| A-03 | A-02 followed by the correct password | R003, Critical |
| A-04 | Create a test user, add to admin group | R004 Medium, R005 High |
| A-05 | Run a harmless encoded PowerShell command | R006, High |
| A-06 | Create a dummy scheduled task | R007, Medium |
| A-07 | Shut down a test server | R008, Medium |

Atomic Red Team can supply further technique tests.

## 4. Non-functional tests
| ID | Test | Pass condition | Requirement |
|---|---|---|---|
| P-01 | 500 EPS for 1 hour | 95% searchable within 10 s | NFR-01, NFR-02 |
| P-02 | 2,000 EPS for 5 min | Zero loss, backlog clears | NFR-02 |
| P-03 | 24 h search on realistic data | Under 3 s | NFR-03 |
| P-04 | Kill normaliser and indexer under load | Zero loss | NFR-06 |
| P-05 | Measure agents for 24 h | Within CPU and RAM limits | NFR-07 |
| P-06 | Inspect traffic; connect without a certificate | Encrypted; rejected | NFR-04 |
| P-07 | Run retention policy with test dates | Only expired data deleted | NFR-05 |
| P-08 | Skew a device clock | Skew flagged; UTC stored | NFR-08 |

## 5. Security tests
| ID | Test | Expected |
|---|---|---|
| S-01 | Log line containing script tags | Shown as text, nothing runs |
| S-02 | Injection strings in search | No query manipulation |
| S-03 | Device A sends events claiming to be device B | Recorded as A and flagged |
| S-04 | Oversized and compressed-bomb payloads | Rejected, service stays up |
| S-05 | Log line containing fake newline entries | Does not create extra events at server |
| S-06 | Dependency, image and secret scans | No unresolved Critical or High findings |

## 6. Release criteria
All P0 tests pass, scenarios A-01 to A-07 pass, S-01 to S-06 pass, zero loss in P-02 and P-04, and a backup restore has been demonstrated.
