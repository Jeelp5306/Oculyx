# Architecture: Hybrid SIEM

## 1. Overview

```mermaid
flowchart LR
  subgraph Devices
    W[Windows<br/>Fluent Bit]
    L[Linux<br/>Fluent Bit]
    M[macOS<br/>helper + Fluent Bit]
    A[Android<br/>Kotlin agent]
  end
  W & L & M & A -->|HTTPS + mTLS| G[Ingest gateway]
  G --> Q[(Kafka: raw-events)]
  Q --> N[Normaliser]
  N --> Q2[(Kafka: normalised)]
  Q2 --> D[Detection engine]
  Q2 --> I[Indexer]
  D --> I
  I --> OS[(OpenSearch)]
  D --> PG[(PostgreSQL)]
  OS --> API[Backend API]
  PG --> API
  API --> UI[React dashboard]
  D --> NT[Notifier]
```

## 2. Technology choices

| Layer | Choice | Why | Simpler option |
|---|---|---|---|
| Desktop/server agent | Fluent Bit | Light, cross-platform, disk buffering | Same |
| Android agent | Kotlin + WorkManager + local queue | Platform APIs require a native app | Defer to later phase |
| Ingest gateway | Python FastAPI (or Go for higher load) | Quick to build | Same |
| Queue | Kafka (or Redpanda) | Absorbs bursts, allows replay | Redis Streams |
| Processing | Python workers | Easy rule development | Same |
| Log store | OpenSearch | Full-text search, retention policies | Same |
| App database | PostgreSQL | Users, devices, rules, alerts | Same |
| Frontend | React + TypeScript | Mature tables and charts | Same |
| Deployment | Docker Compose | Right size for v1 | Kubernetes later |

## 3. Components
- **Agent:** reads OS logs, adds device ID, buffers to disk, sends compressed batches, sends a heartbeat every 60 seconds.
- **Ingest gateway:** verifies the client certificate, takes the device ID **from the certificate** (never trusts the payload), enforces size and rate limits, writes to the queue, then acknowledges.
- **Normaliser:** parses each source into the common schema. Unparseable events go to a dead-letter topic and are shown in the health page.
- **Detection engine:** applies rules, keeps time-window counters, sets severity, creates alerts.
- **Indexer:** bulk-writes events to OpenSearch using `event_id` as the document ID, so retries do not duplicate.
- **API:** authentication, RBAC, search, alert workflow, device and rule management.
- **Notifier:** email and webhook, with rate limiting.

## 4. Common event schema (modelled loosely on OCSF)

```json
{
  "event_id": "sha256 of device_id + source + record_id or raw line + time",
  "schema_version": "1.0",
  "event_time": "2026-12-08T06:35:00Z",
  "ingest_time": "2026-12-08T06:35:02Z",
  "device": { "id": "dev-0042", "hostname": "pc-lab-01", "os": "windows" },
  "source": "Security",
  "event_code": "4625",
  "category": "authentication",
  "action": "logon_failed",
  "user": "jdoe",
  "src_ip": "10.0.0.15",
  "severity": "low",
  "rule_ids": [],
  "message": "An account failed to log on.",
  "raw": "<original record>"
}
```

## 5. Severity logic
1. Start with a baseline from the source (table below).
2. Apply matching detection rules. The highest severity wins.
3. Apply asset weighting: an event already Medium or High on a "crown jewel" server goes up one level.
4. Store the severity and the rule IDs that caused it, so analysts can see why.

| Syslog level | Baseline |
|---|---|
| 0 to 2 (emergency, alert, critical) | High |
| 3 (error) | Medium |
| 4 to 7 (warning to debug) | Low |

Windows and other sources start at Low unless a rule raises them. Only rules (or step 3) can produce Critical.

### Starter rules
| ID | Condition | Severity | ATT&CK |
|---|---|---|---|
| R001 | Windows 1102 (audit log cleared) | Critical | Log tampering |
| R002 | 10+ failed logins, same user and device, in 5 min | High | T1110 |
| R003 | R002 followed by successful login within 10 min | Critical | T1110 |
| R004 | Windows 4720 (account created) | Medium | T1136 |
| R005 | Account added to administrators or sudo group | High | Account manipulation |
| R006 | PowerShell with encoded command | High | T1059.001 |
| R007 | New service (7045) or scheduled task (4698) | Medium | T1543, T1053 |
| R008 | No heartbeat for 5 min (servers) | Medium | Visibility loss |

Laptops and phones sleep or go offline, so set a longer heartbeat limit for them. Pin one ATT&CK version and check every mapping against it.

## 6. Security of the SIEM itself
The SIEM is a high-value target.
- Mutual TLS per device, with certificate rotation and revocation.
- Treat all log content as hostile input: escape it in the UI, parameterise queries, limit field sizes.
- OpenSearch, Kafka and PostgreSQL are on a private network, never exposed to the internet.
- MFA, RBAC, short sessions, account lockout.
- Append-only audit trail; daily hashed or object-locked archives for tamper evidence.
- Secrets in a secrets manager or Docker secrets, never in Git.

## 7. Reliability
- At-least-once delivery with de-duplication by `event_id`.
- Gateway returns an error when the queue is unavailable, so agents keep buffering.
- Daily backups of PostgreSQL and OpenSearch snapshots; test restores.

## 8. Retention and sizing
Daily indices: hot for 30 days, then lower-cost storage up to 180 days, then delete.

Rough raw volume at 500 EPS and 1 KB per event: about 43 GB per day, or about 7.8 TB over 180 days, before compression, indexing overhead and replicas. This is the worst case at constant load. **Measure your real volume in Phase 1 before buying storage.**

## 9. Main API endpoints
| Method and path | Purpose |
|---|---|
| POST /v1/enroll | Exchange one-time token for certificate |
| POST /v1/ingest | Send log batch |
| POST /v1/heartbeat | Agent health |
| GET /v1/events | Search events |
| GET /v1/alerts, PATCH /v1/alerts/{id} | List and update alerts |
| GET /v1/devices, DELETE /v1/devices/{id} | List and revoke devices |
| GET/POST /v1/rules | Manage rules |
| GET /v1/stats | Dashboard figures |
