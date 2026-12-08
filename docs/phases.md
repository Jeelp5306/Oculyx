# Delivery Phases

Estimates assume 2 developers, part to full time. Adjust after Phase 1. Do not start a phase until the previous exit check passes.

## Phase 0: Setup (1 week)
- [ ] Git repository, folder structure, coding standards
- [ ] Docker Compose with Kafka or Redpanda, OpenSearch, PostgreSQL
- [ ] CI with tests and secret scanning
- [ ] Lab VMs (Windows, Linux)

**Exit:** `docker compose up` starts all services.

## Phase 1: One log, end to end (2 weeks)
- [ ] Event schema v1.0
- [ ] Basic ingest gateway with TLS
- [ ] Fluent Bit on Linux
- [ ] Linux parser and indexer
- [ ] Simple event table
- [ ] Measure event size and volume

**Exit:** a failed SSH login appears in the table.

## Phase 2: Secure enrolment and Windows (2 weeks)
- [ ] Internal certificate authority, enrolment, mutual TLS, revocation
- [ ] Windows agent config and parser
- [ ] Disk buffering, de-duplication, dead-letter queue
- [ ] Rate and size limits

**Exit:** T-01, T-02, T-05, T-06 pass.

## Phase 3: Severity and detection (2 weeks)
- [ ] Baseline severity mapping
- [ ] Rules R001 to R007
- [ ] Time-window counters and sequences
- [ ] Alert creation and grouping

**Exit:** T-07 to T-09 and A-01 to A-06 pass.

## Phase 4: Dashboard and access control (3 weeks)
- [ ] Login, MFA, RBAC, audit trail
- [ ] Overview, severity tabs, alert drawer
- [ ] Log Explorer and search
- [ ] Device health page, heartbeat and R008

**Exit:** T-10 to T-14 and A-07 pass.

## Phase 5: Hardening and MVP release (2 weeks)
- [ ] Load and failure tests
- [ ] Security tests
- [ ] Retention policy, backup and restore
- [ ] Install guide and runbook

**Exit:** release criteria in `test.md` met. **This is v1 (Windows + Linux).**

## Phase 6: macOS (2 weeks)
- [ ] Log helper, predicates to reduce noise, installer
- [ ] macOS parser and rules

**Exit:** T-03 passes.

## Phase 7: Android (3 to 4 weeks)
- [ ] Prove device-owner enrolment on a test device **first**
- [ ] Kotlin agent, local queue, battery-aware sending
- [ ] Android parser and rules

**Exit:** T-04 passes.

## Phase 8: Extras (2 to 3 weeks)
- [ ] Email and webhook notifications
- [ ] Rule editor with Sigma-style import
- [ ] CSV and PDF reports

**Exit:** T-15 to T-17 pass.

## Later
Syslog for network devices, cloud logs, threat intelligence feeds, anomaly detection, automated response.
