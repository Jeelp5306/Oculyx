# 04. India Compliance and Deployment

## F4.1 DPDP compliance dashboard (P0)
**Requirements**
- Tag assets/log sources that hold personal data (data fiduciary inventory)
- Detect and flag **personal data breach** candidates: unauthorized access to tagged systems, mass export, exfil patterns
- **Breach workflow:** detect -> confirm -> log timeline -> notify Data Protection Board and affected users; tracker for deadlines (follow current DPDP Rules timelines, keep configurable)
- Controls view: mapping of DPDP obligations to evidence (access logs, audit trails, retention) with status (met / partial / gap)
- Consent/rights-request log (access, correction, erasure requests) with due dates (optional module)
- Export "DPDP readiness" report; ties into the Cybereye DPDP service as a client deliverable

> Verify the latest DPDP Act/Rules text and timelines with a legal expert before shipping; keep obligations as editable config, not hardcoded.

**Acceptance:** Marking a server as "holds personal data" raises severity of its alerts and enables breach workflow.

---

## F4.2 CERT-In mode (P0)
**Requirements**
- Log retention policy: default **180 days** hot/warm, configurable; retention enforcement + proof report
- Log sources checklist per CERT-In directions (system, network, firewall, auth logs, etc.), showing what is missing
- Incident type catalog per CERT-In list; tag incidents with reportable type
- **Reporting tracker:** 6-hour reporting countdown for reportable incidents, pre-filled report form/export
- NTP/time-sync check on sources (timestamps must be consistent)
- Immutable/tamper-evident storage option (hash chain or WORM bucket)

> Confirm current CERT-In directions before release; make periods and incident types configurable.

**Acceptance:** Dashboard shows "retention compliant: yes/no" with per-source evidence.

---

## F4.3 Lightweight one-server deployment (P0)
**Requirements**
- Single `docker compose up` or installer script; target < 30 min to first log
- Runs on 4 vCPU / 8 GB RAM for ~50-200 GB/day small setups (set realistic benchmarks after testing)
- First-run wizard: create admin, pick log sources, copy-paste agent/syslog snippets
- Built-in health page (ingest rate, lag, disk, queue depth) and disk-based retention/rollup
- Optional scale-out later; don't require Kafka/K8s for v1

**Acceptance:** Fresh Ubuntu VM to first visible alert in under 30 minutes (document and time it).

---

## F4.4 Multi-tenant / MSSP mode (P2)
**Requirements**
- Tenant isolation at data and API level (`tenant_id` enforced server-side, never client-trusted)
- MSSP master view: all tenants' open incidents, health, SLA, per-tenant branding
- Per-tenant: rules, retention, users, notification channels, reports
- Role: MSSP admin, MSSP analyst, tenant admin, tenant viewer
- Usage metering (events/day per tenant) for billing

**Acceptance:** A tenant user can never read another tenant's data (write automated tests for this).
