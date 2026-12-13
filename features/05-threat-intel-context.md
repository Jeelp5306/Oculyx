# 05. Threat Intel and Context

## F5.1 Threat intel feeds (P1)
**Requirements**
- Connectors: AbuseIPDB, AlienVault OTX, VirusTotal, MISP, plus CSV/STIX import
- Enrich IPs, domains, hashes on ingest (for alerts) and on demand (entity page)
- Cache results (TTL) and respect API rate limits; queue with backoff
- Confidence score per indicator; show source and last-seen
- Auto-alert on match of high-confidence IOC against events (IOC matching job)
- API keys stored encrypted; per-tenant keys supported

**Acceptance:** Known-bad IP in a log creates an alert with source and score shown.

---

## F5.2 Live attack map + threat feed (P3)
**Requirements**
- Map of inbound/outbound events by geo (GeoIP via MaxMind GeoLite2 or similar)
- Filters: event type, severity, time window; toggle "demo mode" with simulated traffic for sales demos
- Live feed sidebar of latest high-severity events
- Must be performant: aggregate by country/city, don't plot every event

**Acceptance:** Smooth at 1,000 events/min with aggregation.

---

## F5.3 Asset inventory and criticality (P1)
**Requirements**
- Assets: hostname, IP(s), owner, OS, type (server/workstation/network), environment (prod/test), **criticality (1-5)**, tags (e.g. `personal-data`, `domain-controller`)
- Import via CSV, auto-discover from logs, optional AD/LDAP sync
- Alert severity = base severity adjusted by asset criticality
- Unknown assets flagged ("seen in logs but not in inventory")
- Asset page: alerts, vulnerabilities (optional), log sources, last seen

**Acceptance:** Same rule firing on a DC outranks the same on a test PC.
