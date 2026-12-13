# 02. Detection Engine

## F2.1 Sigma rule import (P1)
**Requirements**
- Import single rule, folder, or ZIP of Sigma YAML
- Convert Sigma -> internal rule format using field mapping config (Sigma field -> your normalized field)
- Show unsupported rules with reason; don't silently drop
- Rule metadata: id, title, level, tags (ATT&CK), logsource, status (enabled/disabled/testing)
- Bulk enable by logsource/tag; sync from SigmaHQ repo (manual or scheduled)

**Acceptance:** >= 80% of SigmaHQ Windows/Linux rules import with a working mapping.

---

## F2.2 MITRE ATT&CK coverage heatmap (P1)
**Requirements**
- Matrix view (tactics x techniques), colored by number of enabled rules covering each technique
- Gray = no coverage (blind spot); click a cell -> rules list + "recent hits"
- Filter by data source available (don't show coverage you can't have)
- Export coverage as JSON/PNG for reports

**Acceptance:** Importing a Sigma rule with `attack.t1110` updates the T1110 cell.

---

## F2.3 Rule replay / testing (P2)
**Goal:** Know how noisy a rule is before enabling it.

**Requirements**
- Run a draft rule against historical data (selectable range, e.g. last 7/30 days)
- Output: hit count, hits per day chart, top entities triggering, sample events, estimated alerts/day
- Rule states: draft -> testing (silent, logs hits only) -> enabled
- One-click tuning: add exclusion (user/host/IP) from a sample hit

**Acceptance:** Replay on 7 days completes in a reasonable time using a background job with progress.

---

## F2.4 Baseline / anomaly detection (P2)
**Requirements**
- Per-entity baselines: login hours, source countries, hosts accessed, data volume, process list
- Learning period (default 14 days) before alerting; show "baseline maturity" per entity
- Detections: first-time country, off-hours login, volume spike (z-score / EWMA), rare process on host
- Every anomaly alert states *why* ("usual: 9-18 IST, this: 03:12")
- Per-rule sensitivity slider; allow marking as "expected" to update baseline

**Data model:** `baselines(entity_type, entity_id, metric, window, stats_json, updated_at)`

**Acceptance:** Synthetic off-hours login after 14-day baseline triggers an alert with a reason string.
