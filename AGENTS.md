# Hybrid SIEM Dashboard — Agent Instructions

## Overview
Self-hosted Hybrid SIEM Dashboard (v1 MVP for Windows + Linux). All architecture, schema, API, detection rule, UI design, and test specs are in `docs/`.

## Commands
```powershell
# Backend tests (after US-001)
uv run pytest

# Frontend build & typecheck (after US-009)
cd frontend; npm run build; npx tsc --noEmit
```

## Conventions
- `device.id` on ingested events MUST come from the verified client certificate (never trust payload fields).
- Render all log fields as plain text in UI (no HTML injection, no auto-links).
- Never pass user search strings `q` as raw OpenSearch query syntax.
- Never log passwords, session tokens, enrolment tokens, or private keys in audit logs or stdout.
- Keep commits atomic per Ralph story: `feat: [Story ID] - [Story Title]`.
- Event schema (`siem/schema.py`): `NormalizedEvent` normalizes all timestamps to UTC, truncates `raw`/`process.command_line`/`message` by UTF-8 byte limits with `"truncated"` flag, flags `event_time - ingest_time > 5m` as `"clock_skew"`, and `compute_event_id` hashes canonical UTC ISO 8601 (`Z` suffix).
- Normaliser (`siem/normaliser.py`): `normalize_batch(records, device, source_tag, ingest_time=...)` returns `(events, dead_letters)` for `linux.journald`, `linux.auditd`, and `windows.eventlog`, preserving verified `device` context, escaping `\r`/`\n` (S-05), and routing unparseable records to `dead_letters`.
- Detection (`siem/detection.py`): `DetectionEngine` evaluates `R001`–`R008` (MITRE ATT&CK v19) and custom DSL rules (`replay_rule` for testing), enforces `event_id` deduplication, flags >24h `"late"` events (excluded from threshold windows), groups repeats within 1h into open alerts, escalates crown-jewel assets once (`medium -> high`, `high -> critical`), and supports `evaluate_heartbeat_silence(devices, now)` for `R008`.
- Storage & CA & Agent API (`siem/storage.py`, `siem/ca.py`, `siem/agent_api.py`): `Storage` (`SIEM_DB_PATH` or `:memory:`) stores hashed enrolment tokens (`token_hash` SHA-256), devices, deduplicated events, alerts, seeded `R001`–`R008` rules, users, sessions, append-only `audit_logs` (enforced by SQLite triggers), and `dead_letters`; `InternalCA` (`SIEM_CA_DIR` or in-memory) ignores CSR subject/SANs, binds `CN=<device_id>`, and `create_agent_router`/`create_agent_app` expose mTLS-enforced `/v1/enroll`, `/v1/certificates/renew`, `/v1/ingest` (5MB compressed / 20MB uncompressed gzip-safe, DLQ, rate-limited), and `/v1/heartbeat`.
- Dashboard Auth & API (`siem/auth.py`, `siem/dashboard_api.py`): scrypt password hashing + TOTP MFA (`/v1/auth/login`, `/v1/auth/mfa`, `/v1/auth/logout`, `/v1/auth/me`) with SHA-256 hashed `sessions`/`mfa_challenges`, `HttpOnly`/`Secure`/`SameSite=strict` `siem_session` cookie, 30m idle / 8h max expiry, 5-failure 15m lockout (`429` + `Retry-After`), `require_session`/`require_csrf`/`require_roles` RBAC (`admin`, `analyst`, `auditor`, `mssp_admin`, `mssp_analyst`, `tenant_admin`, `tenant_viewer`), server-side `resolve_tenant_scope` (only MSSP roles may switch/query `?tenant_id=`), surface separation (never trusting `X-Client-Cert` on dashboard routes), plus `/v1/stats`, `/v1/events`, `/v1/alerts`, `/v1/devices`, `/v1/rules`, `/v1/tenants`, `/v1/assets*`, `/v1/intel/*`, and `/v1/threat-map`.
- Threat Intel & Geo Map (`siem/intel.py`): `IntelMatcher` evaluates active tenant IOCs with `TTLCache` (invalidated via `storage.intel_version`) on `/v1/ingest`, supports CSV/STIX 2.1 import and Fernet-encrypted AbuseIPDB/OTX/VirusTotal/MISP connectors, and `GeoResolver`/`build_threat_map` aggregates events by country/city (checking overrides/prefixes before RFC1918 internal nets).
- Incidents, Entities & Explainer (`siem/incidents.py`, `siem/explainer.py`): `group_alerts_into_incidents` auto-groups alerts on `/v1/ingest` by shared entity within `tenants.grouping_window_minutes` and MITRE tactic order with ordered `story_text`; `/v1/incidents*` (including merge/split), `/v1/entities/{type}/{value}*`, and `/v1/alerts/{id}/explain` / `/v1/incidents/{id}/explain` enforce tenant isolation and scrub secrets/PII via `redact_text`/`redact_payload` before any `SIEM_LLM_URL` call, with deterministic template fallback and `alert_explanations` caching.
- Safe Query DSL, NL Search & Layouts (`siem/nl_search.py`, `siem/storage.py`, `siem/dashboard_api.py`): `QueryDSL` enforces `ALLOWED_FIELDS`/`ALLOWED_OPS` allowlists and parameterized `query_events_dsl` + `GeoResolver` execution; `POST /v1/search/nl`, `POST /v1/search`, `/v1/saved-searches*`, and `/v1/layouts` enforce tenant isolation, CSRF, and `nl_search_failures` / `audit_logs` recording.
- Sigma, MITRE Coverage, Rule Replay & Baselines (`siem/sigma.py`, `siem/baselines.py`, `siem/detection.py`): `siem/sigma.py` imports single/multi-doc YAML and ZIP bundles (`POST /v1/rules/sigma/import`, `/bulk-enable`) and builds `GET /v1/mitre/coverage`; `DetectionEngine` supports `STARTSWITH`/`ENDSWITH`, `Rule.exclusions` (`POST /v1/rules/{id}/exclusions`), and `summarize_replay` (`POST /v1/rules/replay`); `siem/baselines.py` tracks 14-day mature per-entity baselines with plain-English anomaly alerts (`GET /v1/baselines`, `POST /v1/baselines/evaluate`, `POST /v1/baselines/expected`).
- Playbooks, Cases, Reports & Notifications (`siem/playbooks.py`, `siem/cases.py`, `siem/notifier.py`): `siem/playbooks.py` enforces safety allowlist (loopback/RFC1918/DCs/admin+service accounts + tenant `playbook_allowlist`), dry-run, approval gate, and reversible rollback (`/v1/playbooks*`, `/v1/playbook-runs*`); `siem/cases.py` manages case lifecycles, severity SLAs (`check_sla_breaches`), FP `suggested_exclusion` feedback, and Technical/Management/Compliance reports (`json`/`markdown`/`html`/`pdf`) with SHA-256 evidence hash (`/v1/cases*`); `siem/notifier.py` stores Fernet-encrypted channel secrets (`webhook`/`email`/`slack`/`telegram`/`whatsapp`), enforces window throttling/dedup, and verifies HMAC-signed Telegram inline ack callbacks (`/v1/notifications*`).
- India Compliance, Retention, Health & Setup Wizard (`siem/compliance.py`, `siem/storage.py`): `audit_logs` maintains SHA-256 `prev_hash`/`entry_hash` chaining verified by `verify_audit_log_chain()` (`/v1/compliance/certin/audit-proof`); `siem/compliance.py` provides DPDP fiduciary inventory, auto-flagged & manual `dpdp_breaches` workflow, controls matrix, `dpdp_consents` tracker, readiness export (`/v1/compliance/dpdp*`), CERT-In 180-day `retention_policies` + pruning (`/v1/compliance/retention*`), 6h reporting countdown/export, log-source checklist, NTP clock-skew summary (`/v1/compliance/certin*`), one-server health (`/v1/system/health`), and first-run setup wizard (`/v1/setup/wizard`).
- Frontend UI Part 1 (`frontend/src/`): `api/client.ts` manages CSRF/cookie requests and optional MSSP `activeTenantId` `?tenant_id=` scoping; `EntityLink`/`EntityDrawer` provide global plain-text entity investigation (`ip`, `user`, `host`, `domain`, `hash`, `process`) with log/incident pivots; `ExplainPanel` + `IncidentsPage` handle incident chains, merge/split, and redacted explanations; `LogExplorerPage` provides NL search (`POST /v1/search/nl`), editable Query DSL (`POST /v1/search`), and `/v1/saved-searches*`; `OverviewPage` + `TopBar` + `App` provide `Analyst`/`Manager`/`CISO` role homes backed by `/v1/layouts`, Light/Dark & Compact/Comfortable toggles, and keyboard shortcuts (`/`, `g+key`, `j/k`, `?`).
- Frontend UI Part 2 (`frontend/src/`): `RulesPage` + `DetectionPanels` provide Sigma YAML/ZIP import (`/v1/rules/sigma/*`), MITRE ATT&CK coverage heatmap (`/v1/mitre/coverage`), historical replay & exclusions (`/v1/rules/replay`, `/v1/rules/{id}/exclusions`), and 14-day baselines (`/v1/baselines*`); `CasesPage` + `PlaybooksPage` implement Kanban/List case workflows, SLA checks, FP exclusion apply, SHA-256 hashed PDF/HTML/MD/JSON reports, playbook dry-run/approval/rollback, and safety allowlist; `ContextPage` covers Asset Inventory, Threat Intel IOCs/connectors, and SVG Geo Attack Map (`demo=true|false`); `CompliancePage`, `NotificationsPage`, and `SystemPage` implement DPDP Act, CERT-In 180d retention/6h reporting/NTP/audit-proof, multi-channel notifications, one-server health, and first-run setup wizard.

# Hybrid SIEM Dashboard — Agent Instructions

## Overview
Self-hosted Hybrid SIEM Dashboard (v1 MVP for Windows + Linux). All architecture, schema, API, detection rule, UI design, and test specs are in `docs/`.

## Commands
```powershell
# Backend tests (after US-001)
uv run pytest

# Frontend build & typecheck (after US-009)
cd frontend; npm run build; npx tsc --noEmit
```

## Conventions
- `device.id` on ingested events MUST come from the verified client certificate (never trust payload fields).
- Render all log fields as plain text in UI (no HTML injection, no auto-links).
- Never pass user search strings `q` as raw OpenSearch query syntax.
- Never log passwords, session tokens, enrolment tokens, or private keys in audit logs or stdout.
- Keep commits atomic per Ralph story: `feat: [Story ID] - [Story Title]`.

