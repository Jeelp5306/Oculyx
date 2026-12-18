# Hybrid SIEM Dashboard (v1 MVP + v2 SOC & India Compliance)

Self-hosted Hybrid SIEM for Windows and Linux endpoints featuring mTLS device enrolment, OS log normalisation, MITRE ATT&CK v19 detection (`R001`–`R008` + Sigma YAML/ZIP import + historical replay + behavioral baselines), incident chaining & redacted AI/template explanations, playbook automation & case management, threat intel & Geo attack map, DPDP Act & CERT-In compliance, multi-channel notifications, and a dark/light React SOC console.

## Repository Layout
- `siem/` — Backend package:
  - `schema.py` — Common Event Schema v1.0 (`NormalizedEvent`, UTC normalization, UTF-8 byte truncation, clock-skew flagging, deterministic `event_id`).
  - `normaliser.py` — Parsers for `linux.journald`, `linux.auditd`, and `windows.eventlog` with DLQ fallback and newline escaping (`S-05`).
  - `detection.py` — `DetectionEngine` (`R001`–`R008`, custom DSL rules, `STARTSWITH`/`ENDSWITH`, exclusions, 1h alert grouping, crown-jewel/criticality/PII escalation, `R008` silence detection, `summarize_replay`).
  - `sigma.py` & `baselines.py` — Sigma YAML/ZIP rule importer & bulk enable, MITRE ATT&CK coverage matrix, and 14-day per-entity anomaly baselines (`login_hours`, `source_countries`, `hosts_accessed`, `event_volume`, `rare_processes`).
  - `incidents.py` & `explainer.py` — Alert-to-incident chaining, merge/split, one-click entity investigation, and secret/PII-redacted explanation engine (`SIEM_LLM_URL` or deterministic template fallback).
  - `nl_search.py` — Safe NL-to-Query-DSL translator, allowlisted parameterized event search, saved searches, and dashboard layouts.
  - `intel.py` — Asset inventory & criticality, IOC matching with TTL cache, CSV/STIX 2.1 import, Fernet-encrypted connectors (`abuseipdb`, `otx`, `virustotal`, `misp`), and aggregated Geo attack map (`demo=true|false`).
  - `playbooks.py`, `cases.py`, `notifier.py` — Approval-gated & reversible playbooks with safety allowlist, case management with severity SLAs & PDF/HTML/Markdown/JSON reports, and throttled notifications (`webhook`, `email`, `slack`, `telegram`, `whatsapp`) with HMAC-signed Telegram ack callbacks.
  - `compliance.py` — DPDP Act (fiduciary inventory, breach workflow, controls matrix, consent/rights log, readiness export), CERT-In (180-day retention & enforcement proof, log-source checklist, 6h incident tracker/export, NTP clock-skew check, SHA-256 audit hash chain), one-server health, and first-run setup wizard.
  - `ca.py` & `storage.py` — Internal CA (`CN=device_id`), single-use enrolment tokens, SQLite local/CI storage with SHA-256 hash-chained append-only `audit_logs`, and `dead_letters`.
  - `agent_api.py` & `dashboard_api.py` & `auth.py` — Separated agent mTLS surface (`/v1/enroll`, `/v1/certificates/renew`, `/v1/ingest`, `/v1/heartbeat`) and TOTP MFA + RBAC + MSSP tenant-isolated dashboard surface.
  - `adapters.py` — `OpenSearchAdapter` (daily `siem-events-YYYY.MM.DD` indexing by `event_id`, plain-text `multi_match` search, 180-day index pruning), Kafka/Redpanda envelope & `InMemoryTopicBus`, and `PipelineWorker`.
  - `server.py` — FastAPI entrypoint serving the dashboard/SPA (`8000`) and agent listener (`8443`).
- `frontend/` — Vite + React + TypeScript SOC console:
  - Role-based homes (`Analyst`, `Manager`, `CISO`) with customizable layouts, Dark/Light theme, Compact/Comfortable density, MSSP tenant switcher, and keyboard shortcuts (`/`, `g+key`, `j/k`, `?`).
  - Views: Overview, Incidents, Alerts (with `AlertDrawer` & `ExplainPanel`), Log Explorer (NL + DSL + Saved Searches), Cases (Kanban/List + SLA + Reports), Playbooks (Dry-Run/Approval/Rollback + Allowlist), Detection & Rules (Rules, Sigma Importer, MITRE ATT&CK Heatmap, Historical Replay, Baselines), Assets & Intel (Asset Inventory, Threat Intel, Geo Attack Map with Demo Mode), Devices, India Compliance (DPDP Act + CERT-In), Notifications, Health & Setup Wizard, Reports, Settings, and Audit Trail.
- `agents/linux/` & `agents/windows/` — Ready-to-use Fluent Bit configs, `auditd` rules (`siem.rules`), and enrolment scripts (`enroll.sh`, `enroll.ps1`).
- `docs/` — Architecture, API, schema, detection rules, UI, agent setup, and test specifications.
- `tests/` — Pytest unit, integration, security (`S-01`–`S-06`), attack scenario (`A-01`–`A-07`), and E2E (`tests/test_e2e_v1.py`) suites.

## Local Setup & Run

```powershell
# 1. Install backend dependencies (requires uv)
uv sync

# 2. Build frontend static assets
cd frontend
npm install
npm run build
cd ..

# 3. Run dual-listener server (Dashboard on :8000, Agent API on :8443)
# For local HTTP testing only, set SIEM_COOKIE_SECURE=false
uv run python -m siem.server
```

## Build the Windows Server Executable

```powershell
cd frontend; npm run build; cd ..
uv run pyinstaller --noconfirm --clean --onefile --console --name oculyx-siem --collect-submodules siem --collect-submodules uvicorn --add-data "$PWD/frontend/dist;frontend/dist" --paths "$PWD" --specpath build siem/server.py
```

The result is `dist/oculyx-siem.exe`.

## Docker Compose Stack

```powershell
# Provide PostgreSQL secret before starting
mkdir secrets -Force | Out-Null
"change-me-in-production" | Set-Content -NoNewline secrets/pg_password.txt

docker compose up --build
```

Services: `backend` (`:8000` dashboard, `:8443` agent ingest), `frontend` (`:5173`), `opensearch`, `redpanda` (Kafka-compatible), and `postgres`. When `SIEM_OPENSEARCH_URL` is unset, the backend defaults to zero-dependency SQLite (`SIEM_DB_PATH`, `:memory:` in tests).

## Agent TLS

The agent port (`8443`) only speaks TLS. On first start the server issues its own certificate from the internal CA, renews it automatically, and identifies each device by the client certificate verified in the TLS handshake. The dashboard port (`8000`) is plain HTTP; put an HTTPS reverse proxy in front of it outside local testing.

| Variable | Purpose |
|---|---|
| `SIEM_AGENT_HOSTNAMES` | Extra comma-separated names/IPs agents use to reach the server. Required when the server cannot see them itself, such as in Docker. |
| `SIEM_AGENT_PUBLIC_URL` | Agent URL shown in the setup wizard, if it is not `https://<dashboard host>:<agent port>`. |
| `SIEM_AGENT_TLS=proxy` | A reverse proxy terminates mTLS instead. The agent port becomes plain HTTP on `127.0.0.1` (change with `SIEM_AGENT_HOST`) and trusts `X-Client-Cert`. The proxy must verify client certificates and always overwrite that header, and nothing else may reach the port. |

Copy `ca.crt` from the CA directory (`data/ca`) to each agent. Never copy the `.key` files.

## Agent Setup

**Standalone forwarder (`agents/forwarder`, recommended).** One binary for Windows and Linux. With `ca.crt` next to it, run as administrator/root:

```text
siem-forwarder -install -server "https://<server name>:8443,https://<server IP>:8443" "<ONE_TIME_TOKEN>"
```

This enrols the device and installs a service (Windows service, systemd, or OpenRC) that starts at boot, restarts after failures, and reconnects after outages. Use `-status` to check it and `-uninstall` to remove it. If a device was revoked, run `-install "<NEW_TOKEN>"` to bring it back. The SIEM server's own address should be stable: use its name, or reserve its IP in your router.

**Fluent Bit (alternative).**
- **Linux:** Copy `agents/linux/siem.rules` to `/etc/audit/rules.d/siem.rules`, run `sudo augenrules --load`, enrol with `sudo sh agents/linux/enroll.sh`, and run Fluent Bit with `agents/linux/fluent-bit.yaml`.
- **Windows:** Run `agents/windows/enroll.ps1` from an elevated PowerShell prompt to enable audit policies/command-line logging and enrol `C:\ProgramData\siem-agent\`, then run Fluent Bit with `agents/windows/fluent-bit.yaml`.

## Test & Verification Commands

```powershell
# Backend unit, integration, security, and E2E tests
uv run pytest -v

# Frontend TypeScript check & production build
cd frontend; npm run build; npx tsc --noEmit
```
