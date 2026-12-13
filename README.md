# Hybrid SIEM Dashboard (v1 MVP)

Self-hosted Hybrid SIEM for Windows and Linux endpoints featuring mTLS device enrolment, OS log normalisation, MITRE ATT&CK v19 detection (`R001`–`R008` + custom rules), TOTP MFA + RBAC dashboard API, and a dark-mode React SOC console.

## Repository Layout
- `siem/` — Backend package:
  - `schema.py` — Common Event Schema v1.0 (`NormalizedEvent`, UTC normalization, UTF-8 byte truncation, clock-skew flagging, deterministic `event_id`).
  - `normaliser.py` — Parsers for `linux.journald`, `linux.auditd`, and `windows.eventlog` with DLQ fallback and newline escaping (`S-05`).
  - `detection.py` — `DetectionEngine` (`R001`–`R008`, custom DSL rules, 1h alert grouping, crown-jewel escalation, `R008` silence detection).
  - `ca.py` & `storage.py` — Internal CA (`CN=device_id`), single-use enrolment tokens, SQLite local/CI storage, append-only `audit_logs`.
  - `agent_api.py` & `dashboard_api.py` & `auth.py` — Separated agent mTLS surface (`/v1/enroll`, `/v1/certificates/renew`, `/v1/ingest`, `/v1/heartbeat`) and dashboard MFA/RBAC surface.
  - `adapters.py` — `OpenSearchAdapter` (daily `siem-events-YYYY.MM.DD` indexing by `event_id`, plain-text `multi_match` search, 180-day index pruning), Kafka/Redpanda envelope & `InMemoryTopicBus`, and `PipelineWorker`.
  - `server.py` — FastAPI entrypoint serving the dashboard/SPA (`8000`) and agent listener (`8443`).
- `frontend/` — Vite + React + TypeScript dark-mode SOC dashboard.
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

## Docker Compose Stack

```powershell
# Provide PostgreSQL secret before starting
mkdir secrets -Force | Out-Null
"change-me-in-production" | Set-Content -NoNewline secrets/pg_password.txt

docker compose up --build
```

Services: `backend` (`:8000` dashboard, `:8443` agent ingest), `frontend` (`:5173`), `opensearch`, `redpanda` (Kafka-compatible), and `postgres`. When `SIEM_OPENSEARCH_URL` is unset, the backend defaults to zero-dependency SQLite (`SIEM_DB_PATH`, `:memory:` in tests).

## Agent Setup
- **Linux:** Copy `agents/linux/siem.rules` to `/etc/audit/rules.d/siem.rules`, run `sudo augenrules --load`, enrol with `sudo sh agents/linux/enroll.sh`, and run Fluent Bit with `agents/linux/fluent-bit.yaml`.
- **Windows:** Run `agents/windows/enroll.ps1` from an elevated PowerShell prompt to enable audit policies/command-line logging and enrol `C:\ProgramData\siem-agent\`, then run Fluent Bit with `agents/windows/fluent-bit.yaml`.

## Test & Verification Commands

```powershell
# Backend unit, integration, security, and E2E tests
uv run pytest -v

# Frontend TypeScript check & production build
cd frontend; npm run build; npx tsc --noEmit
```
