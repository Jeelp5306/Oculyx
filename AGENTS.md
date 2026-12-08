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
