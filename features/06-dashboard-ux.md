# 06. Dashboard UX

## F6.1 Role-based home screens (P1)
- **SOC analyst:** open incidents queue, my cases, alert stream, quick search
- **SOC manager:** MTTD/MTTR, SLA status, workload per analyst, alert volume trend, top noisy rules
- **CISO/Management:** risk score trend, top risks, compliance status (DPDP/CERT-In), incidents by severity, month-over-month
- RBAC: permissions per role enforced on API, not just hidden in UI

## F6.2 Customizable widgets and saved views (P2)
- Drag-and-drop grid, resize, per-user layouts, shared team layouts
- Widget types: counter, time series, top-N table, map, ATT&CK mini-matrix, incident list
- Saved searches with names, sharing, and "pin as widget"
- Global time-range picker, auto-refresh toggle

## F6.3 Theme and accessibility (P2)
- Dark/light mode, density toggle (compact/comfortable)
- Keyboard shortcuts (`/` search, `g i` incidents, `j/k` navigate)
- Responsive layout for tablet; mobile view for incident triage

## F6.4 Notifications: WhatsApp / Telegram / email (P1)
- Channels: Telegram bot, WhatsApp (Business API or provider like Twilio), email, webhook, Slack
- Routing rules: severity, tenant, asset tag, time-of-day / on-call schedule
- Message content: title, severity, one-line story, link to incident, **ack button** (Telegram inline buttons)
- Throttling and deduplication (no 200 messages for one attack)
- Delivery log and failure retry

**Acceptance:** Critical incident reaches Telegram in under 30s, and ack from Telegram updates incident status.

---

## Non-functional requirements (all features)
- Auth: SSO (OIDC/SAML) optional, MFA for admins, session timeouts
- Audit log for all admin and analyst actions
- Secrets encrypted at rest; TLS everywhere
- API documented with OpenAPI; rate-limited
- Tests: unit for rules/grouping, integration for ingest->alert, tenant-isolation tests
