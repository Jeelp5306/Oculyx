# API Specification v1

Base path `/v1`. HTTPS only. JSON. Times are ISO 8601 UTC.

## 1. Two surfaces
| Surface | Host (example) | Authentication |
|---|---|---|
| Agent | ingest.siem.example | Client certificate (mTLS), except `/enroll` |
| Dashboard | siem.example | Session cookie after password + MFA |

Never accept a dashboard session on the agent surface, or the reverse. `/enroll` needs its own listener or optional client certificate, because a new device has none yet.

## 2. Errors
```json
{ "error": { "code": "invalid_token", "message": "Token is invalid or expired.", "request_id": "req_81f2" } }
```
| Status | Meaning |
|---|---|
| 400 | Invalid request |
| 401 | Not authenticated, or certificate revoked |
| 403 | Role not allowed |
| 404 | Not found |
| 409 | Version conflict |
| 413 | Payload too large |
| 429 | Rate limited, with `Retry-After` |
| 503 | Queue unavailable, retry later |

## 3. Agent endpoints

### POST /v1/enroll
Token is single use and expires in 1 hour. The private key never leaves the device.
```json
{ "token": "ONE-TIME-TOKEN", "csr": "-----BEGIN CERTIFICATE REQUEST-----...", "hostname": "web-01", "os": "linux" }
```
Response `201`:
```json
{ "device_id": "dev-0007", "certificate": "-----BEGIN CERTIFICATE-----...", "ca_certificate": "-----BEGIN CERTIFICATE-----...", "expires_at": "2027-03-08T00:00:00Z" }
```
The server sets the certificate subject itself and ignores any identity requested in the CSR.

### POST /v1/certificates/renew
Authenticated by the current certificate. Body: `{ "csr": "..." }`.

### POST /v1/ingest
Headers: `Content-Type: application/json`, `Content-Encoding: gzip`, `X-SIEM-Source: windows.eventlog | linux.journald | linux.auditd | macos.unified | android.security`

Body: a JSON array of **original records**. Normalisation happens on the server.
```json
[ { "date": "2026-12-08T06:35:00.000000Z", "MESSAGE": "Failed password for jdoe from 10.0.0.15 port 51522 ssh2" } ]
```
Response `202`: `{ "accepted": 1 }`, sent only after the queue confirms the write.

- Limits: 5 MB compressed, 20 MB uncompressed. Stop decompressing at the limit.
- A bad record inside a valid batch goes to dead-letter; still return `202`. Otherwise the agent retries the whole batch repeatedly.
- Alert on any agent that keeps receiving `400` or `413`.

### POST /v1/heartbeat
Body: a JSON array. Returns `202`.
```json
[ { "type": "heartbeat", "agent_version": "1.0.0" } ]
```

## 4. Dashboard endpoints

| Method and path | Roles | Purpose |
|---|---|---|
| POST /v1/auth/login | All | Password step |
| POST /v1/auth/mfa | All | One-time code, creates session |
| POST /v1/auth/logout | All | End session |
| GET /v1/stats?from=&to= | All | Dashboard figures |
| GET /v1/events | All | Search |
| GET /v1/events/{id} | All | One event with raw log |
| GET /v1/alerts | All | List |
| GET /v1/alerts/{id} | All | Detail and history |
| PATCH /v1/alerts/{id} | Admin, Analyst | Status, assignee, comment |
| GET /v1/devices | All | List and health |
| POST /v1/devices/tokens | Admin | Create enrolment token |
| DELETE /v1/devices/{id} | Admin | Revoke certificate, keep history |
| GET /v1/rules | All | List |
| POST /v1/rules | Admin | Create |
| PATCH /v1/rules/{id} | Admin | Edit, enable, disable |
| GET /v1/audit | Admin, Auditor | Audit trail |

### GET /v1/events
Parameters: `from`, `to` (required), `severity`, `os`, `device_id`, `user`, `src_ip`, `event_code`, `q`, `limit` (default 50, max 500), `cursor`.

```json
{ "items": [], "next_cursor": null }
```
`q` is plain text search. Never pass it to OpenSearch as raw query syntax.

### PATCH /v1/alerts/{id}
```json
{ "version": 3, "status": "false_positive", "reason": "Approved admin change CHG-12", "assignee": "analyst1" }
```
Status: `new`, `acknowledged`, `closed`, `false_positive`. `reason` is required for the last two. A stale `version` returns `409`.

## 5. Security rules
- Cookies: `Secure`, `HttpOnly`, `SameSite=Strict`. CSRF token on every change.
- Sessions: 30 minutes idle, 8 hours maximum.
- Login: lock or slow down after 5 failures.
- Check role on the server for every request.
- Rate limit per device and per user.
- Write every change, login and export to the audit trail. Never log passwords, tokens or keys.
