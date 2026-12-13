# SIEM Dashboard: Feature Specs

**Pitch:** *A SIEM for Indian SMEs that explains itself and keeps you compliant.*

## Files
| File | Covers |
|---|---|
| 01-analyst-experience.md | Incident grouping, entity view, explain-alert, natural-language search |
| 02-detection-engine.md | Baselines/anomaly, MITRE heatmap, Sigma import, rule replay testing |
| 03-response-case-management.md | Playbooks, case management, incident reports |
| 04-india-compliance.md | DPDP dashboard, CERT-In retention/reporting, lightweight deploy, multi-tenant |
| 05-threat-intel-context.md | Feeds, attack map, asset inventory/criticality |
| 06-dashboard-ux.md | Role-based views, widgets, saved searches, WhatsApp/Telegram alerts |

## Priority tiers
- **P0 (MVP, differentiators):** natural-language search, incident grouping + storytelling, DPDP/CERT-In mode, one-server deploy
- **P1:** entity view, Sigma import, MITRE heatmap, asset criticality, threat intel feeds, Telegram/WhatsApp alerts
- **P2:** anomaly baselines, playbooks, case management, rule replay, multi-tenant
- **P3:** attack map, custom widgets, auto PDF reports polish

## Suggested build order
1. Ingestion + normalized event schema (ECS-like)
2. Search + basic alerting + dashboard shell
3. Sigma import + MITRE mapping
4. Incident grouping + entity view
5. NL search + Explain alert (LLM layer)
6. Compliance mode (DPDP / CERT-In)
7. Playbooks + cases
8. Multi-tenant, baselines, polish

## Reference architecture (stack-agnostic)
```
Agents/Syslog/API  ->  Ingest (queue)  ->  Normalizer  ->  Storage (search + cold)
                                               |
                                      Detection engine -> Alerts -> Incident grouper
                                                                         |
                          Enrichment (intel, assets, geo)  <-------------+
                                                                         v
                                              API layer  ->  Web dashboard / Notifier
```
**Suggested defaults:** OpenSearch or ClickHouse for events, PostgreSQL for config/cases/users, Redis or NATS for queue, Python/FastAPI or Go for backend, React for UI. Replace as per your stack.

## Common conventions
- Every event normalized to a common schema (see 01 for fields)
- Every record carries `tenant_id` from day one (even if single-tenant now)
- All alerts/incidents/actions write to an immutable audit log
- LLM features must be optional and work with a local model (privacy/DPDP)
