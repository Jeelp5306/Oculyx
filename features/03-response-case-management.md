# 03. Response and Case Management

## F3.1 Playbook automation (P2)
**Requirements**
- Trigger: alert/incident matches condition (rule, severity, entity type)
- Actions (pluggable): block IP (firewall/API), disable user (AD/Entra/Google), isolate host (agent/EDR), send notification, create ticket, run enrichment
- **Approval step:** action requires analyst click unless marked auto-approved; show exactly what will be done
- Dry-run mode (logs what would happen)
- Every execution logged: who approved, inputs, result, rollback info
- Rollback/undo for reversible actions (unblock IP, re-enable user)
- Safety: allowlist of never-block entities (own IPs, domain controllers, CEO account)

**Data model:** `playbooks(id, name, trigger_json, steps_json, enabled)`, `playbook_runs(id, playbook_id, incident_id, status, approver, log_json)`

**Acceptance:** Blocking an allowlisted IP is refused with a clear message.

---

## F3.2 Case management (P2)
**Requirements**
- Create case from incident/alert; fields: title, severity, status, assignee, tags, SLA due time
- Notes (markdown), attachments, linked events/alerts/entities, activity log
- SLA timers by severity (e.g. Critical 1h response); breach highlight + notification
- Statuses: New, In progress, Waiting, Resolved (with resolution type: true positive / false positive / benign), Closed
- "False positive" resolution feeds back as a suggested exclusion
- Kanban and list view

**Acceptance:** SLA breach triggers a notification on configured channel.

---

## F3.3 Auto-generated incident reports (P3)
**Requirements**
- One-click PDF/DOCX from a case: summary, timeline, affected assets, evidence, actions taken, recommendations
- Templates: Technical, Management (1 page), Compliance (DPDP/CERT-In format)
- Tenant branding (logo, name) in the header
- Include hash/timestamp of evidence for integrity

**Acceptance:** Report for a closed case generates in under 10s.
