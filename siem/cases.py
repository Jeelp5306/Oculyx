"""Case management (F3.2) and downloadable incident/case reports (F3.3)."""

from __future__ import annotations

import hashlib
import html
import json
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from siem.schema import _format_utc_iso, _normalize_utc, _utc_now
from siem.storage import Storage

CASE_STATUSES = frozenset({"open", "investigating", "contained", "resolved", "closed"})
ACTIVE_CASE_STATUSES = frozenset({"open", "investigating", "contained"})
RESOLUTION_TYPES = frozenset({"true_positive", "benign_positive", "false_positive", "duplicate"})
REPORT_TEMPLATES = frozenset({"technical", "management", "compliance"})
REPORT_FORMATS = frozenset({"json", "markdown", "html", "pdf"})

SLA_MINUTES_BY_SEVERITY: dict[str, int] = {
    "critical": 60,
    "high": 240,
    "medium": 1440,
    "low": 4320,
}


class CaseError(RuntimeError):
    """Base error for case management."""


class CaseValidationError(CaseError):
    """Raised when case input, status transition, or report parameters are invalid."""


def calculate_sla_due(severity: str, created_at: datetime) -> tuple[int, datetime]:
    """Return (target_minutes, sla_due_at) based on severity."""
    sev = str(severity or "medium").strip().lower()
    minutes = SLA_MINUTES_BY_SEVERITY.get(sev, 1440)
    return minutes, _normalize_utc(created_at) + timedelta(minutes=minutes)


def enrich_case_sla(case: dict[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
    """Attach computed sla_breached and sla_remaining_seconds fields."""
    ts = _utc_now(now)
    due_dt = _normalize_utc(case["sla_due_at"])
    is_terminal = case["status"] in {"resolved", "closed"}
    if is_terminal:
        remaining = 0
        breached = bool(case.get("sla_breached"))
    else:
        diff = int((due_dt - ts).total_seconds())
        remaining = max(0, diff)
        breached = bool(case.get("sla_breached")) or ts >= due_dt
    return {
        **case,
        "sla_breached": breached,
        "sla_remaining_seconds": remaining,
    }


def _collect_linked_alert_ids(
    storage: Storage, tenant_id: str, alert_ids: list[str], incident_id: str | None
) -> list[str]:
    merged = list(dict.fromkeys(a for a in alert_ids if a))
    if incident_id:
        inc = storage.get_incident(incident_id, tenant_id=tenant_id)
        if inc is not None:
            for aid in inc.get("alert_ids", []):
                if aid not in merged:
                    merged.append(aid)
    return merged


def _build_fp_exclusion_suggestion(
    storage: Storage,
    *,
    case_id: str,
    tenant_id: str,
    alert_ids: list[str],
    incident_id: str | None,
) -> dict[str, Any] | None:
    linked_ids = _collect_linked_alert_ids(storage, tenant_id, alert_ids, incident_id)
    if not linked_ids:
        return None
    alerts = storage.list_alerts_by_ids(linked_ids, tenant_id=tenant_id)
    if not alerts:
        return None

    candidates: list[dict[str, str]] = []
    for alert in alerts:
        events = (
            storage.get_events_by_ids(alert.event_ids[:5], tenant_id=tenant_id)
            if alert.event_ids
            else []
        )
        ev = events[0] if events else None
        if alert.target_user:
            candidates.append({"rule_id": alert.rule_id, "field": "target_user", "op": "equals", "value": alert.target_user})
        if alert.user:
            candidates.append({"rule_id": alert.rule_id, "field": "user", "op": "equals", "value": alert.user})
        if ev and ev.src_ip:
            candidates.append({"rule_id": alert.rule_id, "field": "src_ip", "op": "equals", "value": ev.src_ip})
        if alert.device_hostname:
            candidates.append({"rule_id": alert.rule_id, "field": "device.hostname", "op": "equals", "value": alert.device_hostname})
        elif alert.device_id:
            candidates.append({"rule_id": alert.rule_id, "field": "device.id", "op": "equals", "value": alert.device_id})

    if not candidates:
        return None
    primary = candidates[0]
    return {
        **primary,
        "reason": f"False positive resolution on case {case_id}",
        "apply_endpoint": f"/v1/rules/{primary['rule_id']}/exclusions",
        "candidates": candidates,
    }


def _apply_exclusion_to_rule(
    storage: Storage,
    *,
    tenant_id: str,
    suggestion: dict[str, Any],
    actor: str,
    now: datetime,
) -> bool:
    rule_id = str(suggestion.get("rule_id") or "")
    rule = storage.get_rule(rule_id, tenant_id=tenant_id)
    if rule is None:
        return False
    if rule.tenant_id != tenant_id:
        raise CaseValidationError(
            f"Rule '{rule_id}' is shared by all tenants; its exclusions can't be changed from this case."
        )
    entry = {
        "field": str(suggestion["field"]),
        "value": str(suggestion["value"]),
        "op": str(suggestion.get("op") or "equals"),
    }
    exclusions = list(rule.exclusions)
    if entry not in exclusions:
        exclusions.append(entry)
        updated = rule.model_copy(update={"exclusions": exclusions, "version": rule.version + 1})
        storage.upsert_rule(updated, now=now)
        storage.append_audit_log(
            actor=actor,
            action="rule.add_exclusion",
            target=rule_id,
            details={**entry, "source": "case_false_positive"},
            tenant_id=tenant_id,
            now=now,
        )
    return True


def create_case_record(
    storage: Storage,
    *,
    tenant_id: str,
    title: str,
    description: str = "",
    severity: str = "medium",
    assignee: str | None = None,
    tags: list[str] | None = None,
    incident_id: str | None = None,
    alert_ids: list[str] | None = None,
    created_by: str = "system",
    now: datetime | None = None,
) -> dict[str, Any]:
    ts = _utc_now(now)
    sev = str(severity or "medium").strip().lower()
    if sev not in SLA_MINUTES_BY_SEVERITY:
        raise CaseValidationError(f"Unsupported severity '{severity}'.")
    clean_title = title.strip()
    if not clean_title:
        raise CaseValidationError("Case title is required.")

    linked_alerts = _collect_linked_alert_ids(storage, tenant_id, alert_ids or [], incident_id)
    if incident_id and storage.get_incident(incident_id, tenant_id=tenant_id) is None:
        raise CaseValidationError(f"Incident '{incident_id}' not found in tenant '{tenant_id}'.")

    sla_minutes, sla_due = calculate_sla_due(sev, ts)
    created = storage.create_case(
        tenant_id=tenant_id,
        title=clean_title,
        description=description.strip(),
        severity=sev,
        status="open",
        assignee=assignee.strip() if assignee else None,
        tags=[t.strip() for t in (tags or []) if t.strip()],
        incident_id=incident_id,
        alert_ids=linked_alerts,
        sla_target_minutes=sla_minutes,
        sla_due_at=sla_due,
        created_by=created_by,
        now=ts,
    )
    storage.append_audit_log(
        actor=created_by,
        action="case.create",
        target=created["id"],
        details={"severity": sev, "incident_id": incident_id, "alert_count": len(linked_alerts)},
        tenant_id=tenant_id,
        now=ts,
    )
    return enrich_case_sla(created, now=ts)


def update_case_record(
    storage: Storage,
    case_id: str,
    *,
    tenant_id: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    assignee: str | None = None,
    title: str | None = None,
    description: str | None = None,
    tags: list[str] | None = None,
    resolution_type: str | None = None,
    resolution_notes: str | None = None,
    apply_exclusion: bool = False,
    actor: str = "system",
    now: datetime | None = None,
) -> dict[str, Any] | None:
    ts = _utc_now(now)
    existing = storage.get_case(case_id, tenant_id=tenant_id)
    if existing is None:
        return None
    case_tid = existing["tenant_id"]
    updates: dict[str, Any] = {}

    if title is not None and title.strip():
        updates["title"] = title.strip()
    if description is not None:
        updates["description"] = description.strip()
    if assignee is not None:
        updates["assignee"] = assignee.strip() or None
    if tags is not None:
        updates["tags_json"] = json.dumps([t.strip() for t in tags if t.strip()])

    next_sev = existing["severity"]
    if severity is not None:
        sev = severity.strip().lower()
        if sev not in SLA_MINUTES_BY_SEVERITY:
            raise CaseValidationError(f"Unsupported severity '{severity}'.")
        next_sev = sev
        sla_minutes, sla_due = calculate_sla_due(sev, _normalize_utc(existing["created_at"]))
        updates["severity"] = sev
        updates["sla_target_minutes"] = sla_minutes
        updates["sla_due_at"] = _format_utc_iso(sla_due)

    next_status = existing["status"]
    if status is not None:
        st = status.strip().lower()
        if st not in CASE_STATUSES:
            raise CaseValidationError(f"Unsupported case status '{status}'.")
        next_status = st
        updates["status"] = st

    next_res_type = existing.get("resolution_type")
    if resolution_type is not None:
        rt = resolution_type.strip().lower()
        if rt not in RESOLUTION_TYPES:
            raise CaseValidationError(f"Unsupported resolution_type '{resolution_type}'.")
        next_res_type = rt
        updates["resolution_type"] = rt

    if resolution_notes is not None:
        updates["resolution_notes"] = resolution_notes.strip()

    if next_status == "resolved" and not next_res_type:
        raise CaseValidationError("resolution_type is required when resolving a case.")

    ts_iso = _format_utc_iso(ts)
    if next_status == "resolved" and not existing.get("resolved_at"):
        updates["resolved_at"] = ts_iso
    if next_status == "closed" and not existing.get("closed_at"):
        updates["closed_at"] = ts_iso

    due_dt = _normalize_utc(updates.get("sla_due_at", existing["sla_due_at"]))
    if existing["status"] in ACTIVE_CASE_STATUSES and ts >= due_dt and not existing.get("sla_breached"):
        updates["sla_breached"] = 1
        updates["sla_breached_at"] = ts_iso

    suggestion = existing.get("suggested_exclusion")
    if next_res_type == "false_positive" and (next_status in {"resolved", "closed"} or resolution_type == "false_positive"):
        if suggestion is None:
            suggestion = _build_fp_exclusion_suggestion(
                storage,
                case_id=case_id,
                tenant_id=case_tid,
                alert_ids=existing["alert_ids"],
                incident_id=existing.get("incident_id"),
            )
        if suggestion is not None:
            updates["suggested_exclusion_json"] = json.dumps(suggestion)
            if apply_exclusion:
                _apply_exclusion_to_rule(
                    storage,
                    tenant_id=case_tid,
                    suggestion=suggestion,
                    actor=actor,
                    now=ts,
                )

    updated = storage.update_case_record(case_id, tenant_id=case_tid, fields=updates, now=ts)
    assert updated is not None
    storage.append_audit_log(
        actor=actor,
        action="case.update",
        target=case_id,
        details={
            "status": updated["status"],
            "severity": next_sev,
            "resolution_type": updated.get("resolution_type"),
            "has_suggested_exclusion": bool(updated.get("suggested_exclusion")),
        },
        tenant_id=case_tid,
        now=ts,
    )
    return enrich_case_sla(updated, now=ts)


def check_sla_breaches(
    storage: Storage,
    *,
    tenant_id: str | None = None,
    now: datetime | None = None,
    notifier_fn: Callable[[dict[str, Any]], Any] | None = None,
) -> dict[str, Any]:
    """Scan active cases, mark newly breached SLAs, audit, and trigger notifications."""
    ts = _utc_now(now)
    ts_iso = _format_utc_iso(ts)
    newly_breached: list[dict[str, Any]] = []
    all_breached: list[dict[str, Any]] = []
    checked = 0

    for case in storage.list_cases(tenant_id=tenant_id, limit=500):
        if case["status"] not in ACTIVE_CASE_STATUSES:
            continue
        checked += 1
        due_dt = _normalize_utc(case["sla_due_at"])
        if ts >= due_dt:
            if not case["sla_breached"]:
                updated = storage.update_case_record(
                    case["id"],
                    tenant_id=case["tenant_id"],
                    fields={"sla_breached": 1, "sla_breached_at": ts_iso},
                    now=ts,
                )
                assert updated is not None
                enriched = enrich_case_sla(updated, now=ts)
                storage.append_audit_log(
                    actor="system",
                    action="case.sla_breached",
                    target=case["id"],
                    details={
                        "severity": case["severity"],
                        "sla_due_at": case["sla_due_at"],
                        "breached_at": ts_iso,
                    },
                    tenant_id=case["tenant_id"],
                    now=ts,
                )
                if notifier_fn is not None:
                    notifier_fn(enriched)
                newly_breached.append(enriched)
                all_breached.append(enriched)
            else:
                all_breached.append(enrich_case_sla(case, now=ts))

    return {
        "checked": checked,
        "newly_breached": newly_breached,
        "all_breached": all_breached,
    }


def _render_simple_pdf(lines: list[str]) -> bytes:
    """Render clean multi-page PDF 1.4 bytes using standard Helvetica without external deps."""
    def _pdf_escape(text: str) -> str:
        safe = text.encode("latin-1", "replace").decode("latin-1")
        return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    wrapped: list[str] = []
    for line in lines:
        if not line:
            wrapped.append("")
            continue
        while len(line) > 88:
            wrapped.append(line[:88])
            line = line[88:]
        wrapped.append(line)

    lines_per_page = 46
    pages_lines = [
        wrapped[i : i + lines_per_page] or [""]
        for i in range(0, max(1, len(wrapped)), lines_per_page)
    ]

    objects: list[bytes] = []
    # Obj 1: Catalog, Obj 2: Pages, Obj 3: Font
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    page_obj_nums: list[int] = []
    next_id = 4
    page_entries: list[bytes] = []
    for page_lines in pages_lines:
        content_lines = ["BT", "/F1 10 Tf", "50 760 Td", "14 TL"]
        for idx, text in enumerate(page_lines):
            escaped = _pdf_escape(text)
            if idx == 0:
                content_lines.append(f"({escaped}) Tj")
            else:
                content_lines.append(f"T* ({escaped}) Tj")
        content_lines.append("ET")
        stream = "\n".join(content_lines).encode("latin-1")
        page_id = next_id
        content_id = next_id + 1
        next_id += 2
        page_obj_nums.append(page_id)
        page_entries.append(
            f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>\nendobj\n".encode("ascii")
        )
        page_entries.append(
            f"{content_id} 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream\nendobj\n"
        )

    kids = " ".join(f"{pid} 0 R" for pid in page_obj_nums)
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_obj_nums)} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    objects.extend(page_entries)

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def generate_case_report(
    storage: Storage,
    case_id: str,
    *,
    tenant_id: str | None = None,
    template: str = "technical",
    report_format: str = "json",
    now: datetime | None = None,
) -> tuple[dict[str, Any] | str | bytes, str, str] | None:
    """Generate a Technical, Management, or Compliance case report with SHA-256 evidence hash."""
    tmpl = template.strip().lower()
    fmt = report_format.strip().lower()
    if tmpl not in REPORT_TEMPLATES:
        raise CaseValidationError(f"Unsupported report template '{template}'.")
    if fmt not in REPORT_FORMATS:
        raise CaseValidationError(f"Unsupported report format '{report_format}'.")

    ts = _utc_now(now)
    case_raw = storage.get_case(case_id, tenant_id=tenant_id)
    if case_raw is None:
        return None
    case = enrich_case_sla(case_raw, now=ts)
    case_tid = case["tenant_id"]
    tenant = storage.get_tenant(case_tid) or {"id": case_tid, "name": case_tid, "branding": {}}

    alert_ids = _collect_linked_alert_ids(
        storage, case_tid, case["alert_ids"], case.get("incident_id")
    )
    alerts = storage.list_alerts_by_ids(alert_ids, tenant_id=case_tid)
    event_ids = list(dict.fromkeys(eid for a in alerts for eid in a.event_ids))
    events = storage.get_events_by_ids(event_ids, tenant_id=case_tid)
    notes = storage.list_case_notes(case_id, tenant_id=case_tid)

    pb_runs_map: dict[str, dict[str, Any]] = {}
    if case.get("incident_id"):
        for run in storage.list_playbook_runs(tenant_id=case_tid, incident_id=case["incident_id"]):
            pb_runs_map[run["id"]] = run
    for aid in alert_ids:
        for run in storage.list_playbook_runs(tenant_id=case_tid, alert_id=aid):
            pb_runs_map[run["id"]] = run
    actions_taken = sorted(pb_runs_map.values(), key=lambda r: r["created_at"])

    affected_hosts = sorted({a.device_hostname or a.device_id for a in alerts if (a.device_hostname or a.device_id)})
    affected_users = sorted({u for a in alerts for u in (a.user, a.target_user) if u})
    mitre_techniques = sorted({tid for a in alerts for tid in a.attack_ids})
    assets = storage.list_assets(tenant_id=case_tid)
    affected_assets = [
        asset for asset in assets if asset["hostname"] in affected_hosts or asset["id"] in affected_hosts
    ]
    holds_personal_data = any(bool(a.get("holds_personal_data")) for a in affected_assets)

    timeline: list[dict[str, Any]] = []
    for ev in events:
        timeline.append(
            {
                "timestamp": _format_utc_iso(ev.event_time),
                "kind": "event",
                "summary": f"{ev.source} {ev.action} on {ev.device.hostname}: {ev.message}",
            }
        )
    for alert in alerts:
        timeline.append(
            {
                "timestamp": _format_utc_iso(alert.first_seen),
                "kind": "alert",
                "summary": f"[{alert.severity}] {alert.rule_id} {alert.rule_title} ({alert.device_hostname})",
            }
        )
    for run in actions_taken:
        timeline.append(
            {
                "timestamp": run["created_at"],
                "kind": "playbook_action",
                "summary": f"Playbook {run['playbook_id']} -> {run['status']} on {run['target']}",
            }
        )
    for note in notes:
        timeline.append(
            {
                "timestamp": note["created_at"],
                "kind": "case_note",
                "summary": f"{note['author']}: {note['body']}",
            }
        )
    timeline.sort(key=lambda item: item["timestamp"])

    evidence_bundle = {
        "case_id": case["id"],
        "tenant_id": case_tid,
        "alert_ids": sorted(alert_ids),
        "event_ids": sorted(event_ids),
        "affected_hosts": affected_hosts,
        "affected_users": affected_users,
        "mitre_techniques": mitre_techniques,
        "actions_taken": [
            {"id": r["id"], "playbook_id": r["playbook_id"], "status": r["status"], "target": r["target"]}
            for r in actions_taken
        ],
        "notes_count": len(notes),
    }
    evidence_sha256 = hashlib.sha256(
        json.dumps(evidence_bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    generated_at = _format_utc_iso(ts)

    ttr_minutes: float | None = None
    if case.get("resolved_at"):
        ttr_minutes = round(
            (_normalize_utc(case["resolved_at"]) - _normalize_utc(case["created_at"])).total_seconds() / 60.0,
            2,
        )

    recommendations = [
        "Verify containment of affected accounts and hosts.",
        "Review and tune detection rules if benign/false positive activity was identified.",
    ]
    if case.get("suggested_exclusion"):
        recommendations.append(
            f"Apply suggested false-positive exclusion on rule {case['suggested_exclusion']['rule_id']}."
        )
    if holds_personal_data:
        recommendations.append("Assess DPDP / CERT-In breach notification obligations within 6 hours.")

    report_data: dict[str, Any] = {
        "case_id": case["id"],
        "title": case["title"],
        "template": tmpl,
        "generated_at": generated_at,
        "evidence_sha256": evidence_sha256,
        "tenant": {
            "id": tenant["id"],
            "name": tenant["name"],
            "branding": tenant.get("branding") or {},
        },
        "summary": {
            "status": case["status"],
            "severity": case["severity"],
            "assignee": case.get("assignee"),
            "resolution_type": case.get("resolution_type"),
            "resolution_notes": case.get("resolution_notes"),
            "description": case.get("description"),
            "incident_id": case.get("incident_id"),
            "alerts_count": len(alerts),
            "events_count": len(events),
        },
        "sla": {
            "target_minutes": case["sla_target_minutes"],
            "due_at": case["sla_due_at"],
            "breached": case["sla_breached"],
            "remaining_seconds": case["sla_remaining_seconds"],
            "time_to_resolve_minutes": ttr_minutes,
        },
        "affected_entities": {
            "hosts": affected_hosts,
            "users": affected_users,
            "mitre_techniques": mitre_techniques,
            "holds_personal_data": holds_personal_data,
        },
        "timeline": timeline,
        "actions_taken": actions_taken,
        "notes": notes,
        "recommendations": recommendations,
        "evidence": evidence_bundle,
    }
    if tmpl == "compliance":
        report_data["compliance"] = {
            "frameworks": ["CERT-In Directions 2022 (6-hour reporting)", "DPDP Act 2023"],
            "personal_data_impacted": holds_personal_data,
            "evidence_integrity_sha256": evidence_sha256,
            "evidence_timestamp": generated_at,
            "audit_log_preserved": True,
        }
    elif tmpl == "management":
        report_data["executive_brief"] = (
            f"Case '{case['title']}' ({case['severity'].upper()}) is currently '{case['status']}' "
            f"affecting {len(affected_hosts)} host(s) and {len(affected_users)} user(s). "
            f"SLA breached: {'YES' if case['sla_breached'] else 'NO'}."
        )

    filename_base = f"case-{case['id']}-{tmpl}"
    if fmt == "json":
        return report_data, "application/json", f"{filename_base}.json"

    text_lines = [
        f"{tenant['name']} - {tmpl.title()} Incident Report",
        f"Case ID: {case['id']} | Title: {case['title']}",
        f"Severity: {case['severity']} | Status: {case['status']} | Resolution: {case.get('resolution_type') or 'N/A'}",
        f"SLA Target: {case['sla_target_minutes']}m | Due: {case['sla_due_at']} | Breached: {case['sla_breached']}",
        f"Generated: {generated_at}",
        f"Evidence SHA-256: {evidence_sha256}",
        "",
        "Affected Hosts: " + (", ".join(affected_hosts) or "None"),
        "Affected Users: " + (", ".join(affected_users) or "None"),
        "MITRE ATT&CK: " + (", ".join(mitre_techniques) or "None"),
        "",
        "Timeline:",
        *[f"- [{item['timestamp']}] ({item['kind']}) {item['summary']}" for item in timeline[:40]],
        "",
        "Recommendations:",
        *[f"- {rec}" for rec in recommendations],
    ]

    if fmt == "markdown":
        md = "\n".join(
            [
                f"# {tenant['name']} — {tmpl.title()} Case Report",
                "",
                f"- **Case ID:** `{case['id']}`",
                f"- **Title:** {case['title']}",
                f"- **Severity / Status:** {case['severity']} / {case['status']}",
                f"- **Resolution:** {case.get('resolution_type') or 'Pending'}",
                f"- **SLA:** target {case['sla_target_minutes']}m, due `{case['sla_due_at']}`, breached `{case['sla_breached']}`",
                f"- **Generated At:** `{generated_at}`",
                f"- **Evidence SHA-256:** `{evidence_sha256}`",
                "",
                "## Affected Entities",
                f"- Hosts: {', '.join(affected_hosts) or 'None'}",
                f"- Users: {', '.join(affected_users) or 'None'}",
                f"- MITRE ATT&CK: {', '.join(mitre_techniques) or 'None'}",
                "",
                "## Timeline",
                *[f"- `{item['timestamp']}` **{item['kind']}**: {item['summary']}" for item in timeline],
                "",
                "## Actions Taken",
                *([f"- Playbook `{r['playbook_id']}` ({r['status']}) on `{r['target']}`" for r in actions_taken] or ["- None"]),
                "",
                "## Recommendations",
                *[f"- {rec}" for rec in recommendations],
            ]
        )
        return md, "text/markdown; charset=utf-8", f"{filename_base}.md"

    if fmt == "html":
        esc = html.escape
        timeline_rows = "".join(
            f"<tr><td>{esc(i['timestamp'])}</td><td>{esc(i['kind'])}</td><td>{esc(i['summary'])}</td></tr>"
            for i in timeline
        )
        recs_html = "".join(f"<li>{esc(r)}</li>" for r in recommendations)
        html_doc = (
            "<!doctype html><html><head><meta charset='utf-8'>"
            f"<title>{esc(tenant['name'])} - {esc(case['title'])}</title>"
            "<style>body{font-family:system-ui,sans-serif;margin:24px;color:#111}table{border-collapse:collapse;width:100%}"
            "th,td{border:1px solid #ddd;padding:6px 8px;text-align:left;font-size:13px}.meta{background:#f5f7fa;padding:12px;border-radius:6px}</style>"
            "</head><body>"
            f"<header><h1>{esc(tenant['name'])} — {esc(tmpl.title())} Case Report</h1></header>"
            "<section class='meta'>"
            f"<p><strong>Case:</strong> {esc(case['id'])} — {esc(case['title'])}</p>"
            f"<p><strong>Severity / Status:</strong> {esc(case['severity'])} / {esc(case['status'])}</p>"
            f"<p><strong>SLA Due:</strong> {esc(case['sla_due_at'])} | <strong>Breached:</strong> {esc(str(case['sla_breached']))}</p>"
            f"<p><strong>Generated:</strong> {esc(generated_at)} | <strong>Evidence SHA-256:</strong> <code>{esc(evidence_sha256)}</code></p>"
            "</section>"
            "<h2>Timeline</h2><table><thead><tr><th>Time</th><th>Type</th><th>Summary</th></tr></thead>"
            f"<tbody>{timeline_rows}</tbody></table>"
            f"<h2>Recommendations</h2><ul>{recs_html}</ul>"
            "</body></html>"
        )
        return html_doc, "text/html; charset=utf-8", f"{filename_base}.html"

    pdf_bytes = _render_simple_pdf(text_lines)
    return pdf_bytes, "application/pdf", f"{filename_base}.pdf"
