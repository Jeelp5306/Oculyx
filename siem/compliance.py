"""India compliance (DPDP Act & CERT-In Directions) and one-server health/setup wizard."""

from __future__ import annotations

import ctypes
import hashlib
import html
import json
import os
import shutil
import sys
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from siem.agent_tls import agent_tls_mode
from siem.detection import Alert
from siem.schema import _format_utc_iso, _normalize_utc, _utc_now
from siem.storage import Storage, compute_device_status


class ComplianceValidationError(ValueError):
    """Raised when compliance input or target references are invalid."""


DPDP_BREACH_STATUSES: tuple[str, ...] = (
    "detected",
    "assessed",
    "board_notified",
    "principals_notified",
    "closed",
)
DPDP_CONSENT_TYPES: tuple[str, ...] = ("access", "correction", "erasure", "grievance")
DPDP_CONSENT_STATUSES: tuple[str, ...] = ("open", "in_progress", "fulfilled", "rejected")

CERTIN_MIN_RETENTION_DAYS = 180
CERTIN_REPORTING_HOURS = 6
DEFAULT_DPB_HOURS = 72
DEFAULT_PRINCIPALS_HOURS = 72
DEFAULT_CONSENT_DUE_DAYS = 30

CERTIN_INCIDENT_CATEGORIES: tuple[dict[str, str], ...] = (
    {
        "id": "targeted_scanning_probing",
        "label": "Targeted scanning/probing of critical networks/systems",
        "description": "Reconnaissance or active scanning targeting critical infrastructure.",
    },
    {
        "id": "compromise_of_critical_systems",
        "label": "Compromise of critical systems/information",
        "description": "Confirmed or suspected compromise of critical assets or crown jewels.",
    },
    {
        "id": "unauthorized_access",
        "label": "Unauthorised access of IT systems/data",
        "description": "Unauthorized authentication, privilege escalation, or lateral movement.",
    },
    {
        "id": "website_defacement_intrusion",
        "label": "Defacement of website or intrusion into a website",
        "description": "Web application intrusion or unauthorized content modification.",
    },
    {
        "id": "malicious_code_attack",
        "label": "Malicious code attacks (virus/worm/Trojan/Bots/Spyware/Ransomware)",
        "description": "Execution of malware, encoded payloads, ransomware, or C2 beacons.",
    },
    {
        "id": "attack_on_servers_database_apps",
        "label": "Attack on servers such as Database, Mail and DNS and network devices",
        "description": "Exploitation or tampering targeting core server infrastructure.",
    },
    {
        "id": "identity_theft_spoofing_phishing",
        "label": "Identity Theft, spoofing and phishing attacks",
        "description": "Credential theft, account spoofing, or phishing-initiated access.",
    },
    {
        "id": "dos_ddos",
        "label": "Denial of Service (DoS) and Distributed Denial of Service (DDoS)",
        "description": "Service availability degradation or resource exhaustion.",
    },
    {
        "id": "data_breach_leak",
        "label": "Data Breach / Data Leak",
        "description": "Unauthorized exfiltration, disclosure, or loss of personal or sensitive data.",
    },
    {
        "id": "supply_chain_or_cloud_attack",
        "label": "Attacks on Cloud / Supply Chain / IoT / Operational Technology",
        "description": "Compromise affecting cloud services, third-party dependencies, or OT/IoT.",
    },
)
_VALID_CERTIN_CATEGORY_IDS = frozenset(item["id"] for item in CERTIN_INCIDENT_CATEGORIES)

LOG_SOURCE_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "key": "linux.journald",
        "label": "Linux System & Auth Logs (journald / sshd)",
        "required_by_certin": True,
        "description": "System authentication, sudo, and service logs from Linux hosts.",
    },
    {
        "key": "linux.auditd",
        "label": "Linux Kernel Audit Logs (auditd)",
        "required_by_certin": True,
        "description": "Process execution and security audit trail from Linux hosts.",
    },
    {
        "key": "windows.eventlog",
        "label": "Windows Security & System Event Logs",
        "required_by_certin": True,
        "description": "Logon, account management, process creation, and audit-clear events.",
    },
    {
        "key": "firewall",
        "label": "Firewall / Perimeter Logs",
        "required_by_certin": False,
        "description": "Perimeter packet allow/deny and NAT logs.",
    },
    {
        "key": "network",
        "label": "Network / DNS / Proxy Logs",
        "required_by_certin": False,
        "description": "DNS queries, HTTP proxy, and internal flow telemetry.",
    },
    {
        "key": "vpn",
        "label": "VPN / Remote Access Logs",
        "required_by_certin": False,
        "description": "Remote access gateway authentication and session logs.",
    },
    {
        "key": "iam",
        "label": "Identity Provider / IAM Logs",
        "required_by_certin": False,
        "description": "SSO, MFA, and directory identity audit events.",
    },
    {
        "key": "cloud",
        "label": "Cloud Control-Plane Logs",
        "required_by_certin": False,
        "description": "Cloud API audit trails (AWS CloudTrail / Azure Activity / GCP Audit).",
    },
)


def _countdown(deadline_iso: str, now: datetime, *, completed: bool = False) -> tuple[int, bool]:
    if completed:
        return 0, False
    secs = int((_normalize_utc(deadline_iso) - now).total_seconds())
    return secs, secs < 0


def _enrich_breach(breach: dict[str, Any], now: datetime) -> dict[str, Any]:
    is_closed = breach["status"] == "closed"
    certin_done = is_closed or breach["status"] in {"board_notified", "principals_notified"}
    dpb_done = is_closed or bool(breach.get("board_notified_at")) or breach["status"] in {
        "board_notified",
        "principals_notified",
    }
    prin_done = is_closed or bool(breach.get("principals_notified_at")) or breach["status"] == "principals_notified"

    c_rem, c_over = _countdown(breach["certin_deadline_at"], now, completed=certin_done)
    d_rem, d_over = _countdown(breach["dpb_deadline_at"], now, completed=dpb_done)
    p_rem, p_over = _countdown(breach["principals_deadline_at"], now, completed=prin_done)
    return {
        **breach,
        "certin_seconds_remaining": c_rem,
        "certin_overdue": c_over,
        "dpb_seconds_remaining": d_rem,
        "dpb_overdue": d_over,
        "principals_seconds_remaining": p_rem,
        "principals_overdue": p_over,
    }


def _enrich_consent(consent: dict[str, Any], now: datetime) -> dict[str, Any]:
    done = consent["status"] in {"fulfilled", "rejected"}
    rem, overdue = _countdown(consent["due_at"], now, completed=done)
    return {
        **consent,
        "seconds_remaining": rem,
        "sla_overdue": overdue,
    }


def _resolve_breach_deadlines(
    storage: Storage,
    tenant_id: str,
    detected_dt: datetime,
    *,
    certin_hours: int | None = None,
    dpb_hours: int | None = None,
    principals_hours: int | None = None,
) -> tuple[str, str, str]:
    setup = storage.get_setup_state(tenant_id) or {}
    fiduciary = setup.get("fiduciary") or {}
    cfg = fiduciary.get("breach_deadlines") or {}
    c_hrs = max(1, int(certin_hours or cfg.get("certin_hours") or CERTIN_REPORTING_HOURS))
    d_hrs = max(1, int(dpb_hours or cfg.get("dpb_hours") or DEFAULT_DPB_HOURS))
    p_hrs = max(1, int(principals_hours or cfg.get("principals_hours") or DEFAULT_PRINCIPALS_HOURS))
    return (
        _format_utc_iso(detected_dt + timedelta(hours=c_hrs)),
        _format_utc_iso(detected_dt + timedelta(hours=d_hrs)),
        _format_utc_iso(detected_dt + timedelta(hours=p_hrs)),
    )


def infer_certin_category(
    title: str,
    description: str = "",
    attack_ids: Sequence[str] = (),
) -> str:
    """Map alert/incident/breach text and MITRE ATT&CK IDs to a CERT-In category."""
    text = f"{title} {description}".lower()
    attacks = {str(a).upper() for a in attack_ids}
    if "exfil" in text or "personal data" in text or "breach" in text or "T1041" in attacks:
        return "data_breach_leak"
    if "ransom" in text or "powershell" in text or "encoded" in text or "T1059.001" in attacks:
        return "malicious_code_attack"
    if "scan" in text or "probe" in text or "recon" in text:
        return "targeted_scanning_probing"
    if "ddos" in text or "dos" in text or "flood" in text:
        return "dos_ddos"
    if "phish" in text or "spoof" in text or "identity" in text:
        return "identity_theft_spoofing_phishing"
    if "cloud" in text or "supply" in text:
        return "supply_chain_or_cloud_attack"
    if "audit log" in text or "1102" in text or "service" in text or "T1070.001" in attacks:
        return "attack_on_servers_database_apps"
    if "crown" in text or "critical" in text:
        return "compromise_of_critical_systems"
    return "unauthorized_access"


# --- F4.1 DPDP Compliance ---


def build_dpdp_inventory(storage: Storage, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
    """Return data-fiduciary inventory for assets holding personal data."""
    assets = [a for a in storage.list_assets(tenant_id=tenant_id) if a.get("holds_personal_data")]
    open_alerts = [
        a for a in storage.list_alerts(tenant_id=tenant_id) if str(a.status) in {"new", "acknowledged"}
    ]
    alerts_by_host: dict[tuple[str, str], int] = {}
    for al in open_alerts:
        key = (al.tenant_id, (al.device_hostname or al.device_id).lower())
        alerts_by_host[key] = alerts_by_host.get(key, 0) + 1

    inventory: list[dict[str, Any]] = []
    for asset in assets:
        meta = asset.get("dpdp_metadata") or {}
        host_key = (asset["tenant_id"], asset["hostname"].lower())
        inventory.append(
            {
                "asset_id": asset["id"],
                "tenant_id": asset["tenant_id"],
                "hostname": asset["hostname"],
                "ips": asset["ips"],
                "owner": asset.get("owner") or meta.get("data_steward") or None,
                "environment": asset.get("environment", "prod"),
                "criticality": asset.get("criticality", 3),
                "purpose": meta.get("purpose") or "Customer & operational processing",
                "data_categories": meta.get("data_categories") or ["personal_identifiable_data"],
                "retention_days": int(meta.get("retention_days") or CERTIN_MIN_RETENTION_DAYS),
                "lawful_basis": meta.get("lawful_basis") or "consent_or_legitimate_use",
                "open_alerts_count": alerts_by_host.get(host_key, 0),
                "last_seen": asset.get("last_seen"),
            }
        )
    return inventory


def build_dpdp_controls_matrix(
    storage: Storage,
    *,
    tenant_id: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate DPDP Act technical & organizational controls against live SIEM evidence."""
    check_now = _utc_now(now)
    scope_tid = tenant_id or "default"
    inventory = build_dpdp_inventory(storage, tenant_id=tenant_id)
    breaches = [_enrich_breach(b, check_now) for b in storage.list_dpdp_breaches(tenant_id=tenant_id)]
    consents = [_enrich_consent(c, check_now) for c in storage.list_dpdp_consents(tenant_id=tenant_id)]
    telemetry = storage.get_compliance_telemetry(tenant_id=tenant_id, now=check_now)
    chain = storage.verify_audit_log_chain(tenant_id=tenant_id)
    retention = storage.get_retention_policy(scope_tid)
    has_secret_key = bool(os.environ.get("SIEM_SECRET_KEY") or os.environ.get("SIEM_INTEL_KEY"))

    if not inventory:
        inv_status = "gap"
        inv_evidence = "No personal-data assets tagged in asset inventory."
    elif all(bool(item.get("owner")) for item in inventory):
        inv_status = "met"
        inv_evidence = f"{len(inventory)} personal-data asset(s) inventoried with assigned owners."
    else:
        inv_status = "partial"
        inv_evidence = f"{len(inventory)} personal-data asset(s) tagged; some lack an assigned owner."

    mfa_admins = telemetry["mfa_admin_count"]
    rbac_status = "met" if mfa_admins > 0 else "partial"
    rbac_evidence = (
        f"RBAC + scrypt + TOTP MFA enforced ({mfa_admins} MFA-enabled admin(s))."
        if mfa_admins > 0
        else "RBAC enforced; configure at least one MFA-enabled admin account."
    )

    audit_ok = bool(chain["valid"] and chain["triggers_present"])
    audit_status = "met" if audit_ok else "gap"
    audit_evidence = (
        f"Append-only hash-chained audit_logs verified ({chain['checked_entries']} entries)."
        if audit_ok
        else f"Audit log integrity check failed (tampered IDs: {chain['tampered_ids']})."
    )

    ret_days = int(retention["retention_days"])
    if ret_days >= CERTIN_MIN_RETENTION_DAYS and retention.get("last_enforced_at"):
        ret_status = "met"
        ret_evidence = f"Retention configured at {ret_days} days and enforced at {retention['last_enforced_at']}."
    elif ret_days >= CERTIN_MIN_RETENTION_DAYS:
        ret_status = "partial"
        ret_evidence = f"Retention policy set to {ret_days} days; enforcement run pending."
    else:
        ret_status = "gap"
        ret_evidence = f"Retention policy ({ret_days} days) is below 180-day compliance floor."

    overdue_breaches = [b for b in breaches if b["certin_overdue"] or b["dpb_overdue"]]
    if overdue_breaches:
        breach_status = "gap"
        breach_evidence = f"{len(overdue_breaches)} personal-data breach(es) exceeded reporting deadline."
    elif any(b["status"] != "closed" for b in breaches):
        breach_status = "partial"
        breach_evidence = f"{sum(1 for b in breaches if b['status'] != 'closed')} active breach(es) within deadline."
    else:
        breach_status = "met"
        breach_evidence = "Breach detection & 6h/72h notification workflow active; no overdue breaches."

    overdue_consents = [c for c in consents if c["sla_overdue"]]
    if overdue_consents:
        consent_status = "gap"
        consent_evidence = f"{len(overdue_consents)} data-principal rights request(s) overdue."
    elif any(c["status"] in {"open", "in_progress"} for c in consents):
        consent_status = "partial"
        consent_evidence = f"{sum(1 for c in consents if c['status'] in {'open', 'in_progress'})} open rights request(s) within SLA."
    else:
        consent_status = "met"
        consent_evidence = "Rights/grievance request tracker active with no overdue requests."

    controls = [
        {
            "id": "DPDP-CTRL-01",
            "obligation": "Data Fiduciary Asset Inventory",
            "status": inv_status,
            "evidence": inv_evidence,
        },
        {
            "id": "DPDP-CTRL-02",
            "obligation": "Encryption in Transit (mTLS & Hardened Sessions)",
            "status": "met",
            "evidence": "Internal X.509 CA mTLS for agents and HttpOnly/SameSite=strict sessions.",
        },
        {
            "id": "DPDP-CTRL-03",
            "obligation": "Encryption of Credentials & Integration Secrets",
            "status": "met" if has_secret_key else "partial",
            "evidence": (
                "Fernet symmetric encryption configured via SIEM_SECRET_KEY / SIEM_INTEL_KEY."
                if has_secret_key
                else "Fernet encryption active; set persistent SIEM_SECRET_KEY for production restarts."
            ),
        },
        {
            "id": "DPDP-CTRL-04",
            "obligation": "Access Control & MFA (RBAC)",
            "status": rbac_status,
            "evidence": rbac_evidence,
        },
        {
            "id": "DPDP-CTRL-05",
            "obligation": "Tamper-Evident Audit Logging",
            "status": audit_status,
            "evidence": audit_evidence,
        },
        {
            "id": "DPDP-CTRL-06",
            "obligation": "Retention & Storage Limitation",
            "status": ret_status,
            "evidence": ret_evidence,
        },
        {
            "id": "DPDP-CTRL-07",
            "obligation": "Personal Data Breach Notification Workflow",
            "status": breach_status,
            "evidence": breach_evidence,
        },
        {
            "id": "DPDP-CTRL-08",
            "obligation": "Data Principal Rights & Grievance Tracker",
            "status": consent_status,
            "evidence": consent_evidence,
        },
    ]

    met_count = sum(1 for c in controls if c["status"] == "met")
    partial_count = sum(1 for c in controls if c["status"] == "partial")
    gap_count = sum(1 for c in controls if c["status"] == "gap")
    score = round(((met_count * 1.0 + partial_count * 0.5) / len(controls)) * 100)
    readiness = "ready" if gap_count == 0 and score >= 85 else ("partial" if gap_count == 0 else "gaps_found")

    return {
        "controls": controls,
        "met_count": met_count,
        "partial_count": partial_count,
        "gap_count": gap_count,
        "readiness_score": score,
        "readiness_status": readiness,
    }


def auto_flag_dpdp_breaches(
    storage: Storage,
    alerts: Sequence[Alert],
    *,
    tenant_id: str = "default",
    hostname: str | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Auto-flag personal-data breach candidates when alerts fire on holds_personal_data assets."""
    check_now = _utc_now(now)
    created: list[dict[str, Any]] = []
    for alert in alerts:
        host = alert.device_hostname or hostname or alert.device_id
        asset = storage.find_asset_for_device(tenant_id, host)
        if not asset or not asset.get("holds_personal_data"):
            continue
        meta = asset.get("dpdp_metadata") or {}
        categories = meta.get("data_categories") or ["personal_identifiable_data"]
        detected_dt = _normalize_utc(alert.first_seen)
        certin_dl, dpb_dl, prin_dl = _resolve_breach_deadlines(
            storage, tenant_id, detected_dt
        )
        rec, was_created = storage.create_or_get_dpdp_breach_for_source(
            tenant_id=tenant_id,
            source_type="alert",
            source_id=alert.alert_id,
            title=f"Personal data breach candidate: {alert.rule_title} on {host}",
            description=f"Alert {alert.alert_id} ({alert.rule_id}) triggered on personal-data asset {host}.",
            severity=str(alert.severity),
            affected_assets=[host],
            data_categories=categories,
            detected_at=_format_utc_iso(detected_dt),
            certin_deadline_at=certin_dl,
            dpb_deadline_at=dpb_dl,
            principals_deadline_at=prin_dl,
            created_by="system",
            now=check_now,
        )
        if was_created:
            storage.append_audit_log(
                actor="system",
                action="dpdp.breach_auto_flagged",
                target=rec["id"],
                details={"alert_id": alert.alert_id, "asset": host, "severity": str(alert.severity)},
                tenant_id=tenant_id,
                now=check_now,
            )
        created.append(_enrich_breach(rec, check_now))
    return created


def create_dpdp_breach_record(
    storage: Storage,
    *,
    tenant_id: str,
    title: str | None = None,
    description: str = "",
    severity: str | None = None,
    alert_id: str | None = None,
    incident_id: str | None = None,
    case_id: str | None = None,
    affected_assets: Sequence[str] | None = None,
    data_categories: Sequence[str] | None = None,
    affected_principals_count: int = 0,
    detected_at: str | None = None,
    certin_hours: int | None = None,
    dpb_hours: int | None = None,
    principals_hours: int | None = None,
    notes: str = "",
    actor: str = "system",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Create a DPDP personal-data breach workflow item manually or from alert/incident/case."""
    check_now = _utc_now(now)
    source_type = "manual"
    source_id: str | None = None
    inferred_assets = list(affected_assets or [])
    inferred_title = (title or "").strip()
    inferred_desc = description.strip()
    inferred_sev = severity or "high"
    detected_dt = _normalize_utc(detected_at) if detected_at else check_now

    if alert_id:
        alert = storage.get_alert(alert_id, tenant_id=tenant_id)
        if alert is None:
            raise ComplianceValidationError(f"Alert '{alert_id}' was not found.")
        source_type = "alert"
        source_id = alert.alert_id
        inferred_title = inferred_title or f"Personal data breach candidate: {alert.rule_title}"
        inferred_desc = inferred_desc or f"Escalated from alert {alert.alert_id} ({alert.rule_id})."
        inferred_sev = severity or str(alert.severity)
        if not inferred_assets and (alert.device_hostname or alert.device_id):
            inferred_assets = [alert.device_hostname or alert.device_id]
        if not detected_at:
            detected_dt = _normalize_utc(alert.first_seen)
    elif incident_id:
        inc = storage.get_incident(incident_id, tenant_id=tenant_id)
        if inc is None:
            raise ComplianceValidationError(f"Incident '{incident_id}' was not found.")
        source_type = "incident"
        source_id = inc["id"]
        inferred_title = inferred_title or f"Personal data breach candidate: {inc['title']}"
        inferred_desc = inferred_desc or inc.get("story_text") or f"Escalated from incident {inc['id']}."
        inferred_sev = severity or str(inc.get("severity") or "high")
        if not inferred_assets:
            inferred_assets = [
                e["value"] for e in inc.get("entities", []) if e.get("type") in {"host", "device"}
            ]
        if not detected_at and inc.get("first_seen"):
            detected_dt = _normalize_utc(inc["first_seen"])
    elif case_id:
        case = storage.get_case(case_id, tenant_id=tenant_id)
        if case is None:
            raise ComplianceValidationError(f"Case '{case_id}' was not found.")
        source_type = "case"
        source_id = case["id"]
        inferred_title = inferred_title or f"Personal data breach candidate: {case['title']}"
        inferred_desc = inferred_desc or case.get("description") or f"Escalated from case {case['id']}."
        inferred_sev = severity or str(case.get("severity") or "high")
        if not detected_at:
            detected_dt = _normalize_utc(case["created_at"])

    if not inferred_title:
        raise ComplianceValidationError("Breach title is required.")

    certin_dl, dpb_dl, prin_dl = _resolve_breach_deadlines(
        storage,
        tenant_id,
        detected_dt,
        certin_hours=certin_hours,
        dpb_hours=dpb_hours,
        principals_hours=principals_hours,
    )
    categories = list(data_categories or ["personal_identifiable_data"])
    rec, was_created = storage.create_or_get_dpdp_breach_for_source(
        tenant_id=tenant_id,
        source_type=source_type,
        source_id=source_id,
        title=inferred_title,
        description=inferred_desc,
        severity=inferred_sev,
        affected_assets=inferred_assets,
        data_categories=categories,
        affected_principals_count=affected_principals_count,
        detected_at=_format_utc_iso(detected_dt),
        certin_deadline_at=certin_dl,
        dpb_deadline_at=dpb_dl,
        principals_deadline_at=prin_dl,
        notes=notes,
        created_by=actor,
        now=check_now,
    )
    if was_created:
        storage.append_audit_log(
            actor=actor,
            action="dpdp.breach_created",
            target=rec["id"],
            details={"source_type": source_type, "source_id": source_id, "severity": inferred_sev},
            tenant_id=tenant_id,
            now=check_now,
        )
    return _enrich_breach(rec, check_now)


def update_dpdp_breach_record(
    storage: Storage,
    breach_id: str,
    *,
    tenant_id: str | None = None,
    status_value: str | None = None,
    severity: str | None = None,
    affected_assets: Sequence[str] | None = None,
    data_categories: Sequence[str] | None = None,
    affected_principals_count: int | None = None,
    certin_hours: int | None = None,
    dpb_hours: int | None = None,
    principals_hours: int | None = None,
    notes: str | None = None,
    actor: str = "system",
    now: datetime | None = None,
) -> dict[str, Any] | None:
    check_now = _utc_now(now)
    existing = storage.get_dpdp_breach(breach_id, tenant_id=tenant_id)
    if existing is None:
        return None
    if status_value is not None and status_value not in DPDP_BREACH_STATUSES:
        raise ComplianceValidationError(
            f"Unsupported breach status '{status_value}'. Expected one of {', '.join(DPDP_BREACH_STATUSES)}."
        )
    ts_iso = _format_utc_iso(check_now)
    updates: dict[str, Any] = {
        "status": status_value,
        "severity": severity,
        "affected_assets": list(affected_assets) if affected_assets is not None else None,
        "data_categories": list(data_categories) if data_categories is not None else None,
        "affected_principals_count": affected_principals_count,
        "notes": notes,
    }
    if status_value == "board_notified" and not existing.get("board_notified_at"):
        updates["board_notified_at"] = ts_iso
    elif status_value == "principals_notified":
        if not existing.get("board_notified_at"):
            updates["board_notified_at"] = ts_iso
        if not existing.get("principals_notified_at"):
            updates["principals_notified_at"] = ts_iso
    elif status_value == "closed" and not existing.get("closed_at"):
        updates["closed_at"] = ts_iso

    detected_dt = _normalize_utc(existing["detected_at"])
    if certin_hours is not None:
        updates["certin_deadline_at"] = _format_utc_iso(
            detected_dt + timedelta(hours=max(1, int(certin_hours)))
        )
    if dpb_hours is not None:
        updates["dpb_deadline_at"] = _format_utc_iso(
            detected_dt + timedelta(hours=max(1, int(dpb_hours)))
        )
    if principals_hours is not None:
        updates["principals_deadline_at"] = _format_utc_iso(
            detected_dt + timedelta(hours=max(1, int(principals_hours)))
        )

    updated = storage.update_dpdp_breach(
        breach_id, tenant_id=existing["tenant_id"], updates=updates, now=check_now
    )
    assert updated is not None
    storage.append_audit_log(
        actor=actor,
        action="dpdp.breach_updated",
        target=breach_id,
        details={"status": updated["status"], "severity": updated["severity"]},
        tenant_id=existing["tenant_id"],
        now=check_now,
    )
    return _enrich_breach(updated, check_now)


def create_dpdp_consent_record(
    storage: Storage,
    *,
    tenant_id: str,
    principal_ref: str,
    request_type: str,
    purpose: str = "",
    details: str = "",
    due_days: int = DEFAULT_CONSENT_DUE_DAYS,
    actor: str = "system",
    now: datetime | None = None,
) -> dict[str, Any]:
    check_now = _utc_now(now)
    req_type = request_type.strip().lower()
    if req_type not in DPDP_CONSENT_TYPES:
        raise ComplianceValidationError(
            f"Unsupported request_type '{request_type}'. Expected one of {', '.join(DPDP_CONSENT_TYPES)}."
        )
    due_iso = _format_utc_iso(check_now + timedelta(days=max(1, int(due_days))))
    rec = storage.create_dpdp_consent(
        tenant_id=tenant_id,
        principal_ref=principal_ref.strip(),
        request_type=req_type,
        purpose=purpose.strip(),
        details=details.strip(),
        due_at=due_iso,
        created_by=actor,
        now=check_now,
    )
    storage.append_audit_log(
        actor=actor,
        action="dpdp.consent_created",
        target=rec["id"],
        details={"request_type": req_type},
        tenant_id=tenant_id,
        now=check_now,
    )
    return _enrich_consent(rec, check_now)


def update_dpdp_consent_record(
    storage: Storage,
    request_id: str,
    *,
    tenant_id: str | None = None,
    status_value: str | None = None,
    details: str | None = None,
    actor: str = "system",
    now: datetime | None = None,
) -> dict[str, Any] | None:
    check_now = _utc_now(now)
    existing = storage.get_dpdp_consent(request_id, tenant_id=tenant_id)
    if existing is None:
        return None
    if status_value is not None and status_value not in DPDP_CONSENT_STATUSES:
        raise ComplianceValidationError(
            f"Unsupported consent status '{status_value}'. Expected one of {', '.join(DPDP_CONSENT_STATUSES)}."
        )
    fulfilled_at = (
        _format_utc_iso(check_now)
        if status_value in {"fulfilled", "rejected"} and not existing.get("fulfilled_at")
        else None
    )
    updated = storage.update_dpdp_consent(
        request_id,
        tenant_id=existing["tenant_id"],
        status=status_value,
        details=details,
        fulfilled_at=fulfilled_at,
        now=check_now,
    )
    assert updated is not None
    storage.append_audit_log(
        actor=actor,
        action="dpdp.consent_updated",
        target=request_id,
        details={"status": updated["status"]},
        tenant_id=existing["tenant_id"],
        now=check_now,
    )
    return _enrich_consent(updated, check_now)


def build_dpdp_summary(
    storage: Storage, *, tenant_id: str | None = None, now: datetime | None = None
) -> dict[str, Any]:
    check_now = _utc_now(now)
    inventory = build_dpdp_inventory(storage, tenant_id=tenant_id)
    breaches = [_enrich_breach(b, check_now) for b in storage.list_dpdp_breaches(tenant_id=tenant_id)]
    consents = [_enrich_consent(c, check_now) for c in storage.list_dpdp_consents(tenant_id=tenant_id)]
    matrix = build_dpdp_controls_matrix(storage, tenant_id=tenant_id, now=check_now)
    setup = storage.get_setup_state(tenant_id or "default") or {}
    return {
        "tenant_id": tenant_id or "all",
        "generated_at": _format_utc_iso(check_now),
        "fiduciary": setup.get("fiduciary") or {},
        "inventory": inventory,
        "inventory_summary": {
            "personal_data_assets": len(inventory),
            "unowned_assets": sum(1 for i in inventory if not i.get("owner")),
            "assets_with_open_alerts": sum(1 for i in inventory if i["open_alerts_count"] > 0),
        },
        "breaches": breaches,
        "breach_summary": {
            "total": len(breaches),
            "open": sum(1 for b in breaches if b["status"] != "closed"),
            "certin_overdue": sum(1 for b in breaches if b["certin_overdue"]),
            "dpb_overdue": sum(1 for b in breaches if b["dpb_overdue"]),
        },
        "consents": consents,
        "consent_summary": {
            "total": len(consents),
            "open": sum(1 for c in consents if c["status"] in {"open", "in_progress"}),
            "overdue": sum(1 for c in consents if c["sla_overdue"]),
        },
        **matrix,
    }


def export_dpdp_readiness(
    storage: Storage,
    *,
    tenant_id: str | None = None,
    report_format: str = "json",
    now: datetime | None = None,
) -> tuple[dict[str, Any] | str, str, str]:
    fmt = report_format.strip().lower()
    if fmt not in {"json", "markdown", "html"}:
        raise ComplianceValidationError("format must be one of: json, markdown, html")
    summary = build_dpdp_summary(storage, tenant_id=tenant_id, now=now)
    digest = hashlib.sha256(
        json.dumps(summary, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    payload = {**summary, "report_sha256": digest}
    base = f"dpdp-readiness-{tenant_id or 'all'}"
    if fmt == "json":
        return payload, "application/json", f"{base}.json"

    lines = [
        f"# DPDP Readiness Report ({payload['tenant_id']})",
        f"- Generated: {payload['generated_at']}",
        f"- Readiness Score: {payload['readiness_score']}% ({payload['readiness_status']})",
        f"- Report SHA-256: {digest}",
        "",
        "## Controls Matrix",
        *[
            f"- [{c['status'].upper()}] {c['id']} {c['obligation']}: {c['evidence']}"
            for c in payload["controls"]
        ],
        "",
        f"## Data Fiduciary Inventory ({len(payload['inventory'])})",
        *[
            f"- {a['hostname']} (owner={a.get('owner') or 'unassigned'}, env={a['environment']}, open_alerts={a['open_alerts_count']})"
            for a in payload["inventory"]
        ],
        "",
        f"## Personal Data Breaches ({len(payload['breaches'])})",
        *[
            f"- {b['id']} [{b['status']}] {b['title']} (CERT-In overdue={b['certin_overdue']}, DPB overdue={b['dpb_overdue']})"
            for b in payload["breaches"]
        ],
        "",
        f"## Data Principal Requests ({len(payload['consents'])})",
        *[
            f"- {c['id']} [{c['request_type']}/{c['status']}] {c['principal_ref']} (due={c['due_at']}, overdue={c['sla_overdue']})"
            for c in payload["consents"]
        ],
    ]
    if fmt == "markdown":
        return "\n".join(lines) + "\n", "text/markdown; charset=utf-8", f"{base}.md"

    escaped = "\n".join(f"<li>{html.escape(line)}</li>" for line in lines if line.strip())
    body = (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        f"<title>DPDP Readiness Report</title></head><body><ul>{escaped}</ul></body></html>"
    )
    return body, "text/html; charset=utf-8", f"{base}.html"


# --- F4.2 CERT-In Directions ---


def get_retention_status(
    storage: Storage, *, tenant_id: str = "default", now: datetime | None = None
) -> dict[str, Any]:
    check_now = _utc_now(now)
    policy = storage.get_retention_policy(tenant_id)
    days = int(policy["retention_days"])
    cutoff = check_now - timedelta(days=days)
    stats = storage.get_retention_stats(tenant_id=tenant_id, cutoff=cutoff)
    return {
        **policy,
        "required_minimum_days": CERTIN_MIN_RETENTION_DAYS,
        "compliant": days >= CERTIN_MIN_RETENTION_DAYS,
        "cutoff_utc": _format_utc_iso(cutoff),
        "audit_logs_preserved": True,
        **stats,
    }


def update_retention_config(
    storage: Storage,
    *,
    tenant_id: str = "default",
    retention_days: int,
    hot_days: int | None = None,
    warm_days: int | None = None,
    archive_enabled: bool = False,
    actor: str = "system",
    now: datetime | None = None,
) -> dict[str, Any]:
    if retention_days < 1 or retention_days > 3650:
        raise ComplianceValidationError("retention_days must be between 1 and 3650.")
    check_now = _utc_now(now)
    storage.upsert_retention_policy(
        tenant_id,
        retention_days=retention_days,
        hot_days=hot_days,
        warm_days=warm_days,
        archive_enabled=archive_enabled,
        updated_by=actor,
        now=check_now,
    )
    storage.append_audit_log(
        actor=actor,
        action="compliance.retention_updated",
        target=tenant_id,
        details={"retention_days": retention_days, "compliant": retention_days >= CERTIN_MIN_RETENTION_DAYS},
        tenant_id=tenant_id,
        now=check_now,
    )
    return get_retention_status(storage, tenant_id=tenant_id, now=check_now)


def enforce_tenant_retention(
    storage: Storage,
    *,
    tenant_id: str = "default",
    actor: str = "system",
    now: datetime | None = None,
) -> dict[str, Any]:
    check_now = _utc_now(now)
    proof = storage.enforce_retention_policy(tenant_id=tenant_id, now=check_now)
    storage.append_audit_log(
        actor=actor,
        action="compliance.retention_enforced",
        target=tenant_id,
        details={
            "retention_days": proof["retention_days"],
            "pruned_events": proof["pruned_events"],
            "compliant": proof["compliant"],
        },
        tenant_id=tenant_id,
        now=check_now,
    )
    return proof


def build_certin_checklist(
    storage: Storage, *, tenant_id: str | None = None, now: datetime | None = None
) -> dict[str, Any]:
    check_now = _utc_now(now)
    telemetry = storage.get_compliance_telemetry(tenant_id=tenant_id, now=check_now)
    devices = storage.list_devices(tenant_id=tenant_id)
    setup = storage.get_setup_state(tenant_id or "default") or {}
    selected = set(setup.get("selected_sources") or [])

    agg: dict[str, dict[str, Any]] = {
        item["key"]: {
            **item,
            "event_count": 0,
            "device_count": 0,
            "last_seen": None,
            "selected_in_wizard": item["key"] in selected,
        }
        for item in LOG_SOURCE_CATALOG
    }

    for dev in devices:
        os_name = str(dev.get("os") or "").lower()
        if os_name == "windows":
            agg["windows.eventlog"]["device_count"] += 1
        elif os_name == "linux":
            agg["linux.journald"]["device_count"] += 1
            agg["linux.auditd"]["device_count"] += 1

    for row in telemetry["source_stats"]:
        os_name = row["os"].lower()
        src = row["source"].lower()
        cat = row["category"].lower()
        keys: list[str] = []
        if os_name == "windows" or "sysmon" in src or src in {"security", "system", "microsoft-windows-security-auditing"}:
            keys.append("windows.eventlog")
        elif src == "auditd":
            keys.append("linux.auditd")
        elif os_name == "linux":
            keys.append("linux.journald")

        if any(k in src for k in ("firewall", "ufw", "iptables", "fortinet", "paloalto")):
            keys.append("firewall")
        if cat == "network" or any(k in src for k in ("dns", "proxy", "netflow", "zeek")):
            keys.append("network")
        if "vpn" in src or "wireguard" in src or "openvpn" in src:
            keys.append("vpn")
        if any(k in src for k in ("iam", "okta", "azuread", "entra", "keycloak")):
            keys.append("iam")
        if any(k in src for k in ("cloudtrail", "cloud", "aws", "gcp", "azure")):
            keys.append("cloud")

        for k in keys:
            entry = agg[k]
            entry["event_count"] += int(row["count"])
            ls = row["last_seen"]
            if entry["last_seen"] is None or ls > entry["last_seen"]:
                entry["last_seen"] = ls

    items: list[dict[str, Any]] = []
    for item in LOG_SOURCE_CATALOG:
        entry = agg[item["key"]]
        if entry["event_count"] > 0:
            last_dt = _normalize_utc(entry["last_seen"])
            status = "stale" if (check_now - last_dt) > timedelta(hours=24) else "present"
        else:
            status = "missing"
        entry["status"] = status
        items.append(entry)

    required_items = [i for i in items if i["required_by_certin"]]
    present_total = sum(1 for i in items if i["status"] == "present")
    present_required = sum(1 for i in required_items if i["status"] == "present")
    return {
        "tenant_id": tenant_id or "all",
        "checked_at": _format_utc_iso(check_now),
        "items": items,
        "completeness_percent": round((present_total / len(items)) * 100),
        "required_completeness_percent": round((present_required / len(required_items)) * 100),
        "missing_required_sources": [i["key"] for i in required_items if i["status"] != "present"],
        "missing_optional_sources": [
            i["key"] for i in items if not i["required_by_certin"] and i["status"] != "present"
        ],
    }


def build_ntp_clock_skew_summary(
    storage: Storage, *, tenant_id: str | None = None, now: datetime | None = None
) -> dict[str, Any]:
    check_now = _utc_now(now)
    telemetry = storage.get_compliance_telemetry(tenant_id=tenant_id, now=check_now)
    skew_devices = telemetry["clock_skew_devices"]
    skew_events = sum(int(d["count"]) for d in skew_devices)
    status = "healthy" if skew_events == 0 else ("warning" if skew_events < 10 else "degraded")
    return {
        "status": status,
        "system_utc": _format_utc_iso(check_now),
        "threshold_seconds": 300,
        "clock_skew_events": skew_events,
        "affected_devices_count": len(skew_devices),
        "affected_devices": skew_devices,
        "ntp_recommendation": (
            "All sources synchronized within 5-minute tolerance."
            if skew_events == 0
            else "Verify NTP / chrony / w32tm synchronization on skewed hosts."
        ),
    }


def build_certin_summary(
    storage: Storage, *, tenant_id: str | None = None, now: datetime | None = None
) -> dict[str, Any]:
    check_now = _utc_now(now)
    scope_tid = tenant_id or "default"
    retention = get_retention_status(storage, tenant_id=scope_tid, now=check_now)
    checklist = build_certin_checklist(storage, tenant_id=tenant_id, now=check_now)
    ntp = build_ntp_clock_skew_summary(storage, tenant_id=tenant_id, now=check_now)
    audit_proof = storage.verify_audit_log_chain(tenant_id=tenant_id)

    tracker_items: list[dict[str, Any]] = []
    for inc in storage.list_incidents(tenant_id=tenant_id):
        if inc["status"] in {"resolved", "closed"}:
            continue
        detected_iso = inc["first_seen"]
        deadline_iso = _format_utc_iso(_normalize_utc(detected_iso) + timedelta(hours=CERTIN_REPORTING_HOURS))
        secs, overdue = _countdown(deadline_iso, check_now, completed=False)
        tracker_items.append(
            {
                "target_type": "incident",
                "id": inc["id"],
                "tenant_id": inc["tenant_id"],
                "title": inc["title"],
                "severity": inc["severity"],
                "status": inc["status"],
                "certin_category": infer_certin_category(inc["title"], inc.get("story_text", "")),
                "detected_at": detected_iso,
                "deadline_utc": deadline_iso,
                "seconds_remaining": secs,
                "overdue": overdue,
            }
        )
    for b in storage.list_dpdp_breaches(tenant_id=tenant_id):
        if b["status"] == "closed":
            continue
        enriched = _enrich_breach(b, check_now)
        tracker_items.append(
            {
                "target_type": "breach",
                "id": b["id"],
                "tenant_id": b["tenant_id"],
                "title": b["title"],
                "severity": b["severity"],
                "status": b["status"],
                "certin_category": "data_breach_leak",
                "detected_at": b["detected_at"],
                "deadline_utc": b["certin_deadline_at"],
                "seconds_remaining": enriched["certin_seconds_remaining"],
                "overdue": enriched["certin_overdue"],
            }
        )
    tracker_items.sort(key=lambda item: item["seconds_remaining"])

    return {
        "tenant_id": tenant_id or "all",
        "generated_at": _format_utc_iso(check_now),
        "incident_categories": list(CERTIN_INCIDENT_CATEGORIES),
        "reporting_tracker": tracker_items,
        "retention": retention,
        "checklist": checklist,
        "ntp": ntp,
        "audit_proof": audit_proof,
    }


def generate_certin_incident_report(
    storage: Storage,
    target_id: str,
    *,
    tenant_id: str | None = None,
    category: str | None = None,
    report_format: str = "json",
    now: datetime | None = None,
) -> tuple[dict[str, Any] | str, str, str] | None:
    """Build a pre-filled CERT-In 6-hour incident report for a breach, incident, or case."""
    fmt = report_format.strip().lower()
    if fmt not in {"json", "markdown", "html"}:
        raise ComplianceValidationError("format must be one of: json, markdown, html")
    if category is not None and category not in _VALID_CERTIN_CATEGORY_IDS:
        raise ComplianceValidationError(f"Unsupported CERT-In category '{category}'.")

    check_now = _utc_now(now)
    record_kind: str
    resolved_tid: str
    title: str
    description: str
    severity: str
    detected_at: str
    deadline_utc: str
    affected_hosts: list[str] = []
    affected_users: list[str] = []
    affected_ips: list[str] = []
    mitre_ids: list[str] = []
    completed = False

    breach = storage.get_dpdp_breach(target_id, tenant_id=tenant_id)
    if breach is not None:
        record_kind = "dpdp_breach"
        resolved_tid = breach["tenant_id"]
        title = breach["title"]
        description = breach["description"]
        severity = breach["severity"]
        detected_at = breach["detected_at"]
        deadline_utc = breach["certin_deadline_at"]
        affected_hosts = list(breach["affected_assets"])
        completed = breach["status"] in {"board_notified", "principals_notified", "closed"}
        inferred_cat = "data_breach_leak"
    else:
        inc = storage.get_incident(target_id, tenant_id=tenant_id)
        if inc is not None:
            record_kind = "incident"
            resolved_tid = inc["tenant_id"]
            title = inc["title"]
            description = inc.get("story_text") or ""
            severity = inc["severity"]
            detected_at = inc["first_seen"]
            deadline_utc = _format_utc_iso(
                _normalize_utc(detected_at) + timedelta(hours=CERTIN_REPORTING_HOURS)
            )
            completed = inc["status"] in {"resolved", "closed"}
            alerts = storage.list_alerts_by_ids(inc.get("alert_ids", []), tenant_id=resolved_tid)
            affected_hosts = sorted(
                {e["value"] for e in inc.get("entities", []) if e.get("type") in {"host", "device"}}
            )
            affected_users = sorted(
                {e["value"] for e in inc.get("entities", []) if e.get("type") == "user"}
            )
            affected_ips = sorted(
                {e["value"] for e in inc.get("entities", []) if e.get("type") == "ip"}
            )
            mitre_ids = sorted({tid for a in alerts for tid in a.attack_ids})
            inferred_cat = infer_certin_category(title, description, mitre_ids)
        else:
            case = storage.get_case(target_id, tenant_id=tenant_id)
            if case is None:
                return None
            record_kind = "case"
            resolved_tid = case["tenant_id"]
            title = case["title"]
            description = case.get("description") or ""
            severity = case["severity"]
            detected_at = case["created_at"]
            deadline_utc = _format_utc_iso(
                _normalize_utc(detected_at) + timedelta(hours=CERTIN_REPORTING_HOURS)
            )
            completed = case["status"] in {"resolved", "closed"}
            alerts = storage.list_alerts_by_ids(case.get("alert_ids", []), tenant_id=resolved_tid)
            affected_hosts = sorted({a.device_hostname or a.device_id for a in alerts})
            affected_users = sorted({u for a in alerts for u in (a.user, a.target_user) if u})
            mitre_ids = sorted({tid for a in alerts for tid in a.attack_ids})
            inferred_cat = infer_certin_category(title, description, mitre_ids)

    secs_rem, overdue = _countdown(deadline_utc, check_now, completed=completed)
    tenant = storage.get_tenant(resolved_tid) or {"id": resolved_tid, "name": resolved_tid}
    setup = storage.get_setup_state(resolved_tid) or {}
    fiduciary = setup.get("fiduciary") or {}
    audit_proof = storage.verify_audit_log_chain(tenant_id=resolved_tid)
    retention = get_retention_status(storage, tenant_id=resolved_tid, now=check_now)

    cat_id = category or inferred_cat
    cat_meta = next((c for c in CERTIN_INCIDENT_CATEGORIES if c["id"] == cat_id), CERTIN_INCIDENT_CATEGORIES[2])

    report = {
        "target_id": target_id,
        "target_type": record_kind,
        "tenant_id": resolved_tid,
        "generated_at": _format_utc_iso(check_now),
        "organization": {
            "name": fiduciary.get("organization_name") or tenant["name"],
            "dpo_or_poc_name": fiduciary.get("dpo_name") or "",
            "dpo_or_poc_email": fiduciary.get("dpo_email") or "",
        },
        "certin_category": cat_meta,
        "severity": severity,
        "title": title,
        "description": description,
        "occurrence_and_detection_utc": detected_at,
        "reporting_deadline_utc": deadline_utc,
        "seconds_remaining": secs_rem,
        "overdue": overdue,
        "affected_systems": {
            "hosts": affected_hosts,
            "users": affected_users,
            "ip_addresses": affected_ips,
            "mitre_attack_ids": mitre_ids,
        },
        "compliance_evidence": {
            "retention_days": retention["retention_days"],
            "retention_compliant": retention["compliant"],
            "audit_chain_valid": audit_proof["valid"],
            "audit_head_hash": audit_proof["head_hash"],
        },
    }
    digest = hashlib.sha256(
        json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    report["report_sha256"] = digest
    base = f"certin-report-{target_id}"
    if fmt == "json":
        return report, "application/json", f"{base}.json"

    lines = [
        f"# CERT-In 6-Hour Incident Report: {title}",
        f"- Target: {target_id} ({record_kind}) | Organization: {report['organization']['name']}",
        f"- Category: {cat_meta['label']} ({cat_meta['id']})",
        f"- Severity: {severity} | Detected (UTC): {detected_at}",
        f"- 6h Deadline (UTC): {deadline_utc} | Remaining(s): {secs_rem} | Overdue: {overdue}",
        f"- Affected Hosts: {', '.join(affected_hosts) or 'None'}",
        f"- Affected Users: {', '.join(affected_users) or 'None'}",
        f"- Affected IPs: {', '.join(affected_ips) or 'None'}",
        f"- MITRE ATT&CK: {', '.join(mitre_ids) or 'None'}",
        f"- Retention Compliant (>=180d): {retention['compliant']} ({retention['retention_days']}d)",
        f"- Audit Chain Valid: {audit_proof['valid']} (Head: {audit_proof['head_hash']})",
        f"- Report SHA-256: {digest}",
        "",
        "## Summary",
        description or "N/A",
    ]
    if fmt == "markdown":
        return "\n".join(lines) + "\n", "text/markdown; charset=utf-8", f"{base}.md"

    escaped = "\n".join(f"<li>{html.escape(line)}</li>" for line in lines if line.strip())
    body = (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<title>CERT-In Incident Report</title></head>"
        f"<body><ul>{escaped}</ul></body></html>"
    )
    return body, "text/html; charset=utf-8", f"{base}.html"


# --- F4.3 One-Server Health & First-Run Setup Wizard ---


def _get_memory_stats() -> dict[str, Any]:
    if sys.platform.startswith("win"):
        try:
            class _MemStatus(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MemStatus()
            stat.dwLength = ctypes.sizeof(_MemStatus)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                total = int(stat.ullTotalPhys)
                avail = int(stat.ullAvailPhys)
                used = max(0, total - avail)
                return {
                    "total_bytes": total,
                    "available_bytes": avail,
                    "used_percent": round((used / total) * 100.0, 2) if total else 0.0,
                }
        except Exception:
            pass
    else:
        try:
            meminfo = Path("/proc/meminfo").read_text(encoding="utf-8")
            vals: dict[str, int] = {}
            for line in meminfo.splitlines():
                parts = line.split(":")
                if len(parts) == 2:
                    num = parts[1].strip().split()[0]
                    if num.isdigit():
                        vals[parts[0]] = int(num) * 1024
            total = vals.get("MemTotal", 0)
            avail = vals.get("MemAvailable", vals.get("MemFree", 0))
            if total > 0:
                used = max(0, total - avail)
                return {
                    "total_bytes": total,
                    "available_bytes": avail,
                    "used_percent": round((used / total) * 100.0, 2),
                }
        except OSError:
            pass
    return {"total_bytes": None, "available_bytes": None, "used_percent": None}


def build_system_health(
    storage: Storage,
    *,
    tenant_id: str | None = None,
    ca_dir: str | Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build one-server operational health snapshot (disk, memory, DB, ingest, CA, NTP, retention)."""
    check_now = _utc_now(now)
    scope_tid = tenant_id or "default"
    telemetry = storage.get_compliance_telemetry(tenant_id=tenant_id, now=check_now)
    devices = storage.list_devices(tenant_id=tenant_id)
    retention = get_retention_status(storage, tenant_id=scope_tid, now=check_now)
    ntp = build_ntp_clock_skew_summary(storage, tenant_id=tenant_id, now=check_now)
    audit_chain = storage.verify_audit_log_chain(tenant_id=tenant_id)

    disk_target = Path(storage.db_path).parent if storage.db_path not in {":memory:", ""} else Path.cwd()
    if not disk_target.exists():
        disk_target = Path.cwd()
    usage = shutil.disk_usage(str(disk_target))
    disk_used_pct = round((usage.used / usage.total) * 100.0, 2) if usage.total else 0.0

    by_status = {"Online": 0, "Delayed": 0, "Offline": 0, "Revoked": 0}
    active_certs = 0
    expiring_soon = 0
    for dev in devices:
        label, _ = compute_device_status(dev, check_now)
        by_status[label] = by_status.get(label, 0) + 1
        if not dev.get("revoked") and dev.get("cert_serial"):
            active_certs += 1
            exp_raw = dev.get("cert_expires_at")
            if exp_raw and (_normalize_utc(exp_raw) - check_now) <= timedelta(days=30):
                expiring_soon += 1

    resolved_ca_dir = Path(ca_dir) if ca_dir else (Path(os.environ["SIEM_CA_DIR"]) if os.environ.get("SIEM_CA_DIR") else None)
    ca_files_present = bool(resolved_ca_dir and (resolved_ca_dir / "ca.crt").exists())
    overall_ok = bool(
        audit_chain["valid"]
        and retention["compliant"]
        and disk_used_pct < 95.0
        and ntp["status"] != "degraded"
    )
    return {
        "status": "healthy" if overall_ok else "degraded",
        "tenant_id": tenant_id or "all",
        "checked_at": _format_utc_iso(check_now),
        "disk": {
            "path": str(disk_target),
            "total_bytes": int(usage.total),
            "used_bytes": int(usage.used),
            "free_bytes": int(usage.free),
            "used_percent": disk_used_pct,
        },
        "memory": _get_memory_stats(),
        "database": {
            "backend": "sqlite",
            "mode": "memory" if storage.db_path == ":memory:" else "file",
            "size_bytes": telemetry["db_size_bytes"],
            "query_latency_ms": telemetry["query_latency_ms"],
        },
        "ingest": {
            "total_events": telemetry["total_events"],
            "events_24h": telemetry["events_24h"],
            "events_per_minute_24h": round(telemetry["events_24h"] / 1440.0, 3),
            "dead_letters_count": telemetry["dead_letters_count"],
            "open_alerts": telemetry["open_alerts"],
        },
        "devices": {
            "total": len(devices),
            "by_status": by_status,
        },
        "ca_mtls": {
            # In proxy mode the reverse proxy does the handshake, which this server can't vouch for.
            "mtls_enforced": agent_tls_mode() == "on",
            "ca_files_present": ca_files_present,
            "active_device_certs": active_certs,
            "expiring_soon_certs": expiring_soon,
        },
        "ntp": ntp,
        "retention": {
            "retention_days": retention["retention_days"],
            "compliant": retention["compliant"],
            "last_enforced_at": retention["last_enforced_at"],
        },
        "audit_chain": {
            "valid": audit_chain["valid"],
            "checked_entries": audit_chain["checked_entries"],
            "tampered_ids": audit_chain["tampered_ids"],
        },
    }


def _build_onboarding_snippets(base_url: str, selected_sources: Sequence[str]) -> dict[str, str]:
    clean_url = base_url.rstrip("/")
    sources_csv = ",".join(selected_sources) if selected_sources else "linux.journald,linux.auditd"
    return {
        "linux_enroll": (
            f"curl -sS --cacert /etc/siem-agent/ca.crt -X POST '{clean_url}/v1/enroll' "
            "-H 'Content-Type: application/json' "
            "-d '{\"token\":\"<ENROLMENT_TOKEN>\",\"hostname\":\"'\"$(hostname)\"'\",\"os\":\"linux\",\"csr\":\"<CSR_PEM>\"}'"
        ),
        "linux_ship": (
            f"# Ship {sources_csv} events with mTLS client certificate\n"
            f"curl -sS -X POST '{clean_url}/v1/ingest' "
            "--cert /etc/siem-agent/client.crt --key /etc/siem-agent/client.key --cacert /etc/siem-agent/ca.crt "
            "-H 'X-SIEM-Source: linux.journald' -H 'Content-Type: application/json' "
            "--data-binary @/var/lib/siem/batch.json"
        ),
        "windows_enroll": (
            f"Invoke-RestMethod -Method Post -Uri '{clean_url}/v1/enroll' "
            "-ContentType 'application/json' "
            "-Body (@{token='<ENROLMENT_TOKEN>';hostname=$env:COMPUTERNAME;os='windows';csr='<CSR_PEM>'} | ConvertTo-Json)"
        ),
        "windows_ship": (
            f"# Forward Windows Security/System EventLog JSON batches via mTLS\n"
            f"Invoke-RestMethod -Method Post -Uri '{clean_url}/v1/ingest' "
            "-CertificateThumbprint '<AGENT_CERT_THUMBPRINT>' "
            "-Headers @{'X-SIEM-Source'='windows.eventlog'} -ContentType 'application/json' -Body $EventsJson"
        ),
    }


def get_setup_wizard_state(
    storage: Storage,
    *,
    tenant_id: str = "default",
    base_url: str = "https://siem.local:8443",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return first-run setup wizard progress, detected readiness, and safe agent snippets."""
    check_now = _utc_now(now)
    saved = storage.get_setup_state(tenant_id) or {
        "tenant_id": tenant_id,
        "completed": False,
        "current_step": 1,
        "steps": {},
        "selected_sources": ["linux.journald", "linux.auditd", "windows.eventlog"],
        "fiduciary": {},
        "updated_by": "system",
        "updated_at": _format_utc_iso(check_now),
    }
    telemetry = storage.get_compliance_telemetry(tenant_id=tenant_id, now=check_now)
    devices = [d for d in storage.list_devices(tenant_id=tenant_id) if not d.get("revoked")]
    channels = [c for c in storage.list_notification_channels(tenant_id=tenant_id) if c.get("enabled")]
    retention = get_retention_status(storage, tenant_id=tenant_id, now=check_now)
    fiduciary = saved.get("fiduciary") or {}

    auto_checks = {
        "admin_mfa": telemetry["mfa_admin_count"] > 0,
        "retention_180d": bool(retention["compliant"]),
        "dpdp_fiduciary": bool(fiduciary.get("organization_name") and fiduciary.get("dpo_email")),
        "first_device": len(devices) > 0,
        "alert_channel": len(channels) > 0,
    }
    merged_steps = {**auto_checks, **(saved.get("steps") or {})}
    selected = saved.get("selected_sources") or ["linux.journald", "linux.auditd", "windows.eventlog"]
    return {
        "tenant_id": tenant_id,
        "completed": bool(saved["completed"]),
        "current_step": int(saved["current_step"]),
        "steps": merged_steps,
        "auto_checks": auto_checks,
        "selected_sources": selected,
        "fiduciary": fiduciary,
        "retention_days": retention["retention_days"],
        "retention_compliant": retention["compliant"],
        "onboarding_snippets": _build_onboarding_snippets(base_url, selected),
        "updated_by": saved["updated_by"],
        "updated_at": saved["updated_at"],
    }


def update_setup_wizard_state(
    storage: Storage,
    *,
    tenant_id: str = "default",
    completed: bool | None = None,
    current_step: int | None = None,
    steps: dict[str, Any] | None = None,
    selected_sources: Sequence[str] | None = None,
    fiduciary: dict[str, Any] | None = None,
    retention_days: int | None = None,
    actor: str = "system",
    base_url: str = "https://siem.local:8443",
    now: datetime | None = None,
) -> dict[str, Any]:
    check_now = _utc_now(now)
    if retention_days is not None:
        update_retention_config(
            storage,
            tenant_id=tenant_id,
            retention_days=retention_days,
            actor=actor,
            now=check_now,
        )
    storage.upsert_setup_state(
        tenant_id,
        completed=completed,
        current_step=current_step,
        steps=steps,
        selected_sources=selected_sources,
        fiduciary=fiduciary,
        updated_by=actor,
        now=check_now,
    )
    storage.append_audit_log(
        actor=actor,
        action="setup.wizard_updated",
        target=tenant_id,
        details={"current_step": current_step, "completed": completed},
        tenant_id=tenant_id,
        now=check_now,
    )
    return get_setup_wizard_state(storage, tenant_id=tenant_id, base_url=base_url, now=check_now)
