"""Tests for US-016: India Compliance (DPDP & CERT-In), Audit Hash Chain, Health & Setup Wizard."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pyotp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from siem.agent_api import create_agent_app
from siem.auth import UserRole, create_user
from siem.ca import InternalCA
from siem.dashboard_api import create_dashboard_app
from siem.schema import (
    Action,
    Category,
    DeviceInfo,
    DeviceOS,
    NormalizedEvent,
    Severity,
)
from siem.storage import Storage


def _mk_user(
    storage: Storage, username: str, role: UserRole, tenant_id: str = "default"
) -> dict[str, str]:
    pw = f"{username}-P@ssw0rd!"
    rec = create_user(storage, username, pw, role, tenant_id=tenant_id)
    return {"username": username, "password": pw, "totp_secret": rec["totp_secret"]}


def _login(client: TestClient, user: dict[str, str], now: datetime) -> dict[str, str]:
    client.cookies.clear()
    res = client.post(
        "/v1/auth/login",
        json={"username": user["username"], "password": user["password"]},
    )
    assert res.status_code == 200
    code = pyotp.TOTP(user["totp_secret"]).at(now)
    mfa = client.post(
        "/v1/auth/mfa",
        json={"challenge_token": res.json()["challenge_token"], "code": code},
    )
    assert mfa.status_code == 200
    return {"X-CSRF-Token": mfa.json()["csrf_token"]}


def _make_csr(hostname: str) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _enroll_device(
    storage: Storage,
    agent_client: TestClient,
    *,
    hostname: str,
    os_name: str,
    tenant_id: str = "default",
    now: datetime,
) -> tuple[str, str]:
    tok, _meta = storage.create_enrolment_token(
        tenant_id=tenant_id, ttl_seconds=3600, created_by="admin", now=now
    )
    res = agent_client.post(
        "/v1/enroll",
        json={
            "token": tok,
            "hostname": hostname,
            "os": os_name,
            "csr": _make_csr(hostname),
        },
    )
    assert res.status_code == 201
    data = res.json()
    return data["device_id"], data["certificate"]


def _setup_apps(
    clock_ref: list[datetime],
) -> tuple[Storage, InternalCA, TestClient, TestClient]:
    storage = Storage(":memory:")
    ca = InternalCA()
    agent_app = create_agent_app(storage, ca, clock=lambda: clock_ref[0], trust_client_cert_header=True)
    dash_app = create_dashboard_app(storage, clock=lambda: clock_ref[0])
    return (
        storage,
        ca,
        TestClient(agent_app),
        TestClient(dash_app, base_url="https://testserver"),
    )


def test_f41_dpdp_personal_data_severity_boost_breach_workflow_consents_and_export() -> None:
    clock = [datetime(2026, 12, 14, 7, 0, 0, tzinfo=timezone.utc)]
    storage, _, agent_client, dash_client = _setup_apps(clock)

    admin = _mk_user(storage, "dpdp_admin", UserRole.ADMIN)
    csrf = _login(dash_client, admin, clock[0])

    # Tag an asset as holding personal data with DPDP metadata
    asset_res = dash_client.post(
        "/v1/assets",
        json={
            "hostname": "pii-db-01",
            "ips": ["10.20.1.15"],
            "owner": "dpo-team@acme.in",
            "os": "linux",
            "environment": "prod",
            "criticality": 3,
            "holds_personal_data": True,
            "dpdp_metadata": {
                "purpose": "Customer KYC & billing records",
                "data_categories": ["aadhaar_ref", "email", "phone"],
                "retention_days": 365,
            },
        },
        headers=csrf,
    )
    assert asset_res.status_code == 201
    assert asset_res.json()["holds_personal_data"] is True

    # Enroll Linux agent on pii-db-01 and ingest events triggering R002 brute force
    dev_id, cert_pem = _enroll_device(
        storage, agent_client, hostname="pii-db-01", os_name="linux", now=clock[0]
    )
    headers = {
        "X-Client-Cert": cert_pem.replace("\n", "\\n"),
        "X-SIEM-Source": "linux.journald",
    }
    records = [
        {
            "__REALTIME_TIMESTAMP": str(int((clock[0] - timedelta(seconds=60 - i * 5)).timestamp() * 1_000_000)),
            "SYSLOG_IDENTIFIER": "sshd",
            "PRIORITY": "4",
            "MESSAGE": f"Failed password for invalid user alice from 203.0.113.77 port {40000 + i} ssh2",
        }
        for i in range(10)
    ]
    ing = agent_client.post("/v1/ingest", json=records, headers=headers)
    assert ing.status_code == 202
    assert ing.json()["accepted"] == 10

    # R002 baseline severity is high -> holds_personal_data=True boosts it to critical
    alerts = storage.list_alerts(tenant_id="default")
    assert len(alerts) >= 1
    r002 = next(a for a in alerts if a.rule_id == "R002")
    assert str(r002.severity) == "critical"

    # Auto-flagged DPDP breach should exist in detected state with 6h CERT-In & 72h DPB deadlines
    breaches_res = dash_client.get("/v1/compliance/dpdp/breaches")
    assert breaches_res.status_code == 200
    breaches = breaches_res.json()["items"]
    assert len(breaches) == 1
    breach = breaches[0]
    assert breach["status"] == "detected"
    assert breach["source_id"] == r002.alert_id
    assert "pii-db-01" in breach["affected_assets"]
    assert breach["certin_overdue"] is False
    assert 5 * 3600 < breach["certin_seconds_remaining"] <= 6 * 3600

    # Advance 7 hours -> CERT-In 6h deadline becomes overdue
    clock[0] = clock[0] + timedelta(hours=7)
    _login(dash_client, admin, clock[0])  # refresh session after >30m idle jump
    csrf = _login(dash_client, admin, clock[0])
    overdue_check = dash_client.get("/v1/compliance/dpdp/breaches").json()["items"][0]
    assert overdue_check["certin_overdue"] is True
    assert overdue_check["dpb_overdue"] is False

    # Progress breach workflow with custom deadline override and notifications
    patch_res = dash_client.patch(
        f"/v1/compliance/dpdp/breaches/{breach['id']}",
        json={
            "status": "principals_notified",
            "affected_principals_count": 420,
            "dpb_hours": 48,
            "notes": "Board & affected principals notified.",
        },
        headers=csrf,
    )
    assert patch_res.status_code == 200
    updated_breach = patch_res.json()
    assert updated_breach["status"] == "principals_notified"
    assert updated_breach["affected_principals_count"] == 420
    assert updated_breach["board_notified_at"] is not None
    assert updated_breach["principals_notified_at"] is not None
    assert updated_breach["certin_overdue"] is False

    # Data principal consent / rights request tracker
    c_res = dash_client.post(
        "/v1/compliance/dpdp/consents",
        json={
            "principal_ref": "citizen-1001@example.in",
            "request_type": "erasure",
            "purpose": "Marketing profile deletion",
            "due_days": 15,
        },
        headers=csrf,
    )
    assert c_res.status_code == 201
    consent = c_res.json()
    assert consent["request_type"] == "erasure"
    assert consent["sla_overdue"] is False

    c_patch = dash_client.patch(
        f"/v1/compliance/dpdp/consents/{consent['id']}",
        json={"status": "fulfilled", "details": "Erased from CRM and backups."},
        headers=csrf,
    )
    assert c_patch.status_code == 200
    assert c_patch.json()["status"] == "fulfilled"
    assert c_patch.json()["fulfilled_at"] is not None

    # DPDP Summary & Exports (json, markdown, html)
    summary = dash_client.get("/v1/compliance/dpdp/summary")
    assert summary.status_code == 200
    sdata = summary.json()
    assert sdata["inventory_summary"]["personal_data_assets"] == 1
    assert sdata["inventory"][0]["purpose"] == "Customer KYC & billing records"
    assert len(sdata["controls"]) >= 6

    exp_json = dash_client.get("/v1/compliance/dpdp/export?format=json")
    assert exp_json.status_code == 200
    assert "report_sha256" in exp_json.json()

    exp_md = dash_client.get("/v1/compliance/dpdp/export?format=markdown")
    assert exp_md.status_code == 200
    assert "DPDP Readiness Report" in exp_md.text
    assert "pii-db-01" in exp_md.text

    exp_html = dash_client.get("/v1/compliance/dpdp/export?format=html")
    assert exp_html.status_code == 200
    assert "<html>" in exp_html.text


def test_f42_certin_retention_compliant_and_non_compliant_enforcement() -> None:
    clock = [datetime(2026, 12, 14, 8, 0, 0, tzinfo=timezone.utc)]
    storage, _, _, dash_client = _setup_apps(clock)

    admin = _mk_user(storage, "ret_admin", UserRole.ADMIN)
    csrf = _login(dash_client, admin, clock[0])

    # Seed one event 200 days old and one event 10 days old
    old_ts = clock[0] - timedelta(days=200)
    new_ts = clock[0] - timedelta(days=10)
    for eid, ts in [("ev-old-200d", old_ts), ("ev-new-10d", new_ts)]:
        storage.insert_event(
            NormalizedEvent(
                event_id=eid,
                tenant_id="default",
                event_time=ts,
                ingest_time=ts,
                device=DeviceInfo(id="dev-1", hostname="srv-01", os=DeviceOS.LINUX),
                source="sshd",
                category=Category.AUTHENTICATION,
                action=Action.LOGON_FAILED,
                severity=Severity.LOW,
                message="test event",
                raw="test event",
            )
        )

    # Default retention is 180 days -> compliant: True
    ret_default = dash_client.get("/v1/compliance/retention").json()
    assert ret_default["retention_days"] == 180
    assert ret_default["compliant"] is True
    assert ret_default["expired_events"] == 1

    # Lower retention below 180 days -> compliant: False
    put_noncomp = dash_client.put(
        "/v1/compliance/retention",
        json={"retention_days": 90, "hot_days": 30, "warm_days": 60},
        headers=csrf,
    )
    assert put_noncomp.status_code == 200
    assert put_noncomp.json()["compliant"] is False
    assert put_noncomp.json()["retention_days"] == 90

    # Restore compliant retention (>= 180 days) and enforce pruning
    put_comp = dash_client.put(
        "/v1/compliance/retention",
        json={"retention_days": 180, "hot_days": 30, "warm_days": 150, "archive_enabled": True},
        headers=csrf,
    )
    assert put_comp.status_code == 200
    assert put_comp.json()["compliant"] is True

    audits_before = len(storage.list_audit_logs(limit=500))
    enf = dash_client.post("/v1/compliance/retention/enforce", headers=csrf)
    assert enf.status_code == 200
    proof = enf.json()
    assert proof["compliant"] is True
    assert proof["pruned_events"] == 1
    assert proof["retained_events"] == 1
    assert proof["audit_logs_preserved"] is True
    assert storage.get_event("ev-old-200d") is None
    assert storage.get_event("ev-new-10d") is not None
    # Audit logs must never be deleted by retention enforcement (and 1 new audit entry was added)
    assert len(storage.list_audit_logs(limit=500)) >= audits_before + 1


def test_f42_certin_countdown_report_checklist_ntp_and_audit_hash_chain_tamper() -> None:
    clock = [datetime(2026, 12, 14, 9, 0, 0, tzinfo=timezone.utc)]
    storage, _, agent_client, dash_client = _setup_apps(clock)

    admin = _mk_user(storage, "certin_admin", UserRole.ADMIN)
    csrf = _login(dash_client, admin, clock[0])

    # Enroll Linux host and ingest clock-skewed event + normal event
    dev_id, cert_pem = _enroll_device(
        storage, agent_client, hostname="app-in-01", os_name="linux", now=clock[0]
    )
    skewed_event = NormalizedEvent(
        event_id="ev-skew-1",
        tenant_id="default",
        event_time=clock[0] + timedelta(minutes=12),
        ingest_time=clock[0],
        device=DeviceInfo(id=dev_id, hostname="app-in-01", os=DeviceOS.LINUX),
        source="auditd",
        category=Category.PROCESS,
        action=Action.PROCESS_STARTED,
        severity=Severity.LOW,
        message="exec curl",
        raw="exec curl",
    )
    assert "clock_skew" in skewed_event.flags
    storage.insert_event(skewed_event)

    # Create a breach to check 6-hour CERT-In countdown & report export
    breach_res = dash_client.post(
        "/v1/compliance/dpdp/breaches",
        json={
            "title": "Suspected exfiltration on app-in-01",
            "severity": "critical",
            "affected_assets": ["app-in-01"],
            "detected_at": "2026-12-14T08:00:00Z",
        },
        headers=csrf,
    )
    assert breach_res.status_code == 201
    bid = breach_res.json()["id"]

    summary = dash_client.get("/v1/compliance/certin/summary")
    assert summary.status_code == 200
    sdata = summary.json()
    assert len(sdata["incident_categories"]) >= 10
    assert sdata["ntp"]["clock_skew_events"] == 1
    assert sdata["ntp"]["status"] == "warning"
    tracker_item = next(i for i in sdata["reporting_tracker"] if i["id"] == bid)
    assert tracker_item["overdue"] is False
    assert tracker_item["seconds_remaining"] == 5 * 3600

    # Checklist shows linux.auditd present and windows.eventlog missing
    checklist = dash_client.get("/v1/compliance/certin/checklist").json()
    by_key = {i["key"]: i for i in checklist["items"]}
    assert by_key["linux.auditd"]["status"] == "present"
    assert by_key["windows.eventlog"]["status"] == "missing"

    # Pre-filled CERT-In report export (json + markdown)
    rep_json = dash_client.get(f"/v1/compliance/certin/report/{bid}?format=json")
    assert rep_json.status_code == 200
    rdata = rep_json.json()
    assert rdata["target_id"] == bid
    assert rdata["compliance_evidence"]["audit_chain_valid"] is True
    assert "report_sha256" in rdata

    rep_md = dash_client.get(f"/v1/compliance/certin/report/{bid}?format=markdown")
    assert rep_md.status_code == 200
    assert "CERT-In 6-Hour Incident Report" in rep_md.text

    # Audit hash chain proof passes initially
    proof_ok = dash_client.get("/v1/compliance/certin/audit-proof")
    assert proof_ok.status_code == 200
    assert proof_ok.json()["valid"] is True
    assert proof_ok.json()["tampered_ids"] == []
    assert proof_ok.json()["triggers_present"] is True

    # Simulate external DB tampering: drop append-only trigger and alter row id=2
    storage._conn.execute("DROP TRIGGER IF EXISTS audit_logs_no_update")
    storage._conn.execute("UPDATE audit_logs SET action = 'tampered.action' WHERE id = 2")
    storage._conn.commit()

    proof_bad = dash_client.get("/v1/compliance/certin/audit-proof")
    assert proof_bad.status_code == 200
    pdata = proof_bad.json()
    assert pdata["valid"] is False
    assert 2 in pdata["tampered_ids"]
    assert pdata["triggers_present"] is False


def test_f43_health_setup_wizard_rbac_and_tenant_isolation() -> None:
    clock = [datetime(2026, 12, 14, 10, 0, 0, tzinfo=timezone.utc)]
    storage, _, _, dash_client = _setup_apps(clock)

    storage.create_tenant("acme", "Acme India")
    storage.create_tenant("globex", "Globex India")

    acme_admin = _mk_user(storage, "acme_admin", UserRole.TENANT_ADMIN, tenant_id="acme")
    acme_viewer = _mk_user(storage, "acme_viewer", UserRole.TENANT_VIEWER, tenant_id="acme")
    globex_admin = _mk_user(storage, "globex_admin", UserRole.TENANT_ADMIN, tenant_id="globex")
    mssp_admin = _mk_user(storage, "mssp_admin", UserRole.MSSP_ADMIN, tenant_id="default")

    # Tenant admin updates setup wizard and configures DPDP fiduciary details
    acme_csrf = _login(dash_client, acme_admin, clock[0])
    wiz_post = dash_client.post(
        "/v1/setup/wizard",
        json={
            "current_step": 4,
            "completed": True,
            "selected_sources": ["linux.journald", "windows.eventlog"],
            "retention_days": 365,
            "fiduciary": {
                "organization_name": "Acme India Pvt Ltd",
                "dpo_name": "Priya Nair",
                "dpo_email": "dpo@acme.in",
            },
        },
        headers=acme_csrf,
    )
    assert wiz_post.status_code == 200
    wdata = wiz_post.json()
    assert wdata["tenant_id"] == "acme"
    assert wdata["completed"] is True
    assert wdata["retention_days"] == 365
    assert wdata["retention_compliant"] is True
    assert wdata["auto_checks"]["dpdp_fiduciary"] is True
    assert "<ENROLMENT_TOKEN>" in wdata["onboarding_snippets"]["linux_enroll"]

    # System health endpoint returns disk, memory, db, ingest, ca_mtls, ntp, retention, audit_chain
    health_res = dash_client.get("/v1/system/health")
    assert health_res.status_code == 200
    hdata = health_res.json()
    assert hdata["status"] == "healthy"
    assert hdata["disk"]["total_bytes"] > 0
    assert hdata["database"]["backend"] == "sqlite"
    assert hdata["ca_mtls"]["mtls_enforced"] is True
    assert hdata["retention"]["retention_days"] == 365
    assert hdata["audit_chain"]["valid"] is True

    # Create a breach in acme
    acme_breach = dash_client.post(
        "/v1/compliance/dpdp/breaches",
        json={"title": "Acme PII Breach", "severity": "high"},
        headers=acme_csrf,
    )
    assert acme_breach.status_code == 201
    acme_bid = acme_breach.json()["id"]

    # Viewer cannot mutate retention, wizard, or breaches (403)
    viewer_csrf = _login(dash_client, acme_viewer, clock[0])
    assert (
        dash_client.put(
            "/v1/compliance/retention",
            json={"retention_days": 180},
            headers=viewer_csrf,
        ).status_code
        == 403
    )
    assert (
        dash_client.post(
            "/v1/compliance/dpdp/breaches",
            json={"title": "Viewer Breach"},
            headers=viewer_csrf,
        ).status_code
        == 403
    )

    # Cross-tenant isolation: globex_admin cannot query ?tenant_id=acme (403) or patch acme breach (404)
    globex_csrf = _login(dash_client, globex_admin, clock[0])
    assert dash_client.get("/v1/compliance/dpdp/summary?tenant_id=acme").status_code == 403
    assert dash_client.get("/v1/compliance/certin/summary?tenant_id=acme").status_code == 403
    assert dash_client.get("/v1/setup/wizard?tenant_id=acme").status_code == 403
    assert (
        dash_client.patch(
            f"/v1/compliance/dpdp/breaches/{acme_bid}",
            json={"status": "closed"},
            headers=globex_csrf,
        ).status_code
        == 404
    )
    assert dash_client.get(f"/v1/compliance/certin/report/{acme_bid}").status_code == 404

    # MSSP admin can switch to ?tenant_id=acme
    _login(dash_client, mssp_admin, clock[0])
    mssp_acme = dash_client.get("/v1/compliance/dpdp/summary?tenant_id=acme")
    assert mssp_acme.status_code == 200
    assert len(mssp_acme.json()["breaches"]) == 1
