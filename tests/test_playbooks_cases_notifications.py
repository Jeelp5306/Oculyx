"""Tests for US-015: Playbooks (F3.1), Cases & Reports (F3.2/F3.3), and Notifications (F6.4)."""

from __future__ import annotations

import hashlib
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import pyotp
from fastapi.testclient import TestClient

from siem.auth import UserRole, create_user
from siem.dashboard_api import create_dashboard_app
from siem.detection import Alert, AlertStatus, Rule, RuleStatus
from siem.incidents import group_alerts_into_incidents
from siem.notifier import sign_telegram_callback
from siem.playbooks import PlaybookAdapterRegistry, playbook_matches_trigger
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


def _seed_alert_and_incident(
    storage: Storage,
    *,
    tenant_id: str = "default",
    now: datetime,
    alert_id: str = "alt-us015-1",
    rule_id: str = "R-CUSTOM-015",
    user: str = "bob.contractor",
    src_ip: str = "203.0.113.50",
    hostname: str = "web-01",
) -> tuple[Alert, dict[str, Any]]:
    rule = Rule(
        id=rule_id,
        tenant_id=tenant_id,
        title="Suspicious External Logon",
        status=RuleStatus.ACTIVE,
        severity=Severity.HIGH,
        attack_ids=["T1078"],
        condition="category == 'authentication' and action == 'logon_failed'",
    )
    storage.upsert_rule(rule, now=now)

    ev = NormalizedEvent(
        event_id=f"ev-{alert_id}",
        tenant_id=tenant_id,
        event_time=now - timedelta(minutes=5),
        ingest_time=now - timedelta(minutes=4),
        device=DeviceInfo(id=f"dev-{tenant_id}", hostname=hostname, os=DeviceOS.LINUX, tenant_id=tenant_id),
        source="sshd",
        event_code="4625",
        category=Category.AUTHENTICATION,
        action=Action.LOGON_FAILED,
        user=user,
        src_ip=src_ip,
        severity=Severity.HIGH,
        message=f"Failed logon for {user} from {src_ip}",
        raw=f"Failed logon for {user} from {src_ip}",
    )
    storage.insert_event(ev)

    alert = Alert(
        alert_id=alert_id,
        tenant_id=tenant_id,
        rule_id=rule_id,
        rule_title="Suspicious External Logon",
        severity=Severity.HIGH,
        status=AlertStatus.NEW,
        device_id=f"dev-{tenant_id}",
        device_hostname=hostname,
        device_os=DeviceOS.LINUX,
        group_key=f"{rule_id}:{hostname}",
        user=user,
        count=1,
        first_seen=now - timedelta(minutes=5),
        last_seen=now - timedelta(minutes=5),
        attack_ids=["T1078"],
        event_ids=[ev.event_id],
    )
    storage.upsert_alert(alert)
    incidents = group_alerts_into_incidents(storage, [alert], now=now)
    return alert, incidents[0]


def test_playbook_allowlist_dry_run_approval_and_rollback() -> None:
    now = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    admin = _mk_user(storage, "admin1", UserRole.ADMIN)
    analyst = _mk_user(storage, "analyst1", UserRole.ANALYST)
    registry = PlaybookAdapterRegistry()

    app = create_dashboard_app(storage, clock=lambda: now, playbook_registry=registry)
    client = TestClient(app, base_url="https://testserver")

    # Seed a Domain Controller asset in inventory
    storage.upsert_asset(
        tenant_id="default",
        hostname="corp-auth-01",
        ips=["198.51.100.10"],
        asset_type="domain_controller",
        criticality=5,
        tags=["dc"],
        now=now,
    )

    admin_csrf = _login(client, admin, now)
    al_res = client.post(
        "/v1/playbooks/allowlist",
        headers=admin_csrf,
        json={"entity_type": "cidr", "value": "198.51.100.0/24", "reason": "Partner egress"},
    )
    assert al_res.status_code == 201
    assert client.get("/v1/playbooks/allowlist").json()["items"][0]["value"] == "198.51.100.0/24"

    analyst_csrf = _login(client, analyst, now)
    pb_ip = client.post(
        "/v1/playbooks",
        headers=analyst_csrf,
        json={
            "name": "Block Attacker IP",
            "trigger": {"rule_ids": ["R001"], "severities": ["high", "critical"]},
            "steps": [{"action": "block_ip"}],
            "auto_approve": False,
        },
    )
    assert pb_ip.status_code == 201
    pb_ip_id = pb_ip.json()["id"]
    assert playbook_matches_trigger(pb_ip.json(), rule_id="R001", severity="high")
    assert not playbook_matches_trigger(pb_ip.json(), rule_id="R002", severity="high")

    pb_user = client.post(
        "/v1/playbooks",
        headers=analyst_csrf,
        json={"name": "Disable Compromised User", "steps": [{"action": "disable_user"}]},
    ).json()
    pb_host = client.post(
        "/v1/playbooks",
        headers=analyst_csrf,
        json={"name": "Isolate Host", "steps": [{"action": "isolate_host"}]},
    ).json()

    # Safety allowlist refusals: loopback, RFC1918, configured CIDR, DC host, admin/service accounts
    for pb_id, bad_target in (
        (pb_ip_id, "127.0.0.1"),
        (pb_ip_id, "10.0.0.5"),
        (pb_ip_id, "198.51.100.42"),
        (pb_host["id"], "DC-01"),
        (pb_host["id"], "corp-auth-01"),
        (pb_user["id"], "Administrator"),
        (pb_user["id"], "ceo"),
        (pb_user["id"], "svc_backup"),
    ):
        refused = client.post(
            f"/v1/playbooks/{pb_id}/run",
            headers=analyst_csrf,
            json={"target": bad_target},
        )
        assert refused.status_code == 403, f"Expected 403 for {bad_target}, got {refused.status_code}"
        assert refused.json()["error"]["code"] == "allowlist_protected"

    # No runs should have been created for refused targets, and explicit audit entries exist
    assert client.get("/v1/playbook-runs").json()["items"] == []
    refused_audits = [
        row for row in storage.list_audit_logs(limit=50) if row["action"] == "playbook.allowlist_refused"
    ]
    assert len(refused_audits) == 8

    # Dry-run logs action without executing
    dry = client.post(
        f"/v1/playbooks/{pb_ip_id}/run",
        headers=analyst_csrf,
        json={"target": "203.0.113.99", "dry_run": True},
    )
    assert dry.status_code == 200
    assert dry.json()["status"] == "dry_run"
    assert dry.json()["dry_run"] is True
    assert "block_ip(203.0.113.99)" in dry.json()["log"][0]["result"]["would_execute"]
    assert "203.0.113.99" not in registry.blocked_ips.get("default", set())

    # Live run enters pending_approval -> approve(confirm=False) rejected -> approve(confirm=True) executes -> rollback
    queued = client.post(
        f"/v1/playbooks/{pb_ip_id}/run",
        headers=analyst_csrf,
        json={"target": "203.0.113.99"},
    )
    assert queued.status_code == 200
    run_id = queued.json()["id"]
    assert queued.json()["status"] == "pending_approval"
    assert "203.0.113.99" not in registry.blocked_ips.get("default", set())

    bad_confirm = client.post(
        f"/v1/playbook-runs/{run_id}/approve",
        headers=analyst_csrf,
        json={"confirm": False},
    )
    assert bad_confirm.status_code == 400

    approved = client.post(
        f"/v1/playbook-runs/{run_id}/approve",
        headers=analyst_csrf,
        json={"confirm": True, "comment": "Confirmed malicious scanner"},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "completed"
    assert approved.json()["approver"] == "analyst1"
    assert "203.0.113.99" in registry.blocked_ips["default"]

    rolled = client.post(
        f"/v1/playbook-runs/{run_id}/rollback",
        headers=analyst_csrf,
        json={"reason": "False alarm after verification"},
    )
    assert rolled.status_code == 200
    assert rolled.json()["status"] == "rolled_back"
    assert rolled.json()["rolled_back_by"] == "analyst1"
    assert "203.0.113.99" not in registry.blocked_ips["default"]

    # Double rollback returns 409 conflict
    rolled_again = client.post(
        f"/v1/playbook-runs/{run_id}/rollback",
        headers=analyst_csrf,
        json={},
    )
    assert rolled_again.status_code == 409


def test_cases_sla_breach_notification_fp_exclusion_and_reports() -> None:
    clock = {"now": datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)}
    storage = Storage(":memory:")
    admin = _mk_user(storage, "admin1", UserRole.ADMIN)
    analyst = _mk_user(storage, "analyst1", UserRole.ANALYST)
    sent_payloads: list[dict[str, Any]] = []

    def _transport(ch: dict[str, Any], payload: dict[str, Any], secrets: dict[str, str]) -> None:
        sent_payloads.append({"channel": ch["channel_type"], "payload": payload, "secrets": secrets})

    storage.update_tenant(
        "default",
        name="Acme Security Ops",
        branding={"company": "Acme Corp", "logo": "acme.svg"},
    )
    alert, inc = _seed_alert_and_incident(storage, now=clock["now"])
    storage.upsert_asset(
        tenant_id="default",
        hostname="web-01",
        ips=["10.20.0.15"],
        holds_personal_data=True,
        criticality=4,
        now=clock["now"],
    )

    app = create_dashboard_app(
        storage,
        clock=lambda: clock["now"],
        notification_transport=_transport,
    )
    client = TestClient(app, base_url="https://testserver")
    admin_csrf = _login(client, admin, clock["now"])

    # Configure notification channel + rule for SLA breach alerting
    ch_res = client.post(
        "/v1/notifications/channels",
        headers=admin_csrf,
        json={
            "name": "SOC Webhook",
            "channel_type": "webhook",
            "config": {"url": "https://hooks.example.test/soc", "webhook_secret": "s3cr3t"},
        },
    )
    assert ch_res.status_code == 201
    ch_id = ch_res.json()["id"]
    assert ch_res.json()["has_secrets"] is True
    assert "s3cr3t" not in str(ch_res.json())

    rule_res = client.post(
        "/v1/notifications/rules",
        headers=admin_csrf,
        json={
            "name": "Critical SLA & Alert Rule",
            "channel_id": ch_id,
            "severities": ["critical", "high"],
            "throttle_max_count": 5,
            "throttle_window_seconds": 300,
        },
    )
    assert rule_res.status_code == 201

    analyst_csrf = _login(client, analyst, clock["now"])
    case_res = client.post(
        "/v1/cases",
        headers=analyst_csrf,
        json={
            "title": "Investigate External Logon on web-01",
            "severity": "critical",
            "assignee": "analyst1",
            "incident_id": inc["id"],
            "alert_ids": [alert.alert_id],
            "tags": ["auth", "external"],
        },
    )
    assert case_res.status_code == 201
    case = case_res.json()
    assert case["sla_target_minutes"] == 60
    assert case["sla_breached"] is False

    # Add investigation note
    note_res = client.post(
        f"/v1/cases/{case['id']}/notes",
        headers=analyst_csrf,
        json={"body": "Verified contractor VPN session.", "note_type": "analysis"},
    )
    assert note_res.status_code == 201

    # Advance clock past 60m SLA -> re-auth after 30m idle timeout, check-sla marks breach & triggers notification
    clock["now"] = clock["now"] + timedelta(minutes=65)
    analyst_csrf = _login(client, analyst, clock["now"])
    sla_res = client.post("/v1/cases/check-sla", headers=analyst_csrf)
    assert sla_res.status_code == 200
    assert len(sla_res.json()["newly_breached"]) == 1
    assert sla_res.json()["newly_breached"][0]["id"] == case["id"]
    assert len(sent_payloads) == 1
    assert "SLA Breached" in sent_payloads[0]["payload"]["title"]

    # Resolve as false_positive with apply_exclusion=True -> auto-suggests & applies Rule.exclusions
    res_update = client.patch(
        f"/v1/cases/{case['id']}",
        headers=analyst_csrf,
        json={
            "status": "resolved",
            "resolution_type": "false_positive",
            "resolution_notes": "Authorized contractor test.",
            "apply_exclusion": True,
        },
    )
    assert res_update.status_code == 200
    updated_case = res_update.json()
    assert updated_case["status"] == "resolved"
    assert updated_case["sla_breached"] is True
    suggestion = updated_case["suggested_exclusion"]
    assert suggestion is not None
    assert suggestion["rule_id"] == alert.rule_id
    assert suggestion["field"] == "user"
    assert suggestion["value"] == "bob.contractor"

    rule_after = storage.get_rule(alert.rule_id, tenant_id="default")
    assert rule_after is not None
    assert {"field": "user", "value": "bob.contractor", "op": "equals"} in rule_after.exclusions

    # Close case and verify Technical, Management, and Compliance reports (<10s, valid SHA-256)
    closed = client.patch(
        f"/v1/cases/{case['id']}",
        headers=analyst_csrf,
        json={"status": "closed"},
    )
    assert closed.status_code == 200

    t0 = time.monotonic()
    rep_tech = client.get(f"/v1/cases/{case['id']}/report?template=technical&format=json")
    rep_mgmt = client.get(f"/v1/cases/{case['id']}/report?template=management&format=markdown")
    rep_comp = client.get(f"/v1/cases/{case['id']}/report?template=compliance&format=json")
    rep_html = client.get(f"/v1/cases/{case['id']}/report?template=technical&format=html")
    rep_pdf = client.get(f"/v1/cases/{case['id']}/report?template=compliance&format=pdf")
    elapsed = time.monotonic() - t0
    assert elapsed < 10.0

    assert rep_tech.status_code == 200
    tech_json = rep_tech.json()
    assert tech_json["tenant"]["name"] == "Acme Security Ops"
    assert len(tech_json["evidence_sha256"]) == 64
    assert tech_json["affected_entities"]["holds_personal_data"] is True
    assert len(tech_json["timeline"]) >= 3

    assert rep_comp.status_code == 200
    comp_json = rep_comp.json()
    assert comp_json["evidence_sha256"] == tech_json["evidence_sha256"]
    assert comp_json["compliance"]["personal_data_impacted"] is True

    assert rep_mgmt.status_code == 200
    assert "Acme Security Ops" in rep_mgmt.text
    assert tech_json["evidence_sha256"] in rep_mgmt.text

    assert rep_html.status_code == 200
    assert "<!doctype html>" in rep_html.text
    assert tech_json["evidence_sha256"] in rep_html.text

    assert rep_pdf.status_code == 200
    assert rep_pdf.headers["content-type"].startswith("application/pdf")
    assert rep_pdf.content.startswith(b"%PDF-1.4")
    assert b"%%EOF" in rep_pdf.content


def test_notifications_throttling_telegram_ack_rbac_and_tenant_isolation() -> None:
    now = datetime(2026, 12, 14, 14, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    storage.ensure_tenant("tenant-b", name="Tenant B")

    admin_a = _mk_user(storage, "admin_a", UserRole.ADMIN, tenant_id="default")
    analyst_a = _mk_user(storage, "analyst_a", UserRole.ANALYST, tenant_id="default")
    auditor_a = _mk_user(storage, "auditor_a", UserRole.AUDITOR, tenant_id="default")
    admin_b = _mk_user(storage, "admin_b", UserRole.ADMIN, tenant_id="tenant-b")

    alert_a, inc_a = _seed_alert_and_incident(storage, tenant_id="default", now=now, alert_id="alt-a1")
    _, inc_b = _seed_alert_and_incident(storage, tenant_id="tenant-b", rule_id="R-CUSTOM-015-B", now=now, alert_id="alt-b1")

    delivered: list[dict[str, Any]] = []

    def _transport(ch: dict[str, Any], payload: dict[str, Any], secrets: dict[str, str]) -> None:
        delivered.append({"channel_type": ch["channel_type"], "payload": payload, "secrets": secrets})

    app = create_dashboard_app(storage, clock=lambda: now, notification_transport=_transport)
    client = TestClient(app, base_url="https://testserver")

    # Configure Telegram channel (with encrypted bot_token + webhook_secret) + Slack + WhatsApp + Email
    csrf_a = _login(client, admin_a, now)
    tg_ch = client.post(
        "/v1/notifications/channels",
        headers=csrf_a,
        json={
            "name": "SOC Telegram",
            "channel_type": "telegram",
            "config": {
                "chat_id": "-100998877",
                "bot_token": "123456:ABC-DEF-SECRET",
                "webhook_secret": "tg-hook-secret",
            },
        },
    )
    assert tg_ch.status_code == 201
    tg_data = tg_ch.json()
    assert tg_data["has_secrets"] is True
    assert "123456:ABC-DEF-SECRET" not in str(tg_data)
    assert "tg-hook-secret" not in str(tg_data)

    for ctype, cfg in (
        ("slack", {"channel": "#soc-alerts", "url": "https://slack.example.test/hook"}),
        ("whatsapp", {"to": "+919999900000", "auth_token": "wa-secret"}),
        ("email", {"to": "soc@example.test", "smtp_password": "smtp-secret"}),
    ):
        res = client.post(
            "/v1/notifications/channels",
            headers=csrf_a,
            json={"name": f"Ch-{ctype}", "channel_type": ctype, "config": cfg},
        )
        assert res.status_code == 201
        assert "wa-secret" not in str(res.json())
        assert "smtp-secret" not in str(res.json())

    # Rule with throttle_max_count = 2 per 300s
    tg_rule = client.post(
        "/v1/notifications/rules",
        headers=csrf_a,
        json={
            "name": "High/Critical Telegram",
            "channel_id": tg_data["id"],
            "severities": ["high", "critical"],
            "throttle_max_count": 2,
            "throttle_window_seconds": 300,
        },
    )
    assert tg_rule.status_code == 201

    # Send 5 identical notifications -> 2 sent, 3 throttled
    analyst_csrf = _login(client, analyst_a, now)
    for _ in range(5):
        send_res = client.post(
            "/v1/notifications/send",
            headers=analyst_csrf,
            json={
                "title": "Brute Force Surge",
                "severity": "critical",
                "story": "50 failed logins detected",
                "target_type": "incident",
                "target_id": inc_a["id"],
                "rule_id": alert_a.rule_id,
            },
        )
        assert send_res.status_code == 200

    deliveries = client.get("/v1/notifications/deliveries").json()["items"]
    assert len(deliveries) == 5
    statuses = [d["status"] for d in deliveries]
    assert statuses.count("sent") == 2
    assert statuses.count("throttled") == 3
    assert len(delivered) == 2

    # Verify Telegram inline ack button exists and acknowledges incident when called back
    cb_data = delivered[0]["payload"]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    assert len(cb_data) <= 64

    # Tampered callback or wrong bot secret is rejected (403)
    bad_sig = client.post(
        "/v1/notifications/telegram/callback",
        headers={"X-Telegram-Bot-Api-Secret-Token": "tg-hook-secret"},
        json={"callback_query": {"data": cb_data[:-4] + "0000", "from": {"username": "mallory"}}},
    )
    assert bad_sig.status_code == 403

    bad_hdr = client.post(
        "/v1/notifications/telegram/callback",
        headers={"X-Telegram-Bot-Api-Secret-Token": "wrong-secret"},
        json={"callback_query": {"data": cb_data, "from": {"username": "mallory"}}},
    )
    assert bad_hdr.status_code == 403

    # Valid Telegram inline ack updates incident -> acknowledged
    ok_cb = client.post(
        "/v1/notifications/telegram/callback",
        headers={"X-Telegram-Bot-Api-Secret-Token": "tg-hook-secret"},
        json={"callback_query": {"data": cb_data, "from": {"username": "soc_oncall"}}},
    )
    assert ok_cb.status_code == 200
    assert ok_cb.json()["acknowledged"] is True
    assert ok_cb.json()["record"]["status"] == "acknowledged"

    # Also verify Telegram inline ack for an alert
    alert_cb = sign_telegram_callback("alert", alert_a.alert_id, "default", secret="tg-hook-secret")
    ok_alert_cb = client.post(
        "/v1/notifications/telegram/callback",
        headers={"X-Telegram-Bot-Api-Secret-Token": "tg-hook-secret"},
        json={"callback_data": alert_cb, "actor": "soc_oncall"},
    )
    assert ok_alert_cb.status_code == 200
    assert ok_alert_cb.json()["record"]["status"] == "acknowledged"

    # RBAC: read-only auditor cannot mutate playbooks, cases, or notifications
    auditor_csrf = _login(client, auditor_a, now)
    assert client.get("/v1/notifications/channels").status_code == 200
    assert (
        client.post(
            "/v1/cases",
            headers=auditor_csrf,
            json={"title": "Denied Case"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/v1/playbooks",
            headers=auditor_csrf,
            json={"name": "Denied PB", "steps": [{"action": "notify"}]},
        ).status_code
        == 403
    )

    # Tenant isolation: Tenant B admin cannot read or mutate Tenant default's resources
    analyst_csrf = _login(client, analyst_a, now)
    case_a = client.post(
        "/v1/cases",
        headers=analyst_csrf,
        json={"title": "Tenant A Private Case", "severity": "medium", "incident_id": inc_a["id"]},
    ).json()
    pb_a = client.post(
        "/v1/playbooks",
        headers=analyst_csrf,
        json={"name": "Tenant A PB", "steps": [{"action": "notify"}]},
    ).json()

    csrf_b = _login(client, admin_b, now)
    assert client.get(f"/v1/cases/{case_a['id']}").status_code == 404
    assert client.get(f"/v1/cases/{case_a['id']}?tenant_id=default").status_code == 403
    assert client.get(f"/v1/cases/{case_a['id']}/report").status_code == 404
    assert (
        client.post(
            f"/v1/playbooks/{pb_a['id']}/run",
            headers=csrf_b,
            json={"target": "203.0.113.10"},
        ).status_code
        == 404
    )
    assert client.get("/v1/notifications/channels").json()["items"] == []
    # Tenant B can manage its own case independently
    case_b = client.post(
        "/v1/cases",
        headers=csrf_b,
        json={"title": "Tenant B Case", "severity": "low", "incident_id": inc_b["id"]},
    )
    assert case_b.status_code == 201
    assert case_b.json()["sla_target_minutes"] == 4320
