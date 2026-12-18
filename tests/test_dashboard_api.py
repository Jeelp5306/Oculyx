"""Tests for dashboard query, alert workflow, device, and rule APIs (US-008)."""

from __future__ import annotations

import sqlite3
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
from siem.detection import AlertStatus, DetectionEngine, DeviceContext, DeviceType, RuleStatus
from siem.schema import (
    Action,
    Category,
    DeviceInfo,
    DeviceOS,
    NormalizedEvent,
    ProcessInfo,
    Severity,
    compute_event_id,
)
from siem.storage import Storage


def _setup_env() -> tuple[Storage, list[datetime], TestClient, dict[str, dict[str, str]]]:
    clock_box = [datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)]
    storage = Storage(":memory:")
    app = create_dashboard_app(storage, clock=lambda: clock_box[0])
    users: dict[str, dict[str, str]] = {}
    for username, role in (
        ("admin1", UserRole.ADMIN),
        ("analyst1", UserRole.ANALYST),
        ("auditor1", UserRole.AUDITOR),
    ):
        password = f"{username}-P@ssw0rd!"
        created = create_user(storage, username, password, role)
        users[username] = {
            "username": username,
            "password": password,
            "role": str(role),
            "totp_secret": created["totp_secret"],
        }
    client = TestClient(app, base_url="https://testserver")
    return storage, clock_box, client, users


def _login(client: TestClient, user: dict[str, str], now: datetime) -> dict[str, str]:
    client.cookies.clear()
    login_res = client.post(
        "/v1/auth/login",
        json={"username": user["username"], "password": user["password"]},
    )
    assert login_res.status_code == 200
    code = pyotp.TOTP(user["totp_secret"]).at(now)
    mfa_res = client.post(
        "/v1/auth/mfa",
        json={"challenge_token": login_res.json()["challenge_token"], "code": code},
    )
    assert mfa_res.status_code == 200
    return {"X-CSRF-Token": mfa_res.json()["csrf_token"]}


def _make_event(
    *,
    device_id: str,
    hostname: str,
    os: DeviceOS,
    event_time: datetime,
    ingest_time: datetime | None = None,
    source: str = "Security",
    event_code: str | None = "4625",
    category: Category = Category.AUTHENTICATION,
    action: Action = Action.LOGON_FAILED,
    user: str | None = "jdoe",
    target_user: str | None = None,
    src_ip: str | None = "10.0.0.15",
    severity: Severity = Severity.LOW,
    command_line: str | None = None,
    message: str = "Authentication event",
    raw: str = '{"EventID":4625}',
    key: str = "1",
) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=compute_event_id(device_id, source, key, event_time),
        event_time=event_time,
        ingest_time=ingest_time or event_time,
        device=DeviceInfo(id=device_id, hostname=hostname, os=os),
        source=source,
        event_code=event_code,
        category=category,
        action=action,
        user=user,
        target_user=target_user,
        src_ip=src_ip,
        process=ProcessInfo(command_line=command_line) if command_line is not None else None,
        severity=severity,
        message=message,
        raw=raw,
    )


def test_t09_alert_grouping_workflow_optimistic_locking_and_detail() -> None:
    storage, now, client, users = _setup_env()
    storage.create_device(
        device_id="dev-0001", hostname="dc-01", os=DeviceOS.WINDOWS, is_crown_jewel=False, now=now[0]
    )
    engine = DetectionEngine(rules=storage.list_rules())
    ctx = DeviceContext(id="dev-0001", hostname="dc-01", os=DeviceOS.WINDOWS)

    events: list[NormalizedEvent] = []
    alerts_by_id: dict[str, Any] = {}
    for idx in range(50):
        ev = _make_event(
            device_id="dev-0001",
            hostname="dc-01",
            os=DeviceOS.WINDOWS,
            event_time=now[0] + timedelta(seconds=idx),
            source="Security",
            event_code="1102",
            category=Category.AUDIT,
            action=Action.AUDIT_LOG_CLEARED,
            user="attacker",
            severity=Severity.CRITICAL,
            message=f"Audit log cleared #{idx}",
            raw=f"<Event><EventID>1102</EventID><Seq>{idx}</Seq></Event>",
            key=f"rec-{idx}",
        )
        res = engine.process_event(ev, device_context=ctx)
        events.append(res.event)
        for alert in res.alerts:
            alerts_by_id[alert.alert_id] = alert

    storage.persist_ingest_batch(
        events=events, alerts=list(alerts_by_id.values()), dead_letters=[], received_at=now[0]
    )

    analyst_headers = _login(client, users["analyst1"], now[0])
    alerts_res = client.get("/v1/alerts", params={"status": "new", "device_id": "dev-0001"})
    assert alerts_res.status_code == 200
    body = alerts_res.json()
    assert body["counts"] == {"critical": 1, "high": 0, "medium": 0, "low": 0}
    assert len(body["items"]) == 1
    alert = body["items"][0]
    assert alert["count"] == 50
    assert alert["version"] == 1
    alert_id = alert["alert_id"]

    # Detail endpoint includes rule metadata, ATT&CK tags, history, and related events.
    detail_res = client.get(f"/v1/alerts/{alert_id}")
    assert detail_res.status_code == 200
    detail = detail_res.json()
    assert detail["rule"]["id"] == "R001"
    assert "T1685.005" in detail["attack_ids"]
    assert len(detail["related_events"]) == 50
    assert detail["history"] == []

    assert client.get("/v1/alerts/alt-does-not-exist").status_code == 404

    # Auditor cannot mutate alerts.
    auditor_headers = _login(client, users["auditor1"], now[0])
    assert (
        client.patch(
            f"/v1/alerts/{alert_id}",
            json={"version": 1, "status": "acknowledged"},
            headers=auditor_headers,
        ).status_code
        == 403
    )

    # Analyst acknowledges with comment + assignee.
    analyst_headers = _login(client, users["analyst1"], now[0])
    ack_res = client.patch(
        f"/v1/alerts/{alert_id}",
        json={
            "version": 1,
            "status": "acknowledged",
            "assignee": "analyst1",
            "comment": "Investigating dc-01 event log clear",
        },
        headers=analyst_headers,
    )
    assert ack_res.status_code == 200
    ack_body = ack_res.json()
    assert ack_body["version"] == 2
    assert ack_body["status"] == "acknowledged"
    assert ack_body["assignee"] == "analyst1"
    assert len(ack_body["history"]) == 1

    # Stale version -> 409 Conflict.
    conflict_res = client.patch(
        f"/v1/alerts/{alert_id}",
        json={"version": 1, "status": "closed", "reason": "Late update"},
        headers=analyst_headers,
    )
    assert conflict_res.status_code == 409
    assert conflict_res.json()["error"]["code"] == "version_conflict"

    # Closing or marking false_positive without reason -> 400.
    for target_status in ("closed", "false_positive"):
        missing_reason = client.patch(
            f"/v1/alerts/{alert_id}",
            json={"version": 2, "status": target_status, "reason": "   "},
            headers=analyst_headers,
        )
        assert missing_reason.status_code == 400
        assert missing_reason.json()["error"]["code"] == "reason_required"

    # Valid false_positive transition updates version and history.
    fp_res = client.patch(
        f"/v1/alerts/{alert_id}",
        json={
            "version": 2,
            "status": "false_positive",
            "reason": "Approved lab maintenance CHG-12",
        },
        headers=analyst_headers,
    )
    assert fp_res.status_code == 200
    fp_body = fp_res.json()
    assert fp_body["version"] == 3
    assert fp_body["status"] == "false_positive"
    assert len(fp_body["history"]) == 2
    assert fp_body["history"][-1]["reason"] == "Approved lab maintenance CHG-12"

    # Audit trail recorded alert updates.
    _login(client, users["auditor1"], now[0])
    audit_actions = [item["action"] for item in client.get("/v1/audit").json()["items"]]
    assert audit_actions.count("alert.update") == 2


def test_t10_stats_match_stored_events_and_alerts() -> None:
    storage, now, client, users = _setup_env()
    t0 = now[0]
    d1 = storage.create_device(
        device_id="dev-0001", hostname="web-01", os=DeviceOS.LINUX, now=t0 - timedelta(minutes=1)
    )
    storage.update_device_heartbeat(d1["id"], agent_version="1.0.0", now=t0 - timedelta(seconds=30))
    d2 = storage.create_device(
        device_id="dev-0002", hostname="win-01", os=DeviceOS.WINDOWS, now=t0 - timedelta(minutes=10)
    )
    storage.update_device_heartbeat(d2["id"], agent_version="1.0.0", now=t0 - timedelta(minutes=10))
    d3 = storage.create_device(
        device_id="dev-0003", hostname="old-01", os=DeviceOS.LINUX, now=t0 - timedelta(days=1)
    )
    storage.revoke_device(d3["id"], actor="admin1", now=t0 - timedelta(hours=1))

    engine = DetectionEngine(rules=storage.list_rules())
    samples = [
        _make_event(
            device_id="dev-0001",
            hostname="web-01",
            os=DeviceOS.LINUX,
            event_time=t0 - timedelta(hours=2),
            severity=Severity.LOW,
            key="e1",
        ),
        _make_event(
            device_id="dev-0001",
            hostname="web-01",
            os=DeviceOS.LINUX,
            event_time=t0 - timedelta(hours=2, minutes=-5),
            severity=Severity.MEDIUM,
            action=Action.ACCOUNT_CREATED,
            category=Category.ACCOUNT,
            target_user="svc",
            key="e2",
        ),
        _make_event(
            device_id="dev-0002",
            hostname="win-01",
            os=DeviceOS.WINDOWS,
            event_time=t0 - timedelta(minutes=20),
            source="Security",
            event_code="1102",
            category=Category.AUDIT,
            action=Action.AUDIT_LOG_CLEARED,
            severity=Severity.CRITICAL,
            key="e3",
        ),
        _make_event(
            device_id="dev-0002",
            hostname="win-01",
            os=DeviceOS.WINDOWS,
            event_time=t0 - timedelta(minutes=15),
            source="Security",
            event_code="4688",
            category=Category.PROCESS,
            action=Action.PROCESS_STARTED,
            command_line="powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
            severity=Severity.HIGH,
            key="e4",
        ),
        # Outside [from, to] range — must not be counted.
        _make_event(
            device_id="dev-0001",
            hostname="web-01",
            os=DeviceOS.LINUX,
            event_time=t0 - timedelta(days=3),
            severity=Severity.CRITICAL,
            key="e-old",
        ),
    ]
    alerts: dict[str, Any] = {}
    processed: list[NormalizedEvent] = []
    for ev in samples:
        res = engine.process_event(ev)
        processed.append(res.event)
        for a in res.alerts:
            alerts[a.alert_id] = a
    storage.persist_ingest_batch(
        events=processed, alerts=list(alerts.values()), dead_letters=[], received_at=t0
    )

    _login(client, users["auditor1"], t0)
    from_iso = (t0 - timedelta(hours=6)).isoformat().replace("+00:00", "Z")
    to_iso = t0.isoformat().replace("+00:00", "Z")
    res = client.get("/v1/stats", params={"from": from_iso, "to": to_iso})
    assert res.status_code == 200
    stats = res.json()

    assert stats["severity_counts"] == {"critical": 1, "high": 1, "medium": 1, "low": 1}
    assert sum(b["critical"] + b["high"] + b["medium"] + b["low"] for b in stats["events_over_time"]) == 4
    assert stats["top_devices"][0]["device_id"] == "dev-0002"
    assert stats["device_health"]["by_status"] == {
        "Online": 1,
        "Delayed": 0,
        "Offline": 1,
        "Revoked": 1,
    }
    assert stats["device_health"]["by_os"]["linux"]["Online"] == 1
    assert stats["device_health"]["by_os"]["linux"]["Revoked"] == 1
    assert stats["device_health"]["by_os"]["windows"]["Offline"] == 1
    # Latest open Critical/High alerts exclude Medium R004 alert.
    assert [a["rule_id"] for a in stats["latest_alerts"]] == ["R006", "R001"]

    # Invalid range -> 400.
    assert client.get("/v1/stats", params={"from": to_iso, "to": from_iso}).status_code == 400


def test_t11_and_s02_event_search_filters_cursor_pagination_and_plain_text_q() -> None:
    storage, now, client, users = _setup_env()
    t0 = now[0]

    batch = [
        _make_event(
            device_id="dev-0001",
            hostname="web-01",
            os=DeviceOS.LINUX,
            event_time=t0 - timedelta(minutes=10),
            source="sshd",
            event_code=None,
            user="Alice",
            src_ip="192.0.2.10",
            severity=Severity.HIGH,
            message="Failed password for Alice 100% literal",
            raw="sshd: Failed password for Alice 100% literal _test",
            key="1",
        ),
        _make_event(
            device_id="dev-0001",
            hostname="web-01",
            os=DeviceOS.LINUX,
            event_time=t0 - timedelta(minutes=8),
            source="sshd",
            event_code=None,
            user="Alice",
            src_ip="192.0.2.10",
            severity=Severity.HIGH,
            message="Failed password for Alice second try",
            raw="sshd: Failed password for Alice second try",
            key="2",
        ),
        _make_event(
            device_id="dev-0001",
            hostname="web-01",
            os=DeviceOS.LINUX,
            event_time=t0 - timedelta(minutes=6, microseconds=500000),
            source="sshd",
            event_code=None,
            user="alice",
            src_ip="192.0.2.10",
            severity=Severity.HIGH,
            message="Failed password for alice third try",
            raw="sshd: Failed password for alice third try",
            key="3",
        ),
        _make_event(
            device_id="dev-0002",
            hostname="win-01",
            os=DeviceOS.WINDOWS,
            event_time=t0 - timedelta(minutes=4),
            source="Security",
            event_code="4624",
            action=Action.LOGON_SUCCESS,
            user="bob",
            src_ip="198.51.100.7",
            severity=Severity.LOW,
            message="An account was successfully logged on.",
            raw='<Event><EventID>4624</EventID><Data>{"query":{"match_all":{}}}</Data></Event>',
            key="4",
        ),
    ]
    storage.persist_ingest_batch(events=batch, alerts=[], dead_letters=[], received_at=t0)

    _login(client, users["analyst1"], t0)
    from_iso = (t0 - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    to_iso = t0.isoformat().replace("+00:00", "Z")

    # Missing required from/to -> 400.
    assert client.get("/v1/events").status_code == 400

    # Combined filters (T-11) + cursor pagination with limit=2 across 3 matching events.
    page1 = client.get(
        "/v1/events",
        params={
            "from": from_iso,
            "to": to_iso,
            "severity": "high",
            "os": "linux",
            "device_id": "dev-0001",
            "user": "ALICE",
            "src_ip": "192.0.2.10",
            "limit": 2,
        },
    )
    assert page1.status_code == 200
    p1 = page1.json()
    assert len(p1["items"]) == 2
    assert p1["next_cursor"] is not None

    page2 = client.get(
        "/v1/events",
        params={
            "from": from_iso,
            "to": to_iso,
            "severity": "high",
            "os": "linux",
            "device_id": "dev-0001",
            "user": "ALICE",
            "src_ip": "192.0.2.10",
            "limit": 2,
            "cursor": p1["next_cursor"],
        },
    )
    assert page2.status_code == 200
    p2 = page2.json()
    assert len(p2["items"]) == 1
    assert p2["next_cursor"] is None
    returned_ids = [ev["event_id"] for ev in p1["items"] + p2["items"]]
    assert returned_ids == [batch[2].event_id, batch[1].event_id, batch[0].event_id]

    # GET /v1/events/{id} returns full event including raw; 404 when missing.
    single = client.get(f"/v1/events/{batch[0].event_id}")
    assert single.status_code == 200
    assert single.json()["raw"] == batch[0].raw
    assert client.get("/v1/events/missing-id").status_code == 404

    # S-02: Injection strings & LIKE wildcards in `q` behave strictly as literal plain text.
    sqli = client.get("/v1/events", params={"from": from_iso, "to": to_iso, "q": "' OR 1=1 --"})
    assert sqli.status_code == 200
    assert sqli.json()["items"] == []

    wildcard_pct = client.get("/v1/events", params={"from": from_iso, "to": to_iso, "q": "100%"})
    assert wildcard_pct.status_code == 200
    assert [e["event_id"] for e in wildcard_pct.json()["items"]] == [batch[0].event_id]

    wildcard_under = client.get("/v1/events", params={"from": from_iso, "to": to_iso, "q": "_test"})
    assert wildcard_under.status_code == 200
    assert [e["event_id"] for e in wildcard_under.json()["items"]] == [batch[0].event_id]

    opensearch_json = client.get(
        "/v1/events",
        params={"from": from_iso, "to": to_iso, "q": '{"query":{"match_all":{}}}'},
    )
    assert opensearch_json.status_code == 200
    assert [e["event_id"] for e in opensearch_json.json()["items"]] == [batch[3].event_id]

    # Invalid cursor -> 400.
    assert (
        client.get(
            "/v1/events", params={"from": from_iso, "to": to_iso, "cursor": "not-valid-base64!"}
        ).status_code
        == 400
    )


def test_t12_device_tokens_device_health_and_silent_device_alert() -> None:
    storage, now, client, users = _setup_env()
    ca = InternalCA(now=now[0])
    agent_client = TestClient(create_agent_app(storage, ca, clock=lambda: now[0], trust_client_cert_header=True))

    # Non-admins cannot mint enrolment tokens.
    analyst_headers = _login(client, users["analyst1"], now[0])
    assert (
        client.post("/v1/devices/tokens", json={}, headers=analyst_headers).status_code == 403
    )

    # Admin mints token -> 201, raw token not in audit_logs.
    admin_headers = _login(client, users["admin1"], now[0])
    assert client.post("/v1/devices/tokens", json={}).status_code == 403  # CSRF required
    tok_res = client.post(
        "/v1/devices/tokens",
        json={"device_type": "server", "is_crown_jewel": True},
        headers=admin_headers,
    )
    assert tok_res.status_code == 201
    tok_body = tok_res.json()
    raw_token = tok_body["token"]
    assert tok_body["expires_at"]

    audit_dump = str(
        storage._conn.execute("SELECT action, details_json FROM audit_logs").fetchall()
    )
    assert raw_token not in audit_dump

    # Agent uses minted token to enroll, then sends heartbeat and 2 recent events.
    key = ec.generate_private_key(ec.SECP256R1())
    csr_pem = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app-01")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode("utf-8")
    )
    enroll = agent_client.post(
        "/v1/enroll",
        json={"token": raw_token, "csr": csr_pem, "hostname": "app-01", "os": "linux"},
    )
    assert enroll.status_code == 201
    dev_id = enroll.json()["device_id"]
    storage.update_device_heartbeat(dev_id, agent_version="1.2.3", now=now[0])
    for idx in range(3):
        storage.insert_event(
            _make_event(
                device_id=dev_id,
                hostname="app-01",
                os=DeviceOS.LINUX,
                event_time=now[0] - timedelta(seconds=10 + idx),
                key=f"hb-{idx}",
            )
        )

    dev_online = client.get("/v1/devices").json()["items"][0]
    assert dev_online["status"] == "Online"
    assert dev_online["silent"] is False
    assert dev_online["events_per_minute"] == 3.0
    assert dev_online["agent_version"] == "1.2.3"
    assert dev_online["is_crown_jewel"] is True

    # Advance 3 min -> Delayed.
    now[0] += timedelta(minutes=3)
    assert client.get("/v1/devices").json()["items"][0]["status"] == "Delayed"

    # Advance past 5 min server threshold -> Offline, silent=True, and R008 alert created once (T-12).
    now[0] += timedelta(minutes=3)
    # Re-login since 6 min is still inside 30m idle timeout, session still valid!
    silent_res = client.get("/v1/devices")
    assert silent_res.status_code == 200
    dev_offline = silent_res.json()["items"][0]
    assert dev_offline["status"] == "Offline"
    assert dev_offline["silent"] is True

    # Polling GET /v1/devices again must NOT inflate R008 alert count.
    client.get("/v1/devices")
    alerts = client.get("/v1/alerts", params={"device_id": dev_id}).json()["items"]
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "R008"
    assert alerts[0]["severity"] == "high"  # crown-jewel escalation (medium -> high)
    assert alerts[0]["count"] == 1


def test_t16_custom_rules_crud_replay_and_audit() -> None:
    storage, now, client, users = _setup_env()
    _login(client, users["analyst1"], now[0])

    # Built-in rules R001..R008 listed for all roles.
    rules_res = client.get("/v1/rules")
    assert rules_res.status_code == 200
    rule_ids = {r["id"] for r in rules_res.json()["items"]}
    assert {f"R00{i}" for i in range(1, 9)}.issubset(rule_ids)
    initial_version = rules_res.json()["rules_version"]

    # Analyst cannot create/edit rules (403), but CAN replay sample events via POST /v1/rules/test.
    analyst_headers = _login(client, users["analyst1"], now[0])
    sample_rule = {
        "title": "Suspicious curl pipe",
        "severity": "high",
        "attack": ["T1059.004"],
        "condition": 'action = process_started AND process.command_line CONTAINS "curl | sh"',
        "group_by": ["device"],
    }
    assert (
        client.post("/v1/rules", json=sample_rule, headers=analyst_headers).status_code == 403
    )

    sample_events = [
        _make_event(
            device_id="dev-0001",
            hostname="web-01",
            os=DeviceOS.LINUX,
            event_time=now[0],
            source="auditd",
            category=Category.PROCESS,
            action=Action.PROCESS_STARTED,
            command_line="bash -c 'curl | sh'",
            key="match-1",
        ).model_dump(mode="json"),
        _make_event(
            device_id="dev-0001",
            hostname="web-01",
            os=DeviceOS.LINUX,
            event_time=now[0] + timedelta(seconds=1),
            source="auditd",
            category=Category.PROCESS,
            action=Action.PROCESS_STARTED,
            command_line="ls -la",
            key="no-match",
        ).model_dump(mode="json"),
    ]

    replay_res = client.post(
        "/v1/rules/test",
        json={"rule": sample_rule, "events": sample_events, "is_crown_jewel": True},
        headers=analyst_headers,
    )
    assert replay_res.status_code == 200
    replay_body = replay_res.json()
    assert replay_body["matched_count"] == 1
    assert replay_body["alerts"][0]["severity"] == "critical"
    # Replay must NOT persist alerts or rules.
    assert storage.list_alerts() == []
    assert storage.get_rule("TEST-RULE") is None

    # Admin creates custom rule, invalid condition returns 400, duplicate ID returns 409.
    admin_headers = _login(client, users["admin1"], now[0])
    bad_rule = client.post(
        "/v1/rules",
        json={**sample_rule, "id": "C001", "condition": "bad_op ==="},
        headers=admin_headers,
    )
    assert bad_rule.status_code == 400

    created = client.post(
        "/v1/rules",
        json={**sample_rule, "id": "C001", "status": "testing"},
        headers=admin_headers,
    )
    assert created.status_code == 201
    assert created.json()["id"] == "C001"
    assert created.json()["version"] == 1
    assert storage.rules_version == initial_version + 1

    assert (
        client.post(
            "/v1/rules", json={**sample_rule, "id": "C001"}, headers=admin_headers
        ).status_code
        == 409
    )

    # Admin activates, then disables rule C001.
    activated = client.patch(
        "/v1/rules/C001",
        json={"status": "active", "severity": "critical"},
        headers=admin_headers,
    )
    assert activated.status_code == 200
    assert activated.json()["status"] == "active"
    assert activated.json()["version"] == 2

    disabled = client.patch(
        "/v1/rules/C001",
        json={"status": "disabled"},
        headers=admin_headers,
    )
    assert disabled.status_code == 200
    assert disabled.json()["status"] == "disabled"
    assert disabled.json()["version"] == 3
    assert storage.rules_version == initial_version + 3

    # Audit log captures rule.create and rule.update.
    _login(client, users["auditor1"], now[0])
    audit_actions = [item["action"] for item in client.get("/v1/audit").json()["items"]]
    assert "rule.create" in audit_actions
    assert audit_actions.count("rule.update") == 2
