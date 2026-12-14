"""Tests for US-013: Safe Query DSL, NL search (F1.4), Saved Searches, and Custom Layouts (F6.2)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pyotp
from fastapi.testclient import TestClient

from siem.auth import UserRole, create_user
from siem.dashboard_api import create_dashboard_app
from siem.schema import (
    Action,
    Category,
    DeviceInfo,
    DeviceOS,
    GroupInfo,
    NormalizedEvent,
    ProcessInfo,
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


def _ev(
    *,
    event_id: str,
    tenant_id: str = "default",
    event_time: datetime,
    device_id: str = "dev-win-1",
    hostname: str = "dc-01",
    os_name: DeviceOS = DeviceOS.WINDOWS,
    source: str = "Microsoft-Windows-Security-Auditing",
    event_code: str | None = None,
    category: Category = Category.AUTHENTICATION,
    action: Action = Action.LOGON_FAILED,
    user: str | None = None,
    target_user: str | None = None,
    src_ip: str | None = None,
    severity: Severity = Severity.MEDIUM,
    command_line: str | None = None,
    message: str = "event",
) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=event_id,
        tenant_id=tenant_id,
        event_time=event_time,
        ingest_time=event_time,
        device=DeviceInfo(id=device_id, hostname=hostname, os=os_name, tenant_id=tenant_id),
        source=source,
        event_code=event_code,
        category=category,
        action=action,
        user=user,
        target_user=target_user,
        group=GroupInfo(name="Administrators", sid="S-1-5-32-544")
        if action == Action.GROUP_MEMBER_ADDED
        else None,
        src_ip=src_ip,
        process=ProcessInfo(command_line=command_line) if command_line else None,
        severity=severity,
        message=message,
        raw=message,
    )


def _seed_events(storage: Storage, now: datetime) -> None:
    events = [
        _ev(
            event_id="e-ru-fail",
            event_time=now - timedelta(minutes=10),
            device_id="dev-lin-1",
            hostname="bastion-01",
            os_name=DeviceOS.LINUX,
            source="sshd",
            action=Action.LOGON_FAILED,
            user="alice",
            src_ip="198.51.100.42",  # RU
            severity=Severity.HIGH,
            message="Failed password for alice from 198.51.100.42",
        ),
        _ev(
            event_id="e-cn-fail",
            event_time=now - timedelta(hours=2),
            device_id="dev-win-1",
            hostname="dc-01",
            os_name=DeviceOS.WINDOWS,
            event_code="4625",
            action=Action.LOGON_FAILED,
            user="bob",
            src_ip="203.0.113.99",  # CN
            severity=Severity.MEDIUM,
            message="An account failed to log on from 203.0.113.99",
        ),
        _ev(
            event_id="e-us-ok",
            event_time=now - timedelta(days=2),
            device_id="dev-win-1",
            hostname="dc-01",
            os_name=DeviceOS.WINDOWS,
            event_code="4624",
            action=Action.LOGON_SUCCESS,
            user="carol",
            src_ip="192.0.2.50",  # US
            severity=Severity.LOW,
            message="Successful logon for carol from 192.0.2.50",
        ),
        _ev(
            event_id="e-in-fail",
            event_time=now - timedelta(minutes=25),
            device_id="dev-lin-1",
            hostname="bastion-01",
            os_name=DeviceOS.LINUX,
            source="sshd",
            action=Action.LOGON_FAILED,
            user="dave",
            src_ip="10.0.0.5",  # Internal -> Local/IN
            severity=Severity.LOW,
            message="Failed password for dave from 10.0.0.5",
        ),
        _ev(
            event_id="e-acct-new",
            event_time=now - timedelta(minutes=30),
            device_id="dev-win-1",
            hostname="dc-01",
            os_name=DeviceOS.WINDOWS,
            event_code="4720",
            category=Category.ACCOUNT,
            action=Action.ACCOUNT_CREATED,
            user="admin",
            target_user="svc-backup",
            severity=Severity.MEDIUM,
            message="New user account svc-backup created",
        ),
        _ev(
            event_id="e-priv-grp",
            event_time=now - timedelta(minutes=20),
            device_id="dev-win-1",
            hostname="dc-01",
            os_name=DeviceOS.WINDOWS,
            event_code="4732",
            category=Category.ACCOUNT,
            action=Action.GROUP_MEMBER_ADDED,
            user="admin",
            target_user="eve",
            severity=Severity.HIGH,
            message="User eve added to Administrators",
        ),
        _ev(
            event_id="e-audit-clr",
            event_time=now - timedelta(minutes=5),
            device_id="dev-win-1",
            hostname="dc-01",
            os_name=DeviceOS.WINDOWS,
            event_code="1102",
            category=Category.AUDIT,
            action=Action.AUDIT_LOG_CLEARED,
            user="mallory",
            severity=Severity.CRITICAL,
            message="The audit log was cleared",
        ),
        _ev(
            event_id="e-ps-enc",
            event_time=now - timedelta(minutes=15),
            device_id="dev-win-1",
            hostname="dc-01",
            os_name=DeviceOS.WINDOWS,
            event_code="4688",
            category=Category.PROCESS,
            action=Action.PROCESS_STARTED,
            user="bob",
            severity=Severity.CRITICAL,
            command_line="powershell.exe -EncodedCommand SQBFAFgA",
            message="Process started: powershell.exe -EncodedCommand SQBFAFgA",
        ),
        _ev(
            event_id="e-svc-7045",
            event_time=now - timedelta(days=2),
            device_id="dev-win-1",
            hostname="dc-01",
            os_name=DeviceOS.WINDOWS,
            source="Service Control Manager",
            event_code="7045",
            category=Category.PERSISTENCE,
            action=Action.SERVICE_INSTALLED,
            user="SYSTEM",
            severity=Severity.MEDIUM,
            message="A service was installed in the system",
        ),
        _ev(
            event_id="e-task-4698",
            event_time=now - timedelta(days=10),
            device_id="dev-win-1",
            hostname="dc-01",
            os_name=DeviceOS.WINDOWS,
            event_code="4698",
            category=Category.PERSISTENCE,
            action=Action.TASK_CREATED,
            user="admin",
            severity=Severity.MEDIUM,
            message="A scheduled task was created",
        ),
    ]
    storage.persist_ingest_batch(events=events, alerts=[], dead_letters=[], received_at=now)


def test_nl_search_24_phrases_accuracy(monkeypatch: Any) -> None:
    monkeypatch.delenv("SIEM_LLM_URL", raising=False)
    now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    analyst = _mk_user(storage, "analyst1", UserRole.ANALYST)
    _seed_events(storage, now)
    app = create_dashboard_app(storage, clock=lambda: now)
    client = TestClient(app, base_url="https://testserver")
    csrf = _login(client, analyst, now)

    cases: list[tuple[str, set[str], str]] = [
        ("show failed logins from outside India last 24h", {"e-ru-fail", "e-cn-fail"}, "country!=IN"),
        ("failed logins from Russia last 24h", {"e-ru-fail"}, "country=RU"),
        ("failed logins from China", {"e-cn-fail"}, "country=CN"),
        ("successful logins from US last 7 days", {"e-us-ok"}, "country=US"),
        ("critical events on windows last 1h", {"e-audit-clr", "e-ps-enc"}, "os=windows"),
        ("high severity linux events", {"e-ru-fail"}, "severity=high"),
        ("critical and high severity events last 24h", {"e-ru-fail", "e-priv-grp", "e-audit-clr", "e-ps-enc"}, "severity IN (critical, high)"),
        ("account created today", {"e-acct-new"}, "action=account_created"),
        ("privileged group added on windows", {"e-priv-grp"}, "action=group_member_added"),
        ("audit log cleared event code 1102", {"e-audit-clr"}, "event_code=1102"),
        ("powershell encoded commands", {"e-ps-enc"}, "q~powershell"),
        ("events for user bob", {"e-cn-fail", "e-ps-enc"}, "user=bob"),
        ("events from ip 203.0.113.99", {"e-cn-fail"}, "src_ip=203.0.113.99"),
        ("events on host dc-01 last 1h", {"e-acct-new", "e-priv-grp", "e-audit-clr", "e-ps-enc"}, "hostname=dc-01"),
        ("event code 4625 last 6 hours", {"e-cn-fail"}, "event_code=4625"),
        ("event code 4688 on windows", {"e-ps-enc"}, "event_code=4688"),
        ("service installed 7045 last 7 days", {"e-svc-7045"}, "event_code=7045"),
        ("scheduled task created 4698 last 30 days", {"e-task-4698"}, "event_code=4698"),
        ("events from source sshd last 15m", {"e-ru-fail"}, "source~sshd"),
        ("external ip events limit 2 oldest first", {"e-cn-fail", "e-ru-fail"}, "external_ip=true"),
        ("internal ip events on linux", {"e-in-fail"}, "external_ip=false"),
        ("medium severity events last 30 days", {"e-cn-fail", "e-acct-new", "e-svc-7045", "e-task-4698"}, "severity=medium"),
        ("events for target user svc-backup", {"e-acct-new"}, "target_user=svc-backup"),
        ("category persistence last 3 days", {"e-svc-7045"}, "category=persistence"),
    ]
    assert len(cases) >= 20

    for phrase, expected_ids, expected_dsl_substr in cases:
        resp = client.post("/v1/search/nl", json={"text": phrase}, headers=csrf)
        assert resp.status_code == 200, f"Failed for phrase={phrase!r}: {resp.text}"
        body = resp.json()
        got_ids = {ev["event_id"] for ev in body["results"]}
        assert got_ids == expected_ids, f"phrase={phrase!r} got={got_ids} expected={expected_ids} dsl={body['dsl_text']}"
        assert expected_dsl_substr in body["dsl_text"], f"phrase={phrase!r} dsl_text={body['dsl_text']}"
        assert body["source"] == "deterministic"


def test_dsl_validation_injection_rejection_and_llm(monkeypatch: Any) -> None:
    now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    analyst = _mk_user(storage, "analyst1", UserRole.ANALYST)
    _seed_events(storage, now)

    # 1. Invalid field / SQL injection in DSL field or op -> 400/422, never hits SQL
    app = create_dashboard_app(storage, clock=lambda: now)
    client = TestClient(app, base_url="https://testserver")
    csrf = _login(client, analyst, now)

    bad_field = client.post(
        "/v1/search",
        json={"dsl": {"filters": [{"field": "1=1; DROP TABLE events", "op": "eq", "value": "x"}]}},
        headers=csrf,
    )
    assert bad_field.status_code in (400, 422)

    bad_op = client.post(
        "/v1/search",
        json={"dsl": {"filters": [{"field": "severity", "op": "regex_eval", "value": "high"}]}},
        headers=csrf,
    )
    assert bad_op.status_code in (400, 422)

    # 2. SQL injection payload in value is safely parameterized and never breaks DB
    sqli_val = client.post(
        "/v1/search",
        json={"dsl": {"filters": [{"field": "user", "op": "eq", "value": "'; DROP TABLE events;--"}]}},
        headers=csrf,
    )
    assert sqli_val.status_code == 200
    assert sqli_val.json()["total"] == 0
    assert len(storage.list_events()) == 10

    # 3. NL injection / empty / fallback logging in nl_search_failures
    monkeypatch.delenv("SIEM_LLM_URL", raising=False)
    bad_nl = client.post("/v1/search/nl", json={"text": "show failed logins; DROP TABLE events"}, headers=csrf)
    assert bad_nl.status_code == 400
    empty_nl = client.post("/v1/search/nl", json={"text": "   "}, headers=csrf)
    assert empty_nl.status_code == 400
    fallback_nl = client.post("/v1/search/nl", json={"text": "show me unicorn telemetry"}, headers=csrf)
    assert fallback_nl.status_code == 200
    assert fallback_nl.json()["source"] == "fallback_q"

    failures = storage.list_nl_search_failures()
    reasons = {f["reason"] for f in failures}
    assert {"unsafe_query_syntax", "empty_query", "no_structured_match_q_fallback"}.issubset(reasons)

    # 4. Invalid LLM output is rejected with 400/422 and logged, never reaching SQL
    monkeypatch.setenv("SIEM_LLM_URL", "http://llm.local:11434")

    def _bad_llm_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"response": json.dumps({"filters": [{"field": "1=1; DROP TABLE events", "op": "eq", "value": "x"}], "time_range": "24h"})},
        )

    bad_llm_app = create_dashboard_app(
        storage,
        clock=lambda: now,
        llm_client=httpx.Client(transport=httpx.MockTransport(_bad_llm_handler)),
    )
    bad_llm_client = TestClient(bad_llm_app, base_url="https://testserver")
    csrf2 = _login(bad_llm_client, analyst, now)
    res_bad_llm = bad_llm_client.post("/v1/search/nl", json={"text": "failed logins"}, headers=csrf2)
    assert res_bad_llm.status_code in (400, 422)
    assert any(f["reason"].startswith("llm_invalid_dsl") for f in storage.list_nl_search_failures())

    # 5. Valid LLM output passes QueryDSL validation and executes
    def _good_llm_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "response": json.dumps(
                    {
                        "filters": [{"field": "event_code", "op": "eq", "value": "1102"}],
                        "time_range": "24h",
                        "limit": 10,
                        "sort": "desc",
                    }
                )
            },
        )

    good_llm_app = create_dashboard_app(
        storage,
        clock=lambda: now,
        llm_client=httpx.Client(transport=httpx.MockTransport(_good_llm_handler)),
    )
    good_llm_client = TestClient(good_llm_app, base_url="https://testserver")
    csrf3 = _login(good_llm_client, analyst, now)
    res_good_llm = good_llm_client.post("/v1/search/nl", json={"text": "cleared audit logs"}, headers=csrf3)
    assert res_good_llm.status_code == 200
    assert res_good_llm.json()["source"] == "llm"
    assert [e["event_id"] for e in res_good_llm.json()["results"]] == ["e-audit-clr"]


def test_tenant_isolation_saved_searches_and_layouts(monkeypatch: Any) -> None:
    monkeypatch.delenv("SIEM_LLM_URL", raising=False)
    now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    storage.create_tenant(tenant_id="tenant-a", name="Tenant A", now=now)
    storage.create_tenant(tenant_id="tenant-b", name="Tenant B", now=now)

    user_a = _mk_user(storage, "admin-a", UserRole.TENANT_ADMIN, tenant_id="tenant-a")
    viewer_a = _mk_user(storage, "viewer-a", UserRole.TENANT_VIEWER, tenant_id="tenant-a")
    user_b = _mk_user(storage, "admin-b", UserRole.TENANT_ADMIN, tenant_id="tenant-b")
    mssp = _mk_user(storage, "mssp1", UserRole.MSSP_ADMIN, tenant_id="default")

    ev_a = _ev(
        event_id="ev-ta-1",
        tenant_id="tenant-a",
        event_time=now - timedelta(minutes=5),
        device_id="dev-a",
        hostname="host-a",
        action=Action.LOGON_FAILED,
        user="alice",
        src_ip="198.51.100.10",
        severity=Severity.HIGH,
        message="Failed login tenant-a",
    )
    ev_b = _ev(
        event_id="ev-tb-1",
        tenant_id="tenant-b",
        event_time=now - timedelta(minutes=5),
        device_id="dev-b",
        hostname="host-b",
        action=Action.LOGON_FAILED,
        user="bob",
        src_ip="203.0.113.10",
        severity=Severity.HIGH,
        message="Failed login tenant-b",
    )
    storage.persist_ingest_batch(events=[ev_a, ev_b], alerts=[], dead_letters=[], received_at=now)

    app = create_dashboard_app(storage, clock=lambda: now)
    client = TestClient(app, base_url="https://testserver")

    # Tenant A search only sees tenant-a and rejects cross-tenant ?tenant_id=tenant-b with 403
    csrf_a = _login(client, user_a, now)
    assert (
        client.post(
            "/v1/search/nl?tenant_id=tenant-b",
            json={"text": "failed logins last 24h"},
            headers=csrf_a,
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/v1/search?tenant_id=tenant-b",
            json={"dsl": {"filters": [{"field": "action", "op": "eq", "value": "logon_failed"}], "time_range": "24h"}},
            headers=csrf_a,
        ).status_code
        == 403
    )

    res_nl_a = client.post(
        "/v1/search/nl",
        json={"text": "failed logins last 24h"},
        headers=csrf_a,
    )
    assert res_nl_a.status_code == 200
    assert [e["event_id"] for e in res_nl_a.json()["results"]] == ["ev-ta-1"]

    res_dsl_a = client.post(
        "/v1/search",
        json={"dsl": {"filters": [{"field": "action", "op": "eq", "value": "logon_failed"}], "time_range": "24h"}},
        headers=csrf_a,
    )
    assert res_dsl_a.status_code == 200
    assert [e["event_id"] for e in res_dsl_a.json()["results"]] == ["ev-ta-1"]

    # Saved searches CRUD + sharing + pin_as_widget
    ss_create = client.post(
        "/v1/saved-searches",
        json={
            "name": "External Brute Force",
            "dsl": {
                "filters": [
                    {"field": "action", "op": "eq", "value": "logon_failed"},
                    {"field": "external_ip", "op": "eq", "value": True},
                ],
                "time_range": "24h",
            },
            "shared": True,
            "pin_as_widget": True,
        },
        headers=csrf_a,
    )
    assert ss_create.status_code == 201
    ss_id = ss_create.json()["id"]
    assert ss_create.json()["pin_as_widget"] is True
    assert "external_ip=true" in ss_create.json()["dsl_text"]

    # Viewer in same tenant sees shared saved search, cannot delete someone else's
    csrf_va = _login(client, viewer_a, now)
    va_list = client.get("/v1/saved-searches")
    assert va_list.status_code == 200
    assert [s["id"] for s in va_list.json()["items"]] == [ss_id]
    del_forbidden = client.delete(f"/v1/saved-searches/{ss_id}", headers=csrf_va)
    assert del_forbidden.status_code == 403

    # Tenant B user cannot see or delete Tenant A's saved search
    csrf_b = _login(client, user_b, now)
    assert client.get("/v1/saved-searches").json()["items"] == []
    assert client.delete(f"/v1/saved-searches/{ss_id}", headers=csrf_b).status_code == 404

    # Layouts persistence (personal + shared)
    lay_put = client.put(
        "/v1/layouts",
        json={
            "name": "SOC Default",
            "shared": True,
            "layout": {
                "widgets": [
                    {"id": "w1", "type": "counter", "x": 0, "y": 0, "w": 3, "h": 2},
                    {"id": "w2", "type": "map", "x": 3, "y": 0, "w": 6, "h": 4},
                ]
            },
        },
        headers=csrf_b,
    )
    assert lay_put.status_code == 200
    lay_id = lay_put.json()["id"]
    assert lay_put.json()["tenant_id"] == "tenant-b"
    assert len(lay_put.json()["layout"]["widgets"]) == 2

    # Update same layout by id
    lay_update = client.put(
        "/v1/layouts",
        json={
            "id": lay_id,
            "name": "SOC Default",
            "shared": True,
            "layout": {"widgets": [{"id": "w1", "type": "incident_list", "x": 0, "y": 0, "w": 12, "h": 4}]},
        },
        headers=csrf_b,
    )
    assert lay_update.status_code == 200
    assert lay_update.json()["id"] == lay_id
    assert lay_update.json()["layout"]["widgets"][0]["type"] == "incident_list"
    assert len(client.get("/v1/layouts").json()["items"]) == 1

    # Tenant A cannot see Tenant B's shared layout
    csrf_a2 = _login(client, user_a, now)
    assert client.get("/v1/layouts").json()["items"] == []

    # Owner deletes saved search in Tenant A
    assert client.delete(f"/v1/saved-searches/{ss_id}", headers=csrf_a2).status_code == 200
    assert client.get("/v1/saved-searches").json()["items"] == []

    # MSSP admin can scope to tenant-b explicitly
    csrf_mssp = _login(client, mssp, now)
    res_mssp = client.post(
        "/v1/search/nl?tenant_id=tenant-b",
        json={"text": "failed logins last 24h"},
        headers=csrf_mssp,
    )
    assert res_mssp.status_code == 200
    assert [e["event_id"] for e in res_mssp.json()["results"]] == ["ev-tb-1"]
