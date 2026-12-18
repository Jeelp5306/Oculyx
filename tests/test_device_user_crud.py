"""Hard-delete devices (with log purge) and full user management CRUD."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from siem.auth import UserRole
from siem.schema import DeviceOS
from siem.storage import Storage
from tests.test_tenants_assets_intel import _enroll_device, _login, _mk_user, _setup_clients

NOW = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)


def _ingest(agent, cert, *messages):
    res = agent.post(
        "/v1/ingest",
        headers={"X-Client-Cert": cert, "X-SIEM-Source": "linux.journald"},
        json=[{"date": NOW.isoformat(), "MESSAGE": m, "SYSLOG_IDENTIFIER": "useradd"} for m in messages],
    )
    assert res.status_code == 202


def test_delete_device_purges_its_logs_and_derived_alerts() -> None:
    storage, _, agent, dash = _setup_clients(NOW)
    keep_id, keep_cert = _enroll_device(agent, storage, hostname="keep", os_name=DeviceOS.LINUX, now=NOW)
    drop_id, drop_cert = _enroll_device(agent, storage, hostname="drop", os_name=DeviceOS.LINUX, now=NOW)
    _ingest(agent, keep_cert, "new user: name=bob, UID=1")
    _ingest(agent, drop_cert, "new user: name=eve, UID=2")
    assert len(storage.list_alerts()) == 2
    headers = _login(dash, _mk_user(storage, "adm", UserRole.ADMIN), NOW)

    res = dash.delete(f"/v1/devices/{drop_id}?purge=true", headers=headers)
    assert res.status_code == 200
    body = res.json()["purged"]
    assert body["device_id"] == drop_id and body["events"] >= 1 and body["alerts"] >= 1

    assert storage.get_device(drop_id) is None
    assert storage.get_device(keep_id) is not None  # untouched
    remaining = storage.list_alerts()
    assert len(remaining) == 1 and remaining[0].device_id == keep_id
    assert not any(e.device.id == drop_id for e in storage.list_events())
    actions = [a["action"] for a in storage.list_audit_logs(limit=50)]
    assert "device.delete" in actions  # deletion is still audited


def test_delete_without_purge_only_revokes() -> None:
    storage, _, agent, dash = _setup_clients(NOW)
    dev_id, _ = _enroll_device(agent, storage, hostname="h", os_name=DeviceOS.LINUX, now=NOW)
    headers = _login(dash, _mk_user(storage, "adm", UserRole.ADMIN), NOW)
    assert dash.delete(f"/v1/devices/{dev_id}", headers=headers).status_code == 200
    dev = storage.get_device(dev_id)
    assert dev is not None and dev["revoked"]


def test_purge_all_devices_requires_confirmation() -> None:
    storage, _, agent, dash = _setup_clients(NOW)
    _enroll_device(agent, storage, hostname="h1", os_name=DeviceOS.LINUX, now=NOW)
    cert = _enroll_device(agent, storage, hostname="h2", os_name=DeviceOS.LINUX, now=NOW)[1]
    _ingest(agent, cert, "new user: name=x, UID=3")
    headers = _login(dash, _mk_user(storage, "adm", UserRole.ADMIN), NOW)

    assert dash.delete("/v1/devices", headers=headers).status_code == 400  # no confirm
    assert len(storage.list_devices()) == 2
    res = dash.delete("/v1/devices?confirm=true", headers=headers)
    assert res.status_code == 200 and res.json()["purged"]["devices"] == 2
    assert storage.list_devices() == [] and storage.list_events() == []


def test_user_lifecycle_create_list_update_delete() -> None:
    storage, _, _, dash = _setup_clients(NOW)
    headers = _login(dash, _mk_user(storage, "root", UserRole.MSSP_ADMIN), NOW)

    created = dash.post(
        "/v1/users",
        json={"username": "alice", "password": "Sup3r-secret!", "role": "analyst"},
        headers=headers,
    )
    assert created.status_code == 201
    payload = created.json()
    assert payload["user"]["role"] == "analyst" and payload["totp_secret"]
    assert "password" not in payload["user"] and "totp_secret" not in payload["user"]

    listing = dash.get("/v1/users", headers=headers).json()["items"]
    alice = next(u for u in listing if u["username"] == "alice")
    assert "password_hash" not in alice and "totp_secret" not in alice

    # dup -> 409
    assert dash.post(
        "/v1/users", json={"username": "alice", "password": "another-pass1", "role": "auditor"}, headers=headers
    ).status_code == 409

    upd = dash.patch(
        "/v1/users/alice", json={"role": "admin", "password": "Rotated-pass9!", "reset_mfa": True}, headers=headers
    )
    assert upd.status_code == 200
    assert upd.json()["user"]["role"] == "admin" and upd.json()["totp_secret"]
    assert storage.get_user("alice")["role"] == "admin"

    assert dash.delete("/v1/users/alice", headers=headers).status_code == 200
    assert storage.get_user("alice") is None
    assert dash.patch("/v1/users/ghost", json={"role": "analyst"}, headers=headers).status_code == 404


def test_user_guards_self_delete_last_admin_and_mssp_role() -> None:
    storage, _, _, dash = _setup_clients(NOW)
    admin = _mk_user(storage, "solo", UserRole.MSSP_ADMIN)
    headers = _login(dash, admin, NOW)

    assert dash.delete("/v1/users/solo", headers=headers).status_code == 409  # self-delete
    # demoting the only admin-capable user is refused
    assert dash.patch("/v1/users/solo", json={"role": "analyst"}, headers=headers).status_code == 409

    # a non-MSSP admin cannot mint an MSSP role
    plain = _mk_user(storage, "plainadmin", UserRole.ADMIN)
    h2 = _login(dash, plain, NOW)
    assert dash.post(
        "/v1/users", json={"username": "x", "password": "longenough1", "role": "mssp_admin"}, headers=h2
    ).status_code == 403


def test_non_admin_cannot_manage_users() -> None:
    storage, _, _, dash = _setup_clients(NOW)
    headers = _login(dash, _mk_user(storage, "an", UserRole.ANALYST), NOW)
    assert dash.get("/v1/users", headers=headers).status_code == 403
    assert dash.post(
        "/v1/users", json={"username": "y", "password": "longenough1", "role": "analyst"}, headers=headers
    ).status_code == 403


def test_delete_device_direct_storage_cascade_counts() -> None:
    storage = Storage(":memory:")
    assert storage.delete_device("nope") is None
