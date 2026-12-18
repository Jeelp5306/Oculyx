"""Regressions: triage survives ingest, tenants cannot overwrite each other, MFA guesses lock out."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pyotp
import pytest
from fastapi.testclient import TestClient

from siem.auth import UserRole
from siem.detection import AlertStatus
from siem.schema import DeviceOS
from siem.storage import TenantOwnershipError
from tests.test_tenants_assets_intel import _enroll_device, _login, _mk_user, _setup_clients

NOW = datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc)
SIGMA_ID = "11111111-2222-3333-4444-555555555555"
SIGMA_YAML = f"""title: Shared community rule
id: {SIGMA_ID}
logsource:
  product: linux
detection:
  sel:
    message|contains: evil
  condition: sel
"""


def _ingest(agent: TestClient, cert: str, *messages: str, program: str = "useradd") -> None:
    res = agent.post(
        "/v1/ingest",
        headers={"X-Client-Cert": cert, "X-SIEM-Source": "linux.journald"},
        json=[
            {"date": NOW.isoformat(), "MESSAGE": m, "SYSLOG_IDENTIFIER": program} for m in messages
        ],
    )
    assert res.status_code == 202


@pytest.mark.parametrize("closing", [AlertStatus.FALSE_POSITIVE, AlertStatus.CLOSED])
def test_closed_alert_stays_closed_and_next_match_opens_a_new_one(closing: AlertStatus) -> None:
    storage, _, agent, _ = _setup_clients(NOW)
    _, cert = _enroll_device(agent, storage, hostname="h1", os_name=DeviceOS.LINUX, now=NOW)
    _ingest(agent, cert, "new user: name=bob, UID=1")
    first = storage.list_alerts()[0]
    storage.update_alert(
        first.alert_id, version=1, status=closing, assignee="asha", reason="onboarding", actor="asha"
    )
    triaged = storage.get_alert(first.alert_id)

    _ingest(agent, cert, "new user: name=bob, UID=2")

    assert storage.get_alert(first.alert_id) == triaged
    others = [a for a in storage.list_alerts() if a.alert_id != first.alert_id]
    assert [a.status for a in others] == [AlertStatus.NEW]


def test_acknowledged_alert_keeps_triage_while_counting_new_events() -> None:
    storage, _, agent, _ = _setup_clients(NOW)
    _, cert = _enroll_device(agent, storage, hostname="h1", os_name=DeviceOS.LINUX, now=NOW)
    _ingest(agent, cert, "new user: name=bob, UID=1")
    first = storage.list_alerts()[0]
    storage.update_alert(
        first.alert_id, version=1, status=AlertStatus.ACKNOWLEDGED, assignee="asha", actor="asha"
    )

    _ingest(agent, cert, "new user: name=bob, UID=2", "new user: name=bob, UID=3")

    [after] = storage.list_alerts()
    assert (after.status, after.assignee, after.version) == (AlertStatus.ACKNOWLEDGED, "asha", 2)
    assert [h.actor for h in after.history] == ["asha"]
    assert after.count == 3


def test_triage_landing_mid_ingest_is_not_overwritten() -> None:
    """A write from a stale in-memory alert must not touch analyst-owned columns."""
    storage, _, agent, _ = _setup_clients(NOW)
    _, cert = _enroll_device(agent, storage, hostname="h1", os_name=DeviceOS.LINUX, now=NOW)
    _ingest(agent, cert, "new user: name=bob, UID=1")
    stale = storage.list_alerts()[0]
    storage.update_alert(
        stale.alert_id, version=1, status=AlertStatus.CLOSED, reason="done", actor="asha"
    )
    stale.count = 9
    storage.persist_ingest_batch(events=[], alerts=[stale], dead_letters=[])

    after = storage.get_alert(stale.alert_id)
    assert after is not None
    assert (after.status, after.reason, after.version, after.count) == (
        AlertStatus.CLOSED, "done", 2, 9,
    )


def test_two_tenants_importing_the_same_sigma_rule_both_keep_detecting() -> None:
    storage, _, agent, dash = _setup_clients(NOW)
    certs = {}
    for tid in ("ta", "tb"):
        storage.create_tenant(tid, tid)
        _, certs[tid] = _enroll_device(
            agent, storage, hostname=f"h-{tid}", os_name=DeviceOS.LINUX, tenant_id=tid, now=NOW
        )
        headers = _login(dash, _mk_user(storage, f"admin-{tid}", UserRole.TENANT_ADMIN, tid), NOW)
        for _ in range(2):  # re-import must update in place, not duplicate
            res = dash.post("/v1/rules/sigma/import", json={"yaml": SIGMA_YAML}, headers=headers)
            assert res.status_code == 200
        owned = [r for r in storage.list_rules(tenant_id=tid) if not r.builtin]
        assert len(owned) == 1 and owned[0].tenant_id == tid

    for tid, cert in certs.items():
        _ingest(agent, cert, "evil thing", program="app")
        assert len(storage.list_alerts(tenant_id=tid)) == 1


def test_sigma_import_cannot_replace_a_builtin_rule() -> None:
    storage, _, _, dash = _setup_clients(NOW)
    headers = _login(dash, _mk_user(storage, "adm", UserRole.ADMIN), NOW)
    before = storage.get_rule("R001")
    yaml = SIGMA_YAML.replace(SIGMA_ID, "R001")
    assert dash.post("/v1/rules/sigma/import", json={"yaml": yaml}, headers=headers).status_code == 200
    assert storage.get_rule("R001") == before


def test_client_supplied_ids_cannot_overwrite_another_tenants_records() -> None:
    storage, _, _, dash = _setup_clients(NOW)
    for tid in ("ta", "tb"):
        storage.create_tenant(tid, tid)
    admin_a = _mk_user(storage, "a", UserRole.TENANT_ADMIN, "ta")
    admin_b = _mk_user(storage, "b", UserRole.TENANT_ADMIN, "tb")

    playbook = {"name": "mine", "steps": [{"action": "block_ip"}]}
    channel = {"name": "mine", "channel_type": "webhook", "config": {"url": "http://x.test"}}
    layout = {"name": "mine", "layout": {}}
    headers = _login(dash, admin_a, NOW)
    pb_id = dash.post("/v1/playbooks", json=playbook, headers=headers).json()["id"]
    ch_id = dash.post("/v1/notifications/channels", json=channel, headers=headers).json()["id"]
    rule = {"name": "mine", "channel_id": ch_id}
    nr_id = dash.post("/v1/notifications/rules", json=rule, headers=headers).json()["id"]
    lay_id = dash.put("/v1/layouts", json=layout, headers=headers).json()["id"]
    # The owner can still update by ID.
    res = dash.post("/v1/playbooks", json={**playbook, "id": pb_id}, headers=headers)
    assert res.status_code == 201

    headers = _login(dash, admin_b, NOW)
    b_ch = dash.post("/v1/notifications/channels", json=channel, headers=headers).json()["id"]
    attempts = [
        dash.post("/v1/playbooks", json={**playbook, "id": pb_id, "name": "X"}, headers=headers),
        dash.post("/v1/notifications/channels", json={**channel, "id": ch_id, "name": "X"}, headers=headers),
        dash.post("/v1/notifications/rules", json={"id": nr_id, "name": "X", "channel_id": b_ch}, headers=headers),
        dash.put("/v1/layouts", json={**layout, "id": lay_id, "name": "X"}, headers=headers),
    ]
    assert [(r.status_code, r.json()["error"]["code"]) for r in attempts] == [(409, "id_conflict")] * 4
    assert storage.get_playbook(pb_id)["name"] == "mine"
    assert storage.get_notification_channel(ch_id)["name"] == "mine"
    assert storage.get_notification_rule(nr_id)["name"] == "mine"
    assert storage.get_dashboard_layout(lay_id)["name"] == "mine"

    foreign = storage.get_rule("R001").model_copy(update={"tenant_id": "tb"})
    with pytest.raises(TenantOwnershipError):
        storage.upsert_rule(foreign)


def test_admin_role_is_confined_to_its_own_tenant_settings() -> None:
    storage, _, _, dash = _setup_clients(NOW)
    for tid in ("ta", "tb"):
        storage.create_tenant(tid, tid)
    headers = _login(dash, _mk_user(storage, "adm", UserRole.ADMIN, "ta"), NOW)
    assert dash.patch("/v1/tenants/tb", json={"retention_days": 1}, headers=headers).status_code == 403
    assert storage.get_retention_policy("tb")["retention_days"] == 180
    assert dash.patch("/v1/tenants/ta", json={"retention_days": 200}, headers=headers).status_code == 200
    assert [t["id"] for t in dash.get("/v1/tenants").json()["items"]] == ["ta"]

    headers = _login(dash, _mk_user(storage, "mssp", UserRole.MSSP_ADMIN), NOW)
    assert dash.patch("/v1/tenants/tb", json={"retention_days": 365}, headers=headers).status_code == 200


def test_tenant_case_cannot_add_exclusions_to_a_shared_builtin_rule() -> None:
    storage, _, agent, dash = _setup_clients(NOW)
    storage.create_tenant("ta", "ta")
    _, cert = _enroll_device(
        agent, storage, hostname="h1", os_name=DeviceOS.LINUX, tenant_id="ta", now=NOW
    )
    _ingest(agent, cert, "new user: name=bob, UID=1")
    [alert] = storage.list_alerts(tenant_id="ta")
    headers = _login(dash, _mk_user(storage, "a", UserRole.TENANT_ADMIN, "ta"), NOW)
    case = dash.post(
        "/v1/cases", json={"title": "c", "alert_ids": [alert.alert_id]}, headers=headers
    ).json()
    resolve = {"status": "resolved", "resolution_type": "false_positive"}

    res = dash.patch(f"/v1/cases/{case['id']}", json={**resolve, "apply_exclusion": True}, headers=headers)
    assert res.status_code == 400
    assert storage.get_rule(alert.rule_id).exclusions == []
    # Resolving without touching the shared rule still works.
    assert dash.patch(f"/v1/cases/{case['id']}", json=resolve, headers=headers).status_code == 200


def test_password_login_does_not_reset_mfa_failure_count() -> None:
    storage, _, _, dash = _setup_clients(NOW)
    user = _mk_user(storage, "vic", UserRole.ADMIN)
    creds = {"username": "vic", "password": user["password"]}
    wrong = "abcdef"
    for _ in range(5):
        login = dash.post("/v1/auth/login", json=creds)
        assert login.status_code == 200
        body = {"challenge_token": login.json()["challenge_token"], "code": wrong}
        assert dash.post("/v1/auth/mfa", json=body).status_code == 401

    assert dash.post("/v1/auth/login", json=creds).status_code == 429
    body["code"] = pyotp.TOTP(user["totp_secret"]).at(NOW)
    assert dash.post("/v1/auth/mfa", json=body).status_code == 429


def test_full_login_clears_failures_and_expired_lock_starts_fresh() -> None:
    storage, _, _, dash = _setup_clients(NOW)
    user = _mk_user(storage, "vic", UserRole.ADMIN)
    for _ in range(4):
        storage.record_user_login_failure("vic", now=NOW)
    _login(dash, user, NOW)
    assert storage.get_user("vic")["failed_attempts"] == 0

    for _ in range(5):
        _, locked_until = storage.record_user_login_failure("vic", now=NOW)
    assert locked_until is not None
    later = NOW + timedelta(minutes=16)
    assert storage.record_user_login_failure("vic", now=later) == (1, None)


def test_persistent_secret_survives_process_key_rotation(tmp_path, monkeypatch) -> None:
    from siem import intel, notifier

    monkeypatch.delenv("SIEM_INTEL_KEY", raising=False)
    monkeypatch.delenv("SIEM_SECRET_KEY", raising=False)
    monkeypatch.delenv("SIEM_TELEGRAM_CALLBACK_SECRET", raising=False)
    monkeypatch.setenv("SIEM_DB_PATH", str(tmp_path / "siem.db"))
    intel.configure_persistent_secret_dir(tmp_path)
    try:
        ct = intel.encrypt_api_key("vt-secret-key-123")
        cb = notifier.sign_telegram_callback("alert", "alt-1", "default")
        # Simulate new process with rotated in-memory fallbacks.
        monkeypatch.setattr(intel, "_FALLBACK_FERNET_KEY", intel.Fernet.generate_key())
        monkeypatch.setattr(notifier, "_FALLBACK_CALLBACK_KEY", "different-ephemeral-key")
        assert intel.decrypt_api_key(ct) == "vt-secret-key-123"
        assert notifier.verify_telegram_callback(cb) == ("alert", "alt-1", "default")
    finally:
        intel.configure_persistent_secret_dir(None)


def test_bounded_seen_event_ids_still_deduplicates_evicted_events() -> None:
    from siem.detection import DetectionEngine
    from siem.schema import Action, Category, DeviceInfo, NormalizedEvent, Severity
    from siem.storage import Storage

    storage = Storage(":memory:")
    dev = DeviceInfo(id="dev-1", hostname="h1", os=DeviceOS.LINUX)
    ev1 = NormalizedEvent(
        event_id="ev-oldest",
        event_time=NOW,
        ingest_time=NOW,
        device=dev,
        source="sshd",
        category=Category.AUTHENTICATION,
        action=Action.LOGON_FAILED,
        severity=Severity.LOW,
        message="m1",
        raw="r1",
    )
    ev2 = ev1.model_copy(update={"event_id": "ev-newer", "raw": "r2"})
    storage.persist_ingest_batch(events=[ev1, ev2], alerts=[], dead_letters=[])

    engine = DetectionEngine(event_exists_checker=storage.has_event_id, max_seen_event_ids=1)
    engine.load_state(seen_event_ids=["ev-oldest", "ev-newer"])
    assert "ev-oldest" not in engine._seen_event_ids
    assert engine.has_seen_event("ev-oldest") is True
    assert engine.process_event(ev1).deduplicated is True
    storage.close()
