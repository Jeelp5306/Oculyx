"""Tests for dashboard auth, TOTP MFA, sessions, CSRF, RBAC (T-13), and audit trail (T-14)."""

from __future__ import annotations

import base64
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

import pyotp
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import Depends
from fastapi.testclient import TestClient

from siem.agent_api import create_agent_app
from siem.auth import (
    SESSION_COOKIE_NAME,
    UserRole,
    create_user,
    ensure_user,
    hash_password,
    require_csrf,
    require_roles,
    verify_password,
)
from siem.ca import InternalCA
from siem.dashboard_api import create_dashboard_app
from siem.schema import DeviceOS
from siem.storage import Storage, hash_token


def _setup_app(
    *,
    now_box: list[datetime] | None = None,
) -> tuple[Storage, list[datetime], TestClient, dict[str, dict[str, str]]]:
    clock_box = now_box or [datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc)]
    storage = Storage(":memory:")
    app = create_dashboard_app(storage, clock=lambda: clock_box[0])

    # Analyst-permitted mutation route for verifying Auditor vs Analyst RBAC matrix (T-13).
    @app.patch("/v1/test-analyst-mutation")
    def analyst_mutation(
        _session: dict[str, Any] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, str]:
        storage.append_audit_log(
            actor=_session["username"],
            action="alert.update",
            target="alert-001",
            now=clock_box[0],
        )
        return {"status": "updated"}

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


def _login_with_mfa(
    client: TestClient,
    user: dict[str, str],
    now: datetime,
) -> tuple[str, dict[str, Any]]:
    login_res = client.post(
        "/v1/auth/login",
        json={"username": user["username"], "password": user["password"]},
    )
    assert login_res.status_code == 200
    login_body = login_res.json()
    assert login_body["mfa_required"] is True
    challenge = login_body["challenge_token"]

    code = pyotp.TOTP(user["totp_secret"]).at(now)
    mfa_res = client.post(
        "/v1/auth/mfa",
        json={"challenge_token": challenge, "code": code},
    )
    assert mfa_res.status_code == 200
    return challenge, mfa_res.json()


def test_password_hashing_and_ensure_user() -> None:
    h1 = hash_password("correct-horse-battery")
    h2 = hash_password("correct-horse-battery")
    assert h1.startswith("scrypt$")
    assert h1 != h2  # distinct 16-byte random salts
    assert verify_password("correct-horse-battery", h1) is True
    assert verify_password("wrong-password", h1) is False
    assert verify_password("anything", "not-a-valid-hash") is False

    storage = Storage(":memory:")
    u1 = ensure_user(storage, "secadmin", "Secret!123", UserRole.ADMIN)
    u2 = ensure_user(storage, "secadmin", "Different!456", UserRole.AUDITOR)
    assert u1["totp_secret"] == u2["totp_secret"]
    assert u2["role"] == "admin"


def test_cookie_flags_hashed_storage_and_logout() -> None:
    storage, now, client, users = _setup_app()
    admin = users["admin1"]

    login_res = client.post(
        "/v1/auth/login",
        json={"username": admin["username"], "password": admin["password"]},
    )
    assert login_res.status_code == 200
    challenge_token = login_res.json()["challenge_token"]

    # Password step alone must NOT create a session.
    assert storage._conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    assert client.get("/v1/auth/me").status_code == 401

    code = pyotp.TOTP(admin["totp_secret"]).at(now[0])
    mfa_res = client.post(
        "/v1/auth/mfa",
        json={"challenge_token": challenge_token, "code": code},
    )
    assert mfa_res.status_code == 200
    body = mfa_res.json()
    csrf_token = body["csrf_token"]
    assert body["user"] == {"username": "admin1", "role": "admin"}

    # Verify Secure, HttpOnly, SameSite=Strict cookie attributes.
    set_cookie = mfa_res.headers.get("set-cookie", "")
    assert f"{SESSION_COOKIE_NAME}=" in set_cookie
    lower_cookie = set_cookie.lower()
    assert "httponly" in lower_cookie
    assert "secure" in lower_cookie
    assert "samesite=strict" in lower_cookie

    # Verify DB stores only SHA-256 hash of session ID and challenge token.
    cookie_val = client.cookies.get(SESSION_COOKIE_NAME)
    assert cookie_val is not None
    sess_rows = storage._conn.execute("SELECT session_id_hash FROM sessions").fetchall()
    assert len(sess_rows) == 1
    assert sess_rows[0]["session_id_hash"] == hash_token(cookie_val)
    assert sess_rows[0]["session_id_hash"] != cookie_val

    chal_rows = storage._conn.execute("SELECT challenge_hash, used_at FROM mfa_challenges").fetchall()
    assert len(chal_rows) == 1
    assert chal_rows[0]["challenge_hash"] == hash_token(challenge_token)
    assert chal_rows[0]["used_at"] is not None

    # Challenge token is single-use and cannot be replayed.
    replay = client.post(
        "/v1/auth/mfa",
        json={"challenge_token": challenge_token, "code": code},
    )
    assert replay.status_code == 401

    # Authenticated /v1/auth/me works.
    me = client.get("/v1/auth/me")
    assert me.status_code == 200
    assert me.json() == {"username": "admin1", "role": "admin", "csrf_token": csrf_token}

    # Logout without CSRF -> 403.
    assert client.post("/v1/auth/logout").status_code == 403
    assert client.post("/v1/auth/logout", headers={"X-CSRF-Token": "wrong"}).status_code == 403

    # Logout with CSRF -> 200 and session invalidated.
    logout_res = client.post("/v1/auth/logout", headers={"X-CSRF-Token": csrf_token})
    assert logout_res.status_code == 200
    assert storage._conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    assert client.get("/v1/auth/me").status_code == 401


def test_t13_mfa_required_and_rbac_matrix() -> None:
    storage, now, client, users = _setup_app()
    storage.create_device(device_id="dev-0001", hostname="srv-01", os=DeviceOS.LINUX, now=now[0])
    storage.create_device(device_id="dev-0002", hostname="srv-02", os=DeviceOS.LINUX, now=now[0])

    # 1. Login without MFA cannot access any protected dashboard endpoint.
    login_only = client.post(
        "/v1/auth/login",
        json={"username": users["admin1"]["username"], "password": users["admin1"]["password"]},
    )
    assert login_only.status_code == 200
    assert client.get("/v1/auth/me").status_code == 401
    assert client.get("/v1/audit").status_code == 401
    assert client.delete("/v1/devices/dev-0001").status_code == 401
    assert client.patch("/v1/test-analyst-mutation").status_code == 401

    # 2. Auditor: allowed /v1/audit, denied analyst and admin mutations with 403.
    _, auditor_auth = _login_with_mfa(client, users["auditor1"], now[0])
    auditor_csrf = {"X-CSRF-Token": auditor_auth["csrf_token"]}
    assert client.get("/v1/audit").status_code == 200
    assert client.patch("/v1/test-analyst-mutation", headers=auditor_csrf).status_code == 403
    assert client.delete("/v1/devices/dev-0001", headers=auditor_csrf).status_code == 403

    # 3. Analyst: allowed analyst mutation, denied /v1/audit and admin mutation with 403.
    _, analyst_auth = _login_with_mfa(client, users["analyst1"], now[0])
    analyst_csrf = {"X-CSRF-Token": analyst_auth["csrf_token"]}
    assert client.get("/v1/audit").status_code == 403
    assert client.delete("/v1/devices/dev-0001", headers=analyst_csrf).status_code == 403
    assert client.patch("/v1/test-analyst-mutation").status_code == 403  # missing CSRF
    assert client.patch("/v1/test-analyst-mutation", headers=analyst_csrf).status_code == 200

    # 4. Admin: allowed audit, analyst mutation, and admin mutation (with CSRF).
    _, admin_auth = _login_with_mfa(client, users["admin1"], now[0])
    admin_csrf = {"X-CSRF-Token": admin_auth["csrf_token"]}
    assert client.delete("/v1/devices/dev-0001").status_code == 403  # missing CSRF
    revoked_res = client.delete("/v1/devices/dev-0001", headers=admin_csrf)
    assert revoked_res.status_code == 200
    assert revoked_res.json()["device"]["revoked"] is True
    assert client.patch("/v1/test-analyst-mutation", headers=admin_csrf).status_code == 200
    assert client.get("/v1/audit").status_code == 200


def test_t14_append_only_audit_trail_and_no_secret_leakage() -> None:
    storage, now, client, users = _setup_app()
    storage.create_device(device_id="dev-0010", hostname="dc-01", os=DeviceOS.WINDOWS, now=now[0])

    # Trigger failed login, valid login + MFA, RBAC denial, admin mutation, and logout.
    client.post(
        "/v1/auth/login",
        json={"username": "admin1", "password": "wrong-secret-password"},
    )
    challenge_token, admin_auth = _login_with_mfa(client, users["admin1"], now[0])
    csrf_token = admin_auth["csrf_token"]
    session_cookie = client.cookies.get(SESSION_COOKIE_NAME)
    assert session_cookie is not None

    client.delete("/v1/devices/dev-0010", headers={"X-CSRF-Token": csrf_token})
    client.post("/v1/auth/logout", headers={"X-CSRF-Token": csrf_token})

    # Re-login as auditor to inspect audit trail via GET /v1/audit.
    _, auditor_auth = _login_with_mfa(client, users["auditor1"], now[0])
    client.patch(
        "/v1/test-analyst-mutation",
        headers={"X-CSRF-Token": auditor_auth["csrf_token"]},
    )
    audit_res = client.get("/v1/audit")
    assert audit_res.status_code == 200
    items = audit_res.json()["items"]
    actions = [entry["action"] for entry in items]
    assert "auth.login_failed" in actions
    assert "auth.login_password_ok" in actions
    assert "auth.mfa_success" in actions
    assert "device.revoke" in actions
    assert "auth.logout" in actions
    assert "auth.rbac_denied" in actions

    # Ensure no sensitive values appear anywhere in audit_logs.
    raw_rows = storage._conn.execute("SELECT actor, action, target, details_json FROM audit_logs").fetchall()
    serialized = "\n".join(str(dict(r)) for r in raw_rows)
    for secret in (
        "wrong-secret-password",
        users["admin1"]["password"],
        users["admin1"]["totp_secret"],
        users["auditor1"]["password"],
        users["auditor1"]["totp_secret"],
        challenge_token,
        csrf_token,
        session_cookie,
    ):
        assert secret not in serialized

    # Verify SQLite triggers block UPDATE and DELETE on audit_logs.
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        storage._conn.execute("UPDATE audit_logs SET action = 'tampered' WHERE id = 1")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        storage._conn.execute("DELETE FROM audit_logs WHERE id = 1")


def test_session_idle_30m_and_max_8h_expiration() -> None:
    storage, now, client, users = _setup_app()
    _login_with_mfa(client, users["analyst1"], now[0])

    # Idle timeout: 29m59s works and refreshes last_active_at; 30m00s idle expires.
    now[0] += timedelta(minutes=29, seconds=59)
    assert client.get("/v1/auth/me").status_code == 200

    now[0] += timedelta(minutes=30)
    expired_idle = client.get("/v1/auth/me")
    assert expired_idle.status_code == 401
    assert expired_idle.json()["error"]["code"] == "session_expired"

    # Max lifetime (8h): continuous activity every 20m still expires at 8h mark.
    client.cookies.clear()
    start = now[0]
    _login_with_mfa(client, users["analyst1"], now[0])
    for _ in range(23):
        now[0] += timedelta(minutes=20)
        assert client.get("/v1/auth/me").status_code == 200
    # Now at +7h40m; advance another 20m to hit exact 8h mark.
    now[0] = start + timedelta(hours=8)
    expired_max = client.get("/v1/auth/me")
    assert expired_max.status_code == 401
    assert expired_max.json()["error"]["code"] == "session_expired"


def test_account_lockout_after_5_failed_logins_and_mfa_expiry() -> None:
    storage, now, client, users = _setup_app()
    admin = users["admin1"]

    # 5 consecutive failed logins.
    for _ in range(5):
        res = client.post(
            "/v1/auth/login",
            json={"username": admin["username"], "password": "bad-password"},
        )
        assert res.status_code == 401

    # 6th attempt even with valid password is locked (429 + Retry-After).
    locked = client.post(
        "/v1/auth/login",
        json={"username": admin["username"], "password": admin["password"]},
    )
    assert locked.status_code == 429
    assert locked.json()["error"]["code"] == "account_locked"
    assert int(locked.headers["Retry-After"]) > 0

    # After 15 minutes + 1s, valid login succeeds again.
    now[0] += timedelta(minutes=15, seconds=1)
    ok_login = client.post(
        "/v1/auth/login",
        json={"username": admin["username"], "password": admin["password"]},
    )
    assert ok_login.status_code == 200
    challenge = ok_login.json()["challenge_token"]

    # MFA challenge expires after 5 minutes.
    now[0] += timedelta(minutes=5, seconds=1)
    code = pyotp.TOTP(admin["totp_secret"]).at(now[0])
    expired_mfa = client.post(
        "/v1/auth/mfa",
        json={"challenge_token": challenge, "code": code},
    )
    assert expired_mfa.status_code == 401


def test_surface_separation_between_dashboard_and_agent_apps() -> None:
    storage, now, dash_client, users = _setup_app()
    ca = InternalCA(now=now[0])
    agent_app = create_agent_app(storage, ca, clock=lambda: now[0], trust_client_cert_header=True)
    agent_client = TestClient(agent_app)

    # Create valid client cert for a device.
    key = ec.generate_private_key(ec.SECP256R1())
    csr_pem = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "host-1")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode("utf-8")
    )
    dev = storage.create_device(device_id="dev-0001", hostname="host-1", os=DeviceOS.LINUX, now=now[0])
    issued = ca.sign_csr(csr_pem, device_id=dev["id"], now=now[0])
    storage.update_device_cert(dev["id"], issued.serial_number, issued.expires_at)
    cert_b64 = base64.b64encode(issued.certificate_pem.encode("utf-8")).decode("ascii")

    # Dashboard app must reject X-Client-Cert without a dashboard session.
    assert dash_client.get("/v1/auth/me", headers={"X-Client-Cert": cert_b64}).status_code == 401
    assert dash_client.get("/v1/audit", headers={"X-Client-Cert": cert_b64}).status_code == 401

    # Agent app must reject siem_session cookie without a valid client certificate.
    _login_with_mfa(dash_client, users["admin1"], now[0])
    session_cookie = dash_client.cookies.get(SESSION_COOKIE_NAME)
    assert session_cookie is not None
    agent_client.cookies.set(SESSION_COOKIE_NAME, session_cookie)
    assert agent_client.post("/v1/heartbeat", json=[{"type": "heartbeat"}]).status_code == 401
    assert (
        agent_client.post(
            "/v1/ingest", json=[], headers={"X-SIEM-Source": "linux.journald"}
        ).status_code
        == 401
    )
