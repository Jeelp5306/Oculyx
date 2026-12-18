"""Tests for siem/server.py static serving and SIEM_COOKIE_SECURE toggle."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pyotp
from fastapi.testclient import TestClient

from siem.auth import UserRole, create_user
from siem.server import _resolve_default_ca_dir, _resolve_default_db_path, create_app, main
from siem.storage import Storage


def test_server_serves_static_frontend_without_shadowing_v1(tmp_path: Path) -> None:
    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)
    (dist_dir / "index.html").write_text("<html><body>SIEM UI</body></html>", encoding="utf-8")
    (assets_dir / "app.js").write_text("console.log('siem');", encoding="utf-8")

    app = create_app(Storage(":memory:"), static_dir=dist_dir)
    client = TestClient(app)

    root_res = client.get("/")
    assert root_res.status_code == 200
    assert "SIEM UI" in root_res.text

    asset_res = client.get("/assets/app.js")
    assert asset_res.status_code == 200
    assert "console.log('siem')" in asset_res.text

    spa_res = client.get("/alerts")
    assert spa_res.status_code == 200
    assert "SIEM UI" in spa_res.text

    health_res = client.get("/v1/health")
    assert health_res.status_code == 200
    assert health_res.json() == {"status": "ok"}

    missing_api = client.get("/v1/nonexistent")
    assert missing_api.status_code == 404


def test_cookie_secure_env_override_for_local_http(monkeypatch) -> None:
    monkeypatch.setenv("SIEM_COOKIE_SECURE", "false")
    storage = Storage(":memory:")
    user = create_user(storage, "admin1", "AdminP@ssw0rd!", UserRole.ADMIN)
    app = create_app(storage)
    client = TestClient(app, base_url="http://127.0.0.1:8000")

    login_res = client.post(
        "/v1/auth/login",
        json={"username": "admin1", "password": "AdminP@ssw0rd!"},
    )
    assert login_res.status_code == 200
    challenge = login_res.json()["challenge_token"]

    code = pyotp.TOTP(user["totp_secret"]).at(datetime.now(timezone.utc))
    mfa_res = client.post("/v1/auth/mfa", json={"challenge_token": challenge, "code": code})
    assert mfa_res.status_code == 200
    set_cookie = mfa_res.headers.get("set-cookie", "")
    assert "siem_session=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=strict" in set_cookie
    assert "Secure" not in set_cookie

    me_res = client.get("/v1/auth/me")
    assert me_res.status_code == 200
    assert me_res.json()["username"] == "admin1"


def test_server_create_admin_cli_creates_mssp_admin(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "cli.db"
    ca_dir = tmp_path / "ca"
    monkeypatch.setattr("getpass.getpass", lambda _prompt: "StrongPass#2026!")

    main(["--db", str(db_path), "--ca-dir", str(ca_dir), "--create-admin", "opsadmin"])

    storage = Storage(db_path)
    user = storage.get_user("opsadmin")
    assert user is not None
    assert user["role"] == "mssp_admin"


def test_frozen_server_discovers_parent_project_db_and_ca(tmp_path: Path, monkeypatch) -> None:
    repo_dir = tmp_path / "repo"
    dist_dir = repo_dir / "dist"
    ca_dir = repo_dir / "data" / "ca"
    dist_dir.mkdir(parents=True)
    ca_dir.mkdir(parents=True)
    root_db = repo_dir / "siem.db"
    root_db.write_bytes(b"")

    monkeypatch.delenv("SIEM_DB_PATH", raising=False)
    monkeypatch.delenv("SIEM_CA_DIR", raising=False)
    monkeypatch.chdir(dist_dir)
    monkeypatch.setattr("sys.frozen", True, raising=False)
    monkeypatch.setattr("sys.executable", str(dist_dir / "oculyx-siem.exe"))

    resolved_db = _resolve_default_db_path()
    assert Path(resolved_db).resolve() == root_db.resolve()
    assert Path(_resolve_default_ca_dir(resolved_db)).resolve() == ca_dir.resolve()
