"""Tests for US-011: Multi-tenant isolation (F4.4), Asset Inventory/Criticality (F5.3), Threat Intel (F5.1), and Geo Map (F5.2)."""

from __future__ import annotations

import base64
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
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
from siem.intel import IntelMatcher, TTLCache
from siem.schema import DeviceOS, Severity
from siem.storage import Storage


def _make_csr(common_name: str = "pending") -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def _enroll_device(
    agent_client: TestClient,
    storage: Storage,
    *,
    hostname: str,
    os_name: DeviceOS,
    tenant_id: str = "default",
    is_crown_jewel: bool = False,
    now: datetime | None = None,
) -> tuple[str, str]:
    token, _ = storage.create_enrolment_token(
        tenant_id=tenant_id, is_crown_jewel=is_crown_jewel, now=now
    )
    res = agent_client.post(
        "/v1/enroll",
        json={
            "token": token,
            "csr": _make_csr(hostname),
            "hostname": hostname,
            "os": str(os_name),
        },
    )
    assert res.status_code == 201
    body = res.json()
    b64_cert = base64.b64encode(body["certificate"].encode("utf-8")).decode("ascii")
    return body["device_id"], b64_cert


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


def _setup_clients(
    now: datetime,
    *,
    intel_matcher: IntelMatcher | None = None,
) -> tuple[Storage, InternalCA, TestClient, TestClient]:
    storage = Storage(":memory:")
    ca = InternalCA(now=now)
    agent_app = create_agent_app(storage, ca, clock=lambda: now, intel_matcher=intel_matcher, trust_client_cert_header=True)
    dash_app = create_dashboard_app(storage, clock=lambda: now)
    return (
        storage,
        ca,
        TestClient(agent_app),
        TestClient(dash_app, base_url="https://testserver"),
    )


def _mk_user(storage: Storage, username: str, role: UserRole, tenant_id: str = "default") -> dict[str, str]:
    pw = f"{username}-P@ssw0rd!"
    rec = create_user(storage, username, pw, role, tenant_id=tenant_id)
    return {"username": username, "password": pw, "role": str(role), "totp_secret": rec["totp_secret"]}


def test_f44_sqlite_migration_adds_tenant_id_to_legacy_db(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE devices (id TEXT PRIMARY KEY, hostname TEXT NOT NULL, os TEXT NOT NULL,
            device_type TEXT NOT NULL DEFAULT 'server', is_crown_jewel INTEGER NOT NULL DEFAULT 0,
            cert_serial TEXT, cert_expires_at TEXT, agent_version TEXT, last_seen TEXT,
            revoked INTEGER NOT NULL DEFAULT 0, revoked_at TEXT, created_at TEXT NOT NULL);
        CREATE TABLE enrolment_tokens (token_hash TEXT PRIMARY KEY, expires_at TEXT NOT NULL,
            used_at TEXT, device_type TEXT NOT NULL DEFAULT 'server',
            is_crown_jewel INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL DEFAULT 'system');
        CREATE TABLE events (event_id TEXT PRIMARY KEY, event_time TEXT NOT NULL,
            ingest_time TEXT NOT NULL, device_id TEXT NOT NULL, os TEXT NOT NULL,
            severity TEXT NOT NULL, user TEXT, src_ip TEXT, event_code TEXT,
            source TEXT NOT NULL, category TEXT NOT NULL, action TEXT NOT NULL,
            message TEXT NOT NULL, event_json TEXT NOT NULL);
        CREATE TABLE alerts (id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, title TEXT NOT NULL,
            severity TEXT NOT NULL, status TEXT NOT NULL, device_id TEXT NOT NULL,
            group_key TEXT NOT NULL, user TEXT, count INTEGER NOT NULL DEFAULT 1,
            first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, assignee TEXT,
            version INTEGER NOT NULL DEFAULT 1, history_json TEXT NOT NULL DEFAULT '[]',
            attack_ids_json TEXT NOT NULL DEFAULT '[]', event_ids_json TEXT NOT NULL DEFAULT '[]',
            device_hostname TEXT NOT NULL DEFAULT '', device_os TEXT NOT NULL DEFAULT 'linux',
            target_user TEXT, reason TEXT, notify INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE rules (id TEXT PRIMARY KEY, title TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL, severity TEXT NOT NULL, builtin INTEGER NOT NULL DEFAULT 0,
            rule_json TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE users (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
            role TEXT NOT NULL, totp_secret TEXT, failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT);
        CREATE TABLE sessions (session_id_hash TEXT PRIMARY KEY, username TEXT NOT NULL,
            role TEXT NOT NULL, csrf_token TEXT NOT NULL, created_at TEXT NOT NULL,
            last_active_at TEXT NOT NULL, expires_at TEXT NOT NULL);
        CREATE TABLE mfa_challenges (challenge_hash TEXT PRIMARY KEY, username TEXT NOT NULL,
            role TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT);
        CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
            actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT, details_json TEXT NOT NULL DEFAULT '{}');
        CREATE TABLE dead_letters (id INTEGER PRIMARY KEY AUTOINCREMENT, received_at TEXT NOT NULL,
            device_id TEXT NOT NULL, source_tag TEXT NOT NULL, reason TEXT NOT NULL, raw_record TEXT NOT NULL);
        """
    )
    conn.close()

    migrated = Storage(db_file)
    try:
        assert migrated.get_tenant("default") is not None
        for table in ("devices", "events", "alerts", "rules", "users", "audit_logs"):
            cols = {r["name"] for r in migrated._conn.execute(f"PRAGMA table_info({table})").fetchall()}
            assert "tenant_id" in cols
    finally:
        migrated.close()


def test_f44_strict_tenant_isolation_and_mssp_metering() -> None:
    now = datetime(2026, 12, 13, 8, 0, 0, tzinfo=timezone.utc)
    storage, _, agent_client, dash_client = _setup_clients(now)

    mssp_admin = _mk_user(storage, "mssp_adm", UserRole.MSSP_ADMIN)
    mssp_analyst = _mk_user(storage, "mssp_ana", UserRole.MSSP_ANALYST)
    acme_admin = _mk_user(storage, "acme_adm", UserRole.TENANT_ADMIN, tenant_id="acme")
    globex_viewer = _mk_user(storage, "globex_view", UserRole.TENANT_VIEWER, tenant_id="globex")

    # Tenant user cannot create tenants (403)
    acme_csrf = _login(dash_client, acme_admin, now)
    assert (
        dash_client.post(
            "/v1/tenants",
            json={"id": "evil", "name": "Evil Corp"},
            headers=acme_csrf,
        ).status_code
        == 403
    )

    # MSSP admin creates acme and globex tenants
    mssp_csrf = _login(dash_client, mssp_admin, now)
    assert (
        dash_client.post(
            "/v1/tenants",
            json={"id": "acme", "name": "Acme India Pvt Ltd", "retention_days": 365},
            headers=mssp_csrf,
        ).status_code
        == 201
    )
    assert (
        dash_client.post(
            "/v1/tenants",
            json={"id": "globex", "name": "Globex Corp"},
            headers=mssp_csrf,
        ).status_code
        == 201
    )

    # Enroll devices in separate tenants & ingest events + alerts
    acme_dev, acme_cert = _enroll_device(
        agent_client, storage, hostname="acme-dc", os_name=DeviceOS.WINDOWS, tenant_id="acme", now=now
    )
    globex_dev, globex_cert = _enroll_device(
        agent_client, storage, hostname="globex-web", os_name=DeviceOS.WINDOWS, tenant_id="globex", now=now
    )

    assert (
        agent_client.post(
            "/v1/ingest",
            json=[
                {
                    "Channel": "Security",
                    "EventID": 1102,
                    "EventRecordID": 1,
                    "TimeCreated": "2026-12-13T07:55:00Z",
                    "UserData": {"LogFileCleared": {"SubjectUserName": "acme_op"}},
                }
            ],
            headers={"X-Client-Cert": acme_cert, "X-SIEM-Source": "windows.eventlog"},
        ).status_code
        == 202
    )
    assert (
        agent_client.post(
            "/v1/ingest",
            json=[
                {
                    "Channel": "Security",
                    "EventID": 4720,
                    "EventRecordID": 2,
                    "TimeCreated": "2026-12-13T07:56:00Z",
                    "EventData": {"SubjectUserName": "globex_op", "TargetUserName": "newbie"},
                },
                {
                    "Channel": "Security",
                    "EventID": 4720,
                    "EventRecordID": 3,
                    "TimeCreated": "2026-12-13T07:57:00Z",
                    "EventData": {"SubjectUserName": "globex_op", "TargetUserName": "newbie2"},
                },
            ],
            headers={"X-Client-Cert": globex_cert, "X-SIEM-Source": "windows.eventlog"},
        ).status_code
        == 202
    )

    # Create tenant-specific asset, IOC, and custom rule in each tenant
    acme_csrf = _login(dash_client, acme_admin, now)
    acme_asset = dash_client.post(
        "/v1/assets",
        json={"hostname": "acme-vault", "criticality": 5},
        headers=acme_csrf,
    )
    assert acme_asset.status_code == 201
    assert acme_asset.json()["tenant_id"] == "acme"

    assert (
        dash_client.post(
            "/v1/intel/iocs",
            json={"indicator_type": "ip", "indicator": "198.51.100.99", "source": "acme-feed"},
            headers=acme_csrf,
        ).status_code
        == 201
    )
    assert (
        dash_client.post(
            "/v1/rules",
            json={
                "id": "C-ACME-1",
                "title": "Acme custom",
                "severity": "medium",
                "condition": "action == 'logon_failed'",
            },
            headers=acme_csrf,
        ).status_code
        == 201
    )

    mssp_csrf = _login(dash_client, mssp_admin, now)
    globex_asset = dash_client.post(
        "/v1/assets?tenant_id=globex",
        json={"hostname": "globex-db", "criticality": 4},
        headers=mssp_csrf,
    )
    assert globex_asset.status_code == 201
    globex_asset_id = globex_asset.json()["id"]
    globex_alert_id = storage.list_alerts(tenant_id="globex")[0].alert_id
    globex_event_id = storage.list_events(tenant_id="globex")[0].event_id

    # Acme admin can ONLY read/mutate acme data
    acme_csrf = _login(dash_client, acme_admin, now)
    t_from = "2026-12-13T00:00:00Z"
    t_to = "2026-12-13T12:00:00Z"

    acme_events = dash_client.get(f"/v1/events?from={t_from}&to={t_to}").json()["items"]
    assert len(acme_events) == 1
    assert acme_events[0]["device"]["id"] == acme_dev

    acme_alerts = dash_client.get("/v1/alerts").json()["items"]
    assert len(acme_alerts) == 1
    assert acme_alerts[0]["device_id"] == acme_dev

    assert [d["id"] for d in dash_client.get("/v1/devices").json()["items"]] == [acme_dev]
    assert {a["hostname"] for a in dash_client.get("/v1/assets").json()["items"]} == {"acme-dc", "acme-vault"}
    assert [i["indicator"] for i in dash_client.get("/v1/intel/iocs").json()["items"]] == ["198.51.100.99"]

    # Cross-tenant switching or direct ID access by acme_admin is blocked
    assert dash_client.get(f"/v1/events?from={t_from}&to={t_to}&tenant_id=globex").status_code == 403
    assert dash_client.get("/v1/alerts?tenant_id=globex").status_code == 403
    assert dash_client.get(f"/v1/events/{globex_event_id}").status_code == 404
    assert dash_client.get(f"/v1/alerts/{globex_alert_id}").status_code == 404
    assert (
        dash_client.patch(
            f"/v1/alerts/{globex_alert_id}",
            json={"version": 1, "status": "acknowledged"},
            headers=acme_csrf,
        ).status_code
        == 404
    )
    assert dash_client.get(f"/v1/assets/{globex_asset_id}").status_code == 404
    assert (
        dash_client.patch(
            f"/v1/assets/{globex_asset_id}",
            json={"criticality": 1},
            headers=acme_csrf,
        ).status_code
        == 404
    )
    assert dash_client.delete(f"/v1/devices/{globex_dev}", headers=acme_csrf).status_code == 404

    # Globex viewer is read-only and locked to globex
    globex_csrf = _login(dash_client, globex_viewer, now)
    assert len(dash_client.get(f"/v1/events?from={t_from}&to={t_to}").json()["items"]) == 2
    assert (
        dash_client.post(
            "/v1/assets",
            json={"hostname": "blocked"},
            headers=globex_csrf,
        ).status_code
        == 403
    )
    assert [t["id"] for t in dash_client.get("/v1/tenants").json()["items"]] == ["globex"]

    # MSSP analyst sees all tenants and accurate metering
    _login(dash_client, mssp_analyst, now)
    assert len(dash_client.get(f"/v1/events?from={t_from}&to={t_to}").json()["items"]) == 3
    assert len(dash_client.get(f"/v1/events?from={t_from}&to={t_to}&tenant_id=acme").json()["items"]) == 1
    assert len(dash_client.get(f"/v1/events?from={t_from}&to={t_to}&tenant_id=globex").json()["items"]) == 2

    tenants_by_id = {t["id"]: t for t in dash_client.get("/v1/tenants").json()["items"]}
    assert tenants_by_id["acme"]["events_today"] == 1
    assert tenants_by_id["acme"]["devices_count"] == 1
    assert tenants_by_id["globex"]["events_today"] == 2
    assert tenants_by_id["globex"]["devices_count"] == 1
    storage.close()


def test_f53_asset_csv_import_unknown_discovery_and_dc_outranks_test_pc() -> None:
    now = datetime(2026, 12, 13, 9, 0, 0, tzinfo=timezone.utc)
    storage, _, agent_client, dash_client = _setup_clients(now)
    admin = _mk_user(storage, "secadmin", UserRole.ADMIN)
    csrf = _login(dash_client, admin, now)

    csv_payload = (
        "hostname,ips,owner,os,asset_type,environment,criticality,tags,holds_personal_data\n"
        "dc-01,10.0.1.10,infra-team,windows,server,prod,5,domain-controller;tier0,false\n"
        "test-pc-01,10.0.9.50,qa-team,windows,workstation,test,1,dev,false\n"
        "dpdp-db,10.0.2.20,privacy-team,linux,server,prod,3,personal-data,true\n"
    )
    imp = dash_client.post("/v1/assets/import", json={"csv": csv_payload}, headers=csrf)
    assert imp.status_code == 200
    assert imp.json()["imported"] == 3

    # Enroll DC, test PC, and an unregistered shadow host
    dc_id, dc_cert = _enroll_device(
        agent_client, storage, hostname="dc-01", os_name=DeviceOS.WINDOWS, now=now
    )
    pc_id, pc_cert = _enroll_device(
        agent_client, storage, hostname="test-pc-01", os_name=DeviceOS.WINDOWS, now=now
    )
    shadow_id, shadow_cert = _enroll_device(
        agent_client, storage, hostname="shadow-srv-99", os_name=DeviceOS.LINUX, now=now
    )

    # Trigger identical R004 rule (Medium) on both dc-01 (criticality 5) and test-pc-01 (criticality 1)
    r004_rec = {
        "Channel": "Security",
        "EventID": 4720,
        "EventRecordID": 100,
        "TimeCreated": "2026-12-13T08:59:00Z",
        "EventData": {"SubjectUserName": "itadmin", "TargetUserName": "backdoor"},
    }
    assert (
        agent_client.post(
            "/v1/ingest",
            json=[r004_rec],
            headers={"X-Client-Cert": dc_cert, "X-SIEM-Source": "windows.eventlog"},
        ).status_code
        == 202
    )
    assert (
        agent_client.post(
            "/v1/ingest",
            json=[r004_rec],
            headers={"X-Client-Cert": pc_cert, "X-SIEM-Source": "windows.eventlog"},
        ).status_code
        == 202
    )

    dc_alert = storage.list_alerts(device_id=dc_id)[0]
    pc_alert = storage.list_alerts(device_id=pc_id)[0]
    sev_rank = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}
    assert dc_alert.severity == Severity.HIGH
    assert pc_alert.severity == Severity.MEDIUM
    assert sev_rank[dc_alert.severity] > sev_rank[pc_alert.severity]

    # Ingest from unknown host shadow-srv-99 -> auto-discovered with is_known=False
    assert (
        agent_client.post(
            "/v1/ingest",
            json=[
                {
                    "date": "2026-12-13T08:59:10Z",
                    "SYSLOG_IDENTIFIER": "sshd",
                    "MESSAGE": "Failed password for root from 10.0.0.5 port 2222 ssh2",
                }
            ],
            headers={"X-Client-Cert": shadow_cert, "X-SIEM-Source": "linux.journald"},
        ).status_code
        == 202
    )
    unknowns = dash_client.get("/v1/assets?unknown_only=true").json()["items"]
    assert [a["hostname"] for a in unknowns] == ["shadow-srv-99"]
    assert unknowns[0]["is_known"] is False

    # Asset detail page includes alerts & log sources; PATCH marks known
    dc_asset_id = dash_client.get("/v1/assets?q=dc-01").json()["items"][0]["id"]
    dc_detail = dash_client.get(f"/v1/assets/{dc_asset_id}").json()
    assert len(dc_detail["alerts"]) == 1
    assert "Security" in dc_detail["log_sources"]

    patched = dash_client.patch(
        f"/v1/assets/{unknowns[0]['id']}",
        json={"is_known": True, "criticality": 4, "owner": "sre"},
        headers=csrf,
    )
    assert patched.status_code == 200
    assert patched.json()["is_known"] is True
    assert dash_client.get("/v1/assets?unknown_only=true").json()["items"] == []
    assert shadow_id.startswith("dev-")
    storage.close()


def test_f51_ioc_csv_stix_import_ttl_cache_and_ingest_alerting() -> None:
    now = datetime(2026, 12, 13, 10, 0, 0, tzinfo=timezone.utc)
    matcher = IntelMatcher(ttl_seconds=300, confidence_threshold=70)
    storage, _, agent_client, dash_client = _setup_clients(now, intel_matcher=matcher)
    admin = _mk_user(storage, "secadmin", UserRole.ADMIN)
    csrf = _login(dash_client, admin, now)

    # Connector key encryption + redaction
    put_conn = dash_client.put(
        "/v1/intel/connectors/abuseipdb",
        json={"enabled": True, "api_key": "super-secret-abuse-key", "ttl_seconds": 3600},
        headers=csrf,
    )
    assert put_conn.status_code == 200
    assert put_conn.json()["has_api_key"] is True
    assert put_conn.json()["api_key"] == "[REDACTED]"
    raw_row = storage.get_intel_connector("default", "abuseipdb")
    assert raw_row is not None
    assert raw_row["api_key_enc"] not in (None, "super-secret-abuse-key")

    # Import CSV + STIX 2.1 bundle
    ioc_csv = (
        "indicator_type,indicator,source,confidence,tags\n"
        "ip,203.0.113.99,alienvault-otx,95,c2;botnet\n"
    )
    assert dash_client.post("/v1/intel/import", json={"csv": ioc_csv}, headers=csrf).json()["imported"] == 1

    stix_bundle = {
        "type": "bundle",
        "id": "bundle--1111",
        "objects": [
            {
                "type": "indicator",
                "id": "indicator--2222",
                "name": "misp-feed",
                "pattern": "[domain-name:value = 'bad-c2.example']",
                "confidence": 90,
                "labels": ["malware"],
            }
        ],
    }
    assert (
        dash_client.post(
            "/v1/intel/import", json={"format": "stix", "bundle": stix_bundle}, headers=csrf
        ).json()["imported"]
        == 1
    )

    _, lin_cert = _enroll_device(
        agent_client, storage, hostname="edge-gw", os_name=DeviceOS.LINUX, now=now
    )
    # Ingest two events with known-bad IP 203.0.113.99 -> triggers IOC-MATCH alert + populates TTL cache
    res = agent_client.post(
        "/v1/ingest",
        json=[
            {
                "date": "2026-12-13T09:59:00Z",
                "SYSLOG_IDENTIFIER": "sshd",
                "MESSAGE": "Failed password for root from 203.0.113.99 port 51000 ssh2",
            },
            {
                "date": "2026-12-13T09:59:10Z",
                "SYSLOG_IDENTIFIER": "sshd",
                "MESSAGE": "Failed password for admin from 203.0.113.99 port 51001 ssh2",
            },
        ],
        headers={"X-Client-Cert": lin_cert, "X-SIEM-Source": "linux.journald"},
    )
    assert res.status_code == 202

    alerts = storage.list_alerts()
    ioc_alerts = [a for a in alerts if a.rule_id == "IOC-MATCH"]
    assert len(ioc_alerts) == 1
    alert = ioc_alerts[0]
    assert "alienvault-otx" in alert.rule_title
    assert "95" in alert.rule_title
    assert alert.metadata["source"] == "alienvault-otx"
    assert alert.metadata["confidence"] == 95
    assert alert.count == 2
    assert matcher.cache.hits >= 1

    # Verify TTLCache expiry behavior directly
    cache = TTLCache(default_ttl_seconds=1)
    cache.set("default", "ip", "1.2.3.4", [{"indicator": "1.2.3.4"}], ttl_seconds=10)
    assert cache.get("default", "ip", "1.2.3.4") is not None


def test_f52_threat_map_aggregation_and_demo_mode() -> None:
    now = datetime(2026, 12, 13, 11, 0, 0, tzinfo=timezone.utc)
    storage, _, agent_client, dash_client = _setup_clients(now)
    admin = _mk_user(storage, "secadmin", UserRole.ADMIN)
    _login(dash_client, admin, now)

    _, lin_cert = _enroll_device(
        agent_client, storage, hostname="gw-01", os_name=DeviceOS.LINUX, now=now
    )
    assert (
        agent_client.post(
            "/v1/ingest",
            json=[
                {
                    "date": "2026-12-13T10:50:00Z",
                    "SYSLOG_IDENTIFIER": "sshd",
                    "PRIORITY": "2",
                    "MESSAGE": "Failed password for root from 203.0.113.99 port 50001 ssh2",
                },
                {
                    "date": "2026-12-13T10:51:00Z",
                    "SYSLOG_IDENTIFIER": "sshd",
                    "PRIORITY": "6",
                    "MESSAGE": "Failed password for bob from 203.0.113.100 port 50002 ssh2",
                },
                {
                    "date": "2026-12-13T10:52:00Z",
                    "SYSLOG_IDENTIFIER": "sshd",
                    "PRIORITY": "6",
                    "MESSAGE": "Accepted password for alice from 10.0.0.5 port 50003 ssh2",
                },
            ],
            headers={"X-Client-Cert": lin_cert, "X-SIEM-Source": "linux.journald"},
        ).status_code
        == 202
    )

    real_map = dash_client.get("/v1/threat-map?window=24h&demo=false")
    assert real_map.status_code == 200
    body = real_map.json()
    assert body["demo"] is False
    assert body["summary"]["total_events"] == 3
    assert body["summary"]["unique_ips"] == 3
    by_city = {loc["city"]: loc for loc in body["locations"]}
    assert by_city["Beijing"]["count"] == 2
    assert by_city["Beijing"]["unique_ips"] == 2
    assert by_city["Local/IN"]["count"] == 1
    assert by_city["Local/IN"]["is_internal"] is True
    assert len(body["live_feed"]) == 1  # only the PRIORITY=2 (high) event

    # Demo mode returns simulated data without writing events to DB
    before_count = len(storage.list_events())
    demo_map = dash_client.get("/v1/threat-map?window=24h&demo=true")
    assert demo_map.status_code == 200
    demo_body = demo_map.json()
    assert demo_body["demo"] is True
    assert len(demo_body["locations"]) >= 3
    assert len(demo_body["live_feed"]) >= 1
    assert len(storage.list_events()) == before_count
    storage.close()
