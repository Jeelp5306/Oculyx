"""Tests for agent ingest gateway (/v1/ingest and /v1/heartbeat) and pipeline persistence."""

from __future__ import annotations

import base64
import gzip
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from siem.agent_api import MAX_COMPRESSED_BYTES, MAX_UNCOMPRESSED_BYTES, create_agent_app
from siem.ca import InternalCA
from siem.detection import Rule, RuleStatus
from siem.schema import DeviceOS, Severity
from siem.storage import Storage, StorageUnavailableError


def _make_csr(common_name: str = "pending") -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def _enroll_device(
    client: TestClient,
    storage: Storage,
    *,
    hostname: str,
    os_name: DeviceOS,
    is_crown_jewel: bool = False,
    now: datetime | None = None,
) -> tuple[str, str]:
    token, _ = storage.create_enrolment_token(is_crown_jewel=is_crown_jewel, now=now)
    res = client.post(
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


def test_ingest_and_heartbeat_require_valid_non_revoked_cert() -> None:
    now = datetime(2026, 12, 8, 9, 0, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    ca = InternalCA(now=now)
    app = create_agent_app(storage, ca, clock=lambda: now, trust_client_cert_header=True)
    client = TestClient(app)

    device_id, cert_hdr = _enroll_device(
        client, storage, hostname="web-01", os_name=DeviceOS.LINUX, now=now
    )

    # Missing cert -> 401
    assert client.post(
        "/v1/ingest",
        json=[],
        headers={"X-SIEM-Source": "linux.journald"},
    ).status_code == 401
    assert client.post("/v1/heartbeat", json=[{"type": "heartbeat"}]).status_code == 401

    # Untrusted CA cert -> 401
    rogue_cert = InternalCA(now=now).sign_csr(_make_csr(device_id), device_id=device_id, now=now)
    rogue_hdr = base64.b64encode(rogue_cert.certificate_pem.encode("utf-8")).decode("ascii")
    assert (
        client.post(
            "/v1/ingest",
            json=[],
            headers={"X-Client-Cert": rogue_hdr, "X-SIEM-Source": "linux.journald"},
        ).status_code
        == 401
    )

    # Revoked device -> 401 on both ingest and heartbeat
    storage.revoke_device(device_id, actor="admin", now=now)
    revoked_ingest = client.post(
        "/v1/ingest",
        json=[],
        headers={"X-Client-Cert": cert_hdr, "X-SIEM-Source": "linux.journald"},
    )
    assert revoked_ingest.status_code == 401
    assert revoked_ingest.json()["error"]["code"] == "certificate_revoked"
    assert (
        client.post(
            "/v1/heartbeat",
            json=[{"type": "heartbeat"}],
            headers={"X-Client-Cert": cert_hdr},
        ).status_code
        == 401
    )
    storage.close()


def test_s03_ingest_binds_device_from_cert_and_flags_host_mismatch() -> None:
    now = datetime(2026, 12, 8, 9, 5, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    ca = InternalCA(now=now)
    app = create_agent_app(storage, ca, clock=lambda: now, trust_client_cert_header=True)
    client = TestClient(app)

    dev_a, cert_a = _enroll_device(
        client, storage, hostname="linux-a", os_name=DeviceOS.LINUX, is_crown_jewel=True, now=now
    )
    dev_b, _ = _enroll_device(
        client, storage, hostname="linux-b", os_name=DeviceOS.LINUX, now=now
    )

    # Device A sends a gzipped batch claiming to be Device B (both device_id and _HOSTNAME)
    payload = [
        {
            "date": "2026-12-08T09:04:50Z",
            "SYSLOG_IDENTIFIER": "useradd",
            "MESSAGE": "new user: name=backdoor, UID=1005, GID=1005",
            "device_id": dev_b,
            "_HOSTNAME": "linux-b",
        }
    ]
    gz = gzip.compress(json.dumps(payload).encode("utf-8"))
    res = client.post(
        "/v1/ingest",
        content=gz,
        headers={
            "X-Client-Cert": cert_a,
            "X-SIEM-Source": "linux.journald",
            "Content-Encoding": "gzip",
            "Content-Type": "application/json",
        },
    )
    assert res.status_code == 202
    assert res.json() == {"accepted": 1}

    events = storage.list_events()
    assert len(events) == 1
    ev = events[0]
    assert ev.device.id == dev_a
    assert ev.device.hostname == "linux-a"
    assert "host_mismatch" in ev.flags
    assert "R004" in ev.rule_ids

    # Crown-jewel escalation applied to Device A's R004 alert (medium -> high)
    alerts = storage.list_alerts(device_id=dev_a)
    assert len(alerts) == 1
    assert alerts[0].severity == Severity.HIGH
    assert storage.list_alerts(device_id=dev_b) == []
    storage.close()


def test_s04_rejects_oversized_compressed_and_gzip_bomb_payloads() -> None:
    now = datetime(2026, 12, 8, 9, 10, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    ca = InternalCA(now=now)
    app = create_agent_app(storage, ca, clock=lambda: now, trust_client_cert_header=True)
    client = TestClient(app)

    _, cert_hdr = _enroll_device(
        client, storage, hostname="win-01", os_name=DeviceOS.WINDOWS, now=now
    )

    # 1. > 5 MB raw/compressed payload -> 413
    too_big_raw = b"[" + b" " * MAX_COMPRESSED_BYTES + b"]"
    res_big = client.post(
        "/v1/ingest",
        content=too_big_raw,
        headers={
            "X-Client-Cert": cert_hdr,
            "X-SIEM-Source": "windows.eventlog",
            "Content-Type": "application/json",
        },
    )
    assert res_big.status_code == 413
    assert res_big.json()["error"]["code"] == "payload_too_large"

    # 2. Small compressed gzip bomb expanding past 20 MB -> 413
    bomb_inner = b"[" + b" " * MAX_UNCOMPRESSED_BYTES + b"]"
    bomb_gz = gzip.compress(bomb_inner, compresslevel=9)
    assert len(bomb_gz) < 100_000  # small compressed payload, >20 MB uncompressed
    res_bomb = client.post(
        "/v1/ingest",
        content=bomb_gz,
        headers={
            "X-Client-Cert": cert_hdr,
            "X-SIEM-Source": "windows.eventlog",
            "Content-Encoding": "gzip",
            "Content-Type": "application/json",
        },
    )
    assert res_bomb.status_code == 413
    assert res_bomb.json()["error"]["code"] == "payload_too_large"

    # Service remains healthy after rejecting oversized payloads
    ok = client.post(
        "/v1/ingest",
        content=gzip.compress(b"[]"),
        headers={
            "X-Client-Cert": cert_hdr,
            "X-SIEM-Source": "windows.eventlog",
            "Content-Encoding": "gzip",
        },
    )
    assert ok.status_code == 202
    assert ok.json() == {"accepted": 0}
    storage.close()


def test_ingest_validation_errors() -> None:
    now = datetime(2026, 12, 8, 9, 15, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    ca = InternalCA(now=now)
    app = create_agent_app(storage, ca, clock=lambda: now, trust_client_cert_header=True)
    client = TestClient(app)

    _, cert_hdr = _enroll_device(
        client, storage, hostname="lin-01", os_name=DeviceOS.LINUX, now=now
    )

    # Missing or invalid X-SIEM-Source -> 400
    assert (
        client.post("/v1/ingest", json=[], headers={"X-Client-Cert": cert_hdr}).status_code
        == 400
    )
    assert (
        client.post(
            "/v1/ingest",
            json=[],
            headers={"X-Client-Cert": cert_hdr, "X-SIEM-Source": "bad.source"},
        ).status_code
        == 400
    )

    # Non-array JSON object -> 400
    assert (
        client.post(
            "/v1/ingest",
            json={"not": "an array"},
            headers={"X-Client-Cert": cert_hdr, "X-SIEM-Source": "linux.journald"},
        ).status_code
        == 400
    )

    # Invalid JSON / corrupt gzip -> 400
    assert (
        client.post(
            "/v1/ingest",
            content=b"{not-json",
            headers={"X-Client-Cert": cert_hdr, "X-SIEM-Source": "linux.journald"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/v1/ingest",
            content=b"not-gzip-bytes",
            headers={
                "X-Client-Cert": cert_hdr,
                "X-SIEM-Source": "linux.journald",
                "Content-Encoding": "gzip",
            },
        ).status_code
        == 400
    )
    storage.close()


def test_t05_deduplication_and_custom_persisted_rule(tmp_path: Path) -> None:
    now = datetime(2026, 12, 8, 9, 20, 0, tzinfo=timezone.utc)
    db_path = tmp_path / "siem.db"
    storage = Storage(db_path)
    ca = InternalCA(ca_dir=tmp_path / "ca", now=now)

    # Persist a custom rule in storage before/during app lifecycle
    custom_rule = Rule(
        id="C001",
        title="Suspicious whoami execution",
        status=RuleStatus.ACTIVE,
        severity=Severity.MEDIUM,
        attack=["T1033"],
        data_source=["windows.eventlog"],
        condition='process.command_line CONTAINS "whoami"',
        group_by=["device"],
    )
    storage.upsert_rule(custom_rule, now=now)

    app = create_agent_app(storage, ca, clock=lambda: now, trust_client_cert_header=True)
    client = TestClient(app)
    dev_id, cert_hdr = _enroll_device(
        client, storage, hostname="win-dc01", os_name=DeviceOS.WINDOWS, now=now
    )

    batch = [
        {
            "Channel": "Security",
            "EventID": 4688,
            "EventRecordID": 9001,
            "TimeCreated": "2026-12-08T09:19:50Z",
            "EventData": {"SubjectUserName": "svc_app", "CommandLine": "cmd.exe /c whoami"},
        },
        {
            "Channel": "Security",
            "EventID": 1102,
            "EventRecordID": 9002,
            "TimeCreated": "2026-12-08T09:19:55Z",
            "UserData": {"LogFileCleared": {"SubjectUserName": "attacker"}},
        },
    ]

    first = client.post(
        "/v1/ingest",
        json=batch,
        headers={"X-Client-Cert": cert_hdr, "X-SIEM-Source": "windows.eventlog"},
    )
    assert first.status_code == 202
    assert first.json() == {"accepted": 2}
    assert len(storage.list_events(device_id=dev_id)) == 2

    alerts = {a.rule_id: a for a in storage.list_alerts(device_id=dev_id)}
    assert set(alerts) == {"C001", "R001"}
    assert alerts["R001"].count == 1
    assert alerts["C001"].count == 1

    # T-05 retry of identical batch (even across simulated server restart) must not duplicate events or inflate alerts
    app2 = create_agent_app(storage, ca, clock=lambda: now, trust_client_cert_header=True)
    client2 = TestClient(app2)
    retry = client2.post(
        "/v1/ingest",
        json=batch,
        headers={"X-Client-Cert": cert_hdr, "X-SIEM-Source": "windows.eventlog"},
    )
    assert retry.status_code == 202
    assert retry.json() == {"accepted": 2}
    assert len(storage.list_events(device_id=dev_id)) == 2
    alerts_after = {a.rule_id: a for a in storage.list_alerts(device_id=dev_id)}
    assert alerts_after["R001"].count == 1
    assert alerts_after["C001"].count == 1
    storage.close()


def test_t06_malformed_record_routed_to_dlq_and_returns_202() -> None:
    now = datetime(2026, 12, 8, 9, 25, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    ca = InternalCA(now=now)
    app = create_agent_app(storage, ca, clock=lambda: now, trust_client_cert_header=True)
    client = TestClient(app)

    dev_id, cert_hdr = _enroll_device(
        client, storage, hostname="lin-dlq", os_name=DeviceOS.LINUX, now=now
    )

    batch: list[Any] = [
        {
            "date": "2026-12-08T09:24:00Z",
            "SYSLOG_IDENTIFIER": "sshd",
            "MESSAGE": "Failed password for alice from 10.0.0.5 port 44444 ssh2",
        },
        {"broken": "missing timestamp and message"},
        "not-even-an-object",
    ]
    res = client.post(
        "/v1/ingest",
        json=batch,
        headers={"X-Client-Cert": cert_hdr, "X-SIEM-Source": "linux.journald"},
    )
    assert res.status_code == 202
    assert res.json() == {"accepted": 1}

    events = storage.list_events(device_id=dev_id)
    assert len(events) == 1
    assert events[0].user == "alice"

    dls = storage.list_dead_letters()
    assert len(dls) == 2
    assert all(d["device_id"] == dev_id and d["source_tag"] == "linux.journald" for d in dls)
    storage.close()


def test_rate_limiting_returns_429_with_retry_after() -> None:
    now = [datetime(2026, 12, 8, 9, 30, 0, tzinfo=timezone.utc)]
    storage = Storage(":memory:")
    ca = InternalCA(now=now[0])
    app = create_agent_app(
        storage,
        ca,
        clock=lambda: now[0],
        rate_limit_max_requests=2,
        rate_limit_window_seconds=60,
        trust_client_cert_header=True,
    )
    client = TestClient(app)

    _, cert_hdr = _enroll_device(
        client, storage, hostname="lin-rl", os_name=DeviceOS.LINUX, now=now[0]
    )
    headers = {"X-Client-Cert": cert_hdr, "X-SIEM-Source": "linux.journald"}

    assert client.post("/v1/ingest", json=[], headers=headers).status_code == 202
    assert client.post("/v1/ingest", json=[], headers=headers).status_code == 202

    limited = client.post("/v1/ingest", json=[], headers=headers)
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "rate_limited"
    assert int(limited.headers["Retry-After"]) >= 1

    # Advance past the 60s window -> allowed again
    now[0] = now[0] + timedelta(seconds=61)
    assert client.post("/v1/ingest", json=[], headers=headers).status_code == 202
    storage.close()


def test_storage_unavailable_returns_503_and_allows_clean_retry(monkeypatch: Any) -> None:
    now = datetime(2026, 12, 8, 9, 35, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    ca = InternalCA(now=now)
    app = create_agent_app(storage, ca, clock=lambda: now, trust_client_cert_header=True)
    client = TestClient(app)

    dev_id, cert_hdr = _enroll_device(
        client, storage, hostname="win-503", os_name=DeviceOS.WINDOWS, now=now
    )

    payload = [
        {
            "Channel": "Security",
            "EventID": 1102,
            "EventRecordID": 55,
            "TimeCreated": "2026-12-08T09:34:50Z",
            "UserData": {"LogFileCleared": {"SubjectUserName": "admin"}},
        }
    ]

    orig_persist = storage.persist_ingest_batch

    def _fail_persist(**_: Any) -> int:
        raise StorageUnavailableError("disk full")

    monkeypatch.setattr(storage, "persist_ingest_batch", _fail_persist)
    res_503 = client.post(
        "/v1/ingest",
        json=payload,
        headers={"X-Client-Cert": cert_hdr, "X-SIEM-Source": "windows.eventlog"},
    )
    assert res_503.status_code == 503
    assert res_503.json()["error"]["code"] == "queue_unavailable"
    assert storage.list_events(device_id=dev_id) == []

    # After storage recovers, retrying succeeds and triggers detection normally
    monkeypatch.setattr(storage, "persist_ingest_batch", orig_persist)
    retry_ok = client.post(
        "/v1/ingest",
        json=payload,
        headers={"X-Client-Cert": cert_hdr, "X-SIEM-Source": "windows.eventlog"},
    )
    assert retry_ok.status_code == 202
    assert len(storage.list_events(device_id=dev_id)) == 1
    assert len(storage.list_alerts(device_id=dev_id)) == 1

    def _fail_hb(*_: Any, **__: Any) -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(storage, "update_device_heartbeat", _fail_hb)
    hb_503 = client.post(
        "/v1/heartbeat",
        json=[{"type": "heartbeat", "agent_version": "1.0.0"}],
        headers={"X-Client-Cert": cert_hdr},
    )
    assert hb_503.status_code == 503
    storage.close()


def test_heartbeat_updates_last_seen_and_agent_version() -> None:
    now = [datetime(2026, 12, 8, 9, 40, 0, tzinfo=timezone.utc)]
    storage = Storage(":memory:")
    ca = InternalCA(now=now[0])
    app = create_agent_app(storage, ca, clock=lambda: now[0], trust_client_cert_header=True)
    client = TestClient(app)

    dev_id, cert_hdr = _enroll_device(
        client, storage, hostname="lin-hb", os_name=DeviceOS.LINUX, now=now[0]
    )

    now[0] = now[0] + timedelta(minutes=1)
    res = client.post(
        "/v1/heartbeat",
        json=[{"type": "heartbeat", "agent_version": "1.2.3"}],
        headers={"X-Client-Cert": cert_hdr},
    )
    assert res.status_code == 202

    dev = storage.get_device(dev_id)
    assert dev is not None
    assert dev["last_seen"] == "2026-12-08T09:41:00Z"
    assert dev["agent_version"] == "1.2.3"

    # Subsequent heartbeat without agent_version preserves previous agent_version
    now[0] = now[0] + timedelta(minutes=1)
    res2 = client.post(
        "/v1/heartbeat",
        content=gzip.compress(json.dumps([{"type": "heartbeat"}]).encode("utf-8")),
        headers={
            "X-Client-Cert": cert_hdr,
            "Content-Encoding": "gzip",
            "Content-Type": "application/json",
        },
    )
    assert res2.status_code == 202
    dev2 = storage.get_device(dev_id)
    assert dev2 is not None
    assert dev2["last_seen"] == "2026-12-08T09:42:00Z"
    assert dev2["agent_version"] == "1.2.3"
    storage.close()


def test_ingest_accepts_android_security_source() -> None:
    now = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    ca = InternalCA(now=now)
    app = create_agent_app(storage, ca, clock=lambda: now, trust_client_cert_header=True)
    client = TestClient(app)

    dev_id, cert_hdr = _enroll_device(
        client, storage, hostname="android-01", os_name=DeviceOS.ANDROID, now=now
    )
    res = client.post(
        "/v1/ingest",
        headers={"X-Client-Cert": cert_hdr, "X-SIEM-Source": "android.security"},
        json=[
            {
                "id": 42,
                "date": now.isoformat(),
                "tag": "TAG_KEYGUARD_DISMISS_AUTH_ATTEMPT",
                "result": 0,
                "message": "Keyguard unlock failed",
            }
        ],
    )
    assert res.status_code == 202
    assert res.json() == {"accepted": 1}
    events = storage.list_events(device_id=dev_id)
    assert len(events) == 1
    assert events[0].device.os == DeviceOS.ANDROID
    assert events[0].event_code == "TAG_KEYGUARD_DISMISS_AUTH_ATTEMPT"
    storage.close()
