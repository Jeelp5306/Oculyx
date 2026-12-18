"""End-to-end v1 verification suite: enrolment, mTLS ingest, A-01..A-07, S-01..S-06, and adapters."""

from __future__ import annotations

import base64
import gzip
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pyotp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from siem.adapters import (
    InMemoryTopicBus,
    KafkaConfig,
    KafkaEnvelope,
    OpenSearchAdapter,
    OpenSearchConfig,
    PipelineWorker,
)
from siem.agent_api import create_agent_app
from siem.auth import UserRole, create_user
from siem.ca import InternalCA
from siem.dashboard_api import create_dashboard_app
from siem.detection import DeviceContext, DeviceType
from siem.schema import Action, Category, DeviceInfo, DeviceOS, NormalizedEvent, Severity, compute_event_id
from siem.storage import Storage

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_rsa_csr(common_name: str = "spoofed-host") -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def _gzip_json(records: list[dict[str, Any]]) -> bytes:
    return gzip.compress(json.dumps(records).encode("utf-8"))


def _b64_cert(pem: str) -> str:
    return base64.b64encode(pem.encode("utf-8")).decode("ascii")


def _setup_dual_stack() -> tuple[
    Storage, InternalCA, list[datetime], TestClient, TestClient, dict[str, dict[str, str]]
]:
    clock_box = [datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)]
    storage = Storage(":memory:")
    ca = InternalCA(now=clock_box[0])
    agent_app = create_agent_app(storage, ca, clock=lambda: clock_box[0], trust_client_cert_header=True)
    dash_app = create_dashboard_app(storage, clock=lambda: clock_box[0])

    users: dict[str, dict[str, str]] = {}
    for username, role in (("admin1", UserRole.ADMIN), ("analyst1", UserRole.ANALYST)):
        password = f"{username}-Secret#2026"
        u = create_user(storage, username, password, role)
        users[username] = {
            "username": username,
            "password": password,
            "totp_secret": u["totp_secret"],
        }

    agent_client = TestClient(agent_app, base_url="https://ingest.test")
    dash_client = TestClient(dash_app, base_url="https://dash.test")
    return storage, ca, clock_box, agent_client, dash_client, users


def _dash_login(client: TestClient, user: dict[str, str], now: datetime) -> dict[str, str]:
    client.cookies.clear()
    r1 = client.post(
        "/v1/auth/login",
        json={"username": user["username"], "password": user["password"]},
    )
    assert r1.status_code == 200
    code = pyotp.TOTP(user["totp_secret"]).at(now)
    r2 = client.post(
        "/v1/auth/mfa",
        json={"challenge_token": r1.json()["challenge_token"], "code": code},
    )
    assert r2.status_code == 200
    return {"X-CSRF-Token": r2.json()["csrf_token"]}


def _mint_and_enroll(
    dash_client: TestClient,
    agent_client: TestClient,
    csrf_headers: dict[str, str],
    *,
    hostname: str,
    os_name: DeviceOS,
    device_type: str = "server",
    is_crown_jewel: bool = False,
) -> tuple[str, str]:
    tok_res = dash_client.post(
        "/v1/devices/tokens",
        json={"device_type": device_type, "is_crown_jewel": is_crown_jewel},
        headers=csrf_headers,
    )
    assert tok_res.status_code == 201
    token = tok_res.json()["token"]

    enroll_res = agent_client.post(
        "/v1/enroll",
        json={
            "token": token,
            "csr": _make_rsa_csr("attacker-spoofed-cn"),
            "hostname": hostname,
            "os": str(os_name),
        },
    )
    assert enroll_res.status_code == 201
    body = enroll_res.json()
    cert = x509.load_pem_x509_certificate(body["certificate"].encode("utf-8"))
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == body["device_id"]

    # T-01: single-use token cannot be reused
    reuse = agent_client.post(
        "/v1/enroll",
        json={"token": token, "csr": _make_rsa_csr(), "hostname": hostname, "os": str(os_name)},
    )
    assert reuse.status_code == 401
    return body["device_id"], _b64_cert(body["certificate"])


def test_e2e_enrolment_ingest_alerts_revocation_and_audit() -> None:
    storage, _ca, clock, agent_client, dash_client, users = _setup_dual_stack()
    admin_csrf = _dash_login(dash_client, users["admin1"], clock[0])

    win_id, win_cert = _mint_and_enroll(
        dash_client,
        agent_client,
        admin_csrf,
        hostname="win-dc-01",
        os_name=DeviceOS.WINDOWS,
        is_crown_jewel=False,
    )
    lin_id, lin_cert = _mint_and_enroll(
        dash_client,
        agent_client,
        admin_csrf,
        hostname="lin-web-01",
        os_name=DeviceOS.LINUX,
        is_crown_jewel=False,
    )

    ts_iso = clock[0].isoformat().replace("+00:00", "Z")
    win_batch = [
        {
            "Channel": "Security",
            "ProviderName": "Microsoft-Windows-Eventlog",
            "EventID": 1102,
            "EventRecordID": 1001,
            "TimeCreated": ts_iso,
            "UserData": {"LogFileCleared": {"SubjectUserName": "secadmin"}},
        }
    ]
    lin_batch = [
        {
            "SYSLOG_IDENTIFIER": "sshd",
            "PRIORITY": 6,
            "MESSAGE": "Accepted publickey for deploy from 10.0.1.5 port 51234 ssh2",
            "__REALTIME_TIMESTAMP": str(int(clock[0].timestamp() * 1_000_000)),
            "_CURSOR": "cur-1",
        }
    ]

    r_win = agent_client.post(
        "/v1/ingest",
        content=_gzip_json(win_batch),
        headers={
            "Content-Encoding": "gzip",
            "Content-Type": "application/json",
            "X-SIEM-Source": "windows.eventlog",
            "X-Client-Cert": win_cert,
        },
    )
    assert r_win.status_code == 202
    assert r_win.json() == {"accepted": 1}

    r_lin = agent_client.post(
        "/v1/ingest",
        content=_gzip_json(lin_batch),
        headers={
            "Content-Encoding": "gzip",
            "Content-Type": "application/json",
            "X-SIEM-Source": "linux.journald",
            "X-Client-Cert": lin_cert,
        },
    )
    assert r_lin.status_code == 202
    assert r_lin.json() == {"accepted": 1}

    hb = agent_client.post(
        "/v1/heartbeat",
        json=[{"type": "heartbeat", "agent_version": "1.0.0"}],
        headers={"X-Client-Cert": win_cert},
    )
    assert hb.status_code == 202

    # Dashboard stats, events, alerts
    stats = dash_client.get("/v1/stats")
    assert stats.status_code == 200
    assert stats.json()["severity_counts"]["critical"] == 1
    assert stats.json()["severity_counts"]["low"] == 1

    events_res = dash_client.get(
        "/v1/events",
        params={
            "from": (clock[0] - timedelta(minutes=5)).isoformat(),
            "to": (clock[0] + timedelta(minutes=5)).isoformat(),
        },
    )
    assert events_res.status_code == 200
    assert len(events_res.json()["items"]) == 2

    alerts_res = dash_client.get("/v1/alerts")
    assert alerts_res.status_code == 200
    alerts = alerts_res.json()["items"]
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["rule_id"] == "R001"

    analyst_csrf = _dash_login(dash_client, users["analyst1"], clock[0])
    upd = dash_client.patch(
        f"/v1/alerts/{alert['alert_id']}",
        json={"version": alert["version"], "status": "closed", "reason": "Lab drill verified"},
        headers=analyst_csrf,
    )
    assert upd.status_code == 200
    assert upd.json()["status"] == "closed"

    # Admin revokes win_id; ingest fails 401 while historical events & alerts stay intact
    admin_csrf = _dash_login(dash_client, users["admin1"], clock[0])
    rev = dash_client.delete(f"/v1/devices/{win_id}", headers=admin_csrf)
    assert rev.status_code == 200
    assert rev.json()["device"]["revoked"] is True

    post_revoke = agent_client.post(
        "/v1/ingest",
        content=_gzip_json(win_batch),
        headers={
            "Content-Encoding": "gzip",
            "Content-Type": "application/json",
            "X-SIEM-Source": "windows.eventlog",
            "X-Client-Cert": win_cert,
        },
    )
    assert post_revoke.status_code == 401
    assert post_revoke.json()["error"]["code"] == "certificate_revoked"

    # History preserved
    assert len(dash_client.get("/v1/alerts", params={"device_id": win_id}).json()["items"]) == 1

    audit = dash_client.get("/v1/audit")
    assert audit.status_code == 200
    audit_actions = {row["action"] for row in audit.json()["items"]}
    assert {"device.token_created", "device.enroll", "alert.update", "device.revoke"} <= audit_actions
    audit_blob = json.dumps(audit.json())
    assert "Secret#2026" not in audit_blob
    assert "BEGIN PRIVATE KEY" not in audit_blob
    storage.close()


def test_e2e_attack_scenarios_a01_through_a07() -> None:
    storage, _ca, clock, agent_client, dash_client, users = _setup_dual_stack()
    csrf = _dash_login(dash_client, users["admin1"], clock[0])

    win_id, win_cert = _mint_and_enroll(
        dash_client, agent_client, csrf, hostname="win-srv-01", os_name=DeviceOS.WINDOWS
    )
    lin_id, lin_cert = _mint_and_enroll(
        dash_client, agent_client, csrf, hostname="lin-srv-01", os_name=DeviceOS.LINUX
    )

    def send(cert: str, source: str, records: list[dict[str, Any]]) -> None:
        r = agent_client.post(
            "/v1/ingest",
            content=_gzip_json(records),
            headers={
                "Content-Encoding": "gzip",
                "Content-Type": "application/json",
                "X-SIEM-Source": source,
                "X-Client-Cert": cert,
            },
        )
        assert r.status_code == 202

    base = clock[0]

    # A-01: Clear Windows Security log -> R001 Critical
    send(
        win_cert,
        "windows.eventlog",
        [
            {
                "Channel": "Security",
                "ProviderName": "Microsoft-Windows-Eventlog",
                "EventID": 1102,
                "EventRecordID": 1,
                "TimeCreated": base.isoformat().replace("+00:00", "Z"),
                "UserData": {"LogFileCleared": {"SubjectUserName": "admin"}},
            }
        ],
    )

    # A-02 & A-03: 10 failed Linux sshd logins then 1 accepted login within 10 min -> R002 High + R003 Critical
    failed_lin = [
        {
            "SYSLOG_IDENTIFIER": "sshd",
            "PRIORITY": 6,
            "MESSAGE": f"Failed password for alice from 198.51.100.10 port {40000 + i} ssh2",
            "__REALTIME_TIMESTAMP": str(int((base + timedelta(seconds=i * 5)).timestamp() * 1_000_000)),
            "_CURSOR": f"fail-{i}",
        }
        for i in range(10)
    ]
    send(lin_cert, "linux.journald", failed_lin)
    send(
        lin_cert,
        "linux.journald",
        [
            {
                "SYSLOG_IDENTIFIER": "sshd",
                "PRIORITY": 6,
                "MESSAGE": "Accepted password for alice from 198.51.100.10 port 40099 ssh2",
                "__REALTIME_TIMESTAMP": str(int((base + timedelta(minutes=2)).timestamp() * 1_000_000)),
                "_CURSOR": "acc-1",
            }
        ],
    )

    # A-04: Windows 4720 (R004 Medium) + 4732 SID S-1-5-32-544 (R005 High)
    send(
        win_cert,
        "windows.eventlog",
        [
            {
                "Channel": "Security",
                "EventID": 4720,
                "EventRecordID": 2,
                "TimeCreated": (base + timedelta(minutes=3)).isoformat().replace("+00:00", "Z"),
                "EventData": {"SubjectUserName": "admin", "TargetUserName": "backdoor"},
            },
            {
                "Channel": "Security",
                "EventID": 4732,
                "EventRecordID": 3,
                "TimeCreated": (base + timedelta(minutes=3, seconds=5)).isoformat().replace("+00:00", "Z"),
                "EventData": {
                    "SubjectUserName": "admin",
                    "MemberName": "backdoor",
                    "TargetSid": "S-1-5-32-544",
                    "TargetUserName": "Administrators",
                },
            },
        ],
    )

    # A-05: Encoded PowerShell -> R006 High
    send(
        win_cert,
        "windows.eventlog",
        [
            {
                "Channel": "Security",
                "EventID": 4688,
                "EventRecordID": 4,
                "TimeCreated": (base + timedelta(minutes=4)).isoformat().replace("+00:00", "Z"),
                "EventData": {
                    "SubjectUserName": "jdoe",
                    "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "CommandLine": "powershell.exe -NoP -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAxAA==",
                },
            }
        ],
    )

    # A-06: Scheduled task 4698 -> R007 Medium
    send(
        win_cert,
        "windows.eventlog",
        [
            {
                "Channel": "Security",
                "EventID": 4698,
                "EventRecordID": 5,
                "TimeCreated": (base + timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
                "EventData": {"SubjectUserName": "jdoe", "TaskName": "\\Updater"},
            }
        ],
    )

    # A-07: Heartbeat then silence > 5 min -> R008 Medium
    assert (
        agent_client.post(
            "/v1/heartbeat",
            json=[{"type": "heartbeat"}],
            headers={"X-Client-Cert": lin_cert},
        ).status_code
        == 202
    )
    clock[0] = base + timedelta(minutes=6)
    devs = dash_client.get("/v1/devices")
    assert devs.status_code == 200
    assert any(d["id"] == lin_id and d["status"] == "Offline" for d in devs.json()["items"])

    alerts_res = dash_client.get("/v1/alerts")
    assert alerts_res.status_code == 200
    by_rule = {a["rule_id"]: a for a in alerts_res.json()["items"]}
    assert by_rule["R001"]["severity"] == "critical"
    assert by_rule["R002"]["severity"] == "high"
    assert by_rule["R003"]["severity"] == "critical"
    assert by_rule["R004"]["severity"] == "medium"
    assert by_rule["R005"]["severity"] == "high"
    assert by_rule["R006"]["severity"] == "high"
    assert by_rule["R007"]["severity"] == "medium"
    assert by_rule["R008"]["severity"] == "medium"
    assert by_rule["R008"]["device_id"] == lin_id
    assert by_rule["R001"]["device_id"] == win_id
    storage.close()


def test_security_suite_s01_through_s06() -> None:
    storage, _ca, clock, agent_client, dash_client, users = _setup_dual_stack()
    csrf = _dash_login(dash_client, users["admin1"], clock[0])

    dev_a, cert_a = _mint_and_enroll(
        dash_client, agent_client, csrf, hostname="host-a", os_name=DeviceOS.LINUX
    )
    _dev_b, _cert_b = _mint_and_enroll(
        dash_client, agent_client, csrf, hostname="host-b", os_name=DeviceOS.LINUX
    )

    # S-01 + S-03 + S-05 over HTTP ingest
    xss_and_newline = [
        {
            "SYSLOG_IDENTIFIER": "sshd",
            "PRIORITY": 6,
            "host": "host-b",
            "MESSAGE": "<script>alert(1)</script>\nAccepted password for root from 1.2.3.4 port 22 ssh2",
            "__REALTIME_TIMESTAMP": str(int(clock[0].timestamp() * 1_000_000)),
            "_CURSOR": "sec-1",
        }
    ]
    res = agent_client.post(
        "/v1/ingest",
        content=_gzip_json(xss_and_newline),
        headers={
            "Content-Encoding": "gzip",
            "Content-Type": "application/json",
            "X-SIEM-Source": "linux.journald",
            "X-Client-Cert": cert_a,
        },
    )
    assert res.status_code == 202
    assert res.json() == {"accepted": 1}

    # S-02: query injection string treated as plain text
    ev_res = dash_client.get(
        "/v1/events",
        params={
            "from": (clock[0] - timedelta(minutes=5)).isoformat(),
            "to": (clock[0] + timedelta(minutes=5)).isoformat(),
            "q": "* OR 1=1",
        },
    )
    assert ev_res.status_code == 200
    assert ev_res.json()["items"] == []

    all_evs = dash_client.get(
        "/v1/events",
        params={
            "from": (clock[0] - timedelta(minutes=5)).isoformat(),
            "to": (clock[0] + timedelta(minutes=5)).isoformat(),
        },
    ).json()["items"]
    assert len(all_evs) == 1
    ev = all_evs[0]
    assert ev["device"]["id"] == dev_a
    assert "host_mismatch" in ev["flags"]
    assert "<script>alert(1)</script>" in ev["message"]
    assert "\n" not in ev["message"]

    # S-01 static frontend check: no unsafe HTML sinks
    for ts_file in (REPO_ROOT / "frontend" / "src").rglob("*"):
        if ts_file.suffix in {".ts", ".tsx"}:
            text = ts_file.read_text(encoding="utf-8")
            assert "dangerouslySetInnerHTML" not in text
            assert ".innerHTML" not in text
            assert "eval(" not in text

    # S-04: gzip bomb (>20MB uncompressed) rejected with 413, service stays healthy
    bomb = gzip.compress(b"[" + (b"0," * 11_000_000) + b"0]")
    bomb_res = agent_client.post(
        "/v1/ingest",
        content=bomb,
        headers={
            "Content-Encoding": "gzip",
            "Content-Type": "application/json",
            "X-SIEM-Source": "linux.journald",
            "X-Client-Cert": cert_a,
        },
    )
    assert bomb_res.status_code == 413
    assert dash_client.get("/v1/health").status_code == 200

    # S-06: static scan for accidental embedded private keys or secret files
    forbidden_patterns = [
        re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----\s+[A-Za-z0-9+/=]{32,}"),
        re.compile(r"ghp_[A-Za-z0-9]{20,}"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
    ]
    for folder in ("siem", "agents", "frontend/src"):
        for path in (REPO_ROOT / folder).rglob("*"):
            if path.is_file() and path.suffix in {".py", ".ts", ".tsx", ".sh", ".ps1", ".yaml", ".rules"}:
                content = path.read_text(encoding="utf-8")
                for pat in forbidden_patterns:
                    assert not pat.search(content), f"Secret pattern {pat.pattern} found in {path}"
    storage.close()


def test_opensearch_adapter_and_pipeline_worker() -> None:
    requests_log: list[tuple[str, str, bytes]] = []
    deleted_indices: list[str] = []

    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
    ev = NormalizedEvent(
        event_id=compute_event_id("dev-0001", "Security", "77", now),
        event_time=now,
        ingest_time=now,
        device=DeviceInfo(id="dev-0001", hostname="dc-01", os=DeviceOS.WINDOWS),
        source="Security",
        event_code="4625",
        category=Category.AUTHENTICATION,
        action=Action.LOGON_FAILED,
        user="jdoe",
        src_ip="10.0.0.5",
        severity=Severity.LOW,
        message="Failed logon",
        raw='{"EventID":4625}',
    )

    def handler(request: httpx.Request) -> httpx.Response:
        requests_log.append((request.method, request.url.path, request.content))
        if request.method == "POST" and request.url.path == "/_bulk":
            return httpx.Response(200, json={"errors": False, "items": [{"index": {"status": 201}}]})
        if request.method == "POST" and request.url.path == "/siem-events-*/_search":
            return httpx.Response(
                200,
                json={
                    "hits": {
                        "hits": [
                            {
                                "_source": ev.model_dump(mode="json"),
                                "sort": [ev.event_time.isoformat().replace("+00:00", "Z"), ev.event_id],
                            }
                        ]
                    }
                },
            )
        if request.method == "GET" and request.url.path == "/_cat/indices/siem-events-*":
            return httpx.Response(
                200,
                json=[
                    {"index": "siem-events-2026.05.01"},
                    {"index": "siem-events-2026.12.01"},
                ],
            )
        if request.method == "DELETE":
            deleted_indices.append(request.url.path.lstrip("/"))
            return httpx.Response(200, json={"acknowledged": True})
        return httpx.Response(404)

    adapter = OpenSearchAdapter(
        OpenSearchConfig(url="http://opensearch.local:9200", retention_days=180),
        transport=httpx.MockTransport(handler),
    )

    assert adapter.daily_index_name(now) == "siem-events-2026.12.08"
    assert adapter.index_events([ev]) == 1

    bulk_lines = requests_log[0][2].decode("utf-8").strip().splitlines()
    assert json.loads(bulk_lines[0]) == {
        "index": {"_index": "siem-events-2026.12.08", "_id": ev.event_id}
    }

    # S-02: OpenSearch query builder must never emit query_string / simple_query_string
    dsl = adapter.build_search_body(
        time_from=now - timedelta(hours=1),
        time_to=now + timedelta(hours=1),
        q="* OR _exists_:secret",
    )
    dsl_text = json.dumps(dsl)
    assert "query_string" not in dsl_text
    assert "simple_query_string" not in dsl_text
    assert "multi_match" in dsl_text

    hits, next_cursor = adapter.search_events(
        time_from=now - timedelta(hours=1),
        time_to=now + timedelta(hours=1),
        q="Failed logon",
        limit=10,
    )
    assert len(hits) == 1
    assert hits[0].event_id == ev.event_id
    assert next_cursor is None

    pruned = adapter.prune_expired_indices(now=now)
    assert pruned == ["siem-events-2026.05.01"]
    assert deleted_indices == ["siem-events-2026.05.01"]

    # PipelineWorker + InMemoryTopicBus
    storage = Storage(":memory:")
    bus = InMemoryTopicBus()
    kcfg = KafkaConfig(brokers="redpanda:9092")
    worker = PipelineWorker(storage, opensearch=adapter, producer=bus, kafka_config=kcfg)
    dev = DeviceInfo(id="dev-0001", hostname="dc-01", os=DeviceOS.WINDOWS)
    env = KafkaEnvelope(
        topic=kcfg.raw_topic,
        key="dev-0001",
        source_tag="windows.eventlog",
        device=dev,
        device_type=DeviceType.SERVER,
        received_at=now,
        records=[
            {
                "Channel": "Security",
                "ProviderName": "Microsoft-Windows-Eventlog",
                "EventID": 1102,
                "EventRecordID": 500,
                "TimeCreated": now.isoformat().replace("+00:00", "Z"),
                "UserData": {"LogFileCleared": {"SubjectUserName": "secadmin"}},
            },
            "not-a-dict-record",
        ],
    )
    result = worker.process_envelope(env)
    assert len(result.events) == 1
    assert result.indexed_count == 1
    assert len(result.alerts) == 1
    assert result.alerts[0].rule_id == "R001"
    assert len(result.dead_letters) == 1
    assert bus.pending(kcfg.normalised_topic) == 1
    assert bus.pending(kcfg.dlq_topic) == 1
    adapter.close()
    storage.close()
