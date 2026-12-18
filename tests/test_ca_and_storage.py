"""Tests for storage layer, internal CA, device enrolment, renewal, and revocation (T-01, S-03)."""

from __future__ import annotations

import base64
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi.testclient import TestClient

from siem.agent_api import create_agent_app
from siem.ca import CertificateVerificationError, InternalCA
from siem.detection import DetectionEngine
from siem.schema import Action, Category, DeviceInfo, DeviceOS, NormalizedEvent, Severity, compute_event_id
from siem.storage import Storage, hash_token


def _make_csr(
    common_name: str = "pending",
    *,
    san_dns: list[str] | None = None,
    org: str | None = None,
    tamper_signature: bool = False,
) -> tuple[ec.EllipticCurvePrivateKey, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    if org:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(attrs))
    if san_dns:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in san_dns]),
            critical=False,
        )
    csr = builder.sign(key, hashes.SHA256())
    pem = csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    if tamper_signature:
        # Flip a character inside the base64 body before END marker.
        lines = pem.splitlines()
        body_idx = len(lines) - 2
        char = "A" if lines[body_idx][0] != "A" else "B"
        lines[body_idx] = char + lines[body_idx][1:]
        pem = "\n".join(lines) + "\n"
    return key, pem


def _sample_event(device_id: str, hostname: str, ts: datetime) -> NormalizedEvent:
    eid = compute_event_id(device_id, "Security", 1102, ts)
    return NormalizedEvent(
        event_id=eid,
        event_time=ts,
        ingest_time=ts,
        device=DeviceInfo(id=device_id, hostname=hostname, os=DeviceOS.WINDOWS),
        source="Security",
        event_code="1102",
        category=Category.AUDIT,
        action=Action.AUDIT_LOG_CLEARED,
        user="admin",
        severity=Severity.LOW,
        message="Audit log cleared",
        raw='{"EventID":1102}',
    )


def test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history(tmp_path: Path) -> None:
    now = [datetime(2026, 12, 8, 8, 0, 0, tzinfo=timezone.utc)]
    storage = Storage(tmp_path / "siem.db")
    ca = InternalCA(ca_dir=tmp_path / "ca", now=now[0])
    app = create_agent_app(storage, ca, clock=lambda: now[0], trust_client_cert_header=True)
    client = TestClient(app)

    # 1. Create single-use 1h enrolment token (stored only as SHA-256 hash)
    token, meta = storage.create_enrolment_token(created_by="admin1", now=now[0])
    assert meta["expires_at"] == "2026-12-08T09:00:00Z"
    raw_rows = storage._conn.execute("SELECT token_hash FROM enrolment_tokens").fetchall()
    assert len(raw_rows) == 1
    assert raw_rows[0]["token_hash"] == hash_token(token)
    assert raw_rows[0]["token_hash"] != token

    # 2. Enrol with valid token
    _, csr_pem = _make_csr("pending")
    res = client.post(
        "/v1/enroll",
        json={"token": token, "csr": csr_pem, "hostname": "web-01", "os": "linux"},
    )
    assert res.status_code == 201
    body = res.json()
    device_id = body["device_id"]
    assert device_id == "dev-0001"
    assert body["expires_at"].endswith("Z")

    cert1 = x509.load_pem_x509_certificate(body["certificate"].encode("utf-8"))
    eku = cert1.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.CLIENT_AUTH in eku
    verified1 = ca.verify_client_cert(body["certificate"], storage, now=now[0])
    assert verified1.device_id == device_id

    # 3. Reusing the same token must return 401 invalid_token
    _, csr2_pem = _make_csr("pending")
    reuse = client.post(
        "/v1/enroll",
        json={"token": token, "csr": csr2_pem, "hostname": "web-02", "os": "linux"},
    )
    assert reuse.status_code == 401
    assert reuse.json()["error"]["code"] == "invalid_token"
    assert reuse.json()["error"]["request_id"].startswith("req_")

    # 4. Expired token (>1h) must be rejected with 401
    expired_token, _ = storage.create_enrolment_token(ttl_seconds=3600, now=now[0])
    now[0] = now[0] + timedelta(hours=1, seconds=1)
    expired_res = client.post(
        "/v1/enroll",
        json={"token": expired_token, "csr": csr2_pem, "hostname": "web-03", "os": "linux"},
    )
    assert expired_res.status_code == 401
    assert expired_res.json()["error"]["code"] == "invalid_token"

    # 5. Record event + alert history for device before renewal/revocation
    ev = _sample_event(device_id, "web-01", now[0])
    assert storage.insert_event(ev) is True
    assert storage.insert_event(ev) is False  # event_id deduplication
    engine = DetectionEngine()
    det = engine.process_event(ev)
    assert len(det.alerts) == 1
    storage.upsert_alert(det.alerts[0])

    # 6. Renew certificate using URL-encoded X-Client-Cert header
    _, renew_csr = _make_csr("pending")
    encoded_cert1 = urllib.parse.quote(body["certificate"], safe="")
    renew_res = client.post(
        "/v1/certificates/renew",
        json={"csr": renew_csr},
        headers={"X-Client-Cert": encoded_cert1},
    )
    assert renew_res.status_code == 200
    renew_body = renew_res.json()
    assert renew_body["device_id"] == device_id
    assert renew_body["certificate"] != body["certificate"]

    # Old cert is superseded; new cert verifies (including base64 header format)
    try:
        ca.verify_client_cert(body["certificate"], storage, now=now[0])
        raise AssertionError("superseded cert should be rejected")
    except CertificateVerificationError:
        pass
    b64_cert2 = base64.b64encode(renew_body["certificate"].encode("utf-8")).decode("ascii")
    assert ca.verify_client_cert(b64_cert2, storage, now=now[0]).device_id == device_id

    # 7. Revoke device -> cert rejected with 401, event & alert history preserved
    revoked = storage.revoke_device(device_id, actor="secadmin", now=now[0])
    assert revoked is not None and revoked["revoked"] is True

    revoked_renew = client.post(
        "/v1/certificates/renew",
        json={"csr": renew_csr},
        headers={"X-Client-Cert": b64_cert2},
    )
    assert revoked_renew.status_code == 401
    assert revoked_renew.json()["error"]["code"] == "certificate_revoked"

    assert storage.get_event(ev.event_id) is not None
    assert len(storage.list_alerts(device_id=device_id)) == 1

    # Audit trail recorded enroll, renew, and revoke without leaking secrets
    audits = storage.list_audit_logs()
    actions = [a["action"] for a in audits]
    assert "device.revoke" in actions
    assert "device.cert_renew" in actions
    assert "device.enroll" in actions
    assert token not in str(audits)
    storage.close()


def test_s03_csr_subject_and_san_ignored_and_cert_identity_enforced() -> None:
    storage = Storage(":memory:")
    ca = InternalCA()
    app = create_agent_app(storage, ca, trust_client_cert_header=True)
    client = TestClient(app)

    # CSR tries to impersonate CN=victim with SAN=victim.internal and O=EvilCorp
    _, spoofed_csr = _make_csr(
        common_name="victim",
        san_dns=["victim.internal", "dc01.corp.local"],
        org="EvilCorp",
    )
    token, _ = storage.create_enrolment_token()
    res = client.post(
        "/v1/enroll",
        json={"token": token, "csr": spoofed_csr, "hostname": "attacker-box", "os": "windows"},
    )
    assert res.status_code == 201
    data = res.json()
    assert data["device_id"] == "dev-0001"

    cert = x509.load_pem_x509_certificate(data["certificate"].encode("utf-8"))
    cn_values = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    assert cn_values == ["dev-0001"]
    assert cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME) == []
    try:
        cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        raise AssertionError("CSR SAN extension must not be copied to issued cert")
    except x509.ExtensionNotFound:
        pass

    # Verify external/rogue CA cert is rejected with 401
    rogue_ca = InternalCA()
    storage.create_device(device_id="victim", hostname="victim", os=DeviceOS.WINDOWS)
    _, victim_csr = _make_csr("victim")
    rogue_cert = rogue_ca.sign_csr(victim_csr, device_id="victim").certificate_pem
    rogue_res = client.post(
        "/v1/certificates/renew",
        json={"csr": victim_csr},
        headers={"X-Client-Cert": base64.b64encode(rogue_cert.encode("utf-8")).decode("ascii")},
    )
    assert rogue_res.status_code == 401

    # Missing client cert returns 401
    no_cert = client.post("/v1/certificates/renew", json={"csr": victim_csr})
    assert no_cert.status_code == 401
    storage.close()


def test_storage_seeding_ca_persistence_and_invalid_csr(tmp_path: Path) -> None:
    ca_dir = tmp_path / "ca"
    ca1 = InternalCA(ca_dir=ca_dir)
    ca2 = InternalCA(ca_dir=ca_dir)
    assert ca1.ca_certificate_pem == ca2.ca_certificate_pem

    db_file = tmp_path / "siem.db"
    s1 = Storage(db_file)
    rule_ids = {r.id for r in s1.list_rules()}
    assert rule_ids == {f"R00{i}" for i in range(1, 9)}

    # Invalid CSR does not consume a valid token
    app = create_agent_app(s1, ca1, trust_client_cert_header=True)
    client = TestClient(app)
    token, _ = s1.create_enrolment_token()
    _, tampered_csr = _make_csr("pending", tamper_signature=True)
    bad = client.post(
        "/v1/enroll",
        json={"token": token, "csr": tampered_csr, "hostname": "box-1", "os": "linux"},
    )
    assert bad.status_code == 400
    assert bad.json()["error"]["code"] == "invalid_csr"
    assert s1.is_enrolment_token_valid(token) is True

    # Audit log redacts sensitive detail keys and dead_letters persist
    s1.append_audit_log(
        actor="admin",
        action="test.redact",
        details={"password": "secret", "token": "tok", "safe": "ok"},
    )
    s1.insert_dead_letter(device_id="dev-0001", source_tag="linux.journald", reason="bad json", raw_record="{")
    s1.close()

    s2 = Storage(db_file)
    logs = s2.list_audit_logs()
    assert logs[0]["details"] == {"password": "[REDACTED]", "token": "[REDACTED]", "safe": "ok"}
    dls = s2.list_dead_letters()
    assert len(dls) == 1 and dls[0]["reason"] == "bad json"
    s2.close()
