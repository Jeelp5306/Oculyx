"""Agent listener mutual TLS, exercised over real sockets."""

from __future__ import annotations

import base64
import contextlib
import ssl
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from siem.agent_api import create_agent_app
from siem.agent_tls import ensure_server_certificate
from siem.ca import InternalCA
from siem.server import build_agent_server_config
from siem.storage import Storage


def _key_and_csr() -> tuple[bytes, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pending")]))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return key_pem, csr.public_bytes(serialization.Encoding.PEM).decode()


class Gateway:
    def __init__(self, storage: Storage, ca_dir: Path, port: int) -> None:
        self.storage, self.ca_dir, self.port = storage, ca_dir, port
        self.url = f"https://127.0.0.1:{port}"

    def client(self, cert: Path | None = None, key: Path | None = None) -> httpx.Client:
        ctx = ssl.create_default_context(cafile=str(self.ca_dir / "ca.crt"))
        if cert is not None:
            ctx.load_cert_chain(cert, key)
        return httpx.Client(base_url=self.url, verify=ctx, trust_env=False)

    def enroll(self, folder: Path, name: str) -> tuple[str, Path, Path]:
        token = self.storage.create_enrolment_token()[0]
        key_pem, csr = _key_and_csr()
        with self.client() as client:
            res = client.post(
                "/v1/enroll", json={"token": token, "csr": csr, "hostname": name, "os": "linux"}
            )
        assert res.status_code in (200, 201), res.text
        cert, key = folder / f"{name}.crt", folder / f"{name}.key"
        cert.write_text(res.json()["certificate"])
        key.write_bytes(key_pem)
        return res.json()["device_id"], cert, key


@pytest.fixture
def gateway(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Gateway]:
    ca_dir = tmp_path / "ca"
    monkeypatch.setenv("SIEM_CA_DIR", str(ca_dir))
    monkeypatch.delenv("SIEM_AGENT_TLS", raising=False)
    storage = Storage(tmp_path / "siem.db")
    server = uvicorn.Server(build_agent_server_config(storage, host="127.0.0.1", port=0))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        assert thread.is_alive() and time.monotonic() < deadline, "agent listener did not start"
        time.sleep(0.02)
    yield Gateway(storage, ca_dir, server.servers[0].sockets[0].getsockname()[1])
    server.should_exit = True
    thread.join(timeout=15)


def test_enrolled_device_ingests_over_mtls_and_renews(gateway: Gateway, tmp_path: Path) -> None:
    device_id, cert, key = gateway.enroll(tmp_path, "web-01")
    record = {"date": datetime.now(timezone.utc).isoformat(), "MESSAGE": "hello"}
    with gateway.client(cert, key) as client:
        res = client.post("/v1/ingest", headers={"X-SIEM-Source": "linux.journald"}, json=[record])
        assert res.status_code == 202
        [event] = gateway.storage.list_events()
        assert event.device.id == device_id
        assert client.post("/v1/certificates/renew", json={"csr": _key_and_csr()[1]}).status_code in (200, 201)
        # The old certificate is superseded, even on a connection that is already open.
        assert client.post("/v1/heartbeat", json=[]).status_code == 401


def test_copied_certificate_without_its_key_is_useless(gateway: Gateway, tmp_path: Path) -> None:
    victim_id, victim_cert, _ = gateway.enroll(tmp_path, "victim")
    attacker_id, attacker_cert, attacker_key = gateway.enroll(tmp_path, "attacker")
    stolen = {"X-Client-Cert": base64.b64encode(victim_cert.read_bytes()).decode()}
    record = {"date": datetime.now(timezone.utc).isoformat(), "MESSAGE": "forged"}

    with gateway.client() as client:
        assert client.post("/v1/heartbeat", headers=stolen, json=[]).status_code == 401
    with gateway.client(attacker_cert, attacker_key) as client:
        headers = {**stolen, "X-SIEM-Source": "linux.journald"}
        assert client.post("/v1/ingest", headers=headers, json=[record]).status_code == 202
    assert [e.device.id for e in gateway.storage.list_events()] == [attacker_id]
    assert attacker_id != victim_id


def test_listener_rejects_plain_http_foreign_certs_and_revoked_devices(
    gateway: Gateway, tmp_path: Path
) -> None:
    with pytest.raises(httpx.TransportError), httpx.Client(trust_env=False) as plain:
        plain.post(f"http://127.0.0.1:{gateway.port}/v1/heartbeat", json=[])

    foreign_key, csr = _key_and_csr()
    issued = InternalCA(tmp_path / "other-ca").sign_csr(csr, device_id="dev-x")
    (tmp_path / "f.crt").write_text(issued.certificate_pem)
    (tmp_path / "f.key").write_bytes(foreign_key)
    with pytest.raises(httpx.TransportError), gateway.client(tmp_path / "f.crt", tmp_path / "f.key") as c:
        c.post("/v1/heartbeat", json=[])

    device_id, cert, key = gateway.enroll(tmp_path, "web-01")
    with gateway.client(cert, key) as client:
        assert client.post("/v1/heartbeat", json=[]).status_code in (200, 202)
        gateway.storage.revoke_device(device_id)
        assert client.post("/v1/heartbeat", json=[]).status_code == 401


def test_header_is_ignored_unless_the_app_trusts_a_proxy() -> None:
    storage, ca = Storage(":memory:"), InternalCA()
    token = storage.create_enrolment_token()[0]
    body = {"token": token, "csr": _key_and_csr()[1], "hostname": "h", "os": "linux"}
    cert = TestClient(create_agent_app(storage, ca)).post("/v1/enroll", json=body).json()["certificate"]
    headers = {"X-Client-Cert": base64.b64encode(cert.encode()).decode()}
    for trusted, allowed in ((False, False), (True, True)):
        client = TestClient(create_agent_app(storage, ca, trust_client_cert_header=trusted))
        res = client.post("/v1/heartbeat", headers=headers, json=[])
        assert (res.status_code != 401) is allowed


def test_server_certificate_is_reused_until_names_or_expiry_need_a_new_one(tmp_path: Path) -> None:
    ca, now = InternalCA(tmp_path), datetime.now(timezone.utc)
    crt, key, first = ensure_server_certificate(ca, tmp_path, names=["siem.test", "10.0.0.5"], now=now)
    again = ensure_server_certificate(ca, tmp_path, names=["siem.test"], now=now)
    assert (first, again[2]) == (True, False)
    assert ensure_server_certificate(ca, tmp_path, names=["new.test"], now=now)[2]
    assert ensure_server_certificate(ca, tmp_path, names=["new.test"], now=now + timedelta(days=370))[2]
    key.write_bytes(b"corrupt")
    assert ensure_server_certificate(ca, tmp_path, names=["new.test"], now=now)[2]
    extensions = x509.load_pem_x509_certificate(crt.read_bytes()).extensions
    names = extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert names.get_values_for_type(x509.DNSName) == ["new.test"]


def test_proxy_mode_is_explicit_and_binds_loopback(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("SIEM_CA_DIR", str(tmp_path))
    monkeypatch.delenv("SIEM_AGENT_HOST", raising=False)
    monkeypatch.setenv("SIEM_AGENT_TLS", "proxy")
    config = build_agent_server_config(Storage(":memory:"), host="0.0.0.0", port=1)
    assert (config.host, config.is_ssl) == ("127.0.0.1", False)
    assert config.app.state.trust_client_cert_header is True
    monkeypatch.setenv("SIEM_AGENT_TLS", "off")
    with pytest.raises(ValueError):
        build_agent_server_config(Storage(":memory:"), host="0.0.0.0", port=1)


def test_live_ssl_context_reloads_after_server_certificate_reissue(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("SIEM_CA_DIR", str(tmp_path))
    monkeypatch.delenv("SIEM_AGENT_TLS", raising=False)
    config = build_agent_server_config(Storage(":memory:"), host="127.0.0.1", port=1)
    config.load()
    ca = InternalCA(tmp_path)
    crt_path, key_path, reissued = ensure_server_certificate(
        ca, tmp_path, names=["rotated.siem.local"], now=datetime.now(timezone.utc)
    )
    assert reissued is True
    config.ssl.load_cert_chain(crt_path, key_path)


def test_running_listener_picks_up_a_new_server_address(tmp_path: Path, monkeypatch) -> None:
    import asyncio

    from siem import agent_tls, server

    monkeypatch.setenv("SIEM_CA_DIR", str(tmp_path))
    monkeypatch.delenv("SIEM_AGENT_TLS", raising=False)
    names = ["127.0.0.1"]
    monkeypatch.setattr(agent_tls, "default_server_names", lambda: list(names))
    monkeypatch.setattr(server, "_SERVER_CERT_CHECK_SECONDS", 0.05)
    config = build_agent_server_config(Storage(":memory:"), host="127.0.0.1", port=0)
    config.load()

    def served_names() -> list[str]:
        client = ssl.create_default_context(cafile=str(tmp_path / "ca.crt"))
        a, b, c, d = ssl.MemoryBIO(), ssl.MemoryBIO(), None, None
        c = client.wrap_bio(a, b, server_hostname="127.0.0.1")
        d = config.ssl.wrap_bio(b, a, server_side=True)
        for _ in range(4):
            for side in (c, d):
                with contextlib.suppress(ssl.SSLWantReadError):
                    side.do_handshake()
        return [value for _, value in c.getpeercert()["subjectAltName"]]

    async def scenario() -> None:
        task = asyncio.create_task(server._keep_server_certificate_fresh(config))
        assert "10.9.8.7" not in served_names()
        names.append("10.9.8.7")  # DHCP handed out a new address while the server was running
        for _ in range(100):
            await asyncio.sleep(0.05)
            if "10.9.8.7" in served_names():
                break
        task.cancel()

    asyncio.run(scenario())
    assert "10.9.8.7" in served_names()
