"""Mutual TLS for the agent listener: server certificate lifecycle and peer certificate capture."""

from __future__ import annotations

import ipaddress
import os
import socket
import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from uvicorn.protocols.http.h11_impl import H11Protocol

from siem.ca import InternalCA

SERVER_CERT_RENEW_BEFORE = timedelta(days=30)


def agent_tls_mode() -> str:
    """Return 'on' (this server terminates mTLS) or 'proxy' (a trusted reverse proxy does)."""
    mode = os.environ.get("SIEM_AGENT_TLS", "").strip().lower() or "on"
    if mode not in {"on", "proxy"}:
        raise ValueError(f"SIEM_AGENT_TLS must be 'on' or 'proxy', not {mode!r}.")
    return mode


def default_server_names() -> list[str]:
    """Names agents may connect to: SIEM_AGENT_HOSTNAMES plus this machine's names and addresses."""
    configured = os.environ.get("SIEM_AGENT_HOSTNAMES", "").split(",")
    hostname = socket.gethostname()
    try:
        addresses = socket.gethostbyname_ex(hostname)[2]
    except OSError:
        addresses = []
    names = [*configured, "localhost", "127.0.0.1", "::1", hostname, socket.getfqdn(), *addresses]
    return list(dict.fromkeys(n.strip().lower() for n in names if n.strip()))


def _to_general_name(name: str) -> x509.GeneralName | None:
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        pass
    try:
        return x509.DNSName(name)
    except ValueError:  # non-ASCII machine name
        return None


def _is_reusable(
    crt_path: Path, key_path: Path, ca: InternalCA, wanted: list[x509.GeneralName], now: datetime
) -> bool:
    try:
        cert = x509.load_pem_x509_certificate(crt_path.read_bytes())
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        cert.verify_directly_issued_by(ca.ca_cert)
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (OSError, ValueError, TypeError, InvalidSignature, x509.ExtensionNotFound):
        return False
    return (
        cert.public_key() == key.public_key()
        and cert.not_valid_before_utc <= now
        and now < cert.not_valid_after_utc - SERVER_CERT_RENEW_BEFORE
        and set(wanted) <= set(names)
    )


def ensure_server_certificate(
    ca: InternalCA,
    directory: str | Path,
    *,
    names: list[str] | None = None,
    now: datetime | None = None,
) -> tuple[Path, Path, bool]:
    """Return (certificate, key, reissued), reissuing when missing, near expiry, or missing a name."""
    folder = Path(directory)
    crt_path, key_path = folder / "server.crt", folder / "server.key"
    check_now = now or datetime.now(timezone.utc)
    wanted = [gn for n in (names or default_server_names()) if (gn := _to_general_name(n))]
    if _is_reusable(crt_path, key_path, ca, wanted, check_now):
        return crt_path, key_path, False

    cert_pem, key_pem = ca.issue_server_certificate(wanted, now=check_now)
    folder.mkdir(parents=True, exist_ok=True)
    tmp_key = folder / f".server.key.{os.getpid()}.tmp"
    tmp_crt = folder / f".server.crt.{os.getpid()}.tmp"
    tmp_key.unlink(missing_ok=True)
    tmp_crt.unlink(missing_ok=True)
    with open(os.open(tmp_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
        fh.write(key_pem)
    tmp_crt.write_bytes(cert_pem)
    os.replace(tmp_key, key_path)
    os.replace(tmp_crt, crt_path)
    return crt_path, key_path, True


class MutualTLSProtocol(H11Protocol):
    """HTTP protocol that exposes the TLS-verified peer certificate as scope['client_cert'].

    The key is always set (None when no certificate was presented), so a client-supplied
    X-Client-Cert header can never stand in for a real handshake.
    """

    def connection_made(self, transport: Any) -> None:
        super().connection_made(transport)
        ssl_object = transport.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        client_cert = ssl.DER_cert_to_PEM_cert(der) if der else None
        app = self.app

        async def with_client_cert(scope: Any, receive: Any, send: Any) -> None:
            await app({**scope, "client_cert": client_cert}, receive, send)

        self.app = with_client_cert


def uvicorn_tls_options(crt_path: Path, key_path: Path, ca_path: Path) -> dict[str, Any]:
    """uvicorn.Config options. Certificates are optional at handshake only so /v1/enroll works."""
    return {
        "http": MutualTLSProtocol,
        "ws": "none",
        "ssl_certfile": str(crt_path),
        "ssl_keyfile": str(key_path),
        "ssl_ca_certs": str(ca_path),
        "ssl_cert_reqs": ssl.CERT_OPTIONAL,
    }
