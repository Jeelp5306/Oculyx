"""Internal Certificate Authority, CSR signing, and mTLS client certificate verification."""

from __future__ import annotations

import base64
import os
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from siem.schema import _format_utc_iso, _normalize_utc
from siem.storage import Storage

DEFAULT_CA_VALIDITY_DAYS = 3650
DEFAULT_CLIENT_VALIDITY_DAYS = 90
DEFAULT_SERVER_VALIDITY_DAYS = 397


class CertificateError(ValueError):
    """Base error for CA, CSR, and certificate validation failures."""


class InvalidCSRError(CertificateError):
    """Raised when a CSR cannot be parsed or fails signature validation."""


class CertificateVerificationError(CertificateError):
    """Raised when a client certificate fails CA, expiry, usage, or revocation checks."""


@dataclass(frozen=True, slots=True)
class IssuedCertificate:
    device_id: str
    certificate_pem: str
    ca_certificate_pem: str
    serial_number: str
    expires_at: str


@dataclass(frozen=True, slots=True)
class VerifiedClientCert:
    device_id: str
    serial_number: str
    expires_at: str
    device: dict[str, Any]


def _signing_hash(private_key: Any) -> hashes.SHA256 | None:
    if isinstance(private_key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        return None
    return hashes.SHA256()


def _parse_client_cert(pem_or_x509: str | bytes | x509.Certificate) -> x509.Certificate:
    if isinstance(pem_or_x509, x509.Certificate):
        return pem_or_x509
    raw = pem_or_x509.decode("utf-8", errors="strict") if isinstance(pem_or_x509, bytes) else pem_or_x509
    text = urllib.parse.unquote(raw.strip()).replace("\\n", "\n")
    if "-----BEGIN CERTIFICATE-----" in text:
        return x509.load_pem_x509_certificate(text.encode("utf-8"))
    decoded = base64.b64decode(text, validate=True)
    if b"-----BEGIN CERTIFICATE-----" in decoded:
        return x509.load_pem_x509_certificate(decoded)
    return x509.load_der_x509_certificate(decoded)


def verify_client_cert(
    pem_or_x509: str | bytes | x509.Certificate,
    storage: Storage,
    *,
    ca: InternalCA | None = None,
    ca_cert: x509.Certificate | None = None,
    now: datetime | None = None,
) -> VerifiedClientCert:
    """Verify client cert signature, validity, clientAuth EKU, CN=device_id, and revocation."""
    issuer = ca.ca_cert if ca is not None else ca_cert
    if issuer is None:
        raise ValueError("ca or ca_cert is required")

    try:
        cert = _parse_client_cert(pem_or_x509)
    except Exception as exc:
        raise CertificateVerificationError("invalid client certificate") from exc

    try:
        cert.verify_directly_issued_by(issuer)
    except (ValueError, InvalidSignature) as exc:
        raise CertificateVerificationError("certificate not signed by trusted CA") from exc

    check_time = _normalize_utc(now) if now is not None else datetime.now(timezone.utc)
    if check_time < cert.not_valid_before_utc or check_time > cert.not_valid_after_utc:
        raise CertificateVerificationError("certificate expired or not yet valid")

    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise CertificateVerificationError("certificate missing extendedKeyUsage") from exc
    if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
        raise CertificateVerificationError("certificate lacks clientAuth extendedKeyUsage")

    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cn_attrs) != 1 or not str(cn_attrs[0].value).strip():
        raise CertificateVerificationError("certificate missing valid device CN")
    device_id = str(cn_attrs[0].value).strip()

    device = storage.get_device(device_id)
    if device is None:
        raise CertificateVerificationError("unknown device")
    if device["revoked"]:
        raise CertificateVerificationError("device or certificate revoked")
    if device["cert_serial"] and str(cert.serial_number) != str(device["cert_serial"]):
        raise CertificateVerificationError("certificate superseded or revoked")

    return VerifiedClientCert(
        device_id=device_id,
        serial_number=str(cert.serial_number),
        expires_at=_format_utc_iso(cert.not_valid_after_utc),
        device=device,
    )


class InternalCA:
    """Internal X.509 CA for issuing and verifying device mTLS client certificates."""

    def __init__(self, ca_dir: str | Path | None = None, *, now: datetime | None = None) -> None:
        env_dir = os.environ.get("SIEM_CA_DIR", "").strip()
        target_dir = Path(ca_dir) if ca_dir is not None else (Path(env_dir) if env_dir else None)

        if target_dir is not None:
            key_path = target_dir / "ca.key"
            crt_path = target_dir / "ca.crt"
            if key_path.exists() and crt_path.exists():
                self._ca_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
                self._ca_cert = x509.load_pem_x509_certificate(crt_path.read_bytes())
                return

        self._ca_key, self._ca_cert = self._generate_ca(now=now)
        if target_dir is not None:
            target_dir.mkdir(parents=True, exist_ok=True)
            key_bytes = self._ca_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            crt_bytes = self._ca_cert.public_bytes(serialization.Encoding.PEM)
            key_path = target_dir / "ca.key"
            crt_path = target_dir / "ca.crt"
            key_path.write_bytes(key_bytes)
            crt_path.write_bytes(crt_bytes)
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass

    @staticmethod
    def _generate_ca(*, now: datetime | None = None) -> tuple[Any, x509.Certificate]:
        issue_time = _normalize_utc(now) if now is not None else datetime.now(timezone.utc)
        key = ec.generate_private_key(ec.SECP256R1())
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Hybrid SIEM"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Hybrid SIEM Internal CA"),
            ]
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(issue_time - timedelta(minutes=1))
            .not_valid_after(issue_time + timedelta(days=DEFAULT_CA_VALIDITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .sign(key, _signing_hash(key))
        )
        return key, cert

    @property
    def ca_cert(self) -> x509.Certificate:
        return self._ca_cert

    @property
    def ca_certificate_pem(self) -> str:
        return self._ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    def validate_csr(self, csr_pem: str | bytes) -> x509.CertificateSigningRequest:
        """Parse PEM CSR and verify its proof-of-possession signature."""
        raw = csr_pem.encode("utf-8") if isinstance(csr_pem, str) else csr_pem
        try:
            csr = x509.load_pem_x509_csr(raw)
        except Exception as exc:
            raise InvalidCSRError("malformed CSR PEM") from exc
        if not csr.is_signature_valid:
            raise InvalidCSRError("CSR signature is invalid")
        return csr

    def sign_csr(
        self,
        csr_pem: str | bytes,
        *,
        device_id: str,
        validity_days: int = DEFAULT_CLIENT_VALIDITY_DAYS,
        now: datetime | None = None,
    ) -> IssuedCertificate:
        """Sign a validated CSR, ignoring any subject/SAN in the CSR and binding CN=device_id."""
        if not device_id.strip():
            raise ValueError("device_id must not be empty")
        csr = self.validate_csr(csr_pem)
        issue_time = _normalize_utc(now) if now is not None else datetime.now(timezone.utc)
        expires = issue_time + timedelta(days=validity_days)

        # Ignore all CSR subject attributes and extensions; server assigns CN=device_id.
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device_id)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self._ca_cert.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(issue_time)
            .not_valid_after(expires)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca_key.public_key()),
                critical=False,
            )
            .sign(self._ca_key, _signing_hash(self._ca_key))
        )
        return IssuedCertificate(
            device_id=device_id,
            certificate_pem=cert.public_bytes(serialization.Encoding.PEM).decode("utf-8"),
            ca_certificate_pem=self.ca_certificate_pem,
            serial_number=str(cert.serial_number),
            expires_at=_format_utc_iso(cert.not_valid_after_utc),
        )

    def issue_server_certificate(
        self,
        names: list[x509.GeneralName],
        *,
        now: datetime | None = None,
    ) -> tuple[bytes, bytes]:
        """Issue a serverAuth-only certificate for the agent listener as (cert_pem, key_pem)."""
        if not names:
            raise ValueError("at least one server name is required")
        issue_time = _normalize_utc(now) if now is not None else datetime.now(timezone.utc)
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Hybrid SIEM Agent Gateway")])
            )
            .issuer_name(self._ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(issue_time - timedelta(minutes=1))
            .not_valid_after(issue_time + timedelta(days=DEFAULT_SERVER_VALIDITY_DAYS))
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca_key.public_key()),
                critical=False,
            )
            .sign(self._ca_key, _signing_hash(self._ca_key))
        )
        key_pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return cert.public_bytes(serialization.Encoding.PEM), key_pem

    def verify_client_cert(
        self,
        pem_or_x509: str | bytes | x509.Certificate,
        storage: Storage,
        *,
        now: datetime | None = None,
    ) -> VerifiedClientCert:
        """Verify a client certificate against this CA and device revocation state."""
        return verify_client_cert(pem_or_x509, storage, ca_cert=self._ca_cert, now=now)
