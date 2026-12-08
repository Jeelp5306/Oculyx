"""Agent-facing mTLS and enrolment API (/v1/enroll, /v1/certificates/renew)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from siem.ca import (
    CertificateVerificationError,
    InternalCA,
    InvalidCSRError,
    VerifiedClientCert,
)
from siem.schema import DeviceOS
from siem.storage import Storage


class AgentAPIError(Exception):
    """Structured API error matching docs/api.md error envelope."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


class EnrollRequest(BaseModel):
    token: str = Field(min_length=1)
    csr: str = Field(min_length=1)
    hostname: str = Field(min_length=1, max_length=255)
    os: DeviceOS


class EnrollResponse(BaseModel):
    device_id: str
    certificate: str
    ca_certificate: str
    expires_at: str


class RenewRequest(BaseModel):
    csr: str = Field(min_length=1)


def _request_id(request: Request) -> str:
    header_id = request.headers.get("x-request-id", "").strip()
    return header_id or f"req_{uuid4().hex[:8]}"


def _error_payload(code: str, message: str, request_id: str) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, "request_id": request_id}}


def extract_client_cert(request: Request) -> Any:
    """Extract client cert from ASGI scope (TLS peer helper) or X-Client-Cert header."""
    if "client_cert" in request.scope:
        return request.scope["client_cert"]
    tls_ext = request.scope.get("extensions", {}).get("tls")
    if isinstance(tls_ext, dict) and tls_ext.get("client_cert"):
        return tls_ext["client_cert"]
    return request.headers.get("x-client-cert")


def require_client_cert(
    request: Request,
    storage: Storage,
    ca: InternalCA,
    *,
    now: datetime | None = None,
) -> VerifiedClientCert:
    """Authenticate an agent request strictly via verified mTLS client certificate."""
    raw_cert = extract_client_cert(request)
    if not raw_cert:
        raise AgentAPIError(
            status.HTTP_401_UNAUTHORIZED,
            "invalid_certificate",
            "Client certificate is required.",
        )
    try:
        return ca.verify_client_cert(raw_cert, storage, now=now)
    except CertificateVerificationError as exc:
        msg = str(exc)
        code = "certificate_revoked" if "revoked" in msg else "invalid_certificate"
        raise AgentAPIError(status.HTTP_401_UNAUTHORIZED, code, msg) from exc


def create_agent_router(
    storage: Storage,
    ca: InternalCA,
    *,
    clock: Callable[[], datetime] | None = None,
) -> APIRouter:
    """Build the /v1 agent API router."""
    router = APIRouter(prefix="/v1", tags=["agent"])
    get_now = clock or (lambda: datetime.now(timezone.utc))

    @router.post("/enroll", response_model=EnrollResponse, status_code=status.HTTP_201_CREATED)
    def enroll_device(body: EnrollRequest) -> EnrollResponse:
        now = get_now()
        if not storage.is_enrolment_token_valid(body.token, now=now):
            raise AgentAPIError(
                status.HTTP_401_UNAUTHORIZED,
                "invalid_token",
                "Token is invalid or expired.",
            )
        try:
            ca.validate_csr(body.csr)
        except InvalidCSRError as exc:
            raise AgentAPIError(status.HTTP_400_BAD_REQUEST, "invalid_csr", str(exc)) from exc

        device = storage.consume_enrolment_token_and_create_device(
            body.token, hostname=body.hostname, os=body.os, now=now
        )
        if device is None:
            raise AgentAPIError(
                status.HTTP_401_UNAUTHORIZED,
                "invalid_token",
                "Token is invalid or expired.",
            )

        issued = ca.sign_csr(body.csr, device_id=device["id"], now=now)
        storage.update_device_cert(device["id"], issued.serial_number, issued.expires_at)
        storage.append_audit_log(
            actor=device["id"],
            action="device.enroll",
            target=device["id"],
            details={
                "hostname": device["hostname"],
                "os": device["os"],
                "cert_serial": issued.serial_number,
            },
            now=now,
        )
        return EnrollResponse(
            device_id=issued.device_id,
            certificate=issued.certificate_pem,
            ca_certificate=issued.ca_certificate_pem,
            expires_at=issued.expires_at,
        )

    @router.post("/certificates/renew", response_model=EnrollResponse, status_code=status.HTTP_200_OK)
    def renew_certificate(body: RenewRequest, request: Request) -> EnrollResponse:
        now = get_now()
        verified = require_client_cert(request, storage, ca, now=now)
        try:
            issued = ca.sign_csr(body.csr, device_id=verified.device_id, now=now)
        except InvalidCSRError as exc:
            raise AgentAPIError(status.HTTP_400_BAD_REQUEST, "invalid_csr", str(exc)) from exc

        storage.update_device_cert(verified.device_id, issued.serial_number, issued.expires_at)
        storage.append_audit_log(
            actor=verified.device_id,
            action="device.cert_renew",
            target=verified.device_id,
            details={
                "cert_serial": issued.serial_number,
                "previous_serial": verified.serial_number,
            },
            now=now,
        )
        return EnrollResponse(
            device_id=issued.device_id,
            certificate=issued.certificate_pem,
            ca_certificate=issued.ca_certificate_pem,
            expires_at=issued.expires_at,
        )

    return router


def create_agent_app(
    storage: Storage | None = None,
    ca: InternalCA | None = None,
    *,
    clock: Callable[[], datetime] | None = None,
) -> FastAPI:
    """Create the FastAPI application for the agent ingest/enrolment surface."""
    store = storage or Storage()
    authority = ca or InternalCA()
    app = FastAPI(title="Hybrid SIEM Agent API", version="1.0.0")
    app.state.storage = store
    app.state.ca = authority

    @app.exception_handler(AgentAPIError)
    async def _handle_api_error(request: Request, exc: AgentAPIError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(exc.code, exc.message, _request_id(request)),
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content=_error_payload("invalid_request", str(exc.errors()), _request_id(request)),
        )

    app.include_router(create_agent_router(store, authority, clock=clock))
    return app
