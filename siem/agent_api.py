"""Agent-facing mTLS, enrolment, ingest, and heartbeat API."""

from __future__ import annotations

import json
import math
import sqlite3
import threading
import zlib
from collections import defaultdict, deque
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from fastapi import APIRouter, FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from siem.baselines import evaluate_baselines
from siem.ca import (
    CertificateVerificationError,
    InternalCA,
    InvalidCSRError,
    VerifiedClientCert,
)
from siem.compliance import auto_flag_dpdp_breaches
from siem.detection import Alert, DetectionEngine, DeviceContext, DeviceType
from siem.incidents import group_alerts_into_incidents
from siem.intel import IntelMatcher
from siem.normaliser import normalize_batch
from siem.schema import DeviceInfo, DeviceOS
from siem.storage import Storage, StorageUnavailableError

if TYPE_CHECKING:
    from siem.adapters import OpenSearchAdapter

MAX_COMPRESSED_BYTES = 5 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 20 * 1024 * 1024
VALID_SIEM_SOURCES = frozenset(
    {"windows.eventlog", "linux.journald", "linux.auditd", "android.security"}
)


class AgentAPIError(Exception):
    """Structured API error matching docs/api.md error envelope."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = headers


class SlidingWindowRateLimiter:
    """Thread-safe per-device sliding-window rate limiter."""

    def __init__(self, max_requests: int = 1000, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window = timedelta(seconds=window_seconds)
        self._hits: dict[str, deque[datetime]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, now: datetime) -> int | None:
        """Record a hit or return Retry-After seconds if limit exceeded."""
        if self.max_requests <= 0:
            return None
        cutoff = now - self.window
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                retry_after = math.ceil((dq[0] + self.window - now).total_seconds())
                return max(1, retry_after)
            dq.append(now)
            return None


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
    """Return the TLS peer certificate, or the proxy header when the app explicitly trusts it.

    A certificate is public, so the X-Client-Cert header proves nothing by itself. It is only
    honoured when a reverse proxy has verified the handshake and overwrites the header.
    """
    if "client_cert" in request.scope:
        return request.scope["client_cert"]
    tls_ext = request.scope.get("extensions", {}).get("tls")
    if isinstance(tls_ext, dict) and tls_ext.get("client_cert"):
        return tls_ext["client_cert"]
    if getattr(request.app.state, "trust_client_cert_header", False):
        return request.headers.get("x-client-cert")
    return None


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
    except (sqlite3.Error, StorageUnavailableError) as exc:
        raise AgentAPIError(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "queue_unavailable",
            "Storage or queue is temporarily unavailable.",
        ) from exc
    except CertificateVerificationError as exc:
        msg = str(exc)
        code = "certificate_revoked" if "revoked" in msg else "invalid_certificate"
        raise AgentAPIError(status.HTTP_401_UNAUTHORIZED, code, msg) from exc


async def _read_json_array_body(request: Request) -> list[Any]:
    """Read request body within 5MB compressed / 20MB uncompressed limits and parse a JSON array."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared_len = int(content_length)
        except ValueError as exc:
            raise AgentAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_request", "Invalid Content-Length header."
            ) from exc
        if declared_len > MAX_COMPRESSED_BYTES:
            raise AgentAPIError(
                status.HTTP_413_CONTENT_TOO_LARGE,
                "payload_too_large",
                "Compressed payload exceeds 5 MB limit.",
            )

    encoding = request.headers.get("content-encoding", "").strip().lower()
    if encoding not in {"", "identity", "gzip"}:
        raise AgentAPIError(
            status.HTTP_400_BAD_REQUEST,
            "invalid_request",
            f"Unsupported Content-Encoding: {encoding}.",
        )
    is_gzip = encoding == "gzip"
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS) if is_gzip else None

    compressed_total = 0
    uncompressed_total = 0
    chunks: list[bytes] = []

    try:
        async for chunk in request.stream():
            if not chunk:
                continue
            compressed_total += len(chunk)
            if compressed_total > MAX_COMPRESSED_BYTES:
                raise AgentAPIError(
                    status.HTTP_413_CONTENT_TOO_LARGE,
                    "payload_too_large",
                    "Compressed payload exceeds 5 MB limit.",
                )
            if decomp is not None:
                buf = chunk
                while buf:
                    out = decomp.decompress(
                        buf, max_length=(MAX_UNCOMPRESSED_BYTES - uncompressed_total) + 1
                    )
                    uncompressed_total += len(out)
                    if uncompressed_total > MAX_UNCOMPRESSED_BYTES:
                        raise AgentAPIError(
                            status.HTTP_413_CONTENT_TOO_LARGE,
                            "payload_too_large",
                            "Uncompressed payload exceeds 20 MB limit.",
                        )
                    if out:
                        chunks.append(out)
                    buf = decomp.unconsumed_tail
            else:
                uncompressed_total += len(chunk)
                if uncompressed_total > MAX_UNCOMPRESSED_BYTES:
                    raise AgentAPIError(
                        status.HTTP_413_CONTENT_TOO_LARGE,
                        "payload_too_large",
                        "Payload exceeds 20 MB limit.",
                    )
                chunks.append(chunk)

        if decomp is not None:
            if not decomp.eof:
                raise AgentAPIError(
                    status.HTTP_400_BAD_REQUEST, "invalid_request", "Truncated or invalid gzip payload."
                )
            tail = decomp.flush()
            if tail:
                uncompressed_total += len(tail)
                if uncompressed_total > MAX_UNCOMPRESSED_BYTES:
                    raise AgentAPIError(
                        status.HTTP_413_CONTENT_TOO_LARGE,
                        "payload_too_large",
                        "Uncompressed payload exceeds 20 MB limit.",
                    )
                chunks.append(tail)
    except zlib.error as exc:
        raise AgentAPIError(
            status.HTTP_400_BAD_REQUEST, "invalid_request", "Invalid gzip payload."
        ) from exc

    try:
        text = b"".join(chunks).decode("utf-8")
        parsed = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AgentAPIError(
            status.HTTP_400_BAD_REQUEST, "invalid_request", "Request body must be valid UTF-8 JSON."
        ) from exc

    if not isinstance(parsed, list):
        raise AgentAPIError(
            status.HTTP_400_BAD_REQUEST, "invalid_request", "Request body must be a JSON array."
        )
    return parsed


def create_agent_router(
    storage: Storage,
    ca: InternalCA,
    *,
    clock: Callable[[], datetime] | None = None,
    engine: DetectionEngine | None = None,
    intel_matcher: IntelMatcher | None = None,
    opensearch: OpenSearchAdapter | None = None,
    rate_limit_max_requests: int = 1000,
    rate_limit_window_seconds: int = 60,
) -> APIRouter:
    """Build the /v1 agent API router."""
    router = APIRouter(prefix="/v1", tags=["agent"])
    get_now = clock or (lambda: datetime.now(timezone.utc))
    limiter = SlidingWindowRateLimiter(rate_limit_max_requests, rate_limit_window_seconds)

    manage_engine = engine is None
    if engine is None:
        active_engine = DetectionEngine(
            rules=storage.list_rules(),
            event_exists_checker=storage.has_event_id,
        )
        active_engine.load_state(
            alerts=storage.list_alerts(),
            seen_event_ids=storage.list_event_ids(limit=50_000),
        )
    else:
        active_engine = engine
        if active_engine._event_exists_checker is None:
            active_engine._event_exists_checker = storage.has_event_id
    if active_engine.alert_loader is None:
        active_engine.alert_loader = storage.get_alert
    active_intel = intel_matcher or IntelMatcher()
    synced_rules_version = storage.rules_version
    synced_intel_version = storage.intel_version
    engine_lock = threading.Lock()

    def _enforce_rate_limit(device_id: str, now: datetime) -> None:
        retry_after = limiter.check(device_id, now)
        if retry_after is not None:
            raise AgentAPIError(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "rate_limited",
                "Rate limit exceeded for device.",
                headers={"Retry-After": str(retry_after)},
            )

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
                "tenant_id": device.get("tenant_id", "default"),
            },
            tenant_id=str(device.get("tenant_id") or "default"),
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
            tenant_id=str(verified.device.get("tenant_id") or "default"),
            now=now,
        )
        return EnrollResponse(
            device_id=issued.device_id,
            certificate=issued.certificate_pem,
            ca_certificate=issued.ca_certificate_pem,
            expires_at=issued.expires_at,
        )

    @router.post("/ingest", status_code=status.HTTP_202_ACCEPTED)
    async def ingest_events(request: Request) -> dict[str, int]:
        now = get_now()
        verified = await run_in_threadpool(lambda: require_client_cert(request, storage, ca, now=now))
        _enforce_rate_limit(verified.device_id, now)

        source_tag = request.headers.get("x-siem-source", "").strip()
        if source_tag not in VALID_SIEM_SOURCES:
            raise AgentAPIError(
                status.HTTP_400_BAD_REQUEST,
                "invalid_source",
                "Missing or unsupported X-SIEM-Source header.",
            )

        records = await _read_json_array_body(request)

        def _process_and_persist() -> dict[str, int]:
            nonlocal synced_rules_version, synced_intel_version
            dev_rec = verified.device
            tenant_id = str(dev_rec.get("tenant_id") or "default")
            asset = storage.find_asset_for_device(tenant_id, dev_rec["hostname"])
            asset_tags = [str(t).lower() for t in (asset.get("tags", []) if asset else [])]
            is_cj = bool(dev_rec.get("is_crown_jewel", False)) or ("domain-controller" in asset_tags)
            crit = int(asset["criticality"]) if asset else (4 if is_cj else 3)
            holds_pii = bool(asset["holds_personal_data"]) if asset else False

            device_info = DeviceInfo(
                id=dev_rec["id"],
                hostname=dev_rec["hostname"],
                os=DeviceOS(dev_rec["os"]),
                tenant_id=tenant_id,
            )
            device_ctx = DeviceContext(
                id=dev_rec["id"],
                tenant_id=tenant_id,
                hostname=dev_rec["hostname"],
                os=DeviceOS(dev_rec["os"]),
                device_type=DeviceType(dev_rec.get("device_type", "server")),
                is_crown_jewel=is_cj,
                criticality=crit,
                holds_personal_data=holds_pii,
                last_seen=dev_rec.get("last_seen"),
                status="revoked" if dev_rec.get("revoked") else "online",
            )

            events, dead_letters = normalize_batch(records, device_info, source_tag, ingest_time=now)

            with engine_lock:
                if manage_engine:
                    try:
                        current_ver = storage.rules_version
                        if current_ver != synced_rules_version:
                            active_engine.sync_rules(storage.list_rules())
                            synced_rules_version = current_ver
                    except (sqlite3.Error, StorageUnavailableError) as exc:
                        raise AgentAPIError(
                            status.HTTP_503_SERVICE_UNAVAILABLE,
                            "queue_unavailable",
                            "Storage or queue is temporarily unavailable.",
                        ) from exc

                if storage.intel_version != synced_intel_version:
                    active_intel.cache.clear()
                    synced_intel_version = storage.intel_version

                new_event_ids = [
                    ev.event_id for ev in events if not active_engine.has_seen_event(ev.event_id)
                ]
                try:
                    results = active_engine.process_batch(
                        events, device_contexts={device_info.id: device_ctx}
                    )
                except (sqlite3.Error, StorageUnavailableError) as exc:
                    active_engine.discard_seen_event_ids(new_event_ids)
                    raise AgentAPIError(
                        status.HTTP_503_SERVICE_UNAVAILABLE,
                        "queue_unavailable",
                        "Storage or queue is temporarily unavailable.",
                    ) from exc
                alerts_by_id: dict[str, Alert] = {}
                for res in results:
                    for alert in res.alerts:
                        alerts_by_id[alert.alert_id] = alert

                dedup_events = [res.event for res in results if not res.deduplicated]
                if dedup_events:
                    ioc_alerts = active_intel.match_events(
                        storage,
                        dedup_events,
                        device_context=device_ctx,
                        now=now,
                        existing_alerts=alerts_by_id,
                    )
                    for alert in ioc_alerts:
                        alerts_by_id[alert.alert_id] = alert

                asset_touch = (
                    {
                        "tenant_id": tenant_id,
                        "hostname": dev_rec["hostname"],
                        "os": str(dev_rec["os"]),
                        "asset_type": dev_rec.get("device_type", "server"),
                        "is_crown_jewel": bool(dev_rec.get("is_crown_jewel", False)),
                    }
                    if events
                    else None
                )

                try:
                    storage.persist_ingest_batch(
                        events=events,
                        alerts=list(alerts_by_id.values()),
                        dead_letters=dead_letters,
                        received_at=now,
                        tenant_id=tenant_id,
                        asset_touch=asset_touch,
                    )
                    if alerts_by_id:
                        group_alerts_into_incidents(
                            storage,
                            list(alerts_by_id.values()),
                            events=events,
                            now=now,
                        )
                        if holds_pii:
                            auto_flag_dpdp_breaches(
                                storage,
                                list(alerts_by_id.values()),
                                tenant_id=tenant_id,
                                hostname=dev_rec["hostname"],
                                now=now,
                            )
                    if dedup_events:
                        evaluate_baselines(
                            storage,
                            dedup_events,
                            tenant_id=tenant_id,
                            device_contexts={device_info.id: device_ctx},
                            persist_alerts=True,
                            now=now,
                        )
                    if opensearch is not None and events:
                        opensearch.index_events(events)
                except (sqlite3.Error, StorageUnavailableError) as exc:
                    active_engine.discard_seen_event_ids(new_event_ids)
                    raise AgentAPIError(
                        status.HTTP_503_SERVICE_UNAVAILABLE,
                        "queue_unavailable",
                        "Storage or queue is temporarily unavailable.",
                    ) from exc

            return {"accepted": len(events)}

        return await run_in_threadpool(_process_and_persist)

    @router.post("/heartbeat", status_code=status.HTTP_202_ACCEPTED)
    async def heartbeat(request: Request) -> dict[str, str]:
        now = get_now()
        verified = require_client_cert(request, storage, ca, now=now)
        _enforce_rate_limit(verified.device_id, now)

        items = await _read_json_array_body(request)
        agent_version: str | None = None
        for item in items:
            if isinstance(item, dict):
                ver = item.get("agent_version")
                if isinstance(ver, str) and ver.strip():
                    agent_version = ver.strip()[:64]

        try:
            storage.update_device_heartbeat(
                verified.device_id, agent_version=agent_version, now=now
            )
        except (sqlite3.Error, StorageUnavailableError) as exc:
            raise AgentAPIError(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "queue_unavailable",
                "Storage or queue is temporarily unavailable.",
            ) from exc

        return {"status": "ok"}

    return router


def create_agent_app(
    storage: Storage | None = None,
    ca: InternalCA | None = None,
    *,
    clock: Callable[[], datetime] | None = None,
    engine: DetectionEngine | None = None,
    intel_matcher: IntelMatcher | None = None,
    opensearch: OpenSearchAdapter | None = None,
    rate_limit_max_requests: int = 1000,
    rate_limit_window_seconds: int = 60,
    trust_client_cert_header: bool = False,
) -> FastAPI:
    """Create the FastAPI application for the agent ingest/enrolment surface.

    Only set trust_client_cert_header behind a proxy that verifies client certificates.
    """
    store = storage or Storage()
    authority = ca or InternalCA()
    app = FastAPI(title="Hybrid SIEM Agent API", version="1.0.0")
    app.state.storage = store
    app.state.ca = authority
    app.state.trust_client_cert_header = trust_client_cert_header

    @app.exception_handler(AgentAPIError)
    async def _handle_api_error(request: Request, exc: AgentAPIError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(exc.code, exc.message, _request_id(request)),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content=_error_payload("invalid_request", str(exc.errors()), _request_id(request)),
        )

    app.include_router(
        create_agent_router(
            store,
            authority,
            clock=clock,
            engine=engine,
            intel_matcher=intel_matcher,
            opensearch=opensearch,
            rate_limit_max_requests=rate_limit_max_requests,
            rate_limit_window_seconds=rate_limit_window_seconds,
        )
    )
    return app
