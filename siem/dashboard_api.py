"""Dashboard FastAPI router and app (auth, RBAC, audit trail, device revocation)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
import re
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Body, Depends, FastAPI, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ValidationError

from siem.auth import (
    DashboardAPIError,
    UserRole,
    create_auth_router,
    error_payload,
    request_id,
    require_csrf,
    require_roles,
    require_session,
)
from siem.detection import (
    HEARTBEAT_THRESHOLDS,
    Alert,
    AlertConflictError,
    AlertStatus,
    AlertValidationError,
    DetectionEngine,
    DeviceContext,
    DeviceType,
    Rule,
    RuleConditionError,
    RuleStatus,
    replay_rule,
)
from siem.schema import DeviceOS, NormalizedEvent, Severity, _normalize_utc
from siem.storage import Storage, compute_device_status


class AlertUpdateRequest(BaseModel):
    version: int = Field(ge=1)
    status: AlertStatus | None = None
    assignee: str | None = None
    reason: str | None = None
    comment: str | None = None


class DeviceTokenRequest(BaseModel):
    device_type: DeviceType = DeviceType.SERVER
    is_crown_jewel: bool = False
    ttl_seconds: int = Field(default=3600, ge=60, le=86400)


class RuleCreateRequest(BaseModel):
    id: str | None = Field(default=None, min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=200)
    status: RuleStatus = RuleStatus.DRAFT
    severity: Severity
    attack: list[str] = Field(default_factory=list)
    data_source: list[str] = Field(default_factory=list)
    condition: str = Field(min_length=1)
    group_by: list[str] = Field(default_factory=lambda: ["device"])
    window_seconds: int | None = Field(default=None, ge=1)
    threshold: int = Field(default=1, ge=1)
    false_positives: list[str] = Field(default_factory=list)
    test: str = ""
    playbook: str = ""


class RuleUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    status: RuleStatus | None = None
    severity: Severity | None = None
    attack: list[str] | None = None
    data_source: list[str] | None = None
    condition: str | None = None
    group_by: list[str] | None = None
    window_seconds: int | None = Field(default=None, ge=1)
    threshold: int | None = Field(default=None, ge=1)
    false_positives: list[str] | None = None
    test: str | None = None
    playbook: str | None = None


class RuleTestRequest(BaseModel):
    rule_id: str | None = None
    rule: dict[str, Any] | None = None
    events: list[dict[str, Any]] = Field(min_length=1)
    is_crown_jewel: bool = False


def _parse_utc_param(raw: str, name: str) -> datetime:
    try:
        return _normalize_utc(raw)
    except ValueError as exc:
        raise DashboardAPIError(
            status.HTTP_400_BAD_REQUEST,
            "invalid_request",
            f"Invalid UTC ISO timestamp for '{name}'.",
        ) from exc


def evaluate_silent_devices(storage: Storage, now: datetime) -> list[Alert]:
    """Run R008 silence detection for offline devices without an open R008 alert."""
    r008 = storage.get_rule("R008")
    if r008 is None or r008.status not in {RuleStatus.ACTIVE, RuleStatus.TESTING}:
        return []

    existing_alerts = storage.list_alerts()
    open_r008_devices = {
        a.device_id
        for a in existing_alerts
        if a.rule_id == "R008" and a.status in {AlertStatus.NEW, AlertStatus.ACKNOWLEDGED}
    }

    silent_contexts: list[DeviceContext] = []
    for dev in storage.list_devices():
        if dev["revoked"] or not dev.get("last_seen") or dev["id"] in open_r008_devices:
            continue
        dtype = DeviceType(dev.get("device_type") or DeviceType.SERVER)
        if (now - _normalize_utc(dev["last_seen"])) > HEARTBEAT_THRESHOLDS[dtype]:
            silent_contexts.append(
                DeviceContext(
                    id=dev["id"],
                    hostname=dev["hostname"],
                    os=DeviceOS(dev["os"]),
                    device_type=dtype,
                    is_crown_jewel=bool(dev["is_crown_jewel"]),
                    last_seen=dev["last_seen"],
                    status="online",
                )
            )

    if not silent_contexts:
        return []

    alerts = DetectionEngine(rules=[r008]).evaluate_heartbeat_silence(silent_contexts, now=now)
    for alert in alerts:
        storage.upsert_alert(alert)
    return alerts


def create_dashboard_router(
    storage: Storage,
    *,
    clock: Callable[[], datetime] | None = None,
    rate_limit_max_requests: int = 100,
    rate_limit_window_seconds: int = 60,
) -> APIRouter:
    """Build the /v1 dashboard API router."""
    get_now = clock or (lambda: datetime.now(timezone.utc))

    def _bind_runtime(request: Request) -> None:
        request.state.storage = storage
        request.state.clock = get_now

    router = APIRouter(prefix="/v1", dependencies=[Depends(_bind_runtime)])
    router.include_router(
        create_auth_router(
            storage,
            clock=get_now,
            rate_limit_max_requests=rate_limit_max_requests,
            rate_limit_window_seconds=rate_limit_window_seconds,
        )
    )

    @router.get("/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @router.get("/stats", tags=["stats"])
    def get_stats(
        time_from: str | None = Query(default=None, alias="from"),
        time_to: str | None = Query(default=None, alias="to"),
        _session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        now = get_now()
        to_dt = _parse_utc_param(time_to, "to") if time_to is not None else now
        from_dt = (
            _parse_utc_param(time_from, "from")
            if time_from is not None
            else to_dt - timedelta(hours=24)
        )
        if from_dt > to_dt:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST,
                "invalid_request",
                "'from' timestamp must be less than or equal to 'to'.",
            )
        return storage.get_stats(time_from=from_dt, time_to=to_dt, now=now)

    @router.get("/events", tags=["events"])
    def search_events(
        time_from: str = Query(alias="from"),
        time_to: str = Query(alias="to"),
        severity: Severity | None = None,
        os: DeviceOS | None = None,
        device_id: str | None = None,
        user: str | None = None,
        src_ip: str | None = None,
        event_code: str | None = None,
        q: str | None = None,
        limit: int = Query(default=50, ge=1, le=500),
        cursor: str | None = None,
        _session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        from_dt = _parse_utc_param(time_from, "from")
        to_dt = _parse_utc_param(time_to, "to")
        if from_dt > to_dt:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST,
                "invalid_request",
                "'from' timestamp must be less than or equal to 'to'.",
            )
        try:
            items, next_cursor = storage.query_events(
                time_from=from_dt,
                time_to=to_dt,
                severity=severity,
                os=os,
                device_id=device_id,
                user=user,
                src_ip=src_ip,
                event_code=event_code,
                q=q,
                limit=limit,
                cursor=cursor,
            )
        except ValueError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST,
                "invalid_cursor",
                "Invalid pagination cursor.",
            ) from exc
        return {
            "items": [ev.model_dump(mode="json") for ev in items],
            "next_cursor": next_cursor,
        }

    @router.get("/events/{event_id}", tags=["events"])
    def get_event(
        event_id: str,
        _session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        event = storage.get_event(event_id)
        if event is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "event_not_found",
                f"Event '{event_id}' was not found.",
            )
        return event.model_dump(mode="json")

    @router.get("/alerts", tags=["alerts"])
    def list_alerts(
        severity: Severity | None = None,
        alert_status: AlertStatus | None = Query(default=None, alias="status"),
        device_id: str | None = None,
        _session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        items, counts = storage.query_alerts(
            severity=severity, status=alert_status, device_id=device_id
        )
        return {
            "counts": counts,
            "items": [a.model_dump(mode="json") for a in items],
        }

    @router.get("/alerts/{alert_id}", tags=["alerts"])
    def get_alert(
        alert_id: str,
        _session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        alert = storage.get_alert(alert_id)
        if alert is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "alert_not_found",
                f"Alert '{alert_id}' was not found.",
            )
        rule = storage.get_rule(alert.rule_id)
        related = storage.get_events_by_ids(alert.event_ids)
        return {
            **alert.model_dump(mode="json"),
            "rule": rule.model_dump(mode="json") if rule is not None else None,
            "related_events": [ev.model_dump(mode="json") for ev in related],
        }

    @router.patch("/alerts/{alert_id}", tags=["alerts"])
    def update_alert(
        alert_id: str,
        body: AlertUpdateRequest,
        session: dict[str, Any] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        effective_reason = body.reason if body.reason is not None else body.comment
        try:
            updated = storage.update_alert(
                alert_id,
                version=body.version,
                status=body.status,
                assignee=body.assignee,
                reason=effective_reason,
                actor=session["username"],
                now=get_now(),
            )
        except AlertConflictError as exc:
            raise DashboardAPIError(
                status.HTTP_409_CONFLICT, "version_conflict", str(exc)
            ) from exc
        except AlertValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "reason_required", str(exc)
            ) from exc
        if updated is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "alert_not_found",
                f"Alert '{alert_id}' was not found.",
            )
        return updated.model_dump(mode="json")

    @router.get("/devices", tags=["devices"])
    def list_devices(
        _session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        now = get_now()
        evaluate_silent_devices(storage, now)
        devices = storage.list_devices()
        recent_counts = storage.count_recent_events_by_device(
            now - timedelta(minutes=1), now
        )
        items: list[dict[str, Any]] = []
        for dev in devices:
            dev_status, is_silent = compute_device_status(dev, now)
            items.append(
                {
                    **dev,
                    "status": dev_status,
                    "silent": is_silent,
                    "events_per_minute": float(recent_counts.get(dev["id"], 0)),
                }
            )
        return {"items": items}

    @router.post("/devices/tokens", status_code=status.HTTP_201_CREATED, tags=["devices"])
    def create_device_token(
        body: DeviceTokenRequest = Body(default_factory=DeviceTokenRequest),
        session: dict[str, Any] = Depends(require_roles(UserRole.ADMIN)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        now = get_now()
        token, meta = storage.create_enrolment_token(
            ttl_seconds=body.ttl_seconds,
            device_type=body.device_type,
            is_crown_jewel=body.is_crown_jewel,
            created_by=session["username"],
            now=now,
        )
        storage.append_audit_log(
            actor=session["username"],
            action="device.token_created",
            target=None,
            details={
                "device_type": meta["device_type"],
                "is_crown_jewel": meta["is_crown_jewel"],
                "expires_at": meta["expires_at"],
            },
            now=now,
        )
        return {
            "token": token,
            "expires_at": meta["expires_at"],
            "device_type": meta["device_type"],
            "is_crown_jewel": meta["is_crown_jewel"],
        }

    @router.get("/rules", tags=["rules"])
    def list_rules(
        _session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        return {
            "items": [r.model_dump(mode="json") for r in storage.list_rules()],
            "rules_version": storage.rules_version,
        }

    @router.post("/rules", status_code=status.HTTP_201_CREATED, tags=["rules"])
    def create_rule(
        body: RuleCreateRequest,
        session: dict[str, Any] = Depends(require_roles(UserRole.ADMIN)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        now = get_now()
        rule_id = body.id or f"C-{uuid4().hex[:6].upper()}"
        if storage.get_rule(rule_id) is not None:
            raise DashboardAPIError(
                status.HTTP_409_CONFLICT,
                "rule_exists",
                f"Rule '{rule_id}' already exists.",
            )
        try:
            rule = Rule(
                id=rule_id,
                title=body.title,
                version=1,
                status=body.status,
                severity=body.severity,
                attack=body.attack,
                data_source=body.data_source,
                condition=body.condition,
                group_by=body.group_by,
                window_seconds=body.window_seconds,
                threshold=body.threshold,
                false_positives=body.false_positives,
                test=body.test,
                playbook=body.playbook,
                builtin=False,
            )
        except (ValidationError, RuleConditionError, re.error, ValueError) as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_rule", str(exc)
            ) from exc

        storage.upsert_rule(rule, now=now)
        storage.append_audit_log(
            actor=session["username"],
            action="rule.create",
            target=rule.id,
            details={
                "title": rule.title,
                "status": str(rule.status),
                "severity": str(rule.severity),
                "rules_version": storage.rules_version,
            },
            now=now,
        )
        return rule.model_dump(mode="json")

    @router.patch("/rules/{rule_id}", tags=["rules"])
    def update_rule(
        rule_id: str,
        body: RuleUpdateRequest,
        session: dict[str, Any] = Depends(require_roles(UserRole.ADMIN)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        existing = storage.get_rule(rule_id)
        if existing is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "rule_not_found",
                f"Rule '{rule_id}' was not found.",
            )
        updates = body.model_dump(exclude_none=True)
        payload = {**existing.model_dump(), **updates, "version": existing.version + 1}
        if not existing.builtin and not str(payload.get("condition", "")).strip():
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST,
                "invalid_rule",
                "Custom rule condition cannot be empty.",
            )
        try:
            updated = Rule.model_validate(payload)
        except (ValidationError, RuleConditionError, re.error, ValueError) as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_rule", str(exc)
            ) from exc

        now = get_now()
        storage.upsert_rule(updated, now=now)
        storage.append_audit_log(
            actor=session["username"],
            action="rule.update",
            target=rule_id,
            details={
                "version": updated.version,
                "status": str(updated.status),
                "severity": str(updated.severity),
                "rules_version": storage.rules_version,
            },
            now=now,
        )
        return updated.model_dump(mode="json")

    @router.post("/rules/test", tags=["rules"])
    def test_rule(
        body: RuleTestRequest,
        _session: dict[str, Any] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        if body.rule_id is not None:
            rule_obj = storage.get_rule(body.rule_id)
            if rule_obj is None:
                raise DashboardAPIError(
                    status.HTTP_404_NOT_FOUND,
                    "rule_not_found",
                    f"Rule '{body.rule_id}' was not found.",
                )
        elif body.rule is not None:
            rule_payload = {"id": "TEST-RULE", **body.rule, "builtin": False}
            try:
                rule_obj = Rule.model_validate(rule_payload)
            except (ValidationError, RuleConditionError, re.error, ValueError) as exc:
                raise DashboardAPIError(
                    status.HTTP_400_BAD_REQUEST, "invalid_rule", str(exc)
                ) from exc
        else:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST,
                "invalid_request",
                "Either 'rule_id' or 'rule' must be provided.",
            )

        try:
            parsed_events = [NormalizedEvent.model_validate(ev) for ev in body.events]
        except ValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_request", str(exc)
            ) from exc

        device_contexts = (
            {
                ev.device.id: DeviceContext(
                    id=ev.device.id,
                    hostname=ev.device.hostname,
                    os=ev.device.os,
                    is_crown_jewel=True,
                )
                for ev in parsed_events
            }
            if body.is_crown_jewel
            else None
        )
        results = replay_rule(rule_obj, parsed_events, device_contexts=device_contexts)
        alerts_by_id: dict[str, Alert] = {}
        matched_event_ids: list[str] = []
        for res in results:
            if res.alerts:
                matched_event_ids.append(res.event.event_id)
                for alert in res.alerts:
                    alerts_by_id[alert.alert_id] = alert
        return {
            "matched_count": len(matched_event_ids),
            "matched_event_ids": matched_event_ids,
            "alerts": [a.model_dump(mode="json") for a in alerts_by_id.values()],
        }

    @router.get("/audit", tags=["audit"])
    def list_audit(
        limit: int = Query(default=100, ge=1, le=500),
        _session: dict[str, Any] = Depends(require_roles(UserRole.ADMIN, UserRole.AUDITOR)),
    ) -> dict[str, Any]:
        return {"items": storage.list_audit_logs(limit=limit)}

    @router.delete("/devices/{device_id}", tags=["devices"])
    def revoke_device(
        device_id: str,
        session: dict[str, Any] = Depends(require_roles(UserRole.ADMIN)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        revoked = storage.revoke_device(device_id, actor=session["username"], now=get_now())
        if revoked is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "device_not_found",
                f"Device '{device_id}' was not found.",
            )
        return {"device": revoked}

    return router


def create_dashboard_app(
    storage: Storage | None = None,
    *,
    clock: Callable[[], datetime] | None = None,
    rate_limit_max_requests: int = 100,
    rate_limit_window_seconds: int = 60,
) -> FastAPI:
    """Create the FastAPI application for the dashboard surface."""
    store = storage or Storage()
    get_now = clock or (lambda: datetime.now(timezone.utc))
    app = FastAPI(title="Hybrid SIEM Dashboard API", version="1.0.0")
    app.state.storage = store
    app.state.clock = get_now

    @app.exception_handler(DashboardAPIError)
    async def _handle_api_error(request: Request, exc: DashboardAPIError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=error_payload(exc.code, exc.message, request_id(request)),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content=error_payload("invalid_request", str(exc.errors()), request_id(request)),
        )

    app.include_router(
        create_dashboard_router(
            store,
            clock=get_now,
            rate_limit_max_requests=rate_limit_max_requests,
            rate_limit_window_seconds=rate_limit_window_seconds,
        )
    )
    return app
