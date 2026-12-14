"""Dashboard FastAPI router and app (auth, RBAC, audit trail, device revocation)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
import re
import sqlite3
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Body, Depends, FastAPI, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from siem.auth import (
    MSSP_ROLES,
    DashboardAPIError,
    UserRole,
    create_auth_router,
    error_payload,
    request_id,
    require_csrf,
    require_roles,
    require_session,
    resolve_tenant_scope,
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
from siem.explainer import explain_alert, explain_incident
from siem.incidents import (
    SUPPORTED_ENTITY_TYPES,
    IncidentOperationError,
    get_entity_timeline,
    get_incident_detail,
    group_alerts_into_incidents,
    investigate_entity,
    merge_incidents,
    split_incident,
)
from siem.intel import (
    SUPPORTED_PROVIDERS,
    build_threat_map,
    encrypt_api_key,
    parse_assets_csv,
    parse_iocs_csv,
    parse_stix_bundle,
    redact_connector,
)
from siem.nl_search import (
    NLTranslationError,
    QueryDSL,
    execute_dsl_search,
    render_dsl_text,
    translate_nl_search,
)
from siem.schema import DeviceOS, NormalizedEvent, Severity, _normalize_utc
from siem.storage import Storage, compute_device_status


class NLSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(max_length=1000)


class DSLSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dsl: QueryDSL


class SavedSearchCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=128)
    dsl: QueryDSL
    shared: bool = False
    pin_as_widget: bool = False


class LayoutUpsertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str | None = Field(default=None, max_length=64)
    name: str = Field(default="default", min_length=1, max_length=128)
    layout: dict[str, Any] | list[dict[str, Any]]
    shared: bool = False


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


class TenantCreateRequest(BaseModel):
    id: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    name: str = Field(min_length=1, max_length=128)
    grouping_window_minutes: int = Field(default=60, ge=1, le=1440)
    retention_days: int = Field(default=180, ge=1, le=3650)
    branding: dict[str, Any] = Field(default_factory=dict)


class TenantUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    grouping_window_minutes: int | None = Field(default=None, ge=1, le=1440)
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    branding: dict[str, Any] | None = None


class IncidentMergeRequest(BaseModel):
    source_ids: list[str] = Field(min_length=1)


class IncidentSplitRequest(BaseModel):
    alert_ids: list[str] = Field(min_length=1)
    title: str | None = Field(default=None, max_length=200)


class IncidentUpdateRequest(BaseModel):
    status: str | None = Field(default=None, pattern=r"^(open|investigating|resolved|closed)$")
    title: str | None = Field(default=None, min_length=1, max_length=200)


class AssetCreateRequest(BaseModel):
    hostname: str = Field(min_length=1, max_length=255)
    ips: list[str] = Field(default_factory=list)
    owner: str | None = None
    os: str = "unknown"
    asset_type: str = "server"
    environment: str = "prod"
    criticality: int = Field(default=3, ge=1, le=5)
    tags: list[str] = Field(default_factory=list)
    holds_personal_data: bool = False
    is_known: bool = True


class AssetUpdateRequest(BaseModel):
    hostname: str | None = Field(default=None, min_length=1, max_length=255)
    ips: list[str] | None = None
    owner: str | None = None
    os: str | None = None
    asset_type: str | None = None
    environment: str | None = None
    criticality: int | None = Field(default=None, ge=1, le=5)
    tags: list[str] | None = None
    holds_personal_data: bool | None = None
    is_known: bool | None = None


class IOCCreateRequest(BaseModel):
    indicator_type: str = Field(min_length=1, max_length=32)
    indicator: str = Field(min_length=1, max_length=512)
    source: str = Field(default="manual", min_length=1, max_length=128)
    confidence: int = Field(default=80, ge=0, le=100)
    tags: list[str] = Field(default_factory=list)
    ttl_seconds: int = Field(default=86400, ge=60)


class ConnectorUpdateRequest(BaseModel):
    enabled: bool = False
    api_key: str | None = None
    clear_api_key: bool = False
    base_url: str | None = None
    rate_limit_per_min: int = Field(default=60, ge=1, le=10000)
    ttl_seconds: int = Field(default=3600, ge=60, le=86400 * 30)
    config: dict[str, Any] = Field(default_factory=dict)


_MUTATE_ADMIN_ROLES = (UserRole.ADMIN, UserRole.MSSP_ADMIN, UserRole.TENANT_ADMIN)
_MUTATE_ANALYST_ROLES = (
    UserRole.ADMIN,
    UserRole.ANALYST,
    UserRole.MSSP_ADMIN,
    UserRole.MSSP_ANALYST,
    UserRole.TENANT_ADMIN,
)


def _parse_utc_param(raw: str, name: str) -> datetime:
    try:
        return _normalize_utc(raw)
    except ValueError as exc:
        raise DashboardAPIError(
            status.HTTP_400_BAD_REQUEST,
            "invalid_request",
            f"Invalid UTC ISO timestamp for '{name}'.",
        ) from exc


def evaluate_silent_devices(
    storage: Storage, now: datetime, *, tenant_id: str | None = None
) -> list[Alert]:
    """Run R008 silence detection for offline devices without an open R008 alert."""
    r008 = storage.get_rule("R008")
    if r008 is None or r008.status not in {RuleStatus.ACTIVE, RuleStatus.TESTING}:
        return []

    existing_alerts = storage.list_alerts(tenant_id=tenant_id)
    open_r008_devices = {
        a.device_id
        for a in existing_alerts
        if a.rule_id == "R008" and a.status in {AlertStatus.NEW, AlertStatus.ACKNOWLEDGED}
    }

    silent_contexts: list[DeviceContext] = []
    for dev in storage.list_devices(tenant_id=tenant_id):
        if dev["revoked"] or not dev.get("last_seen") or dev["id"] in open_r008_devices:
            continue
        dtype = DeviceType(dev.get("device_type") or DeviceType.SERVER)
        if (now - _normalize_utc(dev["last_seen"])) > HEARTBEAT_THRESHOLDS[dtype]:
            dev_tid = str(dev.get("tenant_id") or "default")
            asset = storage.find_asset_for_device(dev_tid, dev["hostname"])
            silent_contexts.append(
                DeviceContext(
                    id=dev["id"],
                    tenant_id=dev_tid,
                    hostname=dev["hostname"],
                    os=DeviceOS(dev["os"]),
                    device_type=dtype,
                    is_crown_jewel=bool(dev["is_crown_jewel"]),
                    criticality=int(asset["criticality"]) if asset else (4 if dev["is_crown_jewel"] else 3),
                    holds_personal_data=bool(asset["holds_personal_data"]) if asset else False,
                    last_seen=dev["last_seen"],
                    status="online",
                )
            )

    if not silent_contexts:
        return []

    alerts = DetectionEngine(rules=[r008]).evaluate_heartbeat_silence(silent_contexts, now=now)
    for alert in alerts:
        storage.upsert_alert(alert)
    if alerts:
        group_alerts_into_incidents(storage, alerts, now=now)
    return alerts


def create_dashboard_router(
    storage: Storage,
    *,
    clock: Callable[[], datetime] | None = None,
    rate_limit_max_requests: int = 100,
    rate_limit_window_seconds: int = 60,
    llm_client: httpx.Client | None = None,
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
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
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
        return storage.get_stats(time_from=from_dt, time_to=to_dt, tenant_id=scope_tid, now=now)

    @router.get("/events", tags=["events"])
    def search_events(
        time_from: str = Query(alias="from"),
        time_to: str = Query(alias="to"),
        tenant_id: str | None = None,
        severity: Severity | None = None,
        os: DeviceOS | None = None,
        device_id: str | None = None,
        user: str | None = None,
        src_ip: str | None = None,
        event_code: str | None = None,
        q: str | None = None,
        limit: int = Query(default=50, ge=1, le=500),
        cursor: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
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
                tenant_id=scope_tid,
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
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        event = storage.get_event(event_id, tenant_id=scope_tid)
        if event is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "event_not_found",
                f"Event '{event_id}' was not found.",
            )
        return event.model_dump(mode="json")

    @router.get("/alerts", tags=["alerts"])
    def list_alerts(
        tenant_id: str | None = None,
        severity: Severity | None = None,
        alert_status: AlertStatus | None = Query(default=None, alias="status"),
        device_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        items, counts = storage.query_alerts(
            tenant_id=scope_tid, severity=severity, status=alert_status, device_id=device_id
        )
        return {
            "counts": counts,
            "items": [a.model_dump(mode="json") for a in items],
        }

    @router.get("/alerts/{alert_id}", tags=["alerts"])
    def get_alert(
        alert_id: str,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        alert = storage.get_alert(alert_id, tenant_id=scope_tid)
        if alert is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "alert_not_found",
                f"Alert '{alert_id}' was not found.",
            )
        rule = storage.get_rule(alert.rule_id, tenant_id=alert.tenant_id)
        related = storage.get_events_by_ids(alert.event_ids, tenant_id=alert.tenant_id)
        return {
            **alert.model_dump(mode="json"),
            "rule": rule.model_dump(mode="json") if rule is not None else None,
            "related_events": [ev.model_dump(mode="json") for ev in related],
        }

    @router.patch("/alerts/{alert_id}", tags=["alerts"])
    def update_alert(
        alert_id: str,
        body: AlertUpdateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        effective_reason = body.reason if body.reason is not None else body.comment
        try:
            updated = storage.update_alert(
                alert_id,
                tenant_id=scope_tid,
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
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        now = get_now()
        evaluate_silent_devices(storage, now, tenant_id=scope_tid)
        devices = storage.list_devices(tenant_id=scope_tid)
        recent_counts = storage.count_recent_events_by_device(
            now - timedelta(minutes=1), now, tenant_id=scope_tid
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
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        now = get_now()
        token, meta = storage.create_enrolment_token(
            tenant_id=target_tid,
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
                "tenant_id": target_tid,
                "device_type": meta["device_type"],
                "is_crown_jewel": meta["is_crown_jewel"],
                "expires_at": meta["expires_at"],
            },
            tenant_id=target_tid,
            now=now,
        )
        return {
            "token": token,
            "tenant_id": target_tid,
            "expires_at": meta["expires_at"],
            "device_type": meta["device_type"],
            "is_crown_jewel": meta["is_crown_jewel"],
        }

    @router.get("/rules", tags=["rules"])
    def list_rules(
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return {
            "items": [r.model_dump(mode="json") for r in storage.list_rules(tenant_id=scope_tid)],
            "rules_version": storage.rules_version,
        }

    @router.post("/rules", status_code=status.HTTP_201_CREATED, tags=["rules"])
    def create_rule(
        body: RuleCreateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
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
                tenant_id=target_tid,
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
                "tenant_id": target_tid,
                "title": rule.title,
                "status": str(rule.status),
                "severity": str(rule.severity),
                "rules_version": storage.rules_version,
            },
            tenant_id=target_tid,
            now=now,
        )
        return rule.model_dump(mode="json")

    @router.patch("/rules/{rule_id}", tags=["rules"])
    def update_rule(
        rule_id: str,
        body: RuleUpdateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        existing = storage.get_rule(rule_id, tenant_id=scope_tid)
        if existing is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "rule_not_found",
                f"Rule '{rule_id}' was not found.",
            )
        if session["role"] not in MSSP_ROLES and existing.tenant_id != scope_tid:
            raise DashboardAPIError(
                status.HTTP_403_FORBIDDEN,
                "forbidden",
                "Cannot modify shared built-in or cross-tenant rule.",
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
            tenant_id=updated.tenant_id,
            now=now,
        )
        return updated.model_dump(mode="json")

    @router.post("/rules/test", tags=["rules"])
    def test_rule(
        body: RuleTestRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        if body.rule_id is not None:
            rule_obj = storage.get_rule(body.rule_id, tenant_id=scope_tid)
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
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(
            require_roles(
                UserRole.ADMIN,
                UserRole.AUDITOR,
                UserRole.MSSP_ADMIN,
                UserRole.MSSP_ANALYST,
                UserRole.TENANT_ADMIN,
            )
        ),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return {"items": storage.list_audit_logs(limit=limit, tenant_id=scope_tid)}

    @router.delete("/devices/{device_id}", tags=["devices"])
    def revoke_device(
        device_id: str,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        revoked = storage.revoke_device(
            device_id, tenant_id=scope_tid, actor=session["username"], now=get_now()
        )
        if revoked is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "device_not_found",
                f"Device '{device_id}' was not found.",
            )
        return {"device": revoked}

    # --- Multi-tenant Management (F4.4) ---

    @router.get("/tenants", tags=["tenants"])
    def list_tenants(
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        allow_all = session["role"] in {
            UserRole.ADMIN,
            UserRole.MSSP_ADMIN,
            UserRole.MSSP_ANALYST,
        }
        tid = None if allow_all else str(session.get("tenant_id") or "default")
        return {"items": storage.list_tenants_with_usage(tenant_id=tid, now=get_now())}

    @router.post("/tenants", status_code=status.HTTP_201_CREATED, tags=["tenants"])
    def create_tenant(
        body: TenantCreateRequest,
        session: dict[str, Any] = Depends(require_roles(UserRole.ADMIN, UserRole.MSSP_ADMIN)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        now = get_now()
        try:
            tenant = storage.create_tenant(
                body.id,
                body.name,
                grouping_window_minutes=body.grouping_window_minutes,
                retention_days=body.retention_days,
                branding=body.branding,
                now=now,
            )
        except sqlite3.IntegrityError as exc:
            raise DashboardAPIError(
                status.HTTP_409_CONFLICT,
                "tenant_exists",
                f"Tenant '{body.id}' already exists.",
            ) from exc
        storage.append_audit_log(
            actor=session["username"],
            action="tenant.create",
            target=body.id,
            details={"name": body.name},
            tenant_id=body.id,
            now=now,
        )
        return tenant

    @router.patch("/tenants/{target_tenant_id}", tags=["tenants"])
    def update_tenant(
        target_tenant_id: str,
        body: TenantUpdateRequest,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        if session["role"] == UserRole.TENANT_ADMIN and str(session.get("tenant_id") or "default") != target_tenant_id:
            raise DashboardAPIError(
                status.HTTP_403_FORBIDDEN,
                "forbidden",
                "Cross-tenant access denied.",
            )
        updated = storage.update_tenant(
            target_tenant_id,
            name=body.name,
            grouping_window_minutes=body.grouping_window_minutes,
            retention_days=body.retention_days,
            branding=body.branding,
        )
        if updated is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "tenant_not_found",
                f"Tenant '{target_tenant_id}' was not found.",
            )
        storage.append_audit_log(
            actor=session["username"],
            action="tenant.update",
            target=target_tenant_id,
            details={"grouping_window_minutes": updated["grouping_window_minutes"]},
            tenant_id=target_tenant_id,
            now=get_now(),
        )
        return updated

    # --- Asset Inventory & Criticality (F5.3) ---

    @router.get("/assets", tags=["assets"])
    def list_assets(
        unknown_only: bool = False,
        environment: str | None = None,
        asset_type: str | None = None,
        min_criticality: int | None = Query(default=None, ge=1, le=5),
        q: str | None = None,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return {
            "items": storage.list_assets(
                tenant_id=scope_tid,
                unknown_only=unknown_only,
                environment=environment,
                asset_type=asset_type,
                min_criticality=min_criticality,
                q=q,
            )
        }

    @router.post("/assets", status_code=status.HTTP_201_CREATED, tags=["assets"])
    def create_asset(
        body: AssetCreateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        now = get_now()
        asset = storage.upsert_asset(
            tenant_id=target_tid,
            hostname=body.hostname,
            ips=body.ips,
            owner=body.owner,
            os=body.os,
            asset_type=body.asset_type,
            environment=body.environment,
            criticality=body.criticality,
            tags=body.tags,
            holds_personal_data=body.holds_personal_data,
            is_known=body.is_known,
            now=now,
        )
        storage.append_audit_log(
            actor=session["username"],
            action="asset.upsert",
            target=asset["id"],
            details={"hostname": asset["hostname"], "criticality": asset["criticality"]},
            tenant_id=target_tid,
            now=now,
        )
        return asset

    @router.post("/assets/import", status_code=status.HTTP_200_OK, tags=["assets"])
    async def import_assets(
        request: Request,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        raw_body = (await request.body()).decode("utf-8", errors="replace")
        ctype = request.headers.get("content-type", "").lower()
        csv_text = raw_body
        if "application/json" in ctype or raw_body.lstrip().startswith("{"):
            try:
                import json

                payload = json.loads(raw_body)
                csv_text = str(payload.get("csv") or "")
            except Exception as exc:
                raise DashboardAPIError(
                    status.HTTP_400_BAD_REQUEST, "invalid_request", "Invalid JSON payload."
                ) from exc
        if not csv_text.strip():
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_request", "CSV content cannot be empty."
            )
        rows = parse_assets_csv(csv_text)
        now = get_now()
        imported = [
            storage.upsert_asset(tenant_id=target_tid, is_known=True, now=now, **row)
            for row in rows
        ]
        storage.append_audit_log(
            actor=session["username"],
            action="asset.import",
            target=target_tid,
            details={"imported": len(imported)},
            tenant_id=target_tid,
            now=now,
        )
        return {"imported": len(imported), "items": imported}

    @router.get("/assets/{asset_id}", tags=["assets"])
    def get_asset(
        asset_id: str,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        asset = storage.get_asset(asset_id, tenant_id=scope_tid)
        if asset is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "asset_not_found",
                f"Asset '{asset_id}' was not found.",
            )
        ctx = storage.get_asset_context_summary(asset)
        return {**asset, **ctx}

    @router.patch("/assets/{asset_id}", tags=["assets"])
    def update_asset(
        asset_id: str,
        body: AssetUpdateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        now = get_now()
        updated = storage.update_asset(
            asset_id,
            tenant_id=scope_tid,
            updates=body.model_dump(exclude_none=True),
            now=now,
        )
        if updated is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "asset_not_found",
                f"Asset '{asset_id}' was not found.",
            )
        storage.append_audit_log(
            actor=session["username"],
            action="asset.update",
            target=asset_id,
            details={"criticality": updated["criticality"], "is_known": updated["is_known"]},
            tenant_id=updated["tenant_id"],
            now=now,
        )
        return updated

    # --- Threat Intelligence IOCs & Connectors (F5.1) ---

    @router.get("/intel/iocs", tags=["intel"])
    def list_iocs(
        indicator_type: str | None = None,
        source: str | None = None,
        min_confidence: int | None = Query(default=None, ge=0, le=100),
        q: str | None = None,
        active_only: bool = False,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return {
            "items": storage.list_iocs(
                tenant_id=scope_tid,
                indicator_type=indicator_type,
                source=source,
                min_confidence=min_confidence,
                q=q,
                active_only=active_only,
                now=get_now(),
            )
        }

    @router.post("/intel/iocs", status_code=status.HTTP_201_CREATED, tags=["intel"])
    def create_ioc(
        body: IOCCreateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        now = get_now()
        ioc = storage.upsert_ioc(
            tenant_id=target_tid,
            indicator_type=body.indicator_type,
            indicator=body.indicator,
            source=body.source,
            confidence=body.confidence,
            tags=body.tags,
            ttl_seconds=body.ttl_seconds,
            now=now,
        )
        storage.append_audit_log(
            actor=session["username"],
            action="intel.ioc_add",
            target=ioc["id"],
            details={"indicator": ioc["indicator"], "source": ioc["source"]},
            tenant_id=target_tid,
            now=now,
        )
        return ioc

    @router.post("/intel/import", status_code=status.HTTP_200_OK, tags=["intel"])
    async def import_intel(
        request: Request,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        raw_body = (await request.body()).decode("utf-8", errors="replace")
        ctype = request.headers.get("content-type", "").lower()
        now = get_now()
        records: list[dict[str, Any]]
        if "application/json" in ctype or raw_body.lstrip().startswith("{"):
            import json

            try:
                payload = json.loads(raw_body)
            except Exception as exc:
                raise DashboardAPIError(
                    status.HTTP_400_BAD_REQUEST, "invalid_request", "Invalid JSON payload."
                ) from exc
            fmt = str(payload.get("format") or "").lower()
            if fmt == "stix" or ("objects" in payload) or ("bundle" in payload):
                bundle = payload.get("bundle") if isinstance(payload.get("bundle"), dict) else payload
                try:
                    records = parse_stix_bundle(
                        bundle, default_source=str(payload.get("source") or "stix-import")
                    )
                except ValueError as exc:
                    raise DashboardAPIError(
                        status.HTTP_400_BAD_REQUEST, "invalid_stix", str(exc)
                    ) from exc
            else:
                csv_text = str(payload.get("csv") or "")
                records = parse_iocs_csv(
                    csv_text, default_source=str(payload.get("source") or "csv-import")
                )
        else:
            records = parse_iocs_csv(raw_body)

        imported = [storage.upsert_ioc(tenant_id=target_tid, now=now, **rec) for rec in records]
        storage.append_audit_log(
            actor=session["username"],
            action="intel.import",
            target=target_tid,
            details={"imported": len(imported)},
            tenant_id=target_tid,
            now=now,
        )
        return {"imported": len(imported), "items": imported}

    @router.get("/intel/connectors", tags=["intel"])
    def list_intel_connectors(
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        items = [redact_connector(c) for c in storage.list_intel_connectors(tenant_id=scope_tid)]
        return {"items": items, "supported_providers": sorted(SUPPORTED_PROVIDERS)}

    @router.put("/intel/connectors/{provider}", tags=["intel"])
    def configure_intel_connector(
        provider: str,
        body: ConnectorUpdateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        prov = provider.strip().lower()
        if prov not in SUPPORTED_PROVIDERS:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST,
                "invalid_provider",
                f"Unsupported threat intel provider '{provider}'.",
            )
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        now = get_now()
        enc_key = encrypt_api_key(body.api_key) if body.api_key else None
        saved = storage.upsert_intel_connector(
            tenant_id=target_tid,
            provider=prov,
            enabled=body.enabled,
            api_key_enc=enc_key,
            clear_api_key=body.clear_api_key,
            base_url=body.base_url,
            rate_limit_per_min=body.rate_limit_per_min,
            ttl_seconds=body.ttl_seconds,
            config=body.config,
            now=now,
        )
        storage.append_audit_log(
            actor=session["username"],
            action="intel.connector_update",
            target=prov,
            details={"enabled": body.enabled, "has_api_key": bool(saved.get("api_key_enc"))},
            tenant_id=target_tid,
            now=now,
        )
        return redact_connector(saved)

    # --- Aggregated Geo Attack Map (F5.2) ---

    @router.get("/threat-map", tags=["intel"])
    def get_threat_map(
        window: str = Query(default="24h"),
        severity: Severity | None = None,
        event_type: str | None = None,
        demo: bool = False,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return build_threat_map(
            storage,
            tenant_id=scope_tid,
            window=window,
            severity=severity,
            event_type=event_type,
            demo=demo,
            now=get_now(),
        )

    # --- Incidents & Storytelling (F1.1) ---

    @router.get("/incidents", tags=["incidents"])
    def list_incidents(
        incident_status: str | None = Query(default=None, alias="status"),
        severity: Severity | None = None,
        q: str | None = None,
        limit: int = Query(default=100, ge=1, le=500),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        items = storage.list_incidents(
            tenant_id=scope_tid,
            status=incident_status,
            severity=str(severity) if severity is not None else None,
            q=q,
            limit=limit,
        )
        return {"items": items}

    @router.get("/incidents/{incident_id}", tags=["incidents"])
    def get_incident(
        incident_id: str,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        detail = get_incident_detail(storage, incident_id, tenant_id=scope_tid)
        if detail is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "incident_not_found",
                f"Incident '{incident_id}' was not found.",
            )
        return detail

    @router.patch("/incidents/{incident_id}", tags=["incidents"])
    def update_incident(
        incident_id: str,
        body: IncidentUpdateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        updated = storage.update_incident_status(
            incident_id,
            tenant_id=scope_tid,
            status=body.status,
            title=body.title,
            actor=session["username"],
            now=get_now(),
        )
        if updated is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "incident_not_found",
                f"Incident '{incident_id}' was not found.",
            )
        return updated

    @router.post("/incidents/{incident_id}/merge", tags=["incidents"])
    def merge_incidents_endpoint(
        incident_id: str,
        body: IncidentMergeRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        try:
            return merge_incidents(
                storage,
                scope_tid,
                incident_id,
                body.source_ids,
                actor=session["username"],
                now=get_now(),
            )
        except KeyError as exc:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND, "incident_not_found", str(exc)
            ) from exc
        except IncidentOperationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_request", str(exc)
            ) from exc

    @router.post("/incidents/{incident_id}/split", tags=["incidents"])
    def split_incident_endpoint(
        incident_id: str,
        body: IncidentSplitRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        try:
            return split_incident(
                storage,
                scope_tid,
                incident_id,
                body.alert_ids,
                title=body.title,
                actor=session["username"],
                now=get_now(),
            )
        except KeyError as exc:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND, "incident_not_found", str(exc)
            ) from exc
        except IncidentOperationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_request", str(exc)
            ) from exc

    # --- One-Click Entity Investigation (F1.2) ---

    @router.get("/entities/{entity_type}/{value}/timeline", tags=["entities"])
    def entity_timeline_endpoint(
        entity_type: str,
        value: str,
        order: str = Query(default="asc", pattern=r"^(asc|desc)$"),
        limit: int = Query(default=500, ge=1, le=2000),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        if entity_type.strip().lower() not in SUPPORTED_ENTITY_TYPES:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST,
                "invalid_entity_type",
                f"Unsupported entity type '{entity_type}'.",
            )
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return get_entity_timeline(
            storage,
            entity_type,
            value,
            tenant_id=scope_tid,
            order=order,
            limit=limit,
        )

    @router.get("/entities/{entity_type}/{value}", tags=["entities"])
    def investigate_entity_endpoint(
        entity_type: str,
        value: str,
        limit: int = Query(default=500, ge=1, le=2000),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        if entity_type.strip().lower() not in SUPPORTED_ENTITY_TYPES:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST,
                "invalid_entity_type",
                f"Unsupported entity type '{entity_type}'.",
            )
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return investigate_entity(
            storage,
            entity_type,
            value,
            tenant_id=scope_tid,
            limit=limit,
        )

    # --- Explain Alert / Incident (F1.3) ---

    @router.post("/alerts/{alert_id}/explain", tags=["explain"])
    def explain_alert_endpoint(
        alert_id: str,
        refresh: bool = False,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        result = explain_alert(
            storage,
            alert_id,
            tenant_id=scope_tid,
            llm_client=llm_client,
            refresh=refresh,
            now=get_now(),
        )
        if result is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "alert_not_found",
                f"Alert '{alert_id}' was not found.",
            )
        return result

    @router.post("/incidents/{incident_id}/explain", tags=["explain"])
    def explain_incident_endpoint(
        incident_id: str,
        refresh: bool = False,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        result = explain_incident(
            storage,
            incident_id,
            tenant_id=scope_tid,
            llm_client=llm_client,
            refresh=refresh,
            now=get_now(),
        )
        if result is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "incident_not_found",
                f"Incident '{incident_id}' was not found.",
            )
        return result

    # --- Safe Query DSL, NL Search, Saved Searches, and Custom Layouts (F1.4, F6.2) ---

    @router.post("/search/nl", tags=["search"])
    def nl_search_endpoint(
        body: NLSearchRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        now = get_now()
        try:
            dsl, source = translate_nl_search(
                storage,
                body.text,
                tenant_id=scope_tid,
                username=session["username"],
                now=now,
                llm_client=llm_client,
            )
        except NLTranslationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, exc.reason, str(exc)
            ) from exc
        results, total = execute_dsl_search(storage, scope_tid, dsl, now=now)
        return {
            "dsl": dsl.model_dump(mode="json"),
            "dsl_text": render_dsl_text(dsl),
            "results": [ev.model_dump(mode="json") for ev in results],
            "total": total,
            "source": source,
        }

    @router.post("/search", tags=["search"])
    def dsl_search_endpoint(
        body: DSLSearchRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        results, total = execute_dsl_search(storage, scope_tid, body.dsl, now=get_now())
        return {
            "dsl": body.dsl.model_dump(mode="json"),
            "dsl_text": render_dsl_text(body.dsl),
            "results": [ev.model_dump(mode="json") for ev in results],
            "total": total,
        }

    @router.get("/saved-searches", tags=["search"])
    def list_saved_searches_endpoint(
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        items = storage.list_saved_searches(tenant_id=scope_tid, username=session["username"])
        enriched = [
            {**item, "dsl_text": render_dsl_text(QueryDSL.model_validate(item["dsl"]))}
            for item in items
        ]
        return {"items": enriched}

    @router.post("/saved-searches", status_code=status.HTTP_201_CREATED, tags=["search"])
    def create_saved_search_endpoint(
        body: SavedSearchCreateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        now = get_now()
        saved = storage.create_saved_search(
            tenant_id=target_tid,
            owner_username=session["username"],
            name=body.name,
            dsl_dict=body.dsl.model_dump(mode="json"),
            shared=body.shared,
            pin_as_widget=body.pin_as_widget,
            now=now,
        )
        storage.append_audit_log(
            actor=session["username"],
            action="saved_search.create",
            target=saved["id"],
            details={"name": body.name, "shared": body.shared, "pin_as_widget": body.pin_as_widget},
            tenant_id=target_tid,
            now=now,
        )
        return {**saved, "dsl_text": render_dsl_text(body.dsl)}

    @router.delete("/saved-searches/{search_id}", tags=["search"])
    def delete_saved_search_endpoint(
        search_id: str,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        existing = storage.get_saved_search(search_id, tenant_id=scope_tid)
        if existing is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "saved_search_not_found",
                f"Saved search '{search_id}' was not found.",
            )
        is_admin = session["role"] in {str(r) for r in _MUTATE_ADMIN_ROLES}
        if existing["owner_username"] != session["username"] and not is_admin:
            raise DashboardAPIError(
                status.HTTP_403_FORBIDDEN,
                "forbidden",
                "Only the owner or an administrator may delete this saved search.",
            )
        now = get_now()
        storage.delete_saved_search(search_id, tenant_id=scope_tid)
        storage.append_audit_log(
            actor=session["username"],
            action="saved_search.delete",
            target=search_id,
            details={"name": existing["name"]},
            tenant_id=existing["tenant_id"],
            now=now,
        )
        return {"deleted": True, "id": search_id}

    @router.get("/layouts", tags=["layouts"])
    def list_layouts_endpoint(
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        items = storage.list_dashboard_layouts(tenant_id=scope_tid, username=session["username"])
        return {"items": items}

    @router.put("/layouts", tags=["layouts"])
    def upsert_layout_endpoint(
        body: LayoutUpsertRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        is_admin = session["role"] in {str(r) for r in _MUTATE_ADMIN_ROLES}
        if body.id:
            existing = storage.get_dashboard_layout(body.id, tenant_id=target_tid)
            if existing is not None and existing["owner_username"] != session["username"] and not is_admin:
                raise DashboardAPIError(
                    status.HTTP_403_FORBIDDEN,
                    "forbidden",
                    "Only the owner or an administrator may modify this layout.",
                )
        now = get_now()
        saved = storage.upsert_dashboard_layout(
            tenant_id=target_tid,
            owner_username=session["username"],
            name=body.name,
            layout_data=body.layout,
            shared=body.shared,
            layout_id=body.id,
            now=now,
        )
        storage.append_audit_log(
            actor=session["username"],
            action="layout.upsert",
            target=saved["id"],
            details={"name": body.name, "shared": body.shared},
            tenant_id=target_tid,
            now=now,
        )
        return saved

    return router


def create_dashboard_app(
    storage: Storage | None = None,
    *,
    clock: Callable[[], datetime] | None = None,
    rate_limit_max_requests: int = 100,
    rate_limit_window_seconds: int = 60,
    llm_client: httpx.Client | None = None,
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
            llm_client=llm_client,
        )
    )
    return app
