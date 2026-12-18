"""Dashboard FastAPI router and app (auth, RBAC, audit trail, device revocation)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
import os
import re
import sqlite3
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Body, Depends, FastAPI, Query, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

import pyotp

from siem.auth import (
    MSSP_ROLES,
    DashboardAPIError,
    UserRole,
    create_auth_router,
    create_user,
    error_payload,
    hash_password,
    request_id,
    require_csrf,
    require_roles,
    require_session,
    resolve_tenant_scope,
)
from siem.baselines import (
    evaluate_baselines,
    list_enriched_baselines,
    mark_baseline_expected,
)
from siem.cases import (
    CaseValidationError,
    check_sla_breaches,
    create_case_record,
    enrich_case_sla,
    generate_case_report,
    update_case_record,
)
from siem.compliance import (
    ComplianceValidationError,
    build_certin_checklist,
    build_certin_summary,
    build_dpdp_summary,
    build_system_health,
    create_dpdp_breach_record,
    create_dpdp_consent_record,
    enforce_tenant_retention,
    export_dpdp_readiness,
    generate_certin_incident_report,
    get_retention_status,
    get_setup_wizard_state,
    update_dpdp_breach_record,
    update_dpdp_consent_record,
    update_retention_config,
    update_setup_wizard_state,
)
from siem.notifier import (
    NotificationAuthError,
    NotificationValidationError,
    dispatch_notification,
    handle_telegram_ack_callback,
    redact_channel,
    upsert_channel,
    upsert_rule as upsert_notification_rule,
)
from siem.playbooks import (
    PlaybookAdapterRegistry,
    PlaybookConflictError,
    PlaybookSafetyError,
    PlaybookValidationError,
    approve_playbook_run,
    create_or_update_playbook,
    rollback_playbook_run,
    run_playbook,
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
    summarize_replay,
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
from siem.agent_tls import agent_tls_mode
from siem.schema import DeviceOS, NormalizedEvent, Severity, _normalize_utc
from siem.sigma import (
    build_mitre_coverage,
    bulk_enable_sigma_rules,
    import_sigma_yaml_text,
    import_sigma_zip_bytes,
)
from siem.storage import Storage, TenantOwnershipError, compute_device_status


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


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=8, max_length=512)
    role: UserRole
    tenant_id: str | None = Field(default=None, max_length=64)


class UserUpdateRequest(BaseModel):
    role: UserRole | None = None
    password: str | None = Field(default=None, min_length=8, max_length=512)
    reset_mfa: bool = False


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


class SigmaBulkEnableRequest(BaseModel):
    logsource: dict[str, str] | None = None
    tag: str | None = None
    status: RuleStatus = RuleStatus.ACTIVE


class RuleReplayRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    rule_id: str | None = None
    rule: dict[str, Any] | None = None
    days: int = Field(default=7, ge=1, le=365)
    time_from: str | None = Field(default=None, alias="from")
    time_to: str | None = Field(default=None, alias="to")
    sample_limit: int = Field(default=20, ge=1, le=100)


class RuleExclusionRequest(BaseModel):
    field: str = Field(min_length=1, max_length=64)
    value: str = Field(min_length=1, max_length=512)
    op: str = Field(default="equals", pattern=r"^(equals|contains|startswith|endswith)$")


class BaselineEvaluateRequest(BaseModel):
    events: list[dict[str, Any]] | None = None
    days: int = Field(default=30, ge=1, le=365)
    learning_days: int = Field(default=14, ge=1, le=90)
    sensitivity: float = Field(default=1.0, ge=0.2, le=5.0)
    tz_offset_minutes: int = Field(default=330, ge=-720, le=840)
    tz_label: str = Field(default="IST", min_length=1, max_length=16)


class BaselineExpectedRequest(BaseModel):
    entity_type: str = Field(min_length=1, max_length=32)
    entity_id: str = Field(min_length=1, max_length=255)
    metric: str = Field(min_length=1, max_length=64)
    value: Any
    window: str = Field(default="30d", min_length=1, max_length=16)
    learning_days: int = Field(default=14, ge=1, le=90)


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
    dpdp_metadata: dict[str, Any] = Field(default_factory=dict)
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
    dpdp_metadata: dict[str, Any] | None = None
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


class PlaybookCreateRequest(BaseModel):
    id: str | None = None
    name: str = Field(min_length=1, max_length=128)
    trigger: dict[str, Any] = Field(default_factory=dict)
    steps: list[dict[str, Any]] = Field(min_length=1)
    enabled: bool = True
    auto_approve: bool = False


class PlaybookRunRequest(BaseModel):
    target: str | None = None
    target_type: str | None = None
    alert_id: str | None = None
    incident_id: str | None = None
    dry_run: bool = False
    require_approval: bool | None = None


class PlaybookApproveRequest(BaseModel):
    confirm: bool = True
    comment: str | None = None


class PlaybookRollbackRequest(BaseModel):
    reason: str | None = None


class PlaybookAllowlistRequest(BaseModel):
    entity_type: str = Field(min_length=1, max_length=32)
    value: str = Field(min_length=1, max_length=256)
    reason: str = ""


class CaseCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=256)
    description: str = ""
    severity: Severity = Severity.MEDIUM
    assignee: str | None = None
    tags: list[str] = Field(default_factory=list)
    incident_id: str | None = None
    alert_ids: list[str] = Field(default_factory=list)


class CaseUpdateRequest(BaseModel):
    title: str | None = None
    description: str | None = None
    severity: Severity | None = None
    status: str | None = None
    assignee: str | None = None
    tags: list[str] | None = None
    resolution_type: str | None = None
    resolution_notes: str | None = None
    apply_exclusion: bool = False


class CaseNoteRequest(BaseModel):
    body: str = Field(min_length=1, max_length=8192)
    note_type: str = "note"
    attachments: list[dict[str, Any]] = Field(default_factory=list)


class CaseReportRequest(BaseModel):
    template: str = "technical"
    format: str = "json"


class NotificationChannelRequest(BaseModel):
    id: str | None = None
    name: str = Field(min_length=1, max_length=128)
    channel_type: str = Field(min_length=1, max_length=32)
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)


class NotificationRuleRequest(BaseModel):
    id: str | None = None
    name: str = Field(min_length=1, max_length=128)
    channel_id: str = Field(min_length=1, max_length=64)
    enabled: bool = True
    severities: list[str] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)
    asset_tags: list[str] = Field(default_factory=list)
    throttle_max_count: int = Field(default=5, ge=1, le=1000)
    throttle_window_seconds: int = Field(default=300, ge=1, le=86400)


class NotificationSendRequest(BaseModel):
    title: str = Field(min_length=1, max_length=256)
    severity: str = "medium"
    story: str = ""
    target_type: str = "incident"
    target_id: str = ""
    rule_id: str | None = None
    asset_tags: list[str] = Field(default_factory=list)
    dedup_key: str | None = None
    channel_id: str | None = None
    throttle_max_count: int | None = Field(default=None, ge=1, le=1000)
    throttle_window_seconds: int | None = Field(default=None, ge=1, le=86400)
    link: str | None = None


class DPDPBreachCreateRequest(BaseModel):
    title: str | None = Field(default=None, max_length=256)
    description: str = ""
    severity: str | None = None
    alert_id: str | None = None
    incident_id: str | None = None
    case_id: str | None = None
    affected_assets: list[str] = Field(default_factory=list)
    data_categories: list[str] = Field(default_factory=list)
    affected_principals_count: int = Field(default=0, ge=0)
    detected_at: str | None = None
    certin_hours: int | None = Field(default=None, ge=1, le=720)
    dpb_hours: int | None = Field(default=None, ge=1, le=8760)
    principals_hours: int | None = Field(default=None, ge=1, le=8760)
    notes: str = ""


class DPDPBreachUpdateRequest(BaseModel):
    status: str | None = None
    severity: str | None = None
    affected_assets: list[str] | None = None
    data_categories: list[str] | None = None
    affected_principals_count: int | None = Field(default=None, ge=0)
    certin_hours: int | None = Field(default=None, ge=1, le=720)
    dpb_hours: int | None = Field(default=None, ge=1, le=8760)
    principals_hours: int | None = Field(default=None, ge=1, le=8760)
    notes: str | None = None


class DPDPConsentCreateRequest(BaseModel):
    principal_ref: str = Field(min_length=1, max_length=256)
    request_type: str = Field(min_length=1, max_length=32)
    purpose: str = ""
    details: str = ""
    due_days: int = Field(default=30, ge=1, le=365)


class DPDPConsentUpdateRequest(BaseModel):
    id: str | None = None
    status: str | None = None
    details: str | None = None


class RetentionUpdateRequest(BaseModel):
    retention_days: int = Field(ge=1, le=3650)
    hot_days: int | None = Field(default=None, ge=0, le=3650)
    warm_days: int | None = Field(default=None, ge=0, le=3650)
    archive_enabled: bool = False


class SetupWizardUpdateRequest(BaseModel):
    completed: bool | None = None
    current_step: int | None = Field(default=None, ge=1, le=10)
    steps: dict[str, Any] | None = None
    selected_sources: list[str] | None = None
    fiduciary: dict[str, Any] | None = None
    retention_days: int | None = Field(default=None, ge=1, le=3650)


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


def _agent_base_url(request: Request) -> str:
    """URL agents should use: the mTLS listener, never the dashboard's own port."""
    configured = os.environ.get("SIEM_AGENT_PUBLIC_URL", "").strip()
    if configured:
        return configured.rstrip("/")
    host = request.url.hostname or "localhost"
    if ":" in host:
        host = f"[{host}]"
    explicit_port = os.environ.get("SIEM_AGENT_PORT", "").strip()
    if agent_tls_mode() == "proxy" and not explicit_port:
        return f"https://{host}"
    return f"https://{host}:{explicit_port or '8443'}"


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
    playbook_registry: PlaybookAdapterRegistry | None = None,
    notification_transport: Callable[[dict[str, Any], dict[str, Any], dict[str, str]], Any] | None = None,
) -> APIRouter:
    """Build the /v1 dashboard API router."""
    get_now = clock or (lambda: datetime.now(timezone.utc))
    pb_registry = playbook_registry or PlaybookAdapterRegistry()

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

    @router.post("/rules/sigma/import", tags=["rules", "sigma"])
    async def import_sigma_rules(
        request: Request,
        status_param: RuleStatus = Query(default=RuleStatus.ACTIVE, alias="status"),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        import json

        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        now = get_now()
        ctype = request.headers.get("content-type", "").lower()
        target_status = status_param

        if "multipart/form-data" in ctype:
            form = await request.form()
            if form.get("status"):
                try:
                    target_status = RuleStatus(str(form["status"]).strip().lower())
                except ValueError as exc:
                    raise DashboardAPIError(
                        status.HTTP_400_BAD_REQUEST, "invalid_request", f"Invalid rule status: {form['status']}"
                    ) from exc
            upload = form.get("file")
            if upload is not None and hasattr(upload, "read"):
                raw_bytes = await upload.read()
                fname = str(getattr(upload, "filename", "") or "upload.yml")
                if fname.lower().endswith(".zip") or raw_bytes.startswith(b"PK\x03\x04"):
                    try:
                        res = import_sigma_zip_bytes(
                            raw_bytes, storage, tenant_id=target_tid, default_status=target_status, now=now
                        )
                    except ValueError as exc:
                        raise DashboardAPIError(status.HTTP_400_BAD_REQUEST, "invalid_sigma_zip", str(exc)) from exc
                else:
                    res = import_sigma_yaml_text(
                        raw_bytes.decode("utf-8", errors="replace"),
                        storage,
                        tenant_id=target_tid,
                        default_status=target_status,
                        source_name=fname,
                        now=now,
                    )
            else:
                yaml_str = str(form.get("yaml") or "")
                if not yaml_str.strip():
                    raise DashboardAPIError(status.HTTP_400_BAD_REQUEST, "invalid_request", "Missing Sigma YAML or ZIP file.")
                res = import_sigma_yaml_text(
                    yaml_str, storage, tenant_id=target_tid, default_status=target_status, now=now
                )
        else:
            raw_bytes = await request.body()
            if not raw_bytes:
                raise DashboardAPIError(status.HTTP_400_BAD_REQUEST, "invalid_request", "Empty Sigma import payload.")
            if "application/zip" in ctype or raw_bytes.startswith(b"PK\x03\x04"):
                try:
                    res = import_sigma_zip_bytes(
                        raw_bytes, storage, tenant_id=target_tid, default_status=target_status, now=now
                    )
                except ValueError as exc:
                    raise DashboardAPIError(status.HTTP_400_BAD_REQUEST, "invalid_sigma_zip", str(exc)) from exc
            else:
                raw_text = raw_bytes.decode("utf-8", errors="replace")
                if "application/json" in ctype or raw_text.lstrip().startswith("{"):
                    try:
                        payload = json.loads(raw_text)
                    except Exception as exc:
                        raise DashboardAPIError(
                            status.HTTP_400_BAD_REQUEST, "invalid_request", "Invalid JSON payload."
                        ) from exc
                    if payload.get("status"):
                        try:
                            target_status = RuleStatus(str(payload["status"]).strip().lower())
                        except ValueError as exc:
                            raise DashboardAPIError(
                                status.HTTP_400_BAD_REQUEST, "invalid_request", f"Invalid rule status: {payload['status']}"
                            ) from exc
                    yaml_str = str(payload.get("yaml") or payload.get("yaml_text") or "")
                else:
                    yaml_str = raw_text
                if not yaml_str.strip():
                    raise DashboardAPIError(status.HTTP_400_BAD_REQUEST, "invalid_request", "Sigma YAML cannot be empty.")
                res = import_sigma_yaml_text(
                    yaml_str, storage, tenant_id=target_tid, default_status=target_status, now=now
                )

        storage.append_audit_log(
            actor=session["username"],
            action="rule.sigma_import",
            target=target_tid,
            details={"imported": res["imported_count"], "unsupported": res["unsupported_count"]},
            tenant_id=target_tid,
            now=now,
        )
        return res

    @router.post("/rules/sigma/bulk-enable", tags=["rules", "sigma"])
    def bulk_enable_sigma(
        body: SigmaBulkEnableRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        now = get_now()
        res = bulk_enable_sigma_rules(
            storage,
            tenant_id=target_tid,
            logsource=body.logsource,
            tag=body.tag,
            target_status=body.status,
            now=now,
        )
        storage.append_audit_log(
            actor=session["username"],
            action="rule.sigma_bulk_enable",
            target=target_tid,
            details={"updated_count": res["updated_count"], "status": res["status"]},
            tenant_id=target_tid,
            now=now,
        )
        return res

    @router.post("/rules/replay", tags=["rules"])
    def replay_historical_rule(
        body: RuleReplayRequest,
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
            rule_payload = {"id": "REPLAY-DRAFT", **body.rule, "builtin": False}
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

        now = get_now()
        end_dt = _parse_utc_param(body.time_to, "to") if body.time_to else now
        start_dt = (
            _parse_utc_param(body.time_from, "from")
            if body.time_from
            else (end_dt - timedelta(days=body.days))
        )
        if start_dt > end_dt:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_request", "'from' must be <= 'to'."
            )

        events = storage.list_events_in_range(tenant_id=scope_tid, time_from=start_dt, time_to=end_dt)
        devices = storage.list_devices(tenant_id=scope_tid)
        dev_ctxs = {
            d["id"]: DeviceContext(
                id=d["id"],
                tenant_id=str(d.get("tenant_id") or "default"),
                hostname=d["hostname"],
                os=DeviceOS(d["os"]),
                device_type=DeviceType(d.get("device_type", "server")),
                is_crown_jewel=bool(d.get("is_crown_jewel", False)),
            )
            for d in devices
        }
        summary = summarize_replay(
            rule_obj,
            events,
            time_from=start_dt,
            time_to=end_dt,
            device_contexts=dev_ctxs,
            sample_limit=body.sample_limit,
        )
        storage.append_audit_log(
            actor=session["username"],
            action="rule.replay",
            target=rule_obj.id,
            details={"events_scanned": summary["events_scanned"], "hit_count": summary["hit_count"]},
            tenant_id=scope_tid or "default",
            now=now,
        )
        return summary

    @router.post("/rules/{rule_id}/exclusions", tags=["rules"])
    def add_rule_exclusion(
        rule_id: str,
        body: RuleExclusionRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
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
        if session["role"] not in MSSP_ROLES and scope_tid is not None and existing.tenant_id != scope_tid:
            raise DashboardAPIError(
                status.HTTP_403_FORBIDDEN,
                "forbidden",
                "Cannot modify cross-tenant rule exclusions.",
            )
        entry = {"field": body.field.strip(), "value": body.value, "op": body.op}
        exclusions = list(existing.exclusions)
        if entry not in exclusions:
            exclusions.append(entry)
        updated = existing.model_copy(
            update={"exclusions": exclusions, "version": existing.version + 1}
        )
        now = get_now()
        storage.upsert_rule(updated, now=now)
        storage.append_audit_log(
            actor=session["username"],
            action="rule.add_exclusion",
            target=rule_id,
            details={"field": entry["field"], "value": entry["value"], "op": entry["op"]},
            tenant_id=updated.tenant_id,
            now=now,
        )
        return updated.model_dump(mode="json")

    @router.get("/mitre/coverage", tags=["rules", "mitre"])
    def get_mitre_coverage(
        sources: str | None = None,
        recent_hours: int = Query(default=24, ge=1, le=720),
        format: str = Query(default="json"),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        if format.lower() != "json":
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_request", "Only format=json is supported."
            )
        scope_tid = resolve_tenant_scope(session, tenant_id)
        src_list = [s.strip() for s in sources.split(",") if s.strip()] if sources else None
        return build_mitre_coverage(
            storage,
            tenant_id=scope_tid,
            sources=src_list,
            recent_hours=recent_hours,
            now=get_now(),
        )

    @router.get("/baselines", tags=["baselines"])
    def list_baselines_endpoint(
        entity_type: str | None = None,
        entity_id: str | None = None,
        metric: str | None = None,
        learning_days: int = Query(default=14, ge=1, le=90),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        items = list_enriched_baselines(
            storage,
            tenant_id=scope_tid,
            entity_type=entity_type,
            entity_id=entity_id,
            metric=metric,
            learning_days=learning_days,
        )
        return {"items": items, "learning_days": learning_days}

    @router.post("/baselines/evaluate", tags=["baselines"])
    def evaluate_baselines_endpoint(
        body: BaselineEvaluateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        now = get_now()
        if body.events is not None:
            try:
                events = [NormalizedEvent.model_validate(ev) for ev in body.events]
            except ValidationError as exc:
                raise DashboardAPIError(
                    status.HTTP_400_BAD_REQUEST, "invalid_request", str(exc)
                ) from exc
        else:
            events = storage.list_events_in_range(
                tenant_id=target_tid,
                time_from=now - timedelta(days=body.days),
                time_to=now,
            )
        devices = storage.list_devices(tenant_id=target_tid)
        dev_ctxs = {
            d["id"]: DeviceContext(
                id=d["id"],
                tenant_id=str(d.get("tenant_id") or "default"),
                hostname=d["hostname"],
                os=DeviceOS(d["os"]),
                device_type=DeviceType(d.get("device_type", "server")),
                is_crown_jewel=bool(d.get("is_crown_jewel", False)),
            )
            for d in devices
        }
        res = evaluate_baselines(
            storage,
            events,
            tenant_id=target_tid,
            learning_days=body.learning_days,
            sensitivity=body.sensitivity,
            tz_offset_minutes=body.tz_offset_minutes,
            tz_label=body.tz_label,
            device_contexts=dev_ctxs,
            persist_alerts=True,
            now=now,
        )
        storage.append_audit_log(
            actor=session["username"],
            action="baseline.evaluate",
            target=target_tid,
            details={"evaluated_events": res["evaluated_events"], "anomaly_count": res["anomaly_count"]},
            tenant_id=target_tid,
            now=now,
        )
        return res

    @router.post("/baselines/expected", tags=["baselines"])
    def mark_baseline_expected_endpoint(
        body: BaselineExpectedRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        now = get_now()
        try:
            updated = mark_baseline_expected(
                storage,
                tenant_id=target_tid,
                entity_type=body.entity_type,
                entity_id=body.entity_id,
                metric=body.metric,
                value=body.value,
                window=body.window,
                learning_days=body.learning_days,
                now=now,
            )
        except ValueError as exc:
            raise DashboardAPIError(status.HTTP_400_BAD_REQUEST, "invalid_request", str(exc)) from exc
        storage.append_audit_log(
            actor=session["username"],
            action="baseline.mark_expected",
            target=f"{updated['entity_type']}:{updated['entity_id']}",
            details={"metric": updated["metric"], "value": str(body.value)},
            tenant_id=target_tid,
            now=now,
        )
        return updated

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
    def revoke_or_delete_device(
        device_id: str,
        tenant_id: str | None = None,
        purge: bool = Query(default=False),
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        """Revoke a device (default), or hard-delete it and purge its logs when purge=true."""
        scope_tid = resolve_tenant_scope(session, tenant_id)
        if purge:
            summary = storage.delete_device(
                device_id, tenant_id=scope_tid, actor=session["username"], now=get_now()
            )
            if summary is None:
                raise DashboardAPIError(
                    status.HTTP_404_NOT_FOUND,
                    "device_not_found",
                    f"Device '{device_id}' was not found.",
                )
            return {"deleted": True, "purged": summary}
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

    @router.delete("/devices", tags=["devices"])
    def purge_all_devices(
        confirm: bool = Query(default=False),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        """Delete every device and all event-derived logs in the caller's tenant scope."""
        if not confirm:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST,
                "confirmation_required",
                "Pass confirm=true to purge all devices and their logs.",
            )
        scope_tid = resolve_tenant_scope(session, tenant_id, for_write=True)
        summary = storage.purge_devices_and_logs(
            tenant_id=scope_tid, actor=session["username"], now=get_now()
        )
        return {"purged": summary}

    # --- User Management (RBAC admin) ---

    _USER_ADMIN_ROLES = (UserRole.ADMIN, UserRole.MSSP_ADMIN, UserRole.TENANT_ADMIN)
    _ADMIN_CAPABLE = ("admin", "mssp_admin", "tenant_admin")

    def _totp_uri(username: str, secret: str) -> str:
        return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="Oculyx SIEM")

    def _guard_assignable_role(session: dict[str, Any], role: UserRole) -> None:
        if role in MSSP_ROLES and session["role"] not in {str(r) for r in MSSP_ROLES}:
            raise DashboardAPIError(
                status.HTTP_403_FORBIDDEN,
                "forbidden_role",
                "Only MSSP administrators may assign MSSP roles.",
            )

    @router.get("/users", tags=["users"])
    def list_users(
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_USER_ADMIN_ROLES)),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return {"items": storage.list_users(tenant_id=scope_tid)}

    @router.post("/users", status_code=status.HTTP_201_CREATED, tags=["users"])
    def create_dashboard_user(
        body: UserCreateRequest,
        session: dict[str, Any] = Depends(require_roles(*_USER_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        now = get_now()
        _guard_assignable_role(session, body.role)
        target_tid = resolve_tenant_scope(session, body.tenant_id, for_write=True) or "default"
        try:
            created = create_user(
                storage, body.username, body.password, body.role, tenant_id=target_tid
            )
        except sqlite3.IntegrityError as exc:
            raise DashboardAPIError(
                status.HTTP_409_CONFLICT,
                "user_exists",
                f"User '{body.username}' already exists.",
            ) from exc
        secret = created["totp_secret"]
        storage.append_audit_log(
            actor=session["username"],
            action="user.create",
            target=body.username,
            details={"role": str(body.role), "tenant_id": target_tid},
            tenant_id=target_tid,
            now=now,
        )
        return {
            "user": {
                "username": created["username"],
                "tenant_id": created["tenant_id"],
                "role": created["role"],
            },
            "totp_secret": secret,
            "totp_uri": _totp_uri(body.username, secret),
        }

    @router.patch("/users/{username}", tags=["users"])
    def update_dashboard_user(
        username: str,
        body: UserUpdateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_USER_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        now = get_now()
        scope_tid = resolve_tenant_scope(session, tenant_id, for_write=True)
        existing = storage.get_user(username)
        if existing is None or (scope_tid is not None and existing["tenant_id"] != scope_tid):
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND, "user_not_found", f"User '{username}' was not found."
            )
        if body.role is not None:
            _guard_assignable_role(session, body.role)
            demoting = existing["role"] in _ADMIN_CAPABLE and str(body.role) not in _ADMIN_CAPABLE
            if demoting and storage.count_users_with_roles(_ADMIN_CAPABLE) <= 1:
                raise DashboardAPIError(
                    status.HTTP_409_CONFLICT,
                    "last_admin",
                    "Cannot demote the last administrator.",
                )
        new_secret = pyotp.random_base32() if body.reset_mfa else None
        updated = storage.update_user(
            username,
            role=str(body.role) if body.role is not None else None,
            password_hash=hash_password(body.password) if body.password else None,
            totp_secret=new_secret,
            tenant_id=scope_tid,
        )
        if updated is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND, "user_not_found", f"User '{username}' was not found."
            )
        changed = [
            k
            for k, v in (
                ("role", body.role is not None),
                ("password", bool(body.password)),
                ("mfa", body.reset_mfa),
            )
            if v
        ]
        storage.append_audit_log(
            actor=session["username"],
            action="user.update",
            target=username,
            details={"changed": changed, "role": updated["role"]},
            tenant_id=str(updated["tenant_id"] or "default"),
            now=now,
        )
        result: dict[str, Any] = {"user": updated}
        if new_secret is not None:
            result["totp_secret"] = new_secret
            result["totp_uri"] = _totp_uri(username, new_secret)
        return result

    @router.delete("/users/{username}", tags=["users"])
    def delete_dashboard_user(
        username: str,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_USER_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        now = get_now()
        if username == session["username"]:
            raise DashboardAPIError(
                status.HTTP_409_CONFLICT, "self_delete", "You cannot delete your own account."
            )
        scope_tid = resolve_tenant_scope(session, tenant_id, for_write=True)
        existing = storage.get_user(username)
        if existing is None or (scope_tid is not None and existing["tenant_id"] != scope_tid):
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND, "user_not_found", f"User '{username}' was not found."
            )
        if existing["role"] in _ADMIN_CAPABLE and storage.count_users_with_roles(_ADMIN_CAPABLE) <= 1:
            raise DashboardAPIError(
                status.HTTP_409_CONFLICT, "last_admin", "Cannot delete the last administrator."
            )
        deleted = storage.delete_user(username, tenant_id=scope_tid)
        if not deleted:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND, "user_not_found", f"User '{username}' was not found."
            )
        storage.append_audit_log(
            actor=session["username"],
            action="user.delete",
            target=username,
            details={"role": existing["role"]},
            tenant_id=str(existing["tenant_id"] or "default"),
            now=now,
        )
        return {"deleted": True, "username": username}

    # --- Multi-tenant Management (F4.4) ---

    @router.get("/tenants", tags=["tenants"])
    def list_tenants(
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session)
        return {"items": storage.list_tenants_with_usage(tenant_id=scope_tid, now=get_now())}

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
        resolve_tenant_scope(session, target_tenant_id, for_write=True)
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
            dpdp_metadata=body.dpdp_metadata,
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
            now=get_now(),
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

    # --- Playbook Automation (F3.1) ---

    @router.get("/playbooks", tags=["playbooks"])
    def list_playbooks_endpoint(
        enabled: bool | None = None,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return {"items": storage.list_playbooks(tenant_id=scope_tid, enabled=enabled)}

    @router.post("/playbooks", status_code=status.HTTP_201_CREATED, tags=["playbooks"])
    def create_playbook_endpoint(
        body: PlaybookCreateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        try:
            return create_or_update_playbook(
                storage,
                tenant_id=target_tid,
                name=body.name,
                trigger=body.trigger,
                steps=body.steps,
                enabled=body.enabled,
                auto_approve=body.auto_approve,
                actor=session["username"],
                playbook_id=body.id,
                now=get_now(),
            )
        except PlaybookValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_playbook", str(exc)
            ) from exc

    @router.get("/playbooks/allowlist", tags=["playbooks"])
    def list_playbook_allowlist_endpoint(
        entity_type: str | None = None,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return {"items": storage.list_playbook_allowlist(tenant_id=scope_tid, entity_type=entity_type)}

    @router.post("/playbooks/allowlist", status_code=status.HTTP_201_CREATED, tags=["playbooks"])
    def add_playbook_allowlist_endpoint(
        body: PlaybookAllowlistRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        etype = body.entity_type.strip().lower()
        if etype not in {"ip", "cidr", "host", "device", "user", "account"}:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST,
                "invalid_allowlist_type",
                f"Unsupported allowlist entity_type '{body.entity_type}'.",
            )
        now = get_now()
        entry = storage.add_playbook_allowlist(
            tenant_id=target_tid,
            entity_type=etype,
            value=body.value.strip(),
            reason=body.reason.strip(),
            created_by=session["username"],
            now=now,
        )
        storage.append_audit_log(
            actor=session["username"],
            action="playbook.allowlist_add",
            target=entry["value"],
            details={"entity_type": etype, "reason": entry["reason"]},
            tenant_id=target_tid,
            now=now,
        )
        return entry

    @router.post("/playbooks/{playbook_id}/run", tags=["playbooks"])
    def run_playbook_endpoint(
        playbook_id: str,
        body: PlaybookRunRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        try:
            run = run_playbook(
                storage,
                playbook_id,
                tenant_id=scope_tid,
                target=body.target,
                target_type=body.target_type,
                alert_id=body.alert_id,
                incident_id=body.incident_id,
                dry_run=body.dry_run,
                require_approval=body.require_approval,
                actor=session["username"],
                registry=pb_registry,
                now=get_now(),
            )
        except PlaybookSafetyError as exc:
            raise DashboardAPIError(
                status.HTTP_403_FORBIDDEN, "allowlist_protected", str(exc)
            ) from exc
        except PlaybookValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_playbook_run", str(exc)
            ) from exc
        if run is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "playbook_not_found",
                f"Playbook '{playbook_id}' was not found.",
            )
        return run

    @router.get("/playbook-runs", tags=["playbooks"])
    def list_playbook_runs_endpoint(
        playbook_id: str | None = None,
        incident_id: str | None = None,
        alert_id: str | None = None,
        run_status: str | None = Query(default=None, alias="status"),
        limit: int = Query(default=100, ge=1, le=500),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        items = storage.list_playbook_runs(
            tenant_id=scope_tid,
            playbook_id=playbook_id,
            incident_id=incident_id,
            alert_id=alert_id,
            status=run_status,
            limit=limit,
        )
        return {"items": items}

    @router.post("/playbook-runs/{run_id}/approve", tags=["playbooks"])
    def approve_playbook_run_endpoint(
        run_id: str,
        body: PlaybookApproveRequest | None = Body(default=None),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        req = body or PlaybookApproveRequest()
        try:
            updated = approve_playbook_run(
                storage,
                run_id,
                tenant_id=scope_tid,
                approver=session["username"],
                confirm=req.confirm,
                comment=req.comment,
                registry=pb_registry,
                now=get_now(),
            )
        except PlaybookSafetyError as exc:
            raise DashboardAPIError(
                status.HTTP_403_FORBIDDEN, "allowlist_protected", str(exc)
            ) from exc
        except PlaybookConflictError as exc:
            raise DashboardAPIError(
                status.HTTP_409_CONFLICT, "playbook_run_conflict", str(exc)
            ) from exc
        except PlaybookValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_playbook_approval", str(exc)
            ) from exc
        if updated is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "playbook_run_not_found",
                f"Playbook run '{run_id}' was not found.",
            )
        return updated

    @router.post("/playbook-runs/{run_id}/rollback", tags=["playbooks"])
    def rollback_playbook_run_endpoint(
        run_id: str,
        body: PlaybookRollbackRequest | None = Body(default=None),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        req = body or PlaybookRollbackRequest()
        try:
            updated = rollback_playbook_run(
                storage,
                run_id,
                tenant_id=scope_tid,
                actor=session["username"],
                reason=req.reason,
                registry=pb_registry,
                now=get_now(),
            )
        except PlaybookConflictError as exc:
            raise DashboardAPIError(
                status.HTTP_409_CONFLICT, "playbook_run_conflict", str(exc)
            ) from exc
        except PlaybookValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_playbook_rollback", str(exc)
            ) from exc
        if updated is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "playbook_run_not_found",
                f"Playbook run '{run_id}' was not found.",
            )
        return updated

    # --- Case Management & Reports (F3.2 / F3.3) ---

    @router.get("/cases", tags=["cases"])
    def list_cases_endpoint(
        case_status: str | None = Query(default=None, alias="status"),
        severity: Severity | None = None,
        assignee: str | None = None,
        limit: int = Query(default=200, ge=1, le=500),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        now = get_now()
        items = [
            enrich_case_sla(c, now=now)
            for c in storage.list_cases(
                tenant_id=scope_tid,
                status=case_status,
                severity=str(severity) if severity is not None else None,
                assignee=assignee,
                limit=limit,
            )
        ]
        return {"items": items}

    @router.post("/cases", status_code=status.HTTP_201_CREATED, tags=["cases"])
    def create_case_endpoint(
        body: CaseCreateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        try:
            return create_case_record(
                storage,
                tenant_id=target_tid,
                title=body.title,
                description=body.description,
                severity=str(body.severity),
                assignee=body.assignee,
                tags=body.tags,
                incident_id=body.incident_id,
                alert_ids=body.alert_ids,
                created_by=session["username"],
                now=get_now(),
            )
        except CaseValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_case", str(exc)
            ) from exc

    @router.post("/cases/check-sla", tags=["cases"])
    def check_case_sla_endpoint(
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        now = get_now()

        def _notify_breach(breached_case: dict[str, Any]) -> None:
            dispatch_notification(
                storage,
                tenant_id=breached_case["tenant_id"],
                title=f"SLA Breached: {breached_case['title']}",
                severity=breached_case["severity"],
                story=f"Case {breached_case['id']} missed SLA due at {breached_case['sla_due_at']}.",
                target_type="case",
                target_id=breached_case["id"],
                dedup_key=f"sla_breach:{breached_case['id']}",
                transport=notification_transport,
                now=now,
            )

        return check_sla_breaches(
            storage, tenant_id=scope_tid, now=now, notifier_fn=_notify_breach
        )

    @router.get("/cases/{case_id}", tags=["cases"])
    def get_case_endpoint(
        case_id: str,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        case = storage.get_case(case_id, tenant_id=scope_tid)
        if case is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "case_not_found",
                f"Case '{case_id}' was not found.",
            )
        notes = storage.list_case_notes(case_id, tenant_id=case["tenant_id"])
        return {**enrich_case_sla(case, now=get_now()), "notes": notes}

    @router.patch("/cases/{case_id}", tags=["cases"])
    def update_case_endpoint(
        case_id: str,
        body: CaseUpdateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        try:
            updated = update_case_record(
                storage,
                case_id,
                tenant_id=scope_tid,
                status=body.status,
                severity=str(body.severity) if body.severity is not None else None,
                assignee=body.assignee,
                title=body.title,
                description=body.description,
                tags=body.tags,
                resolution_type=body.resolution_type,
                resolution_notes=body.resolution_notes,
                apply_exclusion=body.apply_exclusion,
                actor=session["username"],
                now=get_now(),
            )
        except CaseValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_case_update", str(exc)
            ) from exc
        if updated is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "case_not_found",
                f"Case '{case_id}' was not found.",
            )
        return updated

    @router.post("/cases/{case_id}/notes", status_code=status.HTTP_201_CREATED, tags=["cases"])
    def add_case_note_endpoint(
        case_id: str,
        body: CaseNoteRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        existing = storage.get_case(case_id, tenant_id=scope_tid)
        if existing is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "case_not_found",
                f"Case '{case_id}' was not found.",
            )
        now = get_now()
        note = storage.add_case_note(
            tenant_id=existing["tenant_id"],
            case_id=case_id,
            author=session["username"],
            body=body.body,
            note_type=body.note_type,
            attachments=body.attachments,
            now=now,
        )
        storage.append_audit_log(
            actor=session["username"],
            action="case.add_note",
            target=case_id,
            details={"note_id": note["id"], "note_type": note["note_type"]},
            tenant_id=existing["tenant_id"],
            now=now,
        )
        return note

    def _serve_case_report(
        case_id: str,
        *,
        template: str,
        report_format: str,
        tenant_id: str | None,
        session: dict[str, Any],
    ) -> Any:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        try:
            rendered = generate_case_report(
                storage,
                case_id,
                tenant_id=scope_tid,
                template=template,
                report_format=report_format,
                now=get_now(),
            )
        except CaseValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_report_request", str(exc)
            ) from exc
        if rendered is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "case_not_found",
                f"Case '{case_id}' was not found.",
            )
        content, media_type, filename = rendered
        if isinstance(content, dict):
            return content
        return Response(
            content=content,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @router.get("/cases/{case_id}/report", tags=["cases"])
    def get_case_report_endpoint(
        case_id: str,
        template: str = Query(default="technical"),
        format: str = Query(default="json"),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> Any:
        return _serve_case_report(
            case_id,
            template=template,
            report_format=format,
            tenant_id=tenant_id,
            session=session,
        )

    @router.post("/cases/{case_id}/report", tags=["cases"])
    def post_case_report_endpoint(
        case_id: str,
        body: CaseReportRequest | None = Body(default=None),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> Any:
        req = body or CaseReportRequest()
        return _serve_case_report(
            case_id,
            template=req.template,
            report_format=req.format,
            tenant_id=tenant_id,
            session=session,
        )

    # --- Notifications & Throttling (F6.4) ---

    @router.get("/notifications/channels", tags=["notifications"])
    def list_notification_channels_endpoint(
        enabled: bool | None = None,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        items = [
            redact_channel(ch)
            for ch in storage.list_notification_channels(tenant_id=scope_tid, enabled=enabled)
        ]
        return {"items": items}

    @router.post("/notifications/channels", status_code=status.HTTP_201_CREATED, tags=["notifications"])
    def create_notification_channel_endpoint(
        body: NotificationChannelRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        try:
            return upsert_channel(
                storage,
                tenant_id=target_tid,
                name=body.name,
                channel_type=body.channel_type,
                enabled=body.enabled,
                config=body.config,
                channel_id=body.id,
                actor=session["username"],
                now=get_now(),
            )
        except NotificationValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_notification_channel", str(exc)
            ) from exc

    @router.put("/notifications/channels/{channel_id}", tags=["notifications"])
    def update_notification_channel_endpoint(
        channel_id: str,
        body: NotificationChannelRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        existing = storage.get_notification_channel(channel_id, tenant_id=scope_tid)
        if existing is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "notification_channel_not_found",
                f"Notification channel '{channel_id}' was not found.",
            )
        try:
            return upsert_channel(
                storage,
                tenant_id=existing["tenant_id"],
                name=body.name,
                channel_type=body.channel_type,
                enabled=body.enabled,
                config=body.config,
                channel_id=channel_id,
                actor=session["username"],
                now=get_now(),
            )
        except NotificationValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_notification_channel", str(exc)
            ) from exc

    @router.delete("/notifications/channels/{channel_id}", tags=["notifications"])
    def delete_notification_channel_endpoint(
        channel_id: str,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        existing = storage.get_notification_channel(channel_id, tenant_id=scope_tid)
        if existing is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "notification_channel_not_found",
                f"Notification channel '{channel_id}' was not found.",
            )
        storage.delete_notification_channel(channel_id, tenant_id=existing["tenant_id"])
        storage.append_audit_log(
            actor=session["username"],
            action="notification.channel_delete",
            target=channel_id,
            tenant_id=existing["tenant_id"],
            now=get_now(),
        )
        return {"deleted": True, "id": channel_id}

    @router.get("/notifications/rules", tags=["notifications"])
    def list_notification_rules_endpoint(
        enabled: bool | None = None,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return {"items": storage.list_notification_rules(tenant_id=scope_tid, enabled=enabled)}

    @router.post("/notifications/rules", status_code=status.HTTP_201_CREATED, tags=["notifications"])
    def create_notification_rule_endpoint(
        body: NotificationRuleRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        try:
            return upsert_notification_rule(
                storage,
                tenant_id=target_tid,
                name=body.name,
                channel_id=body.channel_id,
                enabled=body.enabled,
                severities=body.severities,
                rule_ids=body.rule_ids,
                asset_tags=body.asset_tags,
                throttle_max_count=body.throttle_max_count,
                throttle_window_seconds=body.throttle_window_seconds,
                rule_id=body.id,
                actor=session["username"],
                now=get_now(),
            )
        except NotificationValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_notification_rule", str(exc)
            ) from exc

    @router.delete("/notifications/rules/{rule_id}", tags=["notifications"])
    def delete_notification_rule_endpoint(
        rule_id: str,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        existing = storage.get_notification_rule(rule_id, tenant_id=scope_tid)
        if existing is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "notification_rule_not_found",
                f"Notification rule '{rule_id}' was not found.",
            )
        storage.delete_notification_rule(rule_id, tenant_id=existing["tenant_id"])
        storage.append_audit_log(
            actor=session["username"],
            action="notification.rule_delete",
            target=rule_id,
            tenant_id=existing["tenant_id"],
            now=get_now(),
        )
        return {"deleted": True, "id": rule_id}

    @router.get("/notifications/deliveries", tags=["notifications"])
    def list_notification_deliveries_endpoint(
        channel_id: str | None = None,
        delivery_status: str | None = Query(default=None, alias="status"),
        limit: int = Query(default=200, ge=1, le=500),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        items = storage.list_notification_deliveries(
            tenant_id=scope_tid,
            channel_id=channel_id,
            status=delivery_status,
            limit=limit,
        )
        return {"items": items}

    @router.post("/notifications/send", tags=["notifications"])
    def send_notification_endpoint(
        body: NotificationSendRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        now = get_now()
        deliveries = dispatch_notification(
            storage,
            tenant_id=target_tid,
            title=body.title,
            severity=body.severity,
            story=body.story,
            target_type=body.target_type,
            target_id=body.target_id,
            rule_id=body.rule_id,
            asset_tags=body.asset_tags,
            dedup_key=body.dedup_key,
            channel_id=body.channel_id,
            throttle_max_count=body.throttle_max_count,
            throttle_window_seconds=body.throttle_window_seconds,
            link=body.link,
            transport=notification_transport,
            now=now,
        )
        storage.append_audit_log(
            actor=session["username"],
            action="notification.send",
            target=body.target_id or body.title,
            details={"count": len(deliveries), "severity": body.severity},
            tenant_id=target_tid,
            now=now,
        )
        return {"deliveries": deliveries}

    @router.post("/notifications/telegram/callback", tags=["notifications"])
    def telegram_callback_endpoint(
        request: Request,
        body: dict[str, Any] = Body(...),
    ) -> dict[str, Any]:
        callback_query = body.get("callback_query")
        if isinstance(callback_query, dict):
            callback_data = str(callback_query.get("data") or "")
            from_info = callback_query.get("from") or {}
            actor = str(
                from_info.get("username")
                or from_info.get("id")
                or body.get("actor")
                or "telegram_user"
            )
        else:
            callback_data = str(body.get("callback_data") or body.get("data") or "")
            actor = str(body.get("actor") or "telegram_user")

        header_secret = request.headers.get("x-telegram-bot-api-secret-token")
        try:
            return handle_telegram_ack_callback(
                storage,
                callback_data=callback_data,
                actor=actor,
                header_secret=header_secret,
                now=get_now(),
            )
        except NotificationAuthError as exc:
            raise DashboardAPIError(
                status.HTTP_403_FORBIDDEN, "invalid_telegram_callback", str(exc)
            ) from exc
        except NotificationValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND, "notification_target_not_found", str(exc)
            ) from exc

    # --- India Compliance (DPDP & CERT-In), Health & First-Run Setup Wizard (US-016) ---

    @router.get("/compliance/dpdp/summary", tags=["compliance"])
    def dpdp_summary_endpoint(
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return build_dpdp_summary(storage, tenant_id=scope_tid, now=get_now())

    @router.get("/compliance/dpdp/breaches", tags=["compliance"])
    def list_dpdp_breaches_endpoint(
        breach_status: str | None = Query(default=None, alias="status"),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        now = get_now()
        from siem.compliance import _enrich_breach

        items = [
            _enrich_breach(b, now)
            for b in storage.list_dpdp_breaches(tenant_id=scope_tid, status=breach_status)
        ]
        return {"items": items}

    @router.post(
        "/compliance/dpdp/breaches",
        status_code=status.HTTP_201_CREATED,
        tags=["compliance"],
    )
    def create_dpdp_breach_endpoint(
        body: DPDPBreachCreateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        try:
            return create_dpdp_breach_record(
                storage,
                tenant_id=target_tid,
                title=body.title,
                description=body.description,
                severity=body.severity,
                alert_id=body.alert_id,
                incident_id=body.incident_id,
                case_id=body.case_id,
                affected_assets=body.affected_assets,
                data_categories=body.data_categories,
                affected_principals_count=body.affected_principals_count,
                detected_at=body.detected_at,
                certin_hours=body.certin_hours,
                dpb_hours=body.dpb_hours,
                principals_hours=body.principals_hours,
                notes=body.notes,
                actor=session["username"],
                now=get_now(),
            )
        except ComplianceValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_breach_request", str(exc)
            ) from exc

    @router.patch("/compliance/dpdp/breaches/{breach_id}", tags=["compliance"])
    def update_dpdp_breach_endpoint(
        breach_id: str,
        body: DPDPBreachUpdateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        try:
            updated = update_dpdp_breach_record(
                storage,
                breach_id,
                tenant_id=scope_tid,
                status_value=body.status,
                severity=body.severity,
                affected_assets=body.affected_assets,
                data_categories=body.data_categories,
                affected_principals_count=body.affected_principals_count,
                certin_hours=body.certin_hours,
                dpb_hours=body.dpb_hours,
                principals_hours=body.principals_hours,
                notes=body.notes,
                actor=session["username"],
                now=get_now(),
            )
        except ComplianceValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_breach_update", str(exc)
            ) from exc
        if updated is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "dpdp_breach_not_found",
                f"DPDP breach '{breach_id}' was not found.",
            )
        return updated

    @router.get("/compliance/dpdp/consents", tags=["compliance"])
    def list_dpdp_consents_endpoint(
        consent_status: str | None = Query(default=None, alias="status"),
        request_type: str | None = None,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        now = get_now()
        from siem.compliance import _enrich_consent

        items = [
            _enrich_consent(c, now)
            for c in storage.list_dpdp_consents(
                tenant_id=scope_tid, status=consent_status, request_type=request_type
            )
        ]
        return {"items": items}

    @router.post(
        "/compliance/dpdp/consents",
        status_code=status.HTTP_201_CREATED,
        tags=["compliance"],
    )
    def create_dpdp_consent_endpoint(
        body: DPDPConsentCreateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        try:
            return create_dpdp_consent_record(
                storage,
                tenant_id=target_tid,
                principal_ref=body.principal_ref,
                request_type=body.request_type,
                purpose=body.purpose,
                details=body.details,
                due_days=body.due_days,
                actor=session["username"],
                now=get_now(),
            )
        except ComplianceValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_consent_request", str(exc)
            ) from exc

    def _patch_dpdp_consent(
        request_id: str,
        body: DPDPConsentUpdateRequest,
        tenant_id: str | None,
        session: dict[str, Any],
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        try:
            updated = update_dpdp_consent_record(
                storage,
                request_id,
                tenant_id=scope_tid,
                status_value=body.status,
                details=body.details,
                actor=session["username"],
                now=get_now(),
            )
        except ComplianceValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_consent_update", str(exc)
            ) from exc
        if updated is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "dpdp_consent_not_found",
                f"DPDP consent/rights request '{request_id}' was not found.",
            )
        return updated

    @router.patch("/compliance/dpdp/consents", tags=["compliance"])
    def update_dpdp_consent_body_endpoint(
        body: DPDPConsentUpdateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        if not body.id:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST,
                "invalid_consent_update",
                "Consent request 'id' is required.",
            )
        return _patch_dpdp_consent(body.id, body, tenant_id, session)

    @router.patch("/compliance/dpdp/consents/{request_id}", tags=["compliance"])
    def update_dpdp_consent_endpoint(
        request_id: str,
        body: DPDPConsentUpdateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ANALYST_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        return _patch_dpdp_consent(request_id, body, tenant_id, session)

    @router.get("/compliance/dpdp/export", tags=["compliance"])
    def export_dpdp_endpoint(
        format: str = Query(default="json"),
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> Any:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        try:
            content, media_type, filename = export_dpdp_readiness(
                storage, tenant_id=scope_tid, report_format=format, now=get_now()
            )
        except ComplianceValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_export_format", str(exc)
            ) from exc
        if isinstance(content, dict):
            return content
        return Response(
            content=content,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @router.get("/compliance/certin/summary", tags=["compliance"])
    def certin_summary_endpoint(
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return build_certin_summary(storage, tenant_id=scope_tid, now=get_now())

    @router.get("/compliance/certin/checklist", tags=["compliance"])
    def certin_checklist_endpoint(
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return build_certin_checklist(storage, tenant_id=scope_tid, now=get_now())

    @router.get("/compliance/certin/report/{target_id}", tags=["compliance"])
    def certin_report_endpoint(
        target_id: str,
        format: str = Query(default="json"),
        category: str | None = None,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> Any:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        try:
            rendered = generate_certin_incident_report(
                storage,
                target_id,
                tenant_id=scope_tid,
                category=category,
                report_format=format,
                now=get_now(),
            )
        except ComplianceValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_certin_report", str(exc)
            ) from exc
        if rendered is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "certin_target_not_found",
                f"Incident, breach, or case '{target_id}' was not found.",
            )
        content, media_type, filename = rendered
        if isinstance(content, dict):
            return content
        return Response(
            content=content,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @router.get("/compliance/certin/audit-proof", tags=["compliance"])
    def certin_audit_proof_endpoint(
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        proof = storage.verify_audit_log_chain(tenant_id=scope_tid)
        return {
            **proof,
            "tenant_id": scope_tid or "all",
            "verified_at": get_now().isoformat().replace("+00:00", "Z"),
        }

    @router.get("/compliance/retention", tags=["compliance"])
    def get_retention_endpoint(
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id) or str(
            session.get("tenant_id") or "default"
        )
        return get_retention_status(storage, tenant_id=scope_tid, now=get_now())

    @router.put("/compliance/retention", tags=["compliance"])
    def update_retention_endpoint(
        body: RetentionUpdateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        try:
            return update_retention_config(
                storage,
                tenant_id=target_tid,
                retention_days=body.retention_days,
                hot_days=body.hot_days,
                warm_days=body.warm_days,
                archive_enabled=body.archive_enabled,
                actor=session["username"],
                now=get_now(),
            )
        except ComplianceValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_retention_policy", str(exc)
            ) from exc

    @router.post("/compliance/retention/enforce", tags=["compliance"])
    def enforce_retention_endpoint(
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        return enforce_tenant_retention(
            storage,
            tenant_id=target_tid,
            actor=session["username"],
            now=get_now(),
        )

    @router.get("/system/health", tags=["health"])
    def system_health_endpoint(
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id)
        return build_system_health(storage, tenant_id=scope_tid, now=get_now())

    @router.get("/setup/wizard", tags=["setup"])
    def get_setup_wizard_endpoint(
        request: Request,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        scope_tid = resolve_tenant_scope(session, tenant_id) or str(
            session.get("tenant_id") or "default"
        )
        base_url = _agent_base_url(request)
        return get_setup_wizard_state(
            storage, tenant_id=scope_tid, base_url=base_url, now=get_now()
        )

    @router.post("/setup/wizard", tags=["setup"])
    def update_setup_wizard_endpoint(
        request: Request,
        body: SetupWizardUpdateRequest,
        tenant_id: str | None = None,
        session: dict[str, Any] = Depends(require_roles(*_MUTATE_ADMIN_ROLES)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        target_tid = resolve_tenant_scope(session, tenant_id, for_write=True) or "default"
        base_url = _agent_base_url(request)
        try:
            return update_setup_wizard_state(
                storage,
                tenant_id=target_tid,
                completed=body.completed,
                current_step=body.current_step,
                steps=body.steps,
                selected_sources=body.selected_sources,
                fiduciary=body.fiduciary,
                retention_days=body.retention_days,
                actor=session["username"],
                base_url=base_url,
                now=get_now(),
            )
        except ComplianceValidationError as exc:
            raise DashboardAPIError(
                status.HTTP_400_BAD_REQUEST, "invalid_setup_wizard", str(exc)
            ) from exc

    return router


def create_dashboard_app(
    storage: Storage | None = None,
    *,
    clock: Callable[[], datetime] | None = None,
    rate_limit_max_requests: int = 100,
    rate_limit_window_seconds: int = 60,
    llm_client: httpx.Client | None = None,
    playbook_registry: PlaybookAdapterRegistry | None = None,
    notification_transport: Callable[[dict[str, Any], dict[str, Any], dict[str, str]], Any] | None = None,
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

    @app.exception_handler(TenantOwnershipError)
    async def _handle_tenant_ownership(
        request: Request, exc: TenantOwnershipError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content=error_payload("id_conflict", str(exc), request_id(request)),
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
            playbook_registry=playbook_registry,
            notification_transport=notification_transport,
        )
    )
    return app
