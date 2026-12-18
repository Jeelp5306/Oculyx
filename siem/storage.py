"""SQLite-backed storage layer for devices, tokens, events, alerts, rules, auth, and audit logs."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from siem.detection import (
    HEARTBEAT_THRESHOLDS,
    Alert,
    AlertConflictError,
    AlertHistoryEntry,
    AlertStatus,
    AlertValidationError,
    DeviceType,
    Rule,
    RuleStatus,
    builtin_rules,
)
from siem.normaliser import DeadLetterRecord
from siem.schema import DeviceOS, NormalizedEvent, Severity, _format_utc_iso, _normalize_utc, _utc_now


class StorageUnavailableError(RuntimeError):
    """Raised when the backing store or ingest queue cannot accept writes."""


class TenantOwnershipError(RuntimeError):
    """Raised when a write reuses an ID that belongs to another tenant."""


_SENSITIVE_DETAIL_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "token",
        "enrolment_token",
        "session_token",
        "session_id",
        "session_id_hash",
        "private_key",
        "totp_secret",
        "totp_code",
        "mfa_code",
        "otp",
        "challenge_token",
        "challenge_hash",
        "secret",
        "csrf_token",
        "cookie",
        "api_key",
        "api_key_enc",
        "bot_token",
        "auth_token",
        "smtp_password",
        "webhook_secret",
        "secrets_enc",
        "callback_secret",
    }
)


def hash_token(token: str) -> str:
    """Return SHA-256 hex digest of a secret token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def compute_audit_entry_hash(
    *,
    row_id: int,
    tenant_id: str,
    timestamp: str,
    actor: str,
    action: str,
    target: str | None,
    details_json: str,
    prev_hash: str,
) -> str:
    """Compute canonical SHA-256 hash for an append-only audit log entry."""
    payload = {
        "id": int(row_id),
        "tenant_id": tenant_id,
        "ts": timestamp,
        "actor": actor,
        "action": action,
        "target_type": "",
        "target_id": target or "",
        "details_json": details_json,
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sort_ts(value: datetime | str) -> str:
    """Format a timestamp with fixed 6-digit microseconds for exact lexicographical ordering."""
    return _normalize_utc(value).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _encode_event_cursor(event_time_sort: str, event_id: str) -> str:
    raw = json.dumps([event_time_sort, event_id], separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_event_cursor(cursor: str) -> tuple[str, str]:
    padded = cursor + "=" * (-len(cursor) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
    data = json.loads(raw)
    if not isinstance(data, list) or len(data) != 2 or not all(isinstance(x, str) for x in data):
        raise ValueError("invalid cursor payload")
    return data[0], data[1]


def compute_device_status(device: dict[str, Any], now: datetime) -> tuple[str, bool]:
    """Return (status_label, is_silent) for a device at `now`."""
    if device.get("revoked"):
        return "Revoked", False
    last_seen_raw = device.get("last_seen")
    if not last_seen_raw:
        return "Offline", False
    age = now - _normalize_utc(last_seen_raw)
    dtype = DeviceType(device.get("device_type") or DeviceType.SERVER)
    delayed_limit = timedelta(minutes=2) if dtype == DeviceType.SERVER else timedelta(hours=1)
    if age > HEARTBEAT_THRESHOLDS[dtype]:
        return "Offline", True
    if age > delayed_limit:
        return "Delayed", False
    return "Online", False


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: ("[REDACTED]" if str(k).lower() in _SENSITIVE_DETAIL_KEYS else _sanitize_value(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    return value


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details:
        return {}
    return _sanitize_value(details)


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    grouping_window_minutes INTEGER NOT NULL DEFAULT 60,
    retention_days INTEGER NOT NULL DEFAULT 180,
    branding_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    hostname TEXT NOT NULL,
    os TEXT NOT NULL,
    device_type TEXT NOT NULL DEFAULT 'server',
    is_crown_jewel INTEGER NOT NULL DEFAULT 0,
    cert_serial TEXT,
    cert_expires_at TEXT,
    agent_version TEXT,
    last_seen TEXT,
    revoked INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enrolment_tokens (
    token_hash TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    expires_at TEXT NOT NULL,
    used_at TEXT,
    device_type TEXT NOT NULL DEFAULT 'server',
    is_crown_jewel INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    event_time TEXT NOT NULL,
    event_time_sort TEXT NOT NULL DEFAULT '',
    ingest_time TEXT NOT NULL,
    device_id TEXT NOT NULL,
    os TEXT NOT NULL,
    severity TEXT NOT NULL,
    user TEXT,
    src_ip TEXT,
    event_code TEXT,
    source TEXT NOT NULL,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    message TEXT NOT NULL,
    raw TEXT NOT NULL DEFAULT '',
    event_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_time ON events(event_time);
CREATE INDEX IF NOT EXISTS idx_events_device_time ON events(device_id, event_time);
CREATE INDEX IF NOT EXISTS idx_events_severity_time ON events(severity, event_time);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(user);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_code ON events(event_code);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    device_id TEXT NOT NULL,
    group_key TEXT NOT NULL,
    user TEXT,
    count INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    assignee TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    history_json TEXT NOT NULL DEFAULT '[]',
    attack_ids_json TEXT NOT NULL DEFAULT '[]',
    event_ids_json TEXT NOT NULL DEFAULT '[]',
    device_hostname TEXT NOT NULL DEFAULT '',
    device_os TEXT NOT NULL DEFAULT 'linux',
    target_user TEXT,
    reason TEXT,
    notify INTEGER NOT NULL DEFAULT 1,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_alerts_status_last_seen ON alerts(status, last_seen);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_group ON alerts(rule_id, group_key);

CREATE TABLE IF NOT EXISTS rules (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    title TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    builtin INTEGER NOT NULL DEFAULT 0,
    rule_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    totp_secret TEXT,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id_hash TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_active_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mfa_challenges (
    challenge_hash TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL DEFAULT '',
    entry_hash TEXT NOT NULL DEFAULT ''
);

CREATE TRIGGER IF NOT EXISTS audit_logs_no_update
BEFORE UPDATE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete
BEFORE DELETE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only');
END;

CREATE TABLE IF NOT EXISTS dead_letters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    received_at TEXT NOT NULL,
    device_id TEXT NOT NULL,
    source_tag TEXT NOT NULL,
    reason TEXT NOT NULL,
    raw_record TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    hostname TEXT NOT NULL,
    ips_json TEXT NOT NULL DEFAULT '[]',
    owner TEXT,
    os TEXT NOT NULL DEFAULT 'unknown',
    asset_type TEXT NOT NULL DEFAULT 'server',
    environment TEXT NOT NULL DEFAULT 'prod',
    criticality INTEGER NOT NULL DEFAULT 3,
    tags_json TEXT NOT NULL DEFAULT '[]',
    holds_personal_data INTEGER NOT NULL DEFAULT 0,
    dpdp_metadata_json TEXT NOT NULL DEFAULT '{}',
    is_known INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_assets_tenant_host ON assets(tenant_id, hostname);

CREATE TABLE IF NOT EXISTS threat_intel_iocs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    indicator_type TEXT NOT NULL,
    indicator TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence INTEGER NOT NULL DEFAULT 80,
    tags_json TEXT NOT NULL DEFAULT '[]',
    ttl_seconds INTEGER NOT NULL DEFAULT 86400,
    expires_at TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(tenant_id, indicator_type, indicator, source)
);

CREATE INDEX IF NOT EXISTS idx_iocs_lookup ON threat_intel_iocs(tenant_id, indicator_type, indicator);

CREATE TABLE IF NOT EXISTS intel_connectors (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    provider TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    api_key_enc TEXT,
    base_url TEXT,
    rate_limit_per_min INTEGER NOT NULL DEFAULT 60,
    ttl_seconds INTEGER NOT NULL DEFAULT 3600,
    config_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL,
    UNIQUE(tenant_id, provider)
);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    story_text TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_tenant_status ON incidents(tenant_id, status, last_seen DESC);

CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    PRIMARY KEY(incident_id, alert_id)
);

CREATE INDEX IF NOT EXISTS idx_incident_alerts_alert ON incident_alerts(alert_id);

CREATE TABLE IF NOT EXISTS incident_entities (
    incident_id TEXT NOT NULL,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY(incident_id, type, value)
);

CREATE INDEX IF NOT EXISTS idx_incident_entities_lookup ON incident_entities(type, value);

CREATE TABLE IF NOT EXISTS alert_explanations (
    cache_key TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS saved_searches (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    owner_username TEXT NOT NULL,
    name TEXT NOT NULL,
    dsl_json TEXT NOT NULL,
    shared INTEGER NOT NULL DEFAULT 0,
    pin_as_widget INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_saved_searches_tenant ON saved_searches(tenant_id, owner_username);

CREATE TABLE IF NOT EXISTS dashboard_layouts (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    owner_username TEXT NOT NULL,
    name TEXT NOT NULL,
    layout_json TEXT NOT NULL,
    shared INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dashboard_layouts_tenant ON dashboard_layouts(tenant_id, owner_username);

CREATE TABLE IF NOT EXISTS nl_search_failures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    username TEXT NOT NULL,
    raw_text TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baselines (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    metric TEXT NOT NULL,
    window TEXT NOT NULL,
    stats_json TEXT NOT NULL,
    sample_days INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    UNIQUE(tenant_id, entity_type, entity_id, metric, window)
);

CREATE INDEX IF NOT EXISTS idx_baselines_lookup ON baselines(tenant_id, entity_type, entity_id);

CREATE TABLE IF NOT EXISTS playbooks (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    name TEXT NOT NULL,
    trigger_json TEXT NOT NULL DEFAULT '{}',
    steps_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    auto_approve INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_playbooks_tenant ON playbooks(tenant_id, enabled);

CREATE TABLE IF NOT EXISTS playbook_runs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    playbook_id TEXT NOT NULL,
    alert_id TEXT,
    incident_id TEXT,
    target_type TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    dry_run INTEGER NOT NULL DEFAULT 0,
    approver TEXT,
    approved_at TEXT,
    rollback_json TEXT NOT NULL DEFAULT '{}',
    rolled_back_by TEXT,
    rolled_back_at TEXT,
    log_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_playbook_runs_tenant ON playbook_runs(tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS playbook_allowlist (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    entity_type TEXT NOT NULL,
    value TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    UNIQUE(tenant_id, entity_type, value)
);

CREATE INDEX IF NOT EXISTS idx_playbook_allowlist_tenant ON playbook_allowlist(tenant_id, entity_type);

CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'open',
    assignee TEXT,
    tags_json TEXT NOT NULL DEFAULT '[]',
    incident_id TEXT,
    alert_ids_json TEXT NOT NULL DEFAULT '[]',
    resolution_type TEXT,
    resolution_notes TEXT,
    sla_target_minutes INTEGER NOT NULL,
    sla_due_at TEXT NOT NULL,
    sla_breached INTEGER NOT NULL DEFAULT 0,
    sla_breached_at TEXT,
    resolved_at TEXT,
    closed_at TEXT,
    suggested_exclusion_json TEXT,
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cases_tenant_status ON cases(tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS case_notes (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    case_id TEXT NOT NULL,
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    note_type TEXT NOT NULL DEFAULT 'note',
    attachments_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_case_notes_case ON case_notes(case_id, created_at ASC);

CREATE TABLE IF NOT EXISTS notification_channels (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    name TEXT NOT NULL,
    channel_type TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    config_json TEXT NOT NULL DEFAULT '{}',
    secrets_enc TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notif_channels_tenant ON notification_channels(tenant_id, channel_type);

CREATE TABLE IF NOT EXISTS notification_rules (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    name TEXT NOT NULL,
    channel_id TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    severities_json TEXT NOT NULL DEFAULT '[]',
    rule_ids_json TEXT NOT NULL DEFAULT '[]',
    asset_tags_json TEXT NOT NULL DEFAULT '[]',
    throttle_max_count INTEGER NOT NULL DEFAULT 5,
    throttle_window_seconds INTEGER NOT NULL DEFAULT 300,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notif_rules_tenant ON notification_rules(tenant_id, enabled);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    channel_id TEXT NOT NULL,
    rule_id TEXT,
    channel_type TEXT NOT NULL,
    dedup_key TEXT NOT NULL DEFAULT '',
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    error_message TEXT,
    attempts INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notif_deliveries_dedup ON notification_deliveries(tenant_id, channel_id, dedup_key, created_at);

CREATE TABLE IF NOT EXISTS dpdp_breaches (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'detected',
    severity TEXT NOT NULL DEFAULT 'high',
    source_type TEXT NOT NULL DEFAULT 'manual',
    source_id TEXT,
    affected_assets_json TEXT NOT NULL DEFAULT '[]',
    data_categories_json TEXT NOT NULL DEFAULT '[]',
    affected_principals_count INTEGER NOT NULL DEFAULT 0,
    detected_at TEXT NOT NULL,
    certin_deadline_at TEXT NOT NULL,
    dpb_deadline_at TEXT NOT NULL,
    principals_deadline_at TEXT NOT NULL,
    board_notified_at TEXT,
    principals_notified_at TEXT,
    closed_at TEXT,
    notes TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dpdp_breaches_tenant ON dpdp_breaches(tenant_id, detected_at DESC);

CREATE TABLE IF NOT EXISTS dpdp_consents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    principal_ref TEXT NOT NULL,
    request_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    purpose TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT '',
    due_at TEXT NOT NULL,
    fulfilled_at TEXT,
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dpdp_consents_tenant ON dpdp_consents(tenant_id, due_at ASC);

CREATE TABLE IF NOT EXISTS retention_policies (
    tenant_id TEXT PRIMARY KEY,
    retention_days INTEGER NOT NULL DEFAULT 180,
    hot_days INTEGER NOT NULL DEFAULT 30,
    warm_days INTEGER NOT NULL DEFAULT 150,
    archive_enabled INTEGER NOT NULL DEFAULT 0,
    last_enforced_at TEXT,
    last_pruned_count INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS setup_state (
    tenant_id TEXT PRIMARY KEY,
    completed INTEGER NOT NULL DEFAULT 0,
    current_step INTEGER NOT NULL DEFAULT 1,
    steps_json TEXT NOT NULL DEFAULT '{}',
    selected_sources_json TEXT NOT NULL DEFAULT '[]',
    fiduciary_json TEXT NOT NULL DEFAULT '{}',
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL
);
"""


class Storage:
    """Thread-safe SQLite store backing SIEM metadata, events, alerts, auth, and audit logs."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        raw_path = str(db_path) if db_path is not None else os.environ.get("SIEM_DB_PATH", ":memory:")
        self.db_path = raw_path
        if raw_path != ":memory:" and not raw_path.startswith("file:"):
            Path(raw_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._rules_version = 0
        self._intel_version = 0
        self._conn = sqlite3.connect(raw_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    @property
    def rules_version(self) -> int:
        with self._lock:
            return self._rules_version

    @property
    def intel_version(self) -> int:
        with self._lock:
            return self._intel_version

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.executescript(_SCHEMA_SQL)
            for table in (
                "devices",
                "enrolment_tokens",
                "events",
                "alerts",
                "rules",
                "users",
                "sessions",
                "mfa_challenges",
                "audit_logs",
                "dead_letters",
            ):
                tcols = {
                    r["name"]
                    for r in self._conn.execute(f"PRAGMA table_info({table})").fetchall()
                }
                if "tenant_id" not in tcols:
                    self._conn.execute(
                        f"ALTER TABLE {table} ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'"
                    )
            alert_cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(alerts)").fetchall()
            }
            if "metadata_json" not in alert_cols:
                self._conn.execute(
                    "ALTER TABLE alerts ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'"
                )
            cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(events)").fetchall()
            }
            if "event_time_sort" not in cols:
                self._conn.execute(
                    "ALTER TABLE events ADD COLUMN event_time_sort TEXT NOT NULL DEFAULT ''"
                )
            if "raw" not in cols:
                self._conn.execute(
                    "ALTER TABLE events ADD COLUMN raw TEXT NOT NULL DEFAULT ''"
                )
            audit_cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(audit_logs)").fetchall()
            }
            if "prev_hash" not in audit_cols:
                self._conn.execute(
                    "ALTER TABLE audit_logs ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''"
                )
            if "entry_hash" not in audit_cols:
                self._conn.execute(
                    "ALTER TABLE audit_logs ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''"
                )
            asset_cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(assets)").fetchall()
            }
            if "dpdp_metadata_json" not in asset_cols:
                self._conn.execute(
                    "ALTER TABLE assets ADD COLUMN dpdp_metadata_json TEXT NOT NULL DEFAULT '{}'"
                )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_sort_time ON events(event_time_sort DESC, event_id DESC)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_tenant_time ON events(tenant_id, event_time_sort DESC)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alerts_tenant_status ON alerts(tenant_id, status, last_seen)"
            )
            now_iso = _format_utc_iso(_utc_now())
            self._conn.execute(
                """
                INSERT OR IGNORE INTO tenants
                    (id, name, grouping_window_minutes, retention_days, branding_json, created_at)
                VALUES ('default', 'Default Tenant', 60, 180, '{}', ?)
                """,
                (now_iso,),
            )
            self._conn.execute(
                """
                INSERT OR IGNORE INTO retention_policies
                    (tenant_id, retention_days, hot_days, warm_days, archive_enabled, updated_by, updated_at)
                VALUES ('default', 180, 30, 150, 0, 'system', ?)
                """,
                (now_iso,),
            )
            for rule in builtin_rules():
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO rules
                        (id, tenant_id, title, version, status, severity, builtin, rule_json, updated_at)
                    VALUES (?, 'default', ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rule.id,
                        rule.title,
                        rule.version,
                        str(rule.status),
                        str(rule.severity),
                        1 if rule.builtin else 0,
                        rule.model_dump_json(),
                        now_iso,
                    ),
                )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Storage:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @staticmethod
    def _row_to_device(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["is_crown_jewel"] = bool(d["is_crown_jewel"])
        d["revoked"] = bool(d["revoked"])
        return d

    def _next_device_id(self) -> str:
        row = self._conn.execute(
            "SELECT id FROM devices WHERE id LIKE 'dev-%' ORDER BY CAST(SUBSTR(id, 5) AS INTEGER) DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return "dev-0001"
        suffix = row["id"][4:]
        num = int(suffix) + 1 if suffix.isdigit() else 1
        return f"dev-{num:04d}"

    # --- Tenants ---

    def _assert_tenant_owns_locked(self, table: str, row_id: str, tenant_id: str) -> None:
        """Refuse to overwrite a row whose ID already belongs to another tenant."""
        row = self._conn.execute(f"SELECT tenant_id FROM {table} WHERE id = ?", (row_id,)).fetchone()
        if row is not None and str(row["tenant_id"]) != tenant_id:
            raise TenantOwnershipError(f"ID '{row_id}' is not available.")

    @staticmethod
    def _row_to_tenant(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "grouping_window_minutes": int(row["grouping_window_minutes"]),
            "retention_days": int(row["retention_days"]),
            "branding": json.loads(row["branding_json"] or "{}"),
            "created_at": row["created_at"],
        }

    def create_tenant(
        self,
        tenant_id: str,
        name: str,
        *,
        grouping_window_minutes: int = 60,
        retention_days: int = 180,
        branding: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO tenants
                    (id, name, grouping_window_minutes, retention_days, branding_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    name,
                    grouping_window_minutes,
                    retention_days,
                    json.dumps(branding or {}),
                    ts_iso,
                ),
            )
            self._conn.execute(
                """
                INSERT OR IGNORE INTO retention_policies
                    (tenant_id, retention_days, hot_days, warm_days, archive_enabled, updated_by, updated_at)
                VALUES (?, ?, ?, ?, 0, 'system', ?)
                """,
                (
                    tenant_id,
                    int(retention_days),
                    min(30, int(retention_days)),
                    max(0, int(retention_days) - min(30, int(retention_days))),
                    ts_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
            return self._row_to_tenant(row)

    def ensure_tenant(self, tenant_id: str, name: str | None = None) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
            if row is not None:
                return self._row_to_tenant(row)
            return self.create_tenant(tenant_id, name or tenant_id)

    def get_tenant(self, tenant_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
        return self._row_to_tenant(row) if row is not None else None

    def list_tenants_with_usage(
        self,
        *,
        tenant_id: str | None = None,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Return tenants with events/day usage metering, open alerts, and device counts."""
        check_now = _utc_now(now)
        day_start = check_now.replace(hour=0, minute=0, second=0, microsecond=0)
        since_24h = check_now - timedelta(hours=24)
        with self._lock:
            if tenant_id is not None:
                t_rows = self._conn.execute(
                    "SELECT * FROM tenants WHERE id = ? ORDER BY id ASC", (tenant_id,)
                ).fetchall()
            else:
                t_rows = self._conn.execute("SELECT * FROM tenants ORDER BY id ASC").fetchall()

            ev_today = {
                str(r["tenant_id"]): int(r["cnt"])
                for r in self._conn.execute(
                    "SELECT tenant_id, COUNT(*) AS cnt FROM events WHERE event_time_sort >= ? GROUP BY tenant_id",
                    (_sort_ts(day_start),),
                ).fetchall()
            }
            ev_24h = {
                str(r["tenant_id"]): int(r["cnt"])
                for r in self._conn.execute(
                    "SELECT tenant_id, COUNT(*) AS cnt FROM events WHERE event_time_sort >= ? GROUP BY tenant_id",
                    (_sort_ts(since_24h),),
                ).fetchall()
            }
            ev_total = {
                str(r["tenant_id"]): int(r["cnt"])
                for r in self._conn.execute(
                    "SELECT tenant_id, COUNT(*) AS cnt FROM events GROUP BY tenant_id"
                ).fetchall()
            }
            open_alerts = {
                str(r["tenant_id"]): int(r["cnt"])
                for r in self._conn.execute(
                    "SELECT tenant_id, COUNT(*) AS cnt FROM alerts WHERE status IN ('new', 'acknowledged') GROUP BY tenant_id"
                ).fetchall()
            }
            dev_counts = {
                str(r["tenant_id"]): int(r["cnt"])
                for r in self._conn.execute(
                    "SELECT tenant_id, COUNT(*) AS cnt FROM devices GROUP BY tenant_id"
                ).fetchall()
            }
        items: list[dict[str, Any]] = []
        for row in t_rows:
            t = self._row_to_tenant(row)
            tid = t["id"]
            t["events_today"] = ev_today.get(tid, 0)
            t["events_24h"] = ev_24h.get(tid, 0)
            t["total_events"] = ev_total.get(tid, 0)
            t["open_alerts"] = open_alerts.get(tid, 0)
            t["devices_count"] = dev_counts.get(tid, 0)
            items.append(t)
        return items

    def update_tenant(
        self,
        tenant_id: str,
        *,
        name: str | None = None,
        grouping_window_minutes: int | None = None,
        retention_days: int | None = None,
        branding: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
            if row is None:
                return None
            current = self._row_to_tenant(row)
            self._conn.execute(
                """
                UPDATE tenants
                SET name = ?, grouping_window_minutes = ?, retention_days = ?, branding_json = ?
                WHERE id = ?
                """,
                (
                    name if name is not None else current["name"],
                    int(grouping_window_minutes)
                    if grouping_window_minutes is not None
                    else current["grouping_window_minutes"],
                    int(retention_days) if retention_days is not None else current["retention_days"],
                    json.dumps(branding if branding is not None else current["branding"]),
                    tenant_id,
                ),
            )
            if retention_days is not None:
                now_iso = _format_utc_iso(_utc_now())
                self._conn.execute(
                    """
                    INSERT INTO retention_policies
                        (tenant_id, retention_days, hot_days, warm_days, archive_enabled, updated_by, updated_at)
                    VALUES (?, ?, ?, ?, 0, 'system', ?)
                    ON CONFLICT(tenant_id) DO UPDATE SET
                        retention_days = excluded.retention_days,
                        updated_at = excluded.updated_at
                    """,
                    (
                        tenant_id,
                        int(retention_days),
                        min(30, int(retention_days)),
                        max(0, int(retention_days) - min(30, int(retention_days))),
                        now_iso,
                    ),
                )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
            return self._row_to_tenant(updated)

    # --- Enrolment tokens & devices ---

    def create_enrolment_token(
        self,
        *,
        tenant_id: str = "default",
        ttl_seconds: int = 3600,
        device_type: DeviceType | str = DeviceType.SERVER,
        is_crown_jewel: bool = False,
        created_by: str = "system",
        now: datetime | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Create a single-use enrolment token, storing only its SHA-256 hash."""
        ts = _utc_now(now)
        expires_at = _format_utc_iso(ts + timedelta(seconds=ttl_seconds))
        plaintext = secrets.token_urlsafe(32)
        token_hash = hash_token(plaintext)
        dtype = str(DeviceType(device_type))
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO enrolment_tokens
                    (token_hash, tenant_id, expires_at, used_at, device_type, is_crown_jewel, created_by)
                VALUES (?, ?, ?, NULL, ?, ?, ?)
                """,
                (token_hash, tenant_id, expires_at, dtype, 1 if is_crown_jewel else 0, created_by),
            )
            self._conn.commit()
        return plaintext, {
            "tenant_id": tenant_id,
            "expires_at": expires_at,
            "device_type": dtype,
            "is_crown_jewel": is_crown_jewel,
            "created_by": created_by,
        }

    def is_enrolment_token_valid(self, token: str, *, now: datetime | None = None) -> bool:
        """Check whether a token exists, is unused, and has not expired."""
        ts = _utc_now(now)
        token_hash = hash_token(token)
        with self._lock:
            row = self._conn.execute(
                "SELECT expires_at, used_at FROM enrolment_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
        if row is None or row["used_at"] is not None:
            return False
        return _normalize_utc(row["expires_at"]) > ts

    def consume_enrolment_token_and_create_device(
        self,
        token: str,
        *,
        hostname: str,
        os: DeviceOS | str,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Atomically mark a valid single-use token used and create the enrolled device."""
        ts = _utc_now(now)
        ts_iso = _format_utc_iso(ts)
        token_hash = hash_token(token)
        device_os = str(DeviceOS(os))

        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM enrolment_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None or row["used_at"] is not None:
                return None
            if _normalize_utc(row["expires_at"]) <= ts:
                return None

            cur = self._conn.execute(
                "UPDATE enrolment_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL",
                (ts_iso, token_hash),
            )
            if cur.rowcount != 1:
                self._conn.rollback()
                return None

            device_id = self._next_device_id()
            tenant_id = str(row["tenant_id"] or "default")
            self._conn.execute(
                """
                INSERT INTO devices
                    (id, tenant_id, hostname, os, device_type, is_crown_jewel, revoked, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    device_id,
                    tenant_id,
                    hostname,
                    device_os,
                    row["device_type"],
                    row["is_crown_jewel"],
                    ts_iso,
                ),
            )
            self._conn.commit()
            created = self._conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
            return self._row_to_device(created)

    def create_device(
        self,
        *,
        device_id: str | None = None,
        tenant_id: str = "default",
        hostname: str,
        os: DeviceOS | str,
        device_type: DeviceType | str = DeviceType.SERVER,
        is_crown_jewel: bool = False,
        cert_serial: str | None = None,
        cert_expires_at: datetime | str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Insert a device directly (helper for tests and admin seeding)."""
        ts_iso = _format_utc_iso(_utc_now(now))
        exp_iso = _format_utc_iso(cert_expires_at) if cert_expires_at is not None else None
        with self._lock:
            did = device_id or self._next_device_id()
            self._conn.execute(
                """
                INSERT INTO devices
                    (id, tenant_id, hostname, os, device_type, is_crown_jewel, cert_serial, cert_expires_at, revoked, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    did,
                    tenant_id,
                    hostname,
                    str(DeviceOS(os)),
                    str(DeviceType(device_type)),
                    1 if is_crown_jewel else 0,
                    cert_serial,
                    exp_iso,
                    ts_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM devices WHERE id = ?", (did,)).fetchone()
            return self._row_to_device(row)

    def update_device_cert(
        self,
        device_id: str,
        cert_serial: str,
        cert_expires_at: datetime | str,
    ) -> dict[str, Any] | None:
        """Bind newly issued certificate serial and expiry to a device."""
        exp_iso = _format_utc_iso(cert_expires_at)
        with self._lock:
            cur = self._conn.execute(
                "UPDATE devices SET cert_serial = ?, cert_expires_at = ? WHERE id = ?",
                (cert_serial, exp_iso, device_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            row = self._conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
            return self._row_to_device(row)

    def update_device_heartbeat(
        self,
        device_id: str,
        *,
        agent_version: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Update device last_seen and optional agent_version."""
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE devices
                SET last_seen = ?, agent_version = COALESCE(?, agent_version)
                WHERE id = ? AND revoked = 0
                """,
                (ts_iso, agent_version, device_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            row = self._conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
            return self._row_to_device(row)

    def get_device(self, device_id: str, *, tenant_id: str | None = None) -> dict[str, Any] | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM devices WHERE id = ? AND tenant_id = ?", (device_id, tenant_id)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
            return self._row_to_device(row) if row is not None else None

    def list_devices(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if tenant_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM devices WHERE tenant_id = ? ORDER BY id ASC", (tenant_id,)
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM devices ORDER BY id ASC").fetchall()
            return [self._row_to_device(r) for r in rows]

    def revoke_device(
        self,
        device_id: str,
        *,
        tenant_id: str | None = None,
        actor: str = "system",
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Revoke a device and its active certificate while preserving event and alert history."""
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM devices WHERE id = ? AND tenant_id = ?", (device_id, tenant_id)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
            if row is None:
                return None
            if not row["revoked"]:
                self._conn.execute(
                    "UPDATE devices SET revoked = 1, revoked_at = ? WHERE id = ?",
                    (ts_iso, device_id),
                )
                self._append_audit_locked(
                    ts_iso=ts_iso,
                    actor=actor,
                    action="device.revoke",
                    target=device_id,
                    details={"hostname": row["hostname"], "cert_serial": row["cert_serial"]},
                    tenant_id=str(row["tenant_id"] or "default"),
                )
                self._conn.commit()
            updated = self._conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
            return self._row_to_device(updated)

    def _delete_alerts_and_clean_incidents_locked(self, alert_ids: list[str]) -> int:
        """Delete alerts by id, detach them from incidents, and drop incidents left empty."""
        if not alert_ids:
            return 0
        placeholders = ",".join("?" for _ in alert_ids)
        self._conn.executemany(
            "DELETE FROM incident_alerts WHERE alert_id = ?", [(a,) for a in alert_ids]
        )
        self._conn.execute(f"DELETE FROM alerts WHERE id IN ({placeholders})", tuple(alert_ids))
        empty = self._conn.execute(
            "SELECT id FROM incidents WHERE id NOT IN (SELECT DISTINCT incident_id FROM incident_alerts)"
        ).fetchall()
        empty_ids = [r["id"] for r in empty]
        for iid in empty_ids:
            self._conn.execute("DELETE FROM incident_entities WHERE incident_id = ?", (iid,))
            self._conn.execute("DELETE FROM incidents WHERE id = ?", (iid,))
        return len(empty_ids)

    def delete_device(
        self,
        device_id: str,
        *,
        tenant_id: str | None = None,
        actor: str = "system",
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Hard-delete a device and its logs: events, dead letters, and derived alerts/incidents.

        The append-only audit trail is preserved (it records the deletion itself). Returns a
        summary of what was removed, or None when the device does not exist in scope.
        """
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM devices WHERE id = ? AND tenant_id = ?", (device_id, tenant_id)
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT * FROM devices WHERE id = ?", (device_id,)
                ).fetchone()
            if row is None:
                return None
            dev_tid = str(row["tenant_id"] or "default")
            alert_ids = [
                r["id"]
                for r in self._conn.execute(
                    "SELECT id FROM alerts WHERE device_id = ?", (device_id,)
                ).fetchall()
            ]
            incidents_removed = self._delete_alerts_and_clean_incidents_locked(alert_ids)
            events_removed = int(
                self._conn.execute(
                    "DELETE FROM events WHERE device_id = ?", (device_id,)
                ).rowcount
                or 0
            )
            dead_letters_removed = int(
                self._conn.execute(
                    "DELETE FROM dead_letters WHERE device_id = ?", (device_id,)
                ).rowcount
                or 0
            )
            self._conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
            summary = {
                "device_id": device_id,
                "hostname": row["hostname"],
                "events": events_removed,
                "dead_letters": dead_letters_removed,
                "alerts": len(alert_ids),
                "incidents": incidents_removed,
            }
            self._append_audit_locked(
                ts_iso=ts_iso,
                actor=actor,
                action="device.delete",
                target=device_id,
                details={k: v for k, v in summary.items() if k != "device_id"},
                tenant_id=dev_tid,
            )
            self._conn.commit()
            return summary

    def purge_devices_and_logs(
        self,
        *,
        tenant_id: str | None = None,
        actor: str = "system",
        now: datetime | None = None,
    ) -> dict[str, int]:
        """Delete every device and all event-derived data in scope (all tenants when None).

        Preserves users, tenants, rules, assets, configuration, and the audit trail.
        """
        ts_iso = _format_utc_iso(_utc_now(now))
        where = " WHERE tenant_id = ?" if tenant_id is not None else ""
        params: tuple[Any, ...] = (tenant_id,) if tenant_id is not None else ()
        with self._lock:
            def count(table: str) -> int:
                return int(
                    self._conn.execute(
                        f"SELECT COUNT(*) FROM {table}{where}", params
                    ).fetchone()[0]
                )

            summary = {
                "devices": count("devices"),
                "events": count("events"),
                "dead_letters": count("dead_letters"),
                "alerts": count("alerts"),
                "incidents": count("incidents"),
                "baselines": count("baselines"),
            }
            if tenant_id is not None:
                self._conn.execute(
                    "DELETE FROM incident_alerts WHERE incident_id IN "
                    "(SELECT id FROM incidents WHERE tenant_id = ?)",
                    params,
                )
                self._conn.execute(
                    "DELETE FROM incident_entities WHERE incident_id IN "
                    "(SELECT id FROM incidents WHERE tenant_id = ?)",
                    params,
                )
            else:
                self._conn.execute("DELETE FROM incident_alerts")
                self._conn.execute("DELETE FROM incident_entities")
            for table in (
                "incidents",
                "alerts",
                "alert_explanations",
                "events",
                "dead_letters",
                "baselines",
                "devices",
            ):
                self._conn.execute(f"DELETE FROM {table}{where}", params)
            self._append_audit_locked(
                ts_iso=ts_iso,
                actor=actor,
                action="device.purge_all",
                target=tenant_id or "*",
                details=summary,
                tenant_id=tenant_id or "default",
            )
            self._conn.commit()
            return summary

    # --- Events ---

    def _insert_event_locked(self, event: NormalizedEvent) -> bool:
        cur = self._conn.execute(
            """
            INSERT OR IGNORE INTO events (
                event_id, tenant_id, event_time, event_time_sort, ingest_time, device_id, os, severity,
                user, src_ip, event_code, source, category, action, message, raw, event_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.event_id,
                event.tenant_id,
                _format_utc_iso(event.event_time),
                _sort_ts(event.event_time),
                _format_utc_iso(event.ingest_time),
                event.device.id,
                str(event.device.os),
                str(event.severity),
                event.user,
                event.src_ip,
                event.event_code,
                event.source,
                str(event.category),
                str(event.action),
                event.message,
                event.raw,
                event.model_dump_json(),
            ),
        )
        return cur.rowcount == 1

    def insert_event(self, event: NormalizedEvent) -> bool:
        """Insert a normalized event; return False if event_id already exists (dedup)."""
        with self._lock:
            inserted = self._insert_event_locked(event)
            self._conn.commit()
            return inserted

    def get_event(self, event_id: str, *, tenant_id: str | None = None) -> NormalizedEvent | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT event_json FROM events WHERE event_id = ? AND tenant_id = ?",
                    (event_id, tenant_id),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT event_json FROM events WHERE event_id = ?", (event_id,)
                ).fetchone()
        if row is None:
            return None
        return NormalizedEvent.model_validate_json(row["event_json"])

    def get_events_by_ids(
        self, event_ids: Sequence[str], *, tenant_id: str | None = None
    ) -> list[NormalizedEvent]:
        if not event_ids:
            return []
        placeholders = ",".join("?" for _ in event_ids)
        sql = f"SELECT event_json FROM events WHERE event_id IN ({placeholders})"
        params: list[Any] = list(event_ids)
        if tenant_id is not None:
            sql += " AND tenant_id = ?"
            params.append(tenant_id)
        sql += " ORDER BY event_time_sort DESC, event_id DESC"
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [NormalizedEvent.model_validate_json(r["event_json"]) for r in rows]

    def has_event_id(self, event_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM events WHERE event_id = ? LIMIT 1", (event_id,)
            ).fetchone()
        return row is not None

    def list_event_ids(self, *, limit: int | None = None) -> list[str]:
        with self._lock:
            if limit is not None:
                rows = self._conn.execute(
                    "SELECT event_id FROM events ORDER BY event_time_sort DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
                return [r["event_id"] for r in reversed(rows)]
            rows = self._conn.execute("SELECT event_id FROM events").fetchall()
        return [r["event_id"] for r in rows]

    def list_events(
        self,
        *,
        device_id: str | None = None,
        tenant_id: str | None = None,
        limit: int = 100,
    ) -> list[NormalizedEvent]:
        clauses: list[str] = []
        params: list[Any] = []
        if device_id is not None:
            clauses.append("device_id = ?")
            params.append(device_id)
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT event_json FROM events {where_sql} ORDER BY event_time_sort DESC, event_id DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [NormalizedEvent.model_validate_json(r["event_json"]) for r in rows]

    def list_events_in_range(
        self,
        *,
        time_from: datetime,
        time_to: datetime,
        tenant_id: str | None = None,
        limit: int = 20000,
    ) -> list[NormalizedEvent]:
        clauses = ["event_time_sort >= ?", "event_time_sort <= ?"]
        params: list[Any] = [_sort_ts(time_from), _sort_ts(time_to)]
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT event_json FROM events WHERE {' AND '.join(clauses)} ORDER BY event_time_sort ASC, event_id ASC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [NormalizedEvent.model_validate_json(r["event_json"]) for r in rows]

    def list_available_data_sources(self, *, tenant_id: str | None = None) -> list[str]:
        sources: set[str] = set()
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            ev_rows = self._conn.execute(
                f"SELECT DISTINCT os, source FROM events {where_sql}", tuple(params)
            ).fetchall()
            dev_rows = self._conn.execute(
                f"SELECT DISTINCT os, last_seen FROM devices {where_sql}", tuple(params)
            ).fetchall()
        for r in ev_rows:
            os_name = str(r["os"] or "").lower()
            src = str(r["source"] or "").lower()
            if os_name == "windows" or "sysmon" in src or src in {"security", "system", "microsoft-windows-security-auditing"}:
                sources.add("windows.eventlog")
            elif src == "auditd":
                sources.add("linux.auditd")
            elif os_name == "linux":
                sources.add("linux.journald")
        for r in dev_rows:
            if r["last_seen"]:
                sources.add("heartbeat")
            if str(r["os"] or "").lower() == "windows":
                sources.add("windows.eventlog")
            elif str(r["os"] or "").lower() == "linux":
                sources.add("linux.journald")
        return sorted(sources)

    def count_recent_alerts_by_rule(
        self, *, tenant_id: str | None = None, since: datetime
    ) -> dict[str, int]:
        clauses = ["last_seen >= ?"]
        params: list[Any] = [_format_utc_iso(since)]
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT rule_id, COALESCE(SUM(count), 0) AS hits FROM alerts WHERE {' AND '.join(clauses)} GROUP BY rule_id",
                tuple(params),
            ).fetchall()
        return {str(r["rule_id"]): int(r["hits"]) for r in rows}

    def query_events(
        self,
        *,
        time_from: datetime,
        time_to: datetime,
        tenant_id: str | None = None,
        severity: Severity | None = None,
        os: DeviceOS | None = None,
        device_id: str | None = None,
        user: str | None = None,
        src_ip: str | None = None,
        event_code: str | None = None,
        q: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[NormalizedEvent], str | None]:
        """Parameterized plain-text search and keyset-paginated event query."""
        clauses = ["event_time_sort >= ?", "event_time_sort <= ?"]
        params: list[Any] = [_sort_ts(time_from), _sort_ts(time_to)]

        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)

        if severity is not None:
            clauses.append("severity = ?")
            params.append(str(severity))
        if os is not None:
            clauses.append("os = ?")
            params.append(str(os))
        if device_id:
            clauses.append("device_id = ?")
            params.append(device_id)
        if user:
            clauses.append("LOWER(COALESCE(user, '')) = LOWER(?)")
            params.append(user)
        if src_ip:
            clauses.append("src_ip = ?")
            params.append(src_ip)
        if event_code:
            clauses.append("event_code = ?")
            params.append(event_code)
        if q is not None and q != "":
            like_pat = f"%{_escape_like(q.lower())}%"
            clauses.append(
                "("
                "LOWER(message) LIKE ? ESCAPE '\\' OR "
                "LOWER(raw) LIKE ? ESCAPE '\\' OR "
                "LOWER(COALESCE(user, '')) LIKE ? ESCAPE '\\' OR "
                "LOWER(COALESCE(src_ip, '')) LIKE ? ESCAPE '\\' OR "
                "LOWER(COALESCE(event_code, '')) LIKE ? ESCAPE '\\' OR "
                "LOWER(device_id) LIKE ? ESCAPE '\\' OR "
                "LOWER(source) LIKE ? ESCAPE '\\'"
                ")"
            )
            params.extend([like_pat] * 7)
        if cursor is not None:
            c_time, c_id = _decode_event_cursor(cursor)
            clauses.append("(event_time_sort < ? OR (event_time_sort = ? AND event_id < ?))")
            params.extend([c_time, c_time, c_id])

        where_sql = " AND ".join(clauses)
        sql = (
            f"SELECT event_time_sort, event_id, event_json FROM events "
            f"WHERE {where_sql} "
            f"ORDER BY event_time_sort DESC, event_id DESC LIMIT ?"
        )
        params.append(limit + 1)

        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()

        has_more = len(rows) > limit
        page_rows = rows[:limit]
        items = [NormalizedEvent.model_validate_json(r["event_json"]) for r in page_rows]
        next_cursor = (
            _encode_event_cursor(page_rows[-1]["event_time_sort"], page_rows[-1]["event_id"])
            if has_more and page_rows
            else None
        )
        return items, next_cursor

    def count_recent_events_by_device(
        self, since: datetime, until: datetime, *, tenant_id: str | None = None
    ) -> dict[str, int]:
        clauses = ["event_time_sort >= ?", "event_time_sort <= ?"]
        params: list[Any] = [_sort_ts(since), _sort_ts(until)]
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT device_id, COUNT(*) AS cnt
                FROM events
                WHERE {' AND '.join(clauses)}
                GROUP BY device_id
                """,
                tuple(params),
            ).fetchall()
        return {str(r["device_id"]): int(r["cnt"]) for r in rows}

    def get_stats(
        self,
        *,
        time_from: datetime,
        time_to: datetime,
        tenant_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Compute severity counts, stacked time buckets, top devices, device health, and latest alerts."""
        from_ts = _sort_ts(time_from)
        to_ts = _sort_ts(time_to)
        check_now = _utc_now(now)
        span_seconds = max(1.0, (_normalize_utc(time_to) - _normalize_utc(time_from)).total_seconds())
        if span_seconds <= 7200:
            bucket_seconds = 300
        elif span_seconds <= 48 * 3600:
            bucket_seconds = 3600
        else:
            bucket_seconds = 86400

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        previous_severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        prev_from_dt = _normalize_utc(time_from) - timedelta(seconds=span_seconds)
        prev_from_ts = _sort_ts(prev_from_dt)
        buckets: dict[str, dict[str, Any]] = {}
        dev_events: dict[str, dict[str, int]] = {}

        ev_clauses = ["event_time_sort >= ?", "event_time_sort <= ?"]
        ev_params: list[Any] = [from_ts, to_ts]
        al_clauses = ["status IN ('new', 'acknowledged')"]
        al_params: list[Any] = []
        dev_clauses: list[str] = []
        dev_params: list[Any] = []
        if tenant_id is not None:
            ev_clauses.append("tenant_id = ?")
            ev_params.append(tenant_id)
            al_clauses.append("tenant_id = ?")
            al_params.append(tenant_id)
            dev_clauses.append("tenant_id = ?")
            dev_params.append(tenant_id)
        dev_where = f"WHERE {' AND '.join(dev_clauses)}" if dev_clauses else ""

        with self._lock:
            ev_rows = self._conn.execute(
                f"""
                SELECT
                    (CAST(strftime('%s', substr(event_time, 1, 19) || 'Z') AS INTEGER) / ?) * ? AS b_epoch,
                    device_id,
                    severity,
                    COUNT(*) AS cnt
                FROM events
                WHERE {' AND '.join(ev_clauses)}
                GROUP BY b_epoch, device_id, severity
                ORDER BY b_epoch ASC
                """,
                (bucket_seconds, bucket_seconds, *ev_params),
            ).fetchall()
            open_alert_rows = self._conn.execute(
                f"""
                SELECT * FROM alerts
                WHERE {' AND '.join(al_clauses)}
                ORDER BY last_seen DESC
                """,
                tuple(al_params),
            ).fetchall()
            device_rows = self._conn.execute(
                f"SELECT * FROM devices {dev_where} ORDER BY id ASC", tuple(dev_params)
            ).fetchall()
            prev_clauses = ["event_time_sort >= ?", "event_time_sort < ?"]
            prev_params: list[Any] = [prev_from_ts, from_ts]
            if tenant_id is not None:
                prev_clauses.append("tenant_id = ?")
                prev_params.append(tenant_id)
            prev_rows = self._conn.execute(
                f"SELECT severity, COUNT(*) AS cnt FROM events WHERE {' AND '.join(prev_clauses)} GROUP BY severity",
                tuple(prev_params),
            ).fetchall()
            for prow in prev_rows:
                psev = str(prow["severity"])
                if psev in previous_severity_counts:
                    previous_severity_counts[psev] = int(prow["cnt"])

        for row in ev_rows:
            sev = str(row["severity"])
            cnt = int(row["cnt"])
            if sev in severity_counts:
                severity_counts[sev] += cnt
            b_iso = _format_utc_iso(datetime.fromtimestamp(int(row["b_epoch"]), tz=timezone.utc))
            if b_iso not in buckets:
                buckets[b_iso] = {"bucket": b_iso, "critical": 0, "high": 0, "medium": 0, "low": 0}
            if sev in buckets[b_iso]:
                buckets[b_iso][sev] += cnt

            did = str(row["device_id"])
            counts = dev_events.setdefault(
                did, {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
            )
            if sev in counts:
                counts[sev] += cnt
            counts["total"] += cnt

        open_alerts = [self._row_to_alert(r) for r in open_alert_rows]
        dev_alerts: dict[str, dict[str, int]] = {}
        for alert in open_alerts:
            ac = dev_alerts.setdefault(
                alert.device_id, {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
            )
            ac[str(alert.severity)] += 1
            ac["total"] += 1

        devices_by_id = {r["id"]: self._row_to_device(r) for r in device_rows}
        by_status = {"Online": 0, "Delayed": 0, "Offline": 0, "Revoked": 0}
        by_os: dict[str, dict[str, int]] = {}
        for dev in devices_by_id.values():
            d_status, _ = compute_device_status(dev, check_now)
            by_status[d_status] += 1
            os_bucket = by_os.setdefault(
                str(dev["os"]),
                {"total": 0, "Online": 0, "Delayed": 0, "Offline": 0, "Revoked": 0},
            )
            os_bucket["total"] += 1
            os_bucket[d_status] += 1

        all_device_ids = set(devices_by_id) | set(dev_events) | set(dev_alerts)
        top_devices: list[dict[str, Any]] = []
        for did in all_device_ids:
            evc = dev_events.get(did, {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0})
            alc = dev_alerts.get(did, {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0})
            if evc["total"] == 0 and alc["total"] == 0:
                continue
            dev_info = devices_by_id.get(did)
            top_devices.append(
                {
                    "device_id": did,
                    "hostname": dev_info["hostname"] if dev_info else did,
                    "os": dev_info["os"] if dev_info else "unknown",
                    "open_alerts": alc["total"],
                    "critical": evc["critical"],
                    "high": evc["high"],
                    "medium": evc["medium"],
                    "low": evc["low"],
                    "total_events": evc["total"],
                    "_rank": (
                        alc["critical"],
                        alc["high"],
                        alc["total"],
                        evc["critical"],
                        evc["high"],
                        evc["total"],
                    ),
                }
            )
        top_devices.sort(key=lambda item: item["_rank"], reverse=True)
        for item in top_devices:
            item.pop("_rank", None)

        latest_alerts = [
            a.model_dump(mode="json")
            for a in open_alerts
            if a.severity in {Severity.CRITICAL, Severity.HIGH}
        ][:10]

        return {
            "from": _format_utc_iso(time_from),
            "to": _format_utc_iso(time_to),
            "severity_counts": severity_counts,
            "previous_severity_counts": previous_severity_counts,
            "events_over_time": list(buckets.values()),
            "top_devices": top_devices[:10],
            "device_health": {"by_status": by_status, "by_os": by_os},
            "latest_alerts": latest_alerts,
        }

    # --- Alerts ---

    def _upsert_alert_locked(self, alert: Alert, *, preserve_triage: bool = False) -> None:
        """Insert or update an alert; preserve_triage keeps stored analyst fields on update."""
        triage_sql = (
            ""
            if preserve_triage
            else """
                status = excluded.status,
                assignee = excluded.assignee,
                version = excluded.version,
                history_json = excluded.history_json,
                reason = excluded.reason,"""
        )
        self._conn.execute(
            f"""
            INSERT INTO alerts (
                id, tenant_id, rule_id, title, severity, status, device_id, group_key, user,
                count, first_seen, last_seen, assignee, version,
                history_json, attack_ids_json, event_ids_json,
                device_hostname, device_os, target_user, reason, notify, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET {triage_sql}
                severity = excluded.severity,
                count = excluded.count,
                first_seen = excluded.first_seen,
                last_seen = excluded.last_seen,
                event_ids_json = excluded.event_ids_json,
                notify = excluded.notify,
                metadata_json = excluded.metadata_json
            """,
            (
                alert.alert_id,
                alert.tenant_id,
                alert.rule_id,
                alert.rule_title,
                str(alert.severity),
                str(alert.status),
                alert.device_id,
                alert.group_key,
                alert.user,
                alert.count,
                _format_utc_iso(alert.first_seen),
                _format_utc_iso(alert.last_seen),
                alert.assignee,
                alert.version,
                json.dumps([h.model_dump(mode="json") for h in alert.history]),
                json.dumps(alert.attack_ids),
                json.dumps(alert.event_ids),
                alert.device_hostname,
                str(alert.device_os),
                alert.target_user,
                alert.reason,
                1 if alert.notify else 0,
                json.dumps(alert.metadata),
            ),
        )

    def upsert_alert(self, alert: Alert) -> None:
        with self._lock:
            self._upsert_alert_locked(alert)
            self._conn.commit()

    def get_alert(self, alert_id: str, *, tenant_id: str | None = None) -> Alert | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM alerts WHERE id = ? AND tenant_id = ?", (alert_id, tenant_id)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return self._row_to_alert(row) if row is not None else None

    def list_alerts(
        self, *, device_id: str | None = None, tenant_id: str | None = None
    ) -> list[Alert]:
        clauses: list[str] = []
        params: list[Any] = []
        if device_id is not None:
            clauses.append("device_id = ?")
            params.append(device_id)
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM alerts {where_sql} ORDER BY last_seen DESC", tuple(params)
            ).fetchall()
        return [self._row_to_alert(r) for r in rows]

    def list_alerts_by_ids(
        self, alert_ids: Sequence[str], *, tenant_id: str | None = None
    ) -> list[Alert]:
        if not alert_ids:
            return []
        placeholders = ",".join("?" for _ in alert_ids)
        sql = f"SELECT * FROM alerts WHERE id IN ({placeholders})"
        params: list[Any] = list(alert_ids)
        if tenant_id is not None:
            sql += " AND tenant_id = ?"
            params.append(tenant_id)
        sql += " ORDER BY first_seen ASC, id ASC"
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_alert(r) for r in rows]

    def query_alerts(
        self,
        *,
        tenant_id: str | None = None,
        severity: Severity | None = None,
        status: AlertStatus | None = None,
        device_id: str | None = None,
    ) -> tuple[list[Alert], dict[str, int]]:
        """List filtered alerts alongside per-severity counts."""
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(str(status))
        if device_id:
            clauses.append("device_id = ?")
            params.append(device_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM alerts {where_sql} ORDER BY last_seen DESC",
                tuple(params),
            ).fetchall()
        matching = [self._row_to_alert(r) for r in rows]
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for alert in matching:
            counts[str(alert.severity)] += 1
        if severity is not None:
            matching = [a for a in matching if a.severity == severity]
        return matching, counts

    def update_alert(
        self,
        alert_id: str,
        *,
        tenant_id: str | None = None,
        version: int,
        status: AlertStatus | None = None,
        assignee: str | None = None,
        reason: str | None = None,
        actor: str = "system",
        now: datetime | None = None,
    ) -> Alert | None:
        """Optimistically update an alert, append immutable history, and write an audit entry."""
        ts = _utc_now(now)
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM alerts WHERE id = ? AND tenant_id = ?", (alert_id, tenant_id)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if row is None:
                return None
            alert = self._row_to_alert(row)
            if alert.version != version:
                raise AlertConflictError(
                    f"version conflict for {alert_id}: expected {alert.version}, got {version}"
                )
            next_status = status or alert.status
            clean_reason = reason.strip() if reason is not None else None
            if next_status in {AlertStatus.CLOSED, AlertStatus.FALSE_POSITIVE} and not clean_reason:
                raise AlertValidationError(
                    "reason is required when closing or marking false_positive"
                )
            alert.status = next_status
            if assignee is not None:
                alert.assignee = assignee.strip() or None
            if clean_reason is not None:
                alert.reason = clean_reason
            alert.version += 1
            alert.history.append(
                AlertHistoryEntry(
                    timestamp=ts,
                    actor=actor,
                    status=alert.status,
                    assignee=alert.assignee,
                    reason=clean_reason,
                )
            )
            self._upsert_alert_locked(alert)
            self._append_audit_locked(
                ts_iso=_format_utc_iso(ts),
                actor=actor,
                action="alert.update",
                target=alert_id,
                details={
                    "version": alert.version,
                    "status": str(alert.status),
                    "assignee": alert.assignee,
                    "reason": clean_reason,
                },
                tenant_id=alert.tenant_id,
            )
            self._conn.commit()
            return alert

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> Alert:
        keys = row.keys()
        return Alert(
            alert_id=row["id"],
            tenant_id=row["tenant_id"] if "tenant_id" in keys else "default",
            rule_id=row["rule_id"],
            rule_title=row["title"],
            attack_ids=json.loads(row["attack_ids_json"]),
            severity=Severity(row["severity"]),
            device_id=row["device_id"],
            device_hostname=row["device_hostname"],
            device_os=DeviceOS(row["device_os"]),
            user=row["user"],
            target_user=row["target_user"],
            group_key=row["group_key"],
            count=row["count"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            status=AlertStatus(row["status"]),
            assignee=row["assignee"],
            reason=row["reason"],
            version=row["version"],
            event_ids=json.loads(row["event_ids_json"]),
            notify=bool(row["notify"]),
            history=[AlertHistoryEntry.model_validate(h) for h in json.loads(row["history_json"])],
            metadata=json.loads(row["metadata_json"]) if "metadata_json" in keys and row["metadata_json"] else {},
        )

    # --- Rules ---

    def list_rules(self, *, tenant_id: str | None = None) -> list[Rule]:
        with self._lock:
            if tenant_id is not None:
                rows = self._conn.execute(
                    "SELECT rule_json FROM rules WHERE tenant_id = ? OR (builtin = 1 AND tenant_id = 'default') ORDER BY id ASC",
                    (tenant_id,),
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT rule_json FROM rules ORDER BY id ASC").fetchall()
        return [Rule.model_validate_json(r["rule_json"]) for r in rows]

    def get_rule(self, rule_id: str, *, tenant_id: str | None = None) -> Rule | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT rule_json FROM rules WHERE id = ? AND (tenant_id = ? OR (builtin = 1 AND tenant_id = 'default'))",
                    (rule_id, tenant_id),
                ).fetchone()
            else:
                row = self._conn.execute("SELECT rule_json FROM rules WHERE id = ?", (rule_id,)).fetchone()
        return Rule.model_validate_json(row["rule_json"]) if row is not None else None

    def get_rule_owner(self, rule_id: str) -> tuple[str, bool] | None:
        """Return (tenant_id, builtin) for the row holding a rule ID, or None if it is free."""
        with self._lock:
            row = self._conn.execute(
                "SELECT tenant_id, builtin FROM rules WHERE id = ?", (rule_id,)
            ).fetchone()
        return (str(row["tenant_id"]), bool(row["builtin"])) if row is not None else None

    def upsert_rule(self, rule: Rule, *, now: datetime | None = None) -> None:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            self._assert_tenant_owns_locked("rules", rule.id, rule.tenant_id)
            self._conn.execute(
                """
                INSERT INTO rules (id, tenant_id, title, version, status, severity, builtin, rule_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    title = excluded.title,
                    version = excluded.version,
                    status = excluded.status,
                    severity = excluded.severity,
                    rule_json = excluded.rule_json,
                    updated_at = excluded.updated_at
                """,
                (
                    rule.id,
                    rule.tenant_id,
                    rule.title,
                    rule.version,
                    str(rule.status),
                    str(rule.severity),
                    1 if rule.builtin else 0,
                    rule.model_dump_json(),
                    ts_iso,
                ),
            )
            self._rules_version += 1
            self._conn.commit()

    # --- Users, MFA challenges, and sessions ---

    def get_user(self, username: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
        return dict(row) if row is not None else None

    def create_user(
        self,
        username: str,
        password_hash: str,
        role: str,
        totp_secret: str,
        *,
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO users (username, tenant_id, password_hash, role, totp_secret, failed_attempts, locked_until)
                VALUES (?, ?, ?, ?, ?, 0, NULL)
                """,
                (username, tenant_id, password_hash, role, totp_secret),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
        return dict(row)

    def ensure_user(
        self,
        username: str,
        password_hash: str,
        role: str,
        totp_secret: str,
        *,
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            if row is not None:
                return dict(row)
            return self.create_user(username, password_hash, role, totp_secret, tenant_id=tenant_id)

    def record_user_login_failure(
        self,
        username: str,
        *,
        max_attempts: int = 5,
        lockout_seconds: int = 900,
        now: datetime | None = None,
    ) -> tuple[int, str | None]:
        ts = _utc_now(now)
        with self._lock:
            row = self._conn.execute(
                "SELECT failed_attempts, locked_until FROM users WHERE username = ?", (username,)
            ).fetchone()
            if row is None:
                return 0, None
            # An expired lockout starts a fresh count; otherwise one typo would re-lock the account.
            lock_expired = bool(row["locked_until"]) and _normalize_utc(row["locked_until"]) <= ts
            attempts = 1 if lock_expired else int(row["failed_attempts"]) + 1
            locked_until = (
                _format_utc_iso(ts + timedelta(seconds=lockout_seconds))
                if attempts >= max_attempts
                else None
            )
            self._conn.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE username = ?",
                (attempts, locked_until, username),
            )
            self._conn.commit()
            return attempts, locked_until

    def reset_user_login_failures(self, username: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?",
                (username,),
            )
            self._conn.commit()

    def list_users(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """List users without secrets (never returns password_hash or totp_secret)."""
        cols = "username, tenant_id, role, failed_attempts, locked_until"
        with self._lock:
            if tenant_id is not None:
                rows = self._conn.execute(
                    f"SELECT {cols} FROM users WHERE tenant_id = ? ORDER BY username ASC",
                    (tenant_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    f"SELECT {cols} FROM users ORDER BY username ASC"
                ).fetchall()
        return [dict(r) for r in rows]

    def count_users_with_roles(self, roles: tuple[str, ...]) -> int:
        """Count users holding any of the given roles (used to prevent admin lock-out)."""
        if not roles:
            return 0
        placeholders = ",".join("?" for _ in roles)
        with self._lock:
            return int(
                self._conn.execute(
                    f"SELECT COUNT(*) FROM users WHERE role IN ({placeholders})", roles
                ).fetchone()[0]
            )

    def update_user(
        self,
        username: str,
        *,
        role: str | None = None,
        password_hash: str | None = None,
        totp_secret: str | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Update a user's role, password, or TOTP secret. Returns public fields, or None."""
        sets: list[str] = []
        params: list[Any] = []
        if role is not None:
            sets.append("role = ?")
            params.append(role)
        if password_hash is not None:
            sets.append("password_hash = ?")
            params.append(password_hash)
        if totp_secret is not None:
            sets.append("totp_secret = ?")
            params.append(totp_secret)
        with self._lock:
            if tenant_id is not None:
                guard = self._conn.execute(
                    "SELECT 1 FROM users WHERE username = ? AND tenant_id = ?",
                    (username, tenant_id),
                ).fetchone()
                if guard is None:
                    return None
            if sets:
                where = "username = ?"
                where_params = [*params, username]
                if tenant_id is not None:
                    where += " AND tenant_id = ?"
                    where_params.append(tenant_id)
                cur = self._conn.execute(
                    f"UPDATE users SET {', '.join(sets)} WHERE {where}", tuple(where_params)
                )
                if cur.rowcount == 0:
                    return None
                self._conn.commit()
            row = self._conn.execute(
                "SELECT username, tenant_id, role, failed_attempts, locked_until "
                "FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        return dict(row) if row is not None else None

    def delete_user(self, username: str, *, tenant_id: str | None = None) -> bool:
        """Delete a user and invalidate their sessions. Returns True if a row was removed."""
        with self._lock:
            if tenant_id is not None:
                cur = self._conn.execute(
                    "DELETE FROM users WHERE username = ? AND tenant_id = ?", (username, tenant_id)
                )
            else:
                cur = self._conn.execute("DELETE FROM users WHERE username = ?", (username,))
            removed = cur.rowcount > 0
            if removed:
                self._conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
                self._conn.execute("DELETE FROM mfa_challenges WHERE username = ?", (username,))
            self._conn.commit()
        return removed

    def create_mfa_challenge(
        self,
        challenge_hash: str,
        username: str,
        role: str,
        *,
        tenant_id: str = "default",
        ttl_seconds: int = 300,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts = _utc_now(now)
        ts_iso = _format_utc_iso(ts)
        exp_iso = _format_utc_iso(ts + timedelta(seconds=ttl_seconds))
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO mfa_challenges (challenge_hash, tenant_id, username, role, created_at, expires_at, used_at)
                VALUES (?, ?, ?, ?, ?, ?, NULL)
                """,
                (challenge_hash, tenant_id, username, role, ts_iso, exp_iso),
            )
            self._conn.commit()
        return {
            "challenge_hash": challenge_hash,
            "tenant_id": tenant_id,
            "username": username,
            "role": role,
            "created_at": ts_iso,
            "expires_at": exp_iso,
            "used_at": None,
        }

    def get_mfa_challenge(self, challenge_hash: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM mfa_challenges WHERE challenge_hash = ?", (challenge_hash,)
            ).fetchone()
        return dict(row) if row is not None else None

    def consume_mfa_challenge(self, challenge_hash: str, *, now: datetime | None = None) -> bool:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            cur = self._conn.execute(
                "UPDATE mfa_challenges SET used_at = ? WHERE challenge_hash = ? AND used_at IS NULL",
                (ts_iso, challenge_hash),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def create_session(
        self,
        session_id_hash: str,
        username: str,
        role: str,
        csrf_token: str,
        *,
        tenant_id: str = "default",
        max_seconds: int = 28800,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts = _utc_now(now)
        ts_iso = _format_utc_iso(ts)
        exp_iso = _format_utc_iso(ts + timedelta(seconds=max_seconds))
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO sessions
                    (session_id_hash, tenant_id, username, role, csrf_token, created_at, last_active_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (session_id_hash, tenant_id, username, role, csrf_token, ts_iso, ts_iso, exp_iso),
            )
            self._conn.commit()
        return {
            "session_id_hash": session_id_hash,
            "tenant_id": tenant_id,
            "username": username,
            "role": role,
            "csrf_token": csrf_token,
            "created_at": ts_iso,
            "last_active_at": ts_iso,
            "expires_at": exp_iso,
        }

    def get_session(self, session_id_hash: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM sessions WHERE session_id_hash = ?", (session_id_hash,)
            ).fetchone()
        return dict(row) if row is not None else None

    def touch_session(self, session_id_hash: str, *, now: datetime | None = None) -> None:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            self._conn.execute(
                "UPDATE sessions SET last_active_at = ? WHERE session_id_hash = ?",
                (ts_iso, session_id_hash),
            )
            self._conn.commit()

    def delete_session(self, session_id_hash: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM sessions WHERE session_id_hash = ?", (session_id_hash,)
            )
            self._conn.commit()
            return cur.rowcount == 1

    # --- Append-only audit logs ---

    def _append_audit_locked(
        self,
        *,
        ts_iso: str,
        actor: str,
        action: str,
        target: str | None = None,
        details: dict[str, Any] | None = None,
        tenant_id: str = "default",
    ) -> int:
        details_json = json.dumps(_sanitize_details(details))
        last_row = self._conn.execute(
            "SELECT id, entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        seq_row = self._conn.execute(
            "SELECT seq FROM sqlite_sequence WHERE name = 'audit_logs'"
        ).fetchone()
        max_id = int(last_row["id"]) if last_row is not None else 0
        seq_id = int(seq_row["seq"]) if seq_row is not None else 0
        next_id = max(max_id, seq_id) + 1
        prev_hash = str(last_row["entry_hash"] or "") if last_row is not None else "GENESIS"
        if last_row is not None and not prev_hash:
            prev_hash = "GENESIS"
        entry_hash = compute_audit_entry_hash(
            row_id=next_id,
            tenant_id=tenant_id,
            timestamp=ts_iso,
            actor=actor,
            action=action,
            target=target,
            details_json=details_json,
            prev_hash=prev_hash,
        )
        cur = self._conn.execute(
            """
            INSERT INTO audit_logs (
                id, tenant_id, timestamp, actor, action, target, details_json, prev_hash, entry_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (next_id, tenant_id, ts_iso, actor, action, target, details_json, prev_hash, entry_hash),
        )
        return int(cur.lastrowid)

    def append_audit_log(
        self,
        *,
        actor: str,
        action: str,
        target: str | None = None,
        details: dict[str, Any] | None = None,
        tenant_id: str = "default",
        now: datetime | None = None,
    ) -> int:
        """Append an immutable hash-chained audit log record (redacting secret keys if present)."""
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            row_id = self._append_audit_locked(
                ts_iso=ts_iso,
                actor=actor,
                action=action,
                target=target,
                details=details,
                tenant_id=tenant_id,
            )
            self._conn.commit()
            return row_id

    def list_audit_logs(
        self, limit: int = 100, *, tenant_id: str | None = None
    ) -> list[dict[str, Any]]:
        with self._lock:
            if tenant_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM audit_logs WHERE tenant_id = ? ORDER BY id DESC LIMIT ?",
                    (tenant_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
        return [
            {
                "id": r["id"],
                "tenant_id": r["tenant_id"],
                "timestamp": r["timestamp"],
                "actor": r["actor"],
                "action": r["action"],
                "target": r["target"],
                "details": json.loads(r["details_json"]),
                "prev_hash": str(r["prev_hash"] or ""),
                "entry_hash": str(r["entry_hash"] or ""),
            }
            for r in rows
        ]

    def verify_audit_log_chain(self, *, tenant_id: str | None = None) -> dict[str, Any]:
        """Verify SHA-256 hash chaining across audit_logs and pinpoint any tampered row IDs."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_logs ORDER BY id ASC"
            ).fetchall()
            trig_rows = self._conn.execute(
                """
                SELECT name FROM sqlite_master
                WHERE type = 'trigger' AND name IN ('audit_logs_no_update', 'audit_logs_no_delete')
                """
            ).fetchall()
        triggers_present = len(trig_rows) == 2

        expected_prev = "GENESIS"
        tampered_ids: list[int] = []
        broken_links: list[dict[str, Any]] = []
        tenant_entries = 0
        head_hash: str | None = None

        for row in rows:
            rid = int(row["id"])
            row_tid = str(row["tenant_id"] or "default")
            if tenant_id is None or row_tid == tenant_id:
                tenant_entries += 1
            stored_prev = str(row["prev_hash"] or "")
            stored_hash = str(row["entry_hash"] or "")
            computed_hash = compute_audit_entry_hash(
                row_id=rid,
                tenant_id=row_tid,
                timestamp=str(row["timestamp"]),
                actor=str(row["actor"]),
                action=str(row["action"]),
                target=row["target"],
                details_json=str(row["details_json"]),
                prev_hash=stored_prev,
            )
            if stored_prev != expected_prev:
                tampered_ids.append(rid)
                broken_links.append(
                    {
                        "id": rid,
                        "reason": "chain_link_mismatch",
                        "expected_prev_hash": expected_prev,
                        "stored_prev_hash": stored_prev,
                    }
                )
            if not stored_hash or stored_hash != computed_hash:
                tampered_ids.append(rid)
                broken_links.append(
                    {
                        "id": rid,
                        "reason": "hash_mismatch",
                        "expected_hash": computed_hash,
                        "stored_hash": stored_hash,
                    }
                )
            expected_prev = stored_hash or computed_hash
            head_hash = stored_hash or None

        return {
            "valid": len(broken_links) == 0,
            "checked_entries": len(rows),
            "tenant_entries": tenant_entries,
            "genesis_hash": "GENESIS",
            "head_hash": head_hash,
            "tampered_ids": sorted(set(tampered_ids)),
            "broken_links": broken_links,
            "triggers_present": triggers_present,
        }

    # --- Dead-letter queue ---

    def _insert_dead_letter_locked(
        self,
        *,
        ts_iso: str,
        device_id: str,
        source_tag: str,
        reason: str,
        raw_record: str,
        tenant_id: str = "default",
    ) -> int:
        cur = self._conn.execute(
            """
            INSERT INTO dead_letters (tenant_id, received_at, device_id, source_tag, reason, raw_record)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (tenant_id, ts_iso, device_id, source_tag, reason, raw_record),
        )
        return int(cur.lastrowid)

    def insert_dead_letter(
        self,
        *,
        device_id: str,
        source_tag: str,
        reason: str,
        raw_record: str,
        tenant_id: str = "default",
        received_at: datetime | None = None,
    ) -> int:
        ts_iso = _format_utc_iso(_utc_now(received_at))
        with self._lock:
            row_id = self._insert_dead_letter_locked(
                ts_iso=ts_iso,
                device_id=device_id,
                source_tag=source_tag,
                reason=reason,
                raw_record=raw_record,
                tenant_id=tenant_id,
            )
            self._conn.commit()
            return row_id

    def persist_ingest_batch(
        self,
        *,
        events: Sequence[NormalizedEvent],
        alerts: Sequence[Alert],
        dead_letters: Sequence[DeadLetterRecord],
        received_at: datetime | None = None,
        tenant_id: str = "default",
        asset_touch: dict[str, Any] | None = None,
    ) -> int:
        """Atomically persist normalised events (deduped), alerts, dead letters, and asset discovery."""
        ts_iso = _format_utc_iso(_utc_now(received_at))
        inserted = 0
        with self._lock:
            try:
                for event in events:
                    if self._insert_event_locked(event):
                        inserted += 1
                for alert in alerts:
                    self._upsert_alert_locked(alert, preserve_triage=True)
                for dl in dead_letters:
                    raw_text = (
                        dl.raw
                        if isinstance(dl.raw, str)
                        else json.dumps(dl.raw, separators=(",", ":"), ensure_ascii=False, default=str)
                    )
                    self._insert_dead_letter_locked(
                        ts_iso=ts_iso,
                        device_id=dl.device_id,
                        source_tag=dl.source_tag,
                        reason=dl.reason,
                        raw_record=raw_text,
                        tenant_id=tenant_id,
                    )
                if asset_touch is not None:
                    self._touch_or_discover_asset_locked(**asset_touch, ts_iso=ts_iso)
                self._conn.commit()
            except Exception:
                try:
                    self._conn.rollback()
                except sqlite3.Error:
                    pass
                raise
        return inserted

    def list_dead_letters(
        self, limit: int = 100, *, tenant_id: str | None = None
    ) -> list[dict[str, Any]]:
        with self._lock:
            if tenant_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM dead_letters WHERE tenant_id = ? ORDER BY id DESC LIMIT ?",
                    (tenant_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM dead_letters ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
        return [dict(r) for r in rows]

    # --- Asset Inventory & Criticality (F5.3) ---

    @staticmethod
    def _row_to_asset(row: sqlite3.Row) -> dict[str, Any]:
        raw_meta = row["dpdp_metadata_json"] if "dpdp_metadata_json" in row.keys() else "{}"
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "hostname": row["hostname"],
            "ips": json.loads(row["ips_json"] or "[]"),
            "owner": row["owner"],
            "os": row["os"],
            "asset_type": row["asset_type"],
            "environment": row["environment"],
            "criticality": int(row["criticality"]),
            "tags": json.loads(row["tags_json"] or "[]"),
            "holds_personal_data": bool(row["holds_personal_data"]),
            "dpdp_metadata": json.loads(raw_meta or "{}"),
            "is_known": bool(row["is_known"]),
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
        }

    def _touch_or_discover_asset_locked(
        self,
        *,
        tenant_id: str,
        hostname: str,
        os: str = "unknown",
        asset_type: str = "server",
        is_crown_jewel: bool = False,
        ts_iso: str,
    ) -> None:
        existing = self._conn.execute(
            "SELECT * FROM assets WHERE tenant_id = ? AND LOWER(hostname) = LOWER(?)",
            (tenant_id, hostname),
        ).fetchone()
        if existing is not None:
            self._conn.execute(
                """
                UPDATE assets
                SET last_seen = ?,
                    os = CASE WHEN os = 'unknown' THEN ? ELSE os END
                WHERE id = ?
                """,
                (ts_iso, os, existing["id"]),
            )
            return
        aid = f"ast-{uuid4().hex[:12]}"
        self._conn.execute(
            """
            INSERT INTO assets (
                id, tenant_id, hostname, ips_json, owner, os, asset_type, environment,
                criticality, tags_json, holds_personal_data, is_known, first_seen, last_seen
            ) VALUES (?, ?, ?, '[]', NULL, ?, ?, 'prod', ?, '[]', 0, 0, ?, ?)
            """,
            (
                aid,
                tenant_id,
                hostname,
                os,
                asset_type,
                4 if is_crown_jewel else 3,
                ts_iso,
                ts_iso,
            ),
        )

    def find_asset_for_device(self, tenant_id: str, hostname: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM assets WHERE tenant_id = ? AND LOWER(hostname) = LOWER(?)",
                (tenant_id, hostname),
            ).fetchone()
        return self._row_to_asset(row) if row is not None else None

    def upsert_asset(
        self,
        *,
        tenant_id: str = "default",
        hostname: str,
        ips: Sequence[str] | None = None,
        owner: str | None = None,
        os: str = "unknown",
        asset_type: str = "server",
        environment: str = "prod",
        criticality: int = 3,
        tags: Sequence[str] | None = None,
        holds_personal_data: bool = False,
        dpdp_metadata: dict[str, Any] | None = None,
        is_known: bool = True,
        asset_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        clean_tags = [str(t).strip() for t in (tags or []) if str(t).strip()]
        clean_ips = [str(ip).strip() for ip in (ips or []) if str(ip).strip()]
        has_pii = bool(
            holds_personal_data
            or any(t.lower() in {"personal-data", "pii", "dpdp"} for t in clean_tags)
        )
        crit = max(1, min(5, int(criticality)))
        meta_json = json.dumps(dpdp_metadata or {})
        with self._lock:
            existing = self._conn.execute(
                "SELECT * FROM assets WHERE tenant_id = ? AND LOWER(hostname) = LOWER(?)",
                (tenant_id, hostname),
            ).fetchone()
            if existing is not None:
                aid = existing["id"]
                resolved_meta = (
                    meta_json
                    if dpdp_metadata is not None
                    else str(existing["dpdp_metadata_json"] or "{}")
                )
                self._conn.execute(
                    """
                    UPDATE assets
                    SET hostname = ?, ips_json = ?, owner = ?, os = ?, asset_type = ?,
                        environment = ?, criticality = ?, tags_json = ?,
                        holds_personal_data = ?, dpdp_metadata_json = ?, is_known = ?, last_seen = ?
                    WHERE id = ?
                    """,
                    (
                        hostname,
                        json.dumps(clean_ips),
                        owner,
                        os,
                        asset_type,
                        environment,
                        crit,
                        json.dumps(clean_tags),
                        1 if has_pii else 0,
                        resolved_meta,
                        1 if is_known else 0,
                        ts_iso,
                        aid,
                    ),
                )
            else:
                aid = asset_id or f"ast-{uuid4().hex[:12]}"
                self._conn.execute(
                    """
                    INSERT INTO assets (
                        id, tenant_id, hostname, ips_json, owner, os, asset_type, environment,
                        criticality, tags_json, holds_personal_data, dpdp_metadata_json, is_known, first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        aid,
                        tenant_id,
                        hostname,
                        json.dumps(clean_ips),
                        owner,
                        os,
                        asset_type,
                        environment,
                        crit,
                        json.dumps(clean_tags),
                        1 if has_pii else 0,
                        meta_json,
                        1 if is_known else 0,
                        ts_iso,
                        ts_iso,
                    ),
                )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM assets WHERE id = ?", (aid,)).fetchone()
            return self._row_to_asset(row)

    def get_asset(self, asset_id: str, *, tenant_id: str | None = None) -> dict[str, Any] | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM assets WHERE id = ? AND tenant_id = ?", (asset_id, tenant_id)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
        return self._row_to_asset(row) if row is not None else None

    def list_assets(
        self,
        *,
        tenant_id: str | None = None,
        unknown_only: bool = False,
        environment: str | None = None,
        asset_type: str | None = None,
        min_criticality: int | None = None,
        q: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if unknown_only:
            clauses.append("is_known = 0")
        if environment:
            clauses.append("LOWER(environment) = LOWER(?)")
            params.append(environment)
        if asset_type:
            clauses.append("LOWER(asset_type) = LOWER(?)")
            params.append(asset_type)
        if min_criticality is not None:
            clauses.append("criticality >= ?")
            params.append(int(min_criticality))
        if q:
            pat = f"%{_escape_like(q.lower())}%"
            clauses.append(
                "(LOWER(hostname) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(owner, '')) LIKE ? ESCAPE '\\' OR LOWER(tags_json) LIKE ? ESCAPE '\\')"
            )
            params.extend([pat, pat, pat])
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM assets {where_sql} ORDER BY criticality DESC, hostname ASC",
                tuple(params),
            ).fetchall()
        return [self._row_to_asset(r) for r in rows]

    def update_asset(
        self,
        asset_id: str,
        *,
        tenant_id: str | None = None,
        updates: dict[str, Any],
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM assets WHERE id = ? AND tenant_id = ?", (asset_id, tenant_id)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
            if row is None:
                return None
            current = self._row_to_asset(row)
            merged = {**current, **{k: v for k, v in updates.items() if v is not None}}
            crit = max(1, min(5, int(merged["criticality"])))
            tags = [str(t).strip() for t in merged["tags"] if str(t).strip()]
            has_pii = bool(
                merged["holds_personal_data"]
                or any(t.lower() in {"personal-data", "pii", "dpdp"} for t in tags)
            )
            self._conn.execute(
                """
                UPDATE assets
                SET hostname = ?, ips_json = ?, owner = ?, os = ?, asset_type = ?,
                    environment = ?, criticality = ?, tags_json = ?,
                    holds_personal_data = ?, dpdp_metadata_json = ?, is_known = ?, last_seen = ?
                WHERE id = ?
                """,
                (
                    merged["hostname"],
                    json.dumps(list(merged["ips"])),
                    merged["owner"],
                    merged["os"],
                    merged["asset_type"],
                    merged["environment"],
                    crit,
                    json.dumps(tags),
                    1 if has_pii else 0,
                    json.dumps(merged.get("dpdp_metadata") or {}),
                    1 if merged["is_known"] else 0,
                    ts_iso,
                    asset_id,
                ),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
            return self._row_to_asset(updated)

    def get_asset_context_summary(self, asset: dict[str, Any]) -> dict[str, Any]:
        tid = asset["tenant_id"]
        hostname = asset["hostname"]
        with self._lock:
            alert_rows = self._conn.execute(
                """
                SELECT * FROM alerts
                WHERE tenant_id = ? AND LOWER(device_hostname) = LOWER(?)
                ORDER BY last_seen DESC LIMIT 20
                """,
                (tid, hostname),
            ).fetchall()
            src_rows = self._conn.execute(
                """
                SELECT DISTINCT source
                FROM events
                WHERE tenant_id = ? AND device_id IN (
                    SELECT id FROM devices WHERE tenant_id = ? AND LOWER(hostname) = LOWER(?)
                )
                """,
                (tid, tid, hostname),
            ).fetchall()
        return {
            "alerts": [self._row_to_alert(r).model_dump(mode="json") for r in alert_rows],
            "log_sources": [str(r["source"]) for r in src_rows],
        }

    # --- Threat Intel IOCs & Connectors (F5.1) ---

    @staticmethod
    def _row_to_ioc(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "indicator_type": row["indicator_type"],
            "indicator": row["indicator"],
            "source": row["source"],
            "confidence": int(row["confidence"]),
            "tags": json.loads(row["tags_json"] or "[]"),
            "ttl_seconds": int(row["ttl_seconds"]),
            "expires_at": row["expires_at"],
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
        }

    def upsert_ioc(
        self,
        *,
        tenant_id: str = "default",
        indicator_type: str,
        indicator: str,
        source: str,
        confidence: int = 80,
        tags: Sequence[str] | None = None,
        ttl_seconds: int = 86400,
        expires_at: datetime | str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts = _utc_now(now)
        ts_iso = _format_utc_iso(ts)
        exp_iso = (
            _format_utc_iso(expires_at)
            if expires_at is not None
            else _format_utc_iso(ts + timedelta(seconds=ttl_seconds))
        )
        itype = indicator_type.strip().lower()
        ival = (
            indicator.strip().lower()
            if itype in {"domain", "hash", "sha256", "md5"}
            else indicator.strip()
        )
        conf = max(0, min(100, int(confidence)))
        clean_tags = [str(t).strip() for t in (tags or []) if str(t).strip()]
        iid = f"ioc-{uuid4().hex[:12]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO threat_intel_iocs (
                    id, tenant_id, indicator_type, indicator, source, confidence,
                    tags_json, ttl_seconds, expires_at, first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, indicator_type, indicator, source) DO UPDATE SET
                    confidence = MAX(threat_intel_iocs.confidence, excluded.confidence),
                    tags_json = excluded.tags_json,
                    ttl_seconds = excluded.ttl_seconds,
                    expires_at = excluded.expires_at,
                    last_seen = excluded.last_seen
                """,
                (
                    iid,
                    tenant_id,
                    itype,
                    ival,
                    source.strip(),
                    conf,
                    json.dumps(clean_tags),
                    int(ttl_seconds),
                    exp_iso,
                    ts_iso,
                    ts_iso,
                ),
            )
            self._intel_version += 1
            self._conn.commit()
            row = self._conn.execute(
                """
                SELECT * FROM threat_intel_iocs
                WHERE tenant_id = ? AND indicator_type = ? AND indicator = ? AND source = ?
                """,
                (tenant_id, itype, ival, source.strip()),
            ).fetchone()
            return self._row_to_ioc(row)

    def list_iocs(
        self,
        *,
        tenant_id: str | None = None,
        indicator_type: str | None = None,
        source: str | None = None,
        min_confidence: int | None = None,
        q: str | None = None,
        active_only: bool = False,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if indicator_type:
            clauses.append("indicator_type = ?")
            params.append(indicator_type.strip().lower())
        if source:
            clauses.append("LOWER(source) = LOWER(?)")
            params.append(source.strip())
        if min_confidence is not None:
            clauses.append("confidence >= ?")
            params.append(int(min_confidence))
        if q:
            pat = f"%{_escape_like(q.lower())}%"
            clauses.append("(LOWER(indicator) LIKE ? ESCAPE '\\' OR LOWER(source) LIKE ? ESCAPE '\\')")
            params.extend([pat, pat])
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM threat_intel_iocs {where_sql} ORDER BY confidence DESC, last_seen DESC",
                tuple(params),
            ).fetchall()
        items = [self._row_to_ioc(r) for r in rows]
        if active_only:
            check_now = _utc_now(now)
            items = [
                item
                for item in items
                if not item["expires_at"] or _normalize_utc(item["expires_at"]) > check_now
            ]
        return items

    def find_matching_iocs(
        self,
        *,
        tenant_id: str,
        indicator_type: str,
        indicator: str,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        check_now = _utc_now(now)
        itype = indicator_type.strip().lower()
        ival = (
            indicator.strip().lower()
            if itype in {"domain", "hash", "sha256", "md5"}
            else indicator.strip()
        )
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM threat_intel_iocs
                WHERE tenant_id = ? AND indicator_type = ? AND indicator = ?
                ORDER BY confidence DESC
                """,
                (tenant_id, itype, ival),
            ).fetchall()
        items = [self._row_to_ioc(r) for r in rows]
        return [
            item
            for item in items
            if not item["expires_at"] or _normalize_utc(item["expires_at"]) > check_now
        ]

    @staticmethod
    def _row_to_connector(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "provider": row["provider"],
            "enabled": bool(row["enabled"]),
            "api_key_enc": row["api_key_enc"],
            "base_url": row["base_url"],
            "rate_limit_per_min": int(row["rate_limit_per_min"]),
            "ttl_seconds": int(row["ttl_seconds"]),
            "config": json.loads(row["config_json"] or "{}"),
            "updated_at": row["updated_at"],
        }

    def upsert_intel_connector(
        self,
        *,
        tenant_id: str = "default",
        provider: str,
        enabled: bool = False,
        api_key_enc: str | None = None,
        clear_api_key: bool = False,
        base_url: str | None = None,
        rate_limit_per_min: int = 60,
        ttl_seconds: int = 3600,
        config: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        prov = provider.strip().lower()
        cid = f"con-{uuid4().hex[:12]}"
        with self._lock:
            existing = self._conn.execute(
                "SELECT api_key_enc FROM intel_connectors WHERE tenant_id = ? AND provider = ?",
                (tenant_id, prov),
            ).fetchone()
            effective_key = (
                None
                if clear_api_key
                else (
                    api_key_enc
                    if api_key_enc is not None
                    else (existing["api_key_enc"] if existing else None)
                )
            )
            self._conn.execute(
                """
                INSERT INTO intel_connectors (
                    id, tenant_id, provider, enabled, api_key_enc, base_url,
                    rate_limit_per_min, ttl_seconds, config_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, provider) DO UPDATE SET
                    enabled = excluded.enabled,
                    api_key_enc = excluded.api_key_enc,
                    base_url = excluded.base_url,
                    rate_limit_per_min = excluded.rate_limit_per_min,
                    ttl_seconds = excluded.ttl_seconds,
                    config_json = excluded.config_json,
                    updated_at = excluded.updated_at
                """,
                (
                    cid,
                    tenant_id,
                    prov,
                    1 if enabled else 0,
                    effective_key,
                    base_url,
                    int(rate_limit_per_min),
                    int(ttl_seconds),
                    json.dumps(config or {}),
                    ts_iso,
                ),
            )
            self._intel_version += 1
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM intel_connectors WHERE tenant_id = ? AND provider = ?",
                (tenant_id, prov),
            ).fetchone()
            return self._row_to_connector(row)

    def list_intel_connectors(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if tenant_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM intel_connectors WHERE tenant_id = ? ORDER BY provider ASC",
                    (tenant_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM intel_connectors ORDER BY tenant_id ASC, provider ASC"
                ).fetchall()
        return [self._row_to_connector(r) for r in rows]

    def get_intel_connector(self, tenant_id: str, provider: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM intel_connectors WHERE tenant_id = ? AND provider = ?",
                (tenant_id, provider.strip().lower()),
            ).fetchone()
        return self._row_to_connector(row) if row is not None else None

    def list_events_for_threat_map(
        self,
        *,
        tenant_id: str | None = None,
        since: datetime,
        until: datetime,
        severity: Severity | None = None,
        event_type: str | None = None,
        limit: int = 5000,
    ) -> list[dict[str, Any]]:
        clauses = ["src_ip IS NOT NULL", "event_time_sort >= ?", "event_time_sort <= ?"]
        params: list[Any] = [_sort_ts(since), _sort_ts(until)]
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if severity is not None:
            clauses.append("severity = ?")
            params.append(str(severity))
        if event_type:
            clauses.append("(LOWER(category) = LOWER(?) OR LOWER(action) = LOWER(?))")
            params.extend([event_type, event_type])
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT event_id, tenant_id, event_time, device_id, severity, src_ip, category, action, message
                FROM events
                WHERE {' AND '.join(clauses)}
                ORDER BY event_time_sort DESC
                LIMIT ?
                """,
                tuple(params),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Incidents & Entities & Explanations (F1.1, F1.2, F1.3) ---

    def _hydrate_incident_locked(self, row: sqlite3.Row) -> dict[str, Any]:
        inc = dict(row)
        inc_id = inc["id"]
        a_rows = self._conn.execute(
            "SELECT alert_id FROM incident_alerts WHERE incident_id = ? ORDER BY alert_id ASC",
            (inc_id,),
        ).fetchall()
        e_rows = self._conn.execute(
            "SELECT type, value FROM incident_entities WHERE incident_id = ? ORDER BY type ASC, value ASC",
            (inc_id,),
        ).fetchall()
        inc["alert_ids"] = [str(r["alert_id"]) for r in a_rows]
        inc["alert_count"] = len(inc["alert_ids"])
        inc["entities"] = [{"type": str(r["type"]), "value": str(r["value"])} for r in e_rows]
        return inc

    def get_incident(
        self, incident_id: str, *, tenant_id: str | None = None
    ) -> dict[str, Any] | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM incidents WHERE id = ? AND tenant_id = ?",
                    (incident_id, tenant_id),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT * FROM incidents WHERE id = ?", (incident_id,)
                ).fetchone()
            return self._hydrate_incident_locked(row) if row is not None else None

    def list_incidents(
        self,
        *,
        tenant_id: str | None = None,
        status: str | None = None,
        severity: str | None = None,
        q: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if status:
            clauses.append("status = ?")
            params.append(status.strip().lower())
        if severity:
            clauses.append("severity = ?")
            params.append(severity.strip().lower())
        if q:
            pat = f"%{_escape_like(q.lower())}%"
            clauses.append(
                "(LOWER(title) LIKE ? ESCAPE '\\' OR LOWER(story_text) LIKE ? ESCAPE '\\' OR LOWER(id) LIKE ? ESCAPE '\\')"
            )
            params.extend([pat, pat, pat])
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM incidents {where_sql} ORDER BY last_seen DESC, id DESC LIMIT ?",
                tuple(params),
            ).fetchall()
            return [self._hydrate_incident_locked(r) for r in rows]

    def list_open_incidents_with_entities(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM incidents WHERE tenant_id = ? AND status = 'open' ORDER BY last_seen DESC",
                (tenant_id,),
            ).fetchall()
            return [self._hydrate_incident_locked(r) for r in rows]

    def find_incident_id_for_alert(self, alert_id: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT incident_id FROM incident_alerts WHERE alert_id = ? LIMIT 1",
                (alert_id,),
            ).fetchone()
        return str(row["incident_id"]) if row is not None else None

    def _write_incident_locked(
        self,
        record: dict[str, Any],
        alert_ids: Sequence[str],
        entities: Sequence[tuple[str, str]],
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO incidents
                (id, tenant_id, title, severity, status, first_seen, last_seen, story_text, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                title = excluded.title,
                severity = excluded.severity,
                status = excluded.status,
                first_seen = excluded.first_seen,
                last_seen = excluded.last_seen,
                story_text = excluded.story_text,
                updated_at = excluded.updated_at
            """,
            (
                record["id"],
                record["tenant_id"],
                record["title"],
                str(record["severity"]),
                str(record.get("status") or "open"),
                record["first_seen"],
                record["last_seen"],
                record["story_text"],
                record["created_at"],
                record["updated_at"],
            ),
        )
        self._conn.execute("DELETE FROM incident_alerts WHERE incident_id = ?", (record["id"],))
        for aid in dict.fromkeys(alert_ids):
            self._conn.execute(
                "INSERT OR IGNORE INTO incident_alerts (incident_id, alert_id) VALUES (?, ?)",
                (record["id"], aid),
            )
        self._conn.execute("DELETE FROM incident_entities WHERE incident_id = ?", (record["id"],))
        for etype, eval_str in dict.fromkeys((str(t), str(v)) for t, v in entities if v):
            self._conn.execute(
                "INSERT OR IGNORE INTO incident_entities (incident_id, type, value) VALUES (?, ?, ?)",
                (record["id"], etype, eval_str),
            )

    def upsert_incident(
        self,
        record: dict[str, Any],
        alert_ids: Sequence[str],
        entities: Sequence[tuple[str, str]],
    ) -> dict[str, Any]:
        with self._lock:
            self._write_incident_locked(record, alert_ids, entities)
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM incidents WHERE id = ?", (record["id"],)).fetchone()
            return self._hydrate_incident_locked(row)

    def merge_incidents_tx(
        self,
        *,
        target_record: dict[str, Any],
        alert_ids: Sequence[str],
        entities: Sequence[tuple[str, str]],
        delete_ids: Sequence[str],
        actor: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            for sid in delete_ids:
                self._conn.execute("DELETE FROM incident_alerts WHERE incident_id = ?", (sid,))
                self._conn.execute("DELETE FROM incident_entities WHERE incident_id = ?", (sid,))
                self._conn.execute("DELETE FROM incidents WHERE id = ?", (sid,))
            self._write_incident_locked(target_record, alert_ids, entities)
            self._append_audit_locked(
                ts_iso=ts_iso,
                actor=actor,
                action="incident.merge",
                target=target_record["id"],
                details={"merged_ids": list(delete_ids), "alert_count": len(set(alert_ids))},
                tenant_id=target_record["tenant_id"],
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (target_record["id"],)
            ).fetchone()
            return self._hydrate_incident_locked(row)

    def split_incident_tx(
        self,
        *,
        source_record: dict[str, Any],
        source_alerts: Sequence[str],
        source_entities: Sequence[tuple[str, str]],
        new_record: dict[str, Any],
        new_alerts: Sequence[str],
        new_entities: Sequence[tuple[str, str]],
        actor: str,
        now: datetime | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            self._write_incident_locked(source_record, source_alerts, source_entities)
            self._write_incident_locked(new_record, new_alerts, new_entities)
            self._append_audit_locked(
                ts_iso=ts_iso,
                actor=actor,
                action="incident.split",
                target=source_record["id"],
                details={"new_incident_id": new_record["id"], "moved_alerts": list(new_alerts)},
                tenant_id=source_record["tenant_id"],
            )
            self._conn.commit()
            src_row = self._conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (source_record["id"],)
            ).fetchone()
            new_row = self._conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (new_record["id"],)
            ).fetchone()
            return self._hydrate_incident_locked(src_row), self._hydrate_incident_locked(new_row)

    def update_incident_status(
        self,
        incident_id: str,
        *,
        tenant_id: str | None = None,
        status: str | None = None,
        title: str | None = None,
        actor: str = "system",
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM incidents WHERE id = ? AND tenant_id = ?",
                    (incident_id, tenant_id),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT * FROM incidents WHERE id = ?", (incident_id,)
                ).fetchone()
            if row is None:
                return None
            next_status = status.strip().lower() if status else row["status"]
            next_title = title.strip() if title else row["title"]
            self._conn.execute(
                "UPDATE incidents SET status = ?, title = ?, updated_at = ? WHERE id = ?",
                (next_status, next_title, ts_iso, incident_id),
            )
            self._append_audit_locked(
                ts_iso=ts_iso,
                actor=actor,
                action="incident.update",
                target=incident_id,
                details={"status": next_status, "title": next_title},
                tenant_id=row["tenant_id"],
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            return self._hydrate_incident_locked(updated)

    def query_entity_records(
        self,
        entity_type: str,
        value: str,
        *,
        tenant_id: str | None = None,
        limit: int = 500,
    ) -> dict[str, Any]:
        """Gather events, alerts, incidents, assets, devices, and IOCs matching an entity."""
        etype = entity_type.strip().lower()
        val = value.strip()
        val_lower = val.lower()
        ev_clauses: list[str] = []
        ev_params: list[Any] = []
        al_clauses: list[str] = []
        al_params: list[Any] = []

        if tenant_id is not None:
            ev_clauses.append("tenant_id = ?")
            ev_params.append(tenant_id)
            al_clauses.append("tenant_id = ?")
            al_params.append(tenant_id)

        if etype == "ip":
            pat = f"%{_escape_like(val_lower)}%"
            ev_clauses.append("(src_ip = ? OR LOWER(raw) LIKE ? ESCAPE '\\')")
            ev_params.extend([val, pat])
            al_clauses.append(
                "(LOWER(metadata_json) LIKE ? ESCAPE '\\')"
            )
            al_params.append(pat)
        elif etype == "user":
            ev_clauses.append(
                "(LOWER(COALESCE(user, '')) = ? OR LOWER(COALESCE(json_extract(event_json, '$.target_user'), '')) = ?)"
            )
            ev_params.extend([val_lower, val_lower])
            al_clauses.append(
                "(LOWER(COALESCE(user, '')) = ? OR LOWER(COALESCE(target_user, '')) = ?)"
            )
            al_params.extend([val_lower, val_lower])
        elif etype == "host":
            ev_clauses.append(
                "(device_id = ? OR LOWER(COALESCE(json_extract(event_json, '$.device.hostname'), '')) = ?)"
            )
            ev_params.extend([val, val_lower])
            al_clauses.append("(device_id = ? OR LOWER(device_hostname) = ?)")
            al_params.extend([val, val_lower])
        else:  # domain or hash
            pat = f"%{_escape_like(val_lower)}%"
            ev_clauses.append(
                "(LOWER(message) LIKE ? ESCAPE '\\' OR LOWER(raw) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(json_extract(event_json, '$.object_name'), '')) LIKE ? ESCAPE '\\')"
            )
            ev_params.extend([pat, pat, pat])
            al_clauses.append("LOWER(metadata_json) LIKE ? ESCAPE '\\'")
            al_params.append(pat)

        ev_where = f"WHERE {' AND '.join(ev_clauses)}"
        al_where = f"WHERE {' AND '.join(al_clauses)}"

        with self._lock:
            ev_rows = self._conn.execute(
                f"SELECT event_json FROM events {ev_where} ORDER BY event_time_sort ASC, event_id ASC LIMIT ?",
                tuple([*ev_params, limit]),
            ).fetchall()
            events = [NormalizedEvent.model_validate_json(r["event_json"]) for r in ev_rows]
            ev_ids = {ev.event_id for ev in events}

            al_rows = self._conn.execute(
                f"SELECT * FROM alerts {al_where} ORDER BY first_seen ASC",
                tuple(al_params),
            ).fetchall()
            alerts_map: dict[str, Alert] = {
                str(r["id"]): self._row_to_alert(r) for r in al_rows
            }
            if ev_ids:
                # Include alerts referencing any matched event (e.g. IP present in event but not metadata)
                all_al_sql = "SELECT * FROM alerts"
                all_al_params: tuple[Any, ...] = ()
                if tenant_id is not None:
                    all_al_sql += " WHERE tenant_id = ?"
                    all_al_params = (tenant_id,)
                for row in self._conn.execute(all_al_sql, all_al_params).fetchall():
                    aid = str(row["id"])
                    if aid not in alerts_map:
                        a_eids = set(json.loads(row["event_ids_json"] or "[]"))
                        if a_eids & ev_ids:
                            alerts_map[aid] = self._row_to_alert(row)

            alerts = sorted(alerts_map.values(), key=lambda a: (a.first_seen, a.alert_id))

            # Matching incidents via incident_entities or linked alerts
            ent_sql = (
                "SELECT DISTINCT i.* FROM incidents i "
                "LEFT JOIN incident_entities ie ON i.id = ie.incident_id "
                "LEFT JOIN incident_alerts ia ON i.id = ia.incident_id "
                "WHERE "
            )
            inc_conds: list[str] = ["(ie.type = ? AND LOWER(ie.value) = ?)"]
            inc_params: list[Any] = [etype, val_lower]
            if etype == "host":
                inc_conds.append("(ie.type = 'device' AND ie.value = ?)")
                inc_params.append(val)
            if alerts_map:
                ph = ",".join("?" for _ in alerts_map)
                inc_conds.append(f"ia.alert_id IN ({ph})")
                inc_params.extend(alerts_map.keys())
            where_inc = f"({' OR '.join(inc_conds)})"
            if tenant_id is not None:
                where_inc += " AND i.tenant_id = ?"
                inc_params.append(tenant_id)
            inc_rows = self._conn.execute(
                f"{ent_sql}{where_inc} ORDER BY i.last_seen DESC",
                tuple(inc_params),
            ).fetchall()
            incidents = [self._hydrate_incident_locked(r) for r in inc_rows]

            # Matching assets & devices
            asset_rows = self._conn.execute(
                "SELECT * FROM assets" + (" WHERE tenant_id = ?" if tenant_id is not None else ""),
                (tenant_id,) if tenant_id is not None else (),
            ).fetchall()
            assets: list[dict[str, Any]] = []
            for r in asset_rows:
                a = self._row_to_asset(r)
                if etype == "host" and a["hostname"].lower() == val_lower:
                    assets.append(a)
                elif etype == "ip" and val in a["ips"]:
                    assets.append(a)
                elif etype == "user" and (a.get("owner") or "").lower() == val_lower:
                    assets.append(a)

            devices: list[dict[str, Any]] = []
            if etype == "host":
                dev_sql = "SELECT * FROM devices WHERE (id = ? OR LOWER(hostname) = ?)"
                dev_params: list[Any] = [val, val_lower]
                if tenant_id is not None:
                    dev_sql += " AND tenant_id = ?"
                    dev_params.append(tenant_id)
                devices = [self._row_to_device(r) for r in self._conn.execute(dev_sql, tuple(dev_params)).fetchall()]

            # Matching IOCs
            ioc_types = ["hash", "sha256", "md5"] if etype == "hash" else [etype]
            ioc_ph = ",".join("?" for _ in ioc_types)
            ioc_sql = f"SELECT * FROM threat_intel_iocs WHERE indicator_type IN ({ioc_ph}) AND LOWER(indicator) = ?"
            ioc_params: list[Any] = [*ioc_types, val_lower]
            if tenant_id is not None:
                ioc_sql += " AND tenant_id = ?"
                ioc_params.append(tenant_id)
            iocs = [self._row_to_ioc(r) for r in self._conn.execute(ioc_sql, tuple(ioc_params)).fetchall()]

        return {
            "events": events,
            "alerts": alerts,
            "incidents": incidents,
            "assets": assets,
            "devices": devices,
            "iocs": iocs,
        }

    def get_explanation_cache(
        self, cache_key: str, *, tenant_id: str | None = None
    ) -> dict[str, Any] | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT payload_json, created_at FROM alert_explanations WHERE cache_key = ? AND tenant_id = ?",
                    (cache_key, tenant_id),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT payload_json, created_at FROM alert_explanations WHERE cache_key = ?",
                    (cache_key,),
                ).fetchone()
        if row is None:
            return None
        data = json.loads(row["payload_json"])
        data["cached"] = True
        data["generated_at"] = row["created_at"]
        return data

    def set_explanation_cache(
        self,
        cache_key: str,
        tenant_id: str,
        payload: dict[str, Any],
        *,
        now: datetime | None = None,
    ) -> None:
        ts_iso = _format_utc_iso(_utc_now(now))
        to_store = {k: v for k, v in payload.items() if k != "cached"}
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO alert_explanations (cache_key, tenant_id, payload_json, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    created_at = excluded.created_at
                """,
                (cache_key, tenant_id, json.dumps(to_store), ts_iso),
            )
            self._conn.commit()

    def query_events_dsl(
        self,
        *,
        tenant_id: str | None,
        time_from: datetime,
        time_to: datetime,
        filters: Sequence[Any],
        require_src_ip: bool = False,
        limit: int = 50,
        sort: str = "desc",
    ) -> tuple[list[NormalizedEvent], int]:
        """Strictly parameterized event query from validated QueryFilter objects."""
        col_map: dict[str, tuple[str, bool]] = {
            "severity": ("LOWER(severity)", True),
            "os": ("LOWER(os)", True),
            "device_id": ("device_id", False),
            "hostname": ("LOWER(COALESCE(json_extract(event_json, '$.device.hostname'), ''))", True),
            "user": ("LOWER(COALESCE(user, ''))", True),
            "target_user": ("LOWER(COALESCE(json_extract(event_json, '$.target_user'), ''))", True),
            "src_ip": ("COALESCE(src_ip, '')", False),
            "event_code": ("COALESCE(event_code, '')", False),
            "source": ("LOWER(source)", True),
            "category": ("LOWER(category)", True),
            "action": ("LOWER(action)", True),
        }

        clauses = ["event_time_sort >= ?", "event_time_sort <= ?"]
        params: list[Any] = [_sort_ts(time_from), _sort_ts(time_to)]
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if require_src_ip:
            clauses.append("src_ip IS NOT NULL AND src_ip != ''")

        for flt in filters:
            field = str(flt.field)
            op = str(flt.op)
            val = flt.value
            if field == "q":
                q_cols = (
                    "LOWER(message)",
                    "LOWER(raw)",
                    "LOWER(COALESCE(user, ''))",
                    "LOWER(COALESCE(src_ip, ''))",
                    "LOWER(COALESCE(event_code, ''))",
                    "LOWER(device_id)",
                    "LOWER(source)",
                    "LOWER(COALESCE(json_extract(event_json, '$.device.hostname'), ''))",
                    "LOWER(COALESCE(json_extract(event_json, '$.target_user'), ''))",
                    "LOWER(COALESCE(json_extract(event_json, '$.process.command_line'), ''))",
                )
                if op == "in":
                    or_groups: list[str] = []
                    for item in val:
                        pat = f"%{_escape_like(str(item).lower())}%"
                        or_groups.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in q_cols) + ")")
                        params.extend([pat] * len(q_cols))
                    clauses.append("(" + " OR ".join(or_groups) + ")")
                else:
                    pat = f"%{_escape_like(str(val).lower())}%"
                    expr = "(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in q_cols) + ")"
                    clauses.append(f"NOT {expr}" if op == "neq" else expr)
                    params.extend([pat] * len(q_cols))
                continue

            if field not in col_map:
                raise ValueError(f"Unsupported SQL filter field: {field!r}")
            col_expr, lower_val = col_map[field]
            if op == "eq":
                clauses.append(f"{col_expr} = ?")
                params.append(str(val).lower() if lower_val else str(val))
            elif op == "neq":
                clauses.append(f"{col_expr} != ?")
                params.append(str(val).lower() if lower_val else str(val))
            elif op == "contains":
                expr = col_expr if lower_val else f"LOWER({col_expr})"
                clauses.append(f"{expr} LIKE ? ESCAPE '\\'")
                params.append(f"%{_escape_like(str(val).lower())}%")
            elif op == "in":
                items = [str(v).lower() if lower_val else str(v) for v in val]
                ph = ",".join("?" for _ in items)
                clauses.append(f"{col_expr} IN ({ph})")
                params.extend(items)
            else:
                raise ValueError(f"Unsupported SQL filter op: {op!r}")

        where_sql = " AND ".join(clauses)
        order_dir = "ASC" if sort == "asc" else "DESC"
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) FROM events WHERE {where_sql}",
                    tuple(params),
                ).fetchone()[0]
            )
            rows = self._conn.execute(
                f"SELECT event_json FROM events WHERE {where_sql} "
                f"ORDER BY event_time_sort {order_dir}, event_id {order_dir} LIMIT ?",
                tuple([*params, limit]),
            ).fetchall()
        return [NormalizedEvent.model_validate_json(r["event_json"]) for r in rows], total

    def record_nl_search_failure(
        self,
        *,
        tenant_id: str,
        username: str,
        raw_text: str,
        reason: str,
        now: datetime | None = None,
    ) -> None:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO nl_search_failures (tenant_id, username, raw_text, reason, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (tenant_id, username, raw_text[:1000], reason[:500], ts_iso),
            )
            self._conn.commit()

    def list_nl_search_failures(self, *, tenant_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        sql = "SELECT * FROM nl_search_failures"
        params: list[Any] = []
        if tenant_id is not None:
            sql += " WHERE tenant_id = ?"
            params.append(tenant_id)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [
            {
                "id": int(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "username": str(r["username"]),
                "raw_text": str(r["raw_text"]),
                "reason": str(r["reason"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    @staticmethod
    def _row_to_saved_search(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "owner_username": str(row["owner_username"]),
            "name": str(row["name"]),
            "dsl": json.loads(row["dsl_json"]),
            "shared": bool(row["shared"]),
            "pin_as_widget": bool(row["pin_as_widget"]),
            "created_at": str(row["created_at"]),
        }

    def list_saved_searches(self, *, tenant_id: str | None, username: str) -> list[dict[str, Any]]:
        clauses = ["(owner_username = ? OR shared = 1)"]
        params: list[Any] = [username]
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM saved_searches WHERE {' AND '.join(clauses)} ORDER BY created_at DESC",
                tuple(params),
            ).fetchall()
        return [self._row_to_saved_search(r) for r in rows]

    def get_saved_search(self, search_id: str, *, tenant_id: str | None = None) -> dict[str, Any] | None:
        sql = "SELECT * FROM saved_searches WHERE id = ?"
        params: list[Any] = [search_id]
        if tenant_id is not None:
            sql += " AND tenant_id = ?"
            params.append(tenant_id)
        with self._lock:
            row = self._conn.execute(sql, tuple(params)).fetchone()
        return self._row_to_saved_search(row) if row is not None else None

    def create_saved_search(
        self,
        *,
        tenant_id: str,
        owner_username: str,
        name: str,
        dsl_dict: dict[str, Any],
        shared: bool = False,
        pin_as_widget: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        sid = f"ss-{uuid4().hex[:12]}"
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO saved_searches
                    (id, tenant_id, owner_username, name, dsl_json, shared, pin_as_widget, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sid,
                    tenant_id,
                    owner_username,
                    name,
                    json.dumps(dsl_dict),
                    1 if shared else 0,
                    1 if pin_as_widget else 0,
                    ts_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM saved_searches WHERE id = ?", (sid,)).fetchone()
        assert row is not None
        return self._row_to_saved_search(row)

    def delete_saved_search(self, search_id: str, *, tenant_id: str | None = None) -> bool:
        sql = "DELETE FROM saved_searches WHERE id = ?"
        params: list[Any] = [search_id]
        if tenant_id is not None:
            sql += " AND tenant_id = ?"
            params.append(tenant_id)
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            self._conn.commit()
            return cur.rowcount > 0

    @staticmethod
    def _row_to_layout(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "owner_username": str(row["owner_username"]),
            "name": str(row["name"]),
            "layout": json.loads(row["layout_json"]),
            "shared": bool(row["shared"]),
            "updated_at": str(row["updated_at"]),
        }

    def list_dashboard_layouts(self, *, tenant_id: str | None, username: str) -> list[dict[str, Any]]:
        clauses = ["(owner_username = ? OR shared = 1)"]
        params: list[Any] = [username]
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM dashboard_layouts WHERE {' AND '.join(clauses)} ORDER BY updated_at DESC",
                tuple(params),
            ).fetchall()
        return [self._row_to_layout(r) for r in rows]

    def get_dashboard_layout(self, layout_id: str, *, tenant_id: str | None = None) -> dict[str, Any] | None:
        sql = "SELECT * FROM dashboard_layouts WHERE id = ?"
        params: list[Any] = [layout_id]
        if tenant_id is not None:
            sql += " AND tenant_id = ?"
            params.append(tenant_id)
        with self._lock:
            row = self._conn.execute(sql, tuple(params)).fetchone()
        return self._row_to_layout(row) if row is not None else None

    def upsert_dashboard_layout(
        self,
        *,
        tenant_id: str,
        owner_username: str,
        name: str,
        layout_data: Any,
        shared: bool = False,
        layout_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            existing_id = layout_id
            if not existing_id:
                row = self._conn.execute(
                    "SELECT id FROM dashboard_layouts WHERE tenant_id = ? AND owner_username = ? AND name = ?",
                    (tenant_id, owner_username, name),
                ).fetchone()
                if row is not None:
                    existing_id = str(row["id"])
            lid = existing_id or f"lay-{uuid4().hex[:12]}"
            self._assert_tenant_owns_locked("dashboard_layouts", lid, tenant_id)
            self._conn.execute(
                """
                INSERT INTO dashboard_layouts
                    (id, tenant_id, owner_username, name, layout_json, shared, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    layout_json = excluded.layout_json,
                    shared = excluded.shared,
                    updated_at = excluded.updated_at
                """,
                (lid, tenant_id, owner_username, name, json.dumps(layout_data), 1 if shared else 0, ts_iso),
            )
            self._conn.commit()
            saved = self._conn.execute("SELECT * FROM dashboard_layouts WHERE id = ?", (lid,)).fetchone()
        assert saved is not None
        return self._row_to_layout(saved)

    # --- Entity Baselines ---

    @staticmethod
    def _row_to_baseline(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "entity_type": str(row["entity_type"]),
            "entity_id": str(row["entity_id"]),
            "metric": str(row["metric"]),
            "window": str(row["window"]),
            "stats": json.loads(row["stats_json"]),
            "sample_days": int(row["sample_days"]),
            "updated_at": str(row["updated_at"]),
        }

    def get_baseline(
        self,
        *,
        tenant_id: str,
        entity_type: str,
        entity_id: str,
        metric: str,
        window: str = "30d",
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM baselines
                WHERE tenant_id = ? AND entity_type = ? AND entity_id = ? AND metric = ? AND window = ?
                """,
                (tenant_id, entity_type, entity_id, metric, window),
            ).fetchone()
        return self._row_to_baseline(row) if row is not None else None

    def upsert_baseline(
        self,
        *,
        tenant_id: str,
        entity_type: str,
        entity_id: str,
        metric: str,
        window: str = "30d",
        stats: dict[str, Any],
        sample_days: int,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        bid = f"bsl-{uuid4().hex[:12]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO baselines
                    (id, tenant_id, entity_type, entity_id, metric, window, stats_json, sample_days, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, entity_type, entity_id, metric, window) DO UPDATE SET
                    stats_json = excluded.stats_json,
                    sample_days = excluded.sample_days,
                    updated_at = excluded.updated_at
                """,
                (bid, tenant_id, entity_type, entity_id, metric, window, json.dumps(stats), int(sample_days), ts_iso),
            )
            self._conn.commit()
            row = self._conn.execute(
                """
                SELECT * FROM baselines
                WHERE tenant_id = ? AND entity_type = ? AND entity_id = ? AND metric = ? AND window = ?
                """,
                (tenant_id, entity_type, entity_id, metric, window),
            ).fetchone()
        assert row is not None
        return self._row_to_baseline(row)

    def list_baselines(
        self,
        *,
        tenant_id: str | None = None,
        entity_type: str | None = None,
        entity_id: str | None = None,
        metric: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if entity_type is not None:
            clauses.append("entity_type = ?")
            params.append(entity_type)
        if entity_id is not None:
            clauses.append("entity_id = ?")
            params.append(entity_id)
        if metric is not None:
            clauses.append("metric = ?")
            params.append(metric)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM baselines {where_sql} ORDER BY updated_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [self._row_to_baseline(r) for r in rows]

    # --- Playbooks & Allowlist (F3.1) ---

    @staticmethod
    def _row_to_playbook(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "trigger": json.loads(row["trigger_json"]),
            "steps": json.loads(row["steps_json"]),
            "enabled": bool(row["enabled"]),
            "auto_approve": bool(row["auto_approve"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def upsert_playbook(
        self,
        *,
        playbook_id: str | None = None,
        tenant_id: str = "default",
        name: str,
        trigger: dict[str, Any],
        steps: list[dict[str, Any]],
        enabled: bool = True,
        auto_approve: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        pid = playbook_id or f"pb-{uuid4().hex[:12]}"
        with self._lock:
            self._assert_tenant_owns_locked("playbooks", pid, tenant_id)
            existing = self._conn.execute(
                "SELECT created_at FROM playbooks WHERE id = ?", (pid,)
            ).fetchone()
            created_at = str(existing["created_at"]) if existing else ts_iso
            self._conn.execute(
                """
                INSERT INTO playbooks
                    (id, tenant_id, name, trigger_json, steps_json, enabled, auto_approve, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    trigger_json = excluded.trigger_json,
                    steps_json = excluded.steps_json,
                    enabled = excluded.enabled,
                    auto_approve = excluded.auto_approve,
                    updated_at = excluded.updated_at
                """,
                (
                    pid,
                    tenant_id,
                    name,
                    json.dumps(trigger),
                    json.dumps(steps),
                    1 if enabled else 0,
                    1 if auto_approve else 0,
                    created_at,
                    ts_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM playbooks WHERE id = ?", (pid,)).fetchone()
        assert row is not None
        return self._row_to_playbook(row)

    def get_playbook(self, playbook_id: str, *, tenant_id: str | None = None) -> dict[str, Any] | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM playbooks WHERE id = ? AND tenant_id = ?", (playbook_id, tenant_id)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM playbooks WHERE id = ?", (playbook_id,)).fetchone()
        return self._row_to_playbook(row) if row is not None else None

    def list_playbooks(
        self, *, tenant_id: str | None = None, enabled: bool | None = None
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if enabled is not None:
            clauses.append("enabled = ?")
            params.append(1 if enabled else 0)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM playbooks {where_sql} ORDER BY updated_at DESC", tuple(params)
            ).fetchall()
        return [self._row_to_playbook(r) for r in rows]

    @staticmethod
    def _row_to_playbook_run(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "playbook_id": str(row["playbook_id"]),
            "alert_id": row["alert_id"],
            "incident_id": row["incident_id"],
            "target_type": str(row["target_type"]),
            "target": str(row["target"]),
            "status": str(row["status"]),
            "dry_run": bool(row["dry_run"]),
            "approver": row["approver"],
            "approved_at": row["approved_at"],
            "rollback": json.loads(row["rollback_json"]),
            "rolled_back_by": row["rolled_back_by"],
            "rolled_back_at": row["rolled_back_at"],
            "log": json.loads(row["log_json"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_playbook_run(
        self,
        *,
        tenant_id: str,
        playbook_id: str,
        alert_id: str | None = None,
        incident_id: str | None = None,
        target_type: str = "",
        target: str = "",
        status: str,
        dry_run: bool = False,
        approver: str | None = None,
        approved_at: datetime | str | None = None,
        rollback: dict[str, Any] | None = None,
        log: list[dict[str, Any]] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        rid = f"pbrun-{uuid4().hex[:12]}"
        app_iso = _format_utc_iso(_normalize_utc(approved_at)) if approved_at else None
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO playbook_runs (
                    id, tenant_id, playbook_id, alert_id, incident_id, target_type, target,
                    status, dry_run, approver, approved_at, rollback_json, log_json,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid,
                    tenant_id,
                    playbook_id,
                    alert_id,
                    incident_id,
                    target_type,
                    target,
                    status,
                    1 if dry_run else 0,
                    approver,
                    app_iso,
                    json.dumps(rollback or {}),
                    json.dumps(log or []),
                    ts_iso,
                    ts_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM playbook_runs WHERE id = ?", (rid,)).fetchone()
        assert row is not None
        return self._row_to_playbook_run(row)

    def get_playbook_run(self, run_id: str, *, tenant_id: str | None = None) -> dict[str, Any] | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM playbook_runs WHERE id = ? AND tenant_id = ?", (run_id, tenant_id)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM playbook_runs WHERE id = ?", (run_id,)).fetchone()
        return self._row_to_playbook_run(row) if row is not None else None

    def update_playbook_run(
        self,
        run_id: str,
        *,
        tenant_id: str | None = None,
        status: str | None = None,
        approver: str | None = None,
        approved_at: datetime | None = None,
        rollback: dict[str, Any] | None = None,
        rolled_back_by: str | None = None,
        rolled_back_at: datetime | None = None,
        log: list[dict[str, Any]] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            existing = self.get_playbook_run(run_id, tenant_id=tenant_id)
            if existing is None:
                return None
            self._conn.execute(
                """
                UPDATE playbook_runs SET
                    status = ?,
                    approver = ?,
                    approved_at = ?,
                    rollback_json = ?,
                    rolled_back_by = ?,
                    rolled_back_at = ?,
                    log_json = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    status if status is not None else existing["status"],
                    approver if approver is not None else existing["approver"],
                    _format_utc_iso(_utc_now(approved_at)) if approved_at else existing["approved_at"],
                    json.dumps(rollback if rollback is not None else existing["rollback"]),
                    rolled_back_by if rolled_back_by is not None else existing["rolled_back_by"],
                    _format_utc_iso(_utc_now(rolled_back_at)) if rolled_back_at else existing["rolled_back_at"],
                    json.dumps(log if log is not None else existing["log"]),
                    ts_iso,
                    run_id,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM playbook_runs WHERE id = ?", (run_id,)).fetchone()
        assert row is not None
        return self._row_to_playbook_run(row)

    def list_playbook_runs(
        self,
        *,
        tenant_id: str | None = None,
        playbook_id: str | None = None,
        incident_id: str | None = None,
        alert_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        for col, val in (
            ("tenant_id", tenant_id),
            ("playbook_id", playbook_id),
            ("incident_id", incident_id),
            ("alert_id", alert_id),
            ("status", status),
        ):
            if val is not None:
                clauses.append(f"{col} = ?")
                params.append(val)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM playbook_runs {where_sql} ORDER BY created_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [self._row_to_playbook_run(r) for r in rows]

    def add_playbook_allowlist(
        self,
        *,
        tenant_id: str,
        entity_type: str,
        value: str,
        reason: str = "",
        created_by: str = "system",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        aid = f"pbal-{uuid4().hex[:12]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO playbook_allowlist (id, tenant_id, entity_type, value, reason, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, entity_type, value) DO UPDATE SET
                    reason = excluded.reason,
                    created_by = excluded.created_by
                """,
                (aid, tenant_id, entity_type, value, reason, created_by, ts_iso),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM playbook_allowlist WHERE tenant_id = ? AND entity_type = ? AND value = ?",
                (tenant_id, entity_type, value),
            ).fetchone()
        assert row is not None
        return dict(row)

    def list_playbook_allowlist(
        self, *, tenant_id: str | None = None, entity_type: str | None = None
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if entity_type is not None:
            clauses.append("entity_type = ?")
            params.append(entity_type)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM playbook_allowlist {where_sql} ORDER BY created_at DESC",
                tuple(params),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Cases & Notes (F3.2 / F3.3) ---

    @staticmethod
    def _row_to_case(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "title": str(row["title"]),
            "description": str(row["description"]),
            "severity": str(row["severity"]),
            "status": str(row["status"]),
            "assignee": row["assignee"],
            "tags": json.loads(row["tags_json"]),
            "incident_id": row["incident_id"],
            "alert_ids": json.loads(row["alert_ids_json"]),
            "resolution_type": row["resolution_type"],
            "resolution_notes": row["resolution_notes"],
            "sla_target_minutes": int(row["sla_target_minutes"]),
            "sla_due_at": str(row["sla_due_at"]),
            "sla_breached": bool(row["sla_breached"]),
            "sla_breached_at": row["sla_breached_at"],
            "resolved_at": row["resolved_at"],
            "closed_at": row["closed_at"],
            "suggested_exclusion": (
                json.loads(row["suggested_exclusion_json"])
                if row["suggested_exclusion_json"]
                else None
            ),
            "created_by": str(row["created_by"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_case(
        self,
        *,
        tenant_id: str,
        title: str,
        description: str = "",
        severity: str = "medium",
        status: str = "open",
        assignee: str | None = None,
        tags: list[str] | None = None,
        incident_id: str | None = None,
        alert_ids: list[str] | None = None,
        sla_target_minutes: int,
        sla_due_at: datetime,
        created_by: str = "system",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        cid = f"case-{uuid4().hex[:12]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO cases (
                    id, tenant_id, title, description, severity, status, assignee, tags_json,
                    incident_id, alert_ids_json, sla_target_minutes, sla_due_at, created_by,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid,
                    tenant_id,
                    title,
                    description,
                    severity,
                    status,
                    assignee,
                    json.dumps(tags or []),
                    incident_id,
                    json.dumps(list(dict.fromkeys(alert_ids or []))),
                    int(sla_target_minutes),
                    _format_utc_iso(_normalize_utc(sla_due_at)),
                    created_by,
                    ts_iso,
                    ts_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM cases WHERE id = ?", (cid,)).fetchone()
        assert row is not None
        return self._row_to_case(row)

    def get_case(self, case_id: str, *, tenant_id: str | None = None) -> dict[str, Any] | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM cases WHERE id = ? AND tenant_id = ?", (case_id, tenant_id)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        return self._row_to_case(row) if row is not None else None

    def list_cases(
        self,
        *,
        tenant_id: str | None = None,
        status: str | None = None,
        severity: str | None = None,
        assignee: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        for col, val in (
            ("tenant_id", tenant_id),
            ("status", status),
            ("severity", severity),
            ("assignee", assignee),
        ):
            if val is not None:
                clauses.append(f"{col} = ?")
                params.append(val)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM cases {where_sql} ORDER BY updated_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [self._row_to_case(r) for r in rows]

    def update_case_record(
        self,
        case_id: str,
        *,
        tenant_id: str | None = None,
        fields: dict[str, Any],
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        ts_iso = _format_utc_iso(_utc_now(now))
        allowed_cols = {
            "title",
            "description",
            "severity",
            "status",
            "assignee",
            "tags_json",
            "incident_id",
            "alert_ids_json",
            "resolution_type",
            "resolution_notes",
            "sla_target_minutes",
            "sla_due_at",
            "sla_breached",
            "sla_breached_at",
            "resolved_at",
            "closed_at",
            "suggested_exclusion_json",
        }
        assignments: list[str] = ["updated_at = ?"]
        params: list[Any] = [ts_iso]
        for k, v in fields.items():
            if k in allowed_cols:
                assignments.append(f"{k} = ?")
                params.append(v)
        params.append(case_id)
        where = "id = ?"
        if tenant_id is not None:
            where = "id = ? AND tenant_id = ?"
            params.append(tenant_id)
        with self._lock:
            cur = self._conn.execute(
                f"UPDATE cases SET {', '.join(assignments)} WHERE {where}",
                tuple(params),
            )
            if cur.rowcount == 0:
                self._conn.rollback()
                return None
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        assert row is not None
        return self._row_to_case(row)

    @staticmethod
    def _row_to_case_note(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "case_id": str(row["case_id"]),
            "author": str(row["author"]),
            "body": str(row["body"]),
            "note_type": str(row["note_type"]),
            "attachments": json.loads(row["attachments_json"]),
            "created_at": str(row["created_at"]),
        }

    def add_case_note(
        self,
        *,
        tenant_id: str,
        case_id: str,
        author: str,
        body: str,
        note_type: str = "note",
        attachments: list[dict[str, Any]] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        nid = f"cnote-{uuid4().hex[:12]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO case_notes (id, tenant_id, case_id, author, body, note_type, attachments_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (nid, tenant_id, case_id, author, body, note_type, json.dumps(attachments or []), ts_iso),
            )
            self._conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (ts_iso, case_id))
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM case_notes WHERE id = ?", (nid,)).fetchone()
        assert row is not None
        return self._row_to_case_note(row)

    def list_case_notes(self, case_id: str, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if tenant_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM case_notes WHERE case_id = ? AND tenant_id = ? ORDER BY created_at ASC",
                    (case_id, tenant_id),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM case_notes WHERE case_id = ? ORDER BY created_at ASC",
                    (case_id,),
                ).fetchall()
        return [self._row_to_case_note(r) for r in rows]

    # --- Notifications & Throttling (F6.4) ---

    @staticmethod
    def _row_to_notification_channel(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "channel_type": str(row["channel_type"]),
            "enabled": bool(row["enabled"]),
            "config": json.loads(row["config_json"]),
            "secrets_enc": row["secrets_enc"],
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def upsert_notification_channel(
        self,
        *,
        channel_id: str | None = None,
        tenant_id: str = "default",
        name: str,
        channel_type: str,
        enabled: bool = True,
        config: dict[str, Any],
        secrets_enc: str | None = None,
        keep_existing_secrets: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        cid = channel_id or f"nch-{uuid4().hex[:12]}"
        with self._lock:
            self._assert_tenant_owns_locked("notification_channels", cid, tenant_id)
            existing = self._conn.execute(
                "SELECT created_at, secrets_enc FROM notification_channels WHERE id = ?", (cid,)
            ).fetchone()
            created_at = str(existing["created_at"]) if existing else ts_iso
            effective_secrets = (
                existing["secrets_enc"]
                if (keep_existing_secrets and existing is not None and secrets_enc is None)
                else secrets_enc
            )
            self._conn.execute(
                """
                INSERT INTO notification_channels
                    (id, tenant_id, name, channel_type, enabled, config_json, secrets_enc, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    channel_type = excluded.channel_type,
                    enabled = excluded.enabled,
                    config_json = excluded.config_json,
                    secrets_enc = excluded.secrets_enc,
                    updated_at = excluded.updated_at
                """,
                (
                    cid,
                    tenant_id,
                    name,
                    channel_type,
                    1 if enabled else 0,
                    json.dumps(config),
                    effective_secrets,
                    created_at,
                    ts_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM notification_channels WHERE id = ?", (cid,)
            ).fetchone()
        assert row is not None
        return self._row_to_notification_channel(row)

    def get_notification_channel(
        self, channel_id: str, *, tenant_id: str | None = None
    ) -> dict[str, Any] | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM notification_channels WHERE id = ? AND tenant_id = ?",
                    (channel_id, tenant_id),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT * FROM notification_channels WHERE id = ?", (channel_id,)
                ).fetchone()
        return self._row_to_notification_channel(row) if row is not None else None

    def list_notification_channels(
        self, *, tenant_id: str | None = None, enabled: bool | None = None
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if enabled is not None:
            clauses.append("enabled = ?")
            params.append(1 if enabled else 0)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM notification_channels {where_sql} ORDER BY updated_at DESC",
                tuple(params),
            ).fetchall()
        return [self._row_to_notification_channel(r) for r in rows]

    def delete_notification_channel(
        self, channel_id: str, *, tenant_id: str | None = None
    ) -> bool:
        with self._lock:
            if tenant_id is not None:
                cur = self._conn.execute(
                    "DELETE FROM notification_channels WHERE id = ? AND tenant_id = ?",
                    (channel_id, tenant_id),
                )
            else:
                cur = self._conn.execute(
                    "DELETE FROM notification_channels WHERE id = ?", (channel_id,)
                )
            self._conn.commit()
            return cur.rowcount > 0

    @staticmethod
    def _row_to_notification_rule(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "channel_id": str(row["channel_id"]),
            "enabled": bool(row["enabled"]),
            "severities": json.loads(row["severities_json"]),
            "rule_ids": json.loads(row["rule_ids_json"]),
            "asset_tags": json.loads(row["asset_tags_json"]),
            "throttle_max_count": int(row["throttle_max_count"]),
            "throttle_window_seconds": int(row["throttle_window_seconds"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def upsert_notification_rule(
        self,
        *,
        rule_id: str | None = None,
        tenant_id: str = "default",
        name: str,
        channel_id: str,
        enabled: bool = True,
        severities: list[str] | None = None,
        rule_ids: list[str] | None = None,
        asset_tags: list[str] | None = None,
        throttle_max_count: int = 5,
        throttle_window_seconds: int = 300,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        rid = rule_id or f"nrule-{uuid4().hex[:12]}"
        with self._lock:
            self._assert_tenant_owns_locked("notification_rules", rid, tenant_id)
            existing = self._conn.execute(
                "SELECT created_at FROM notification_rules WHERE id = ?", (rid,)
            ).fetchone()
            created_at = str(existing["created_at"]) if existing else ts_iso
            self._conn.execute(
                """
                INSERT INTO notification_rules (
                    id, tenant_id, name, channel_id, enabled, severities_json, rule_ids_json,
                    asset_tags_json, throttle_max_count, throttle_window_seconds, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    channel_id = excluded.channel_id,
                    enabled = excluded.enabled,
                    severities_json = excluded.severities_json,
                    rule_ids_json = excluded.rule_ids_json,
                    asset_tags_json = excluded.asset_tags_json,
                    throttle_max_count = excluded.throttle_max_count,
                    throttle_window_seconds = excluded.throttle_window_seconds,
                    updated_at = excluded.updated_at
                """,
                (
                    rid,
                    tenant_id,
                    name,
                    channel_id,
                    1 if enabled else 0,
                    json.dumps(severities or []),
                    json.dumps(rule_ids or []),
                    json.dumps(asset_tags or []),
                    int(throttle_max_count),
                    int(throttle_window_seconds),
                    created_at,
                    ts_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM notification_rules WHERE id = ?", (rid,)
            ).fetchone()
        assert row is not None
        return self._row_to_notification_rule(row)

    def get_notification_rule(
        self, rule_id: str, *, tenant_id: str | None = None
    ) -> dict[str, Any] | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM notification_rules WHERE id = ? AND tenant_id = ?",
                    (rule_id, tenant_id),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT * FROM notification_rules WHERE id = ?", (rule_id,)
                ).fetchone()
        return self._row_to_notification_rule(row) if row is not None else None

    def list_notification_rules(
        self, *, tenant_id: str | None = None, enabled: bool | None = None
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if enabled is not None:
            clauses.append("enabled = ?")
            params.append(1 if enabled else 0)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM notification_rules {where_sql} ORDER BY updated_at DESC",
                tuple(params),
            ).fetchall()
        return [self._row_to_notification_rule(r) for r in rows]

    def delete_notification_rule(
        self, rule_id: str, *, tenant_id: str | None = None
    ) -> bool:
        with self._lock:
            if tenant_id is not None:
                cur = self._conn.execute(
                    "DELETE FROM notification_rules WHERE id = ? AND tenant_id = ?",
                    (rule_id, tenant_id),
                )
            else:
                cur = self._conn.execute(
                    "DELETE FROM notification_rules WHERE id = ?", (rule_id,)
                )
            self._conn.commit()
            return cur.rowcount > 0

    @staticmethod
    def _row_to_notification_delivery(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "channel_id": str(row["channel_id"]),
            "rule_id": row["rule_id"],
            "channel_type": str(row["channel_type"]),
            "dedup_key": str(row["dedup_key"]),
            "target_type": str(row["target_type"]),
            "target_id": str(row["target_id"]),
            "status": str(row["status"]),
            "payload": json.loads(row["payload_json"]),
            "error_message": row["error_message"],
            "attempts": int(row["attempts"]),
            "created_at": str(row["created_at"]),
        }

    def record_notification_delivery(
        self,
        *,
        tenant_id: str,
        channel_id: str,
        rule_id: str | None,
        channel_type: str,
        dedup_key: str,
        target_type: str,
        target_id: str,
        status: str,
        payload: dict[str, Any],
        error_message: str | None = None,
        attempts: int = 1,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        did = f"ndel-{uuid4().hex[:12]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO notification_deliveries (
                    id, tenant_id, channel_id, rule_id, channel_type, dedup_key,
                    target_type, target_id, status, payload_json, error_message, attempts, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    did,
                    tenant_id,
                    channel_id,
                    rule_id,
                    channel_type,
                    dedup_key,
                    target_type,
                    target_id,
                    status,
                    json.dumps(_sanitize_value(payload)),
                    error_message,
                    int(attempts),
                    ts_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM notification_deliveries WHERE id = ?", (did,)
            ).fetchone()
        assert row is not None
        return self._row_to_notification_delivery(row)

    def count_recent_notification_deliveries(
        self,
        *,
        tenant_id: str,
        channel_id: str,
        dedup_key: str,
        since_iso: str,
    ) -> int:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM notification_deliveries
                WHERE tenant_id = ? AND channel_id = ? AND dedup_key = ?
                  AND status IN ('sent', 'digest') AND created_at >= ?
                """,
                (tenant_id, channel_id, dedup_key, since_iso),
            ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def list_notification_deliveries(
        self,
        *,
        tenant_id: str | None = None,
        channel_id: str | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        for col, val in (
            ("tenant_id", tenant_id),
            ("channel_id", channel_id),
            ("status", status),
        ):
            if val is not None:
                clauses.append(f"{col} = ?")
                params.append(val)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM notification_deliveries {where_sql} ORDER BY created_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [self._row_to_notification_delivery(r) for r in rows]

    # --- Compliance (DPDP, CERT-In), Retention, Setup Wizard & System Health (US-016) ---

    @staticmethod
    def _row_to_dpdp_breach(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "title": str(row["title"]),
            "description": str(row["description"]),
            "status": str(row["status"]),
            "severity": str(row["severity"]),
            "source_type": str(row["source_type"]),
            "source_id": row["source_id"],
            "affected_assets": json.loads(row["affected_assets_json"] or "[]"),
            "data_categories": json.loads(row["data_categories_json"] or "[]"),
            "affected_principals_count": int(row["affected_principals_count"]),
            "detected_at": str(row["detected_at"]),
            "certin_deadline_at": str(row["certin_deadline_at"]),
            "dpb_deadline_at": str(row["dpb_deadline_at"]),
            "principals_deadline_at": str(row["principals_deadline_at"]),
            "board_notified_at": row["board_notified_at"],
            "principals_notified_at": row["principals_notified_at"],
            "closed_at": row["closed_at"],
            "notes": str(row["notes"]),
            "created_by": str(row["created_by"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_or_get_dpdp_breach_for_source(
        self,
        *,
        tenant_id: str,
        source_type: str,
        source_id: str | None,
        title: str,
        description: str = "",
        severity: str = "high",
        affected_assets: Sequence[str] | None = None,
        data_categories: Sequence[str] | None = None,
        affected_principals_count: int = 0,
        detected_at: str,
        certin_deadline_at: str,
        dpb_deadline_at: str,
        principals_deadline_at: str,
        notes: str = "",
        created_by: str = "system",
        now: datetime | None = None,
    ) -> tuple[dict[str, Any], bool]:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            if source_id:
                existing = self._conn.execute(
                    """
                    SELECT * FROM dpdp_breaches
                    WHERE tenant_id = ? AND source_type = ? AND source_id = ?
                    """,
                    (tenant_id, source_type, source_id),
                ).fetchone()
                if existing is not None:
                    return self._row_to_dpdp_breach(existing), False
            bid = f"breach-{uuid4().hex[:12]}"
            self._conn.execute(
                """
                INSERT INTO dpdp_breaches (
                    id, tenant_id, title, description, status, severity,
                    source_type, source_id, affected_assets_json, data_categories_json,
                    affected_principals_count, detected_at, certin_deadline_at,
                    dpb_deadline_at, principals_deadline_at, notes, created_by,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, 'detected', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    bid,
                    tenant_id,
                    title,
                    description,
                    severity,
                    source_type,
                    source_id,
                    json.dumps(list(affected_assets or [])),
                    json.dumps(list(data_categories or [])),
                    max(0, int(affected_principals_count)),
                    detected_at,
                    certin_deadline_at,
                    dpb_deadline_at,
                    principals_deadline_at,
                    notes,
                    created_by,
                    ts_iso,
                    ts_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM dpdp_breaches WHERE id = ?", (bid,)
            ).fetchone()
        assert row is not None
        return self._row_to_dpdp_breach(row), True

    def get_dpdp_breach(
        self, breach_id: str, *, tenant_id: str | None = None
    ) -> dict[str, Any] | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM dpdp_breaches WHERE id = ? AND tenant_id = ?",
                    (breach_id, tenant_id),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT * FROM dpdp_breaches WHERE id = ?", (breach_id,)
                ).fetchone()
        return self._row_to_dpdp_breach(row) if row is not None else None

    def list_dpdp_breaches(
        self, *, tenant_id: str | None = None, status: str | None = None
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM dpdp_breaches {where_sql} ORDER BY detected_at DESC",
                tuple(params),
            ).fetchall()
        return [self._row_to_dpdp_breach(r) for r in rows]

    def update_dpdp_breach(
        self,
        breach_id: str,
        *,
        tenant_id: str | None = None,
        updates: dict[str, Any],
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM dpdp_breaches WHERE id = ? AND tenant_id = ?",
                    (breach_id, tenant_id),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT * FROM dpdp_breaches WHERE id = ?", (breach_id,)
                ).fetchone()
            if row is None:
                return None
            current = self._row_to_dpdp_breach(row)
            merged = {**current, **{k: v for k, v in updates.items() if v is not None}}
            self._conn.execute(
                """
                UPDATE dpdp_breaches
                SET title = ?, description = ?, status = ?, severity = ?,
                    affected_assets_json = ?, data_categories_json = ?,
                    affected_principals_count = ?, certin_deadline_at = ?,
                    dpb_deadline_at = ?, principals_deadline_at = ?,
                    board_notified_at = ?, principals_notified_at = ?,
                    closed_at = ?, notes = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    merged["title"],
                    merged["description"],
                    merged["status"],
                    merged["severity"],
                    json.dumps(list(merged["affected_assets"])),
                    json.dumps(list(merged["data_categories"])),
                    max(0, int(merged["affected_principals_count"])),
                    merged["certin_deadline_at"],
                    merged["dpb_deadline_at"],
                    merged["principals_deadline_at"],
                    merged.get("board_notified_at"),
                    merged.get("principals_notified_at"),
                    merged.get("closed_at"),
                    merged["notes"],
                    ts_iso,
                    breach_id,
                ),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM dpdp_breaches WHERE id = ?", (breach_id,)
            ).fetchone()
        assert updated is not None
        return self._row_to_dpdp_breach(updated)

    @staticmethod
    def _row_to_dpdp_consent(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "principal_ref": str(row["principal_ref"]),
            "request_type": str(row["request_type"]),
            "status": str(row["status"]),
            "purpose": str(row["purpose"]),
            "details": str(row["details"]),
            "due_at": str(row["due_at"]),
            "fulfilled_at": row["fulfilled_at"],
            "created_by": str(row["created_by"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_dpdp_consent(
        self,
        *,
        tenant_id: str,
        principal_ref: str,
        request_type: str,
        purpose: str = "",
        details: str = "",
        due_at: str,
        created_by: str = "system",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        cid = f"dpdp-{uuid4().hex[:12]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO dpdp_consents (
                    id, tenant_id, principal_ref, request_type, status,
                    purpose, details, due_at, created_by, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid,
                    tenant_id,
                    principal_ref,
                    request_type,
                    purpose,
                    details,
                    due_at,
                    created_by,
                    ts_iso,
                    ts_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM dpdp_consents WHERE id = ?", (cid,)
            ).fetchone()
        assert row is not None
        return self._row_to_dpdp_consent(row)

    def get_dpdp_consent(
        self, request_id: str, *, tenant_id: str | None = None
    ) -> dict[str, Any] | None:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM dpdp_consents WHERE id = ? AND tenant_id = ?",
                    (request_id, tenant_id),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT * FROM dpdp_consents WHERE id = ?", (request_id,)
                ).fetchone()
        return self._row_to_dpdp_consent(row) if row is not None else None

    def list_dpdp_consents(
        self,
        *,
        tenant_id: str | None = None,
        status: str | None = None,
        request_type: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if request_type is not None:
            clauses.append("request_type = ?")
            params.append(request_type)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM dpdp_consents {where_sql} ORDER BY due_at ASC, created_at DESC",
                tuple(params),
            ).fetchall()
        return [self._row_to_dpdp_consent(r) for r in rows]

    def update_dpdp_consent(
        self,
        request_id: str,
        *,
        tenant_id: str | None = None,
        status: str | None = None,
        details: str | None = None,
        fulfilled_at: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM dpdp_consents WHERE id = ? AND tenant_id = ?",
                    (request_id, tenant_id),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT * FROM dpdp_consents WHERE id = ?", (request_id,)
                ).fetchone()
            if row is None:
                return None
            current = self._row_to_dpdp_consent(row)
            self._conn.execute(
                """
                UPDATE dpdp_consents
                SET status = ?, details = ?, fulfilled_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    status if status is not None else current["status"],
                    details if details is not None else current["details"],
                    fulfilled_at if fulfilled_at is not None else current["fulfilled_at"],
                    ts_iso,
                    request_id,
                ),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM dpdp_consents WHERE id = ?", (request_id,)
            ).fetchone()
        assert updated is not None
        return self._row_to_dpdp_consent(updated)

    def get_retention_policy(self, tenant_id: str = "default") -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM retention_policies WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
            if row is not None:
                return {
                    "tenant_id": str(row["tenant_id"]),
                    "retention_days": int(row["retention_days"]),
                    "hot_days": int(row["hot_days"]),
                    "warm_days": int(row["warm_days"]),
                    "archive_enabled": bool(row["archive_enabled"]),
                    "last_enforced_at": row["last_enforced_at"],
                    "last_pruned_count": int(row["last_pruned_count"]),
                    "updated_by": str(row["updated_by"]),
                    "updated_at": str(row["updated_at"]),
                }
            tenant = self.get_tenant(tenant_id)
            days = int(tenant["retention_days"]) if tenant else 180
            now_iso = _format_utc_iso(_utc_now())
            return {
                "tenant_id": tenant_id,
                "retention_days": days,
                "hot_days": min(30, days),
                "warm_days": max(0, days - min(30, days)),
                "archive_enabled": False,
                "last_enforced_at": None,
                "last_pruned_count": 0,
                "updated_by": "system",
                "updated_at": now_iso,
            }

    def upsert_retention_policy(
        self,
        tenant_id: str,
        *,
        retention_days: int,
        hot_days: int | None = None,
        warm_days: int | None = None,
        archive_enabled: bool = False,
        updated_by: str = "system",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        days = max(1, int(retention_days))
        hot = max(0, int(hot_days)) if hot_days is not None else min(30, days)
        warm = max(0, int(warm_days)) if warm_days is not None else max(0, days - hot)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO retention_policies (
                    tenant_id, retention_days, hot_days, warm_days, archive_enabled,
                    updated_by, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    retention_days = excluded.retention_days,
                    hot_days = excluded.hot_days,
                    warm_days = excluded.warm_days,
                    archive_enabled = excluded.archive_enabled,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at
                """,
                (tenant_id, days, hot, warm, 1 if archive_enabled else 0, updated_by, ts_iso),
            )
            self._conn.execute(
                "UPDATE tenants SET retention_days = ? WHERE id = ?",
                (days, tenant_id),
            )
            self._conn.commit()
        return self.get_retention_policy(tenant_id)

    def get_retention_stats(
        self, *, tenant_id: str = "default", cutoff: datetime
    ) -> dict[str, Any]:
        cutoff_sort = _sort_ts(cutoff)
        with self._lock:
            ev_row = self._conn.execute(
                """
                SELECT COUNT(*) AS total,
                       MIN(event_time) AS oldest_at,
                       MAX(event_time) AS newest_at,
                       SUM(CASE WHEN event_time_sort < ? THEN 1 ELSE 0 END) AS expired_cnt
                FROM events WHERE tenant_id = ?
                """,
                (cutoff_sort, tenant_id),
            ).fetchone()
            dl_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM dead_letters WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            al_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM audit_logs WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        return {
            "total_events": int(ev_row["total"] or 0) if ev_row else 0,
            "oldest_event_at": ev_row["oldest_at"] if ev_row else None,
            "newest_event_at": ev_row["newest_at"] if ev_row else None,
            "expired_events": int(ev_row["expired_cnt"] or 0) if ev_row else 0,
            "dead_letters_count": int(dl_row["cnt"] or 0) if dl_row else 0,
            "audit_logs_count": int(al_row["cnt"] or 0) if al_row else 0,
        }

    def enforce_retention_policy(
        self,
        *,
        tenant_id: str = "default",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Prune events older than retention_days while always preserving audit_logs."""
        check_now = _utc_now(now)
        ts_iso = _format_utc_iso(check_now)
        policy = self.get_retention_policy(tenant_id)
        days = int(policy["retention_days"])
        cutoff = check_now - timedelta(days=days)
        cutoff_sort = _sort_ts(cutoff)
        cutoff_iso = _format_utc_iso(cutoff)

        with self._lock:
            cur_ev = self._conn.execute(
                "DELETE FROM events WHERE tenant_id = ? AND event_time_sort < ?",
                (tenant_id, cutoff_sort),
            )
            pruned_events = int(cur_ev.rowcount or 0)
            cur_dl = self._conn.execute(
                "DELETE FROM dead_letters WHERE tenant_id = ? AND received_at < ?",
                (tenant_id, cutoff_iso),
            )
            pruned_dl = int(cur_dl.rowcount or 0)
            self._conn.execute(
                """
                INSERT INTO retention_policies (
                    tenant_id, retention_days, hot_days, warm_days, archive_enabled,
                    last_enforced_at, last_pruned_count, updated_by, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 'system', ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    last_enforced_at = excluded.last_enforced_at,
                    last_pruned_count = excluded.last_pruned_count,
                    updated_at = excluded.updated_at
                """,
                (
                    tenant_id,
                    days,
                    policy["hot_days"],
                    policy["warm_days"],
                    1 if policy["archive_enabled"] else 0,
                    ts_iso,
                    pruned_events + pruned_dl,
                    ts_iso,
                ),
            )
            self._conn.commit()
        stats = self.get_retention_stats(tenant_id=tenant_id, cutoff=cutoff)
        return {
            "tenant_id": tenant_id,
            "retention_days": days,
            "compliant": days >= 180,
            "cutoff_utc": cutoff_iso,
            "enforced_at": ts_iso,
            "pruned_events": pruned_events,
            "pruned_dead_letters": pruned_dl,
            "retained_events": stats["total_events"],
            "oldest_event_at": stats["oldest_event_at"],
            "newest_event_at": stats["newest_event_at"],
            "audit_logs_preserved": True,
            "audit_logs_count": stats["audit_logs_count"],
        }

    def get_setup_state(self, tenant_id: str = "default") -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM setup_state WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
        if row is None:
            return None
        return {
            "tenant_id": str(row["tenant_id"]),
            "completed": bool(row["completed"]),
            "current_step": int(row["current_step"]),
            "steps": json.loads(row["steps_json"] or "{}"),
            "selected_sources": json.loads(row["selected_sources_json"] or "[]"),
            "fiduciary": json.loads(row["fiduciary_json"] or "{}"),
            "updated_by": str(row["updated_by"]),
            "updated_at": str(row["updated_at"]),
        }

    def upsert_setup_state(
        self,
        tenant_id: str = "default",
        *,
        completed: bool | None = None,
        current_step: int | None = None,
        steps: dict[str, Any] | None = None,
        selected_sources: Sequence[str] | None = None,
        fiduciary: dict[str, Any] | None = None,
        updated_by: str = "system",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts_iso = _format_utc_iso(_utc_now(now))
        existing = self.get_setup_state(tenant_id) or {
            "completed": False,
            "current_step": 1,
            "steps": {},
            "selected_sources": [],
            "fiduciary": {},
        }
        next_completed = existing["completed"] if completed is None else bool(completed)
        next_step = existing["current_step"] if current_step is None else max(1, int(current_step))
        next_steps = {**existing["steps"], **(steps or {})}
        next_sources = (
            [str(s).strip() for s in selected_sources if str(s).strip()]
            if selected_sources is not None
            else existing["selected_sources"]
        )
        next_fiduciary = {**existing["fiduciary"], **(fiduciary or {})}
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO setup_state (
                    tenant_id, completed, current_step, steps_json,
                    selected_sources_json, fiduciary_json, updated_by, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    completed = excluded.completed,
                    current_step = excluded.current_step,
                    steps_json = excluded.steps_json,
                    selected_sources_json = excluded.selected_sources_json,
                    fiduciary_json = excluded.fiduciary_json,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at
                """,
                (
                    tenant_id,
                    1 if next_completed else 0,
                    next_step,
                    json.dumps(next_steps),
                    json.dumps(next_sources),
                    json.dumps(next_fiduciary),
                    updated_by,
                    ts_iso,
                ),
            )
            self._conn.commit()
        res = self.get_setup_state(tenant_id)
        assert res is not None
        return res

    def get_compliance_telemetry(
        self, *, tenant_id: str | None = None, now: datetime | None = None
    ) -> dict[str, Any]:
        """Collect DB latency/size, source counts, clock_skew counts, and user MFA counts."""
        check_now = _utc_now(now)
        since_24h = _sort_ts(check_now - timedelta(hours=24))
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        ev_24_clauses = ["event_time_sort >= ?"]
        ev_24_params: list[Any] = [since_24h]
        if tenant_id is not None:
            ev_24_clauses.append("tenant_id = ?")
            ev_24_params.append(tenant_id)

        t0 = time.perf_counter()
        with self._lock:
            self._conn.execute("SELECT 1").fetchone()
            query_latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

            page_count = int(self._conn.execute("PRAGMA page_count").fetchone()[0])
            page_size = int(self._conn.execute("PRAGMA page_size").fetchone()[0])
            db_bytes_estimated = page_count * page_size

            total_events = int(
                self._conn.execute(f"SELECT COUNT(*) FROM events {where_sql}", tuple(params)).fetchone()[0]
            )
            events_24h = int(
                self._conn.execute(
                    f"SELECT COUNT(*) FROM events WHERE {' AND '.join(ev_24_clauses)}",
                    tuple(ev_24_params),
                ).fetchone()[0]
            )
            dead_letters_count = int(
                self._conn.execute(
                    f"SELECT COUNT(*) FROM dead_letters {where_sql}", tuple(params)
                ).fetchone()[0]
            )
            skew_clauses = list(clauses) + ["event_json LIKE '%\"clock_skew\"%'"]
            skew_rows = self._conn.execute(
                f"""
                SELECT device_id, COUNT(*) AS cnt, MAX(event_time) AS latest_at
                FROM events
                WHERE {' AND '.join(skew_clauses)}
                GROUP BY device_id
                """,
                tuple(params),
            ).fetchall()

            source_rows = self._conn.execute(
                f"""
                SELECT os, source, category, COUNT(*) AS cnt, MAX(event_time) AS last_seen
                FROM events {where_sql}
                GROUP BY os, source, category
                """,
                tuple(params),
            ).fetchall()

            mfa_admins = int(
                self._conn.execute(
                    f"""
                    SELECT COUNT(*) FROM users
                    WHERE role IN ('admin', 'mssp_admin', 'tenant_admin')
                      AND COALESCE(totp_secret, '') != ''
                      {('AND tenant_id = ?' if tenant_id is not None else '')}
                    """,
                    tuple([tenant_id] if tenant_id is not None else []),
                ).fetchone()[0]
            )
            open_alerts = int(
                self._conn.execute(
                    f"""
                    SELECT COUNT(*) FROM alerts
                    WHERE status IN ('new', 'acknowledged')
                    {('AND tenant_id = ?' if tenant_id is not None else '')}
                    """,
                    tuple([tenant_id] if tenant_id is not None else []),
                ).fetchone()[0]
            )

        db_file_bytes = db_bytes_estimated
        if self.db_path not in {":memory:", ""} and not self.db_path.startswith("file:"):
            try:
                db_file_bytes = Path(self.db_path).stat().st_size
            except OSError:
                pass

        return {
            "query_latency_ms": query_latency_ms,
            "db_size_bytes": db_file_bytes,
            "total_events": total_events,
            "events_24h": events_24h,
            "dead_letters_count": dead_letters_count,
            "open_alerts": open_alerts,
            "mfa_admin_count": mfa_admins,
            "clock_skew_devices": [
                {
                    "device_id": str(r["device_id"]),
                    "count": int(r["cnt"]),
                    "latest_at": str(r["latest_at"]),
                }
                for r in skew_rows
            ],
            "source_stats": [
                {
                    "os": str(r["os"]),
                    "source": str(r["source"]),
                    "category": str(r["category"]),
                    "count": int(r["cnt"]),
                    "last_seen": str(r["last_seen"]),
                }
                for r in source_rows
            ],
        }
