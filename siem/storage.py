"""SQLite-backed storage layer for devices, tokens, events, alerts, rules, auth, and audit logs."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from siem.detection import Alert, AlertHistoryEntry, AlertStatus, DeviceType, Rule, RuleStatus, builtin_rules
from siem.normaliser import DeadLetterRecord
from siem.schema import DeviceOS, NormalizedEvent, Severity, _format_utc_iso, _normalize_utc


class StorageUnavailableError(RuntimeError):
    """Raised when the backing store or ingest queue cannot accept writes."""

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
    }
)


def hash_token(token: str) -> str:
    """Return SHA-256 hex digest of a secret token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _utc_now(now: datetime | None = None) -> datetime:
    return _normalize_utc(now) if now is not None else datetime.now(timezone.utc)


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
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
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
    expires_at TEXT NOT NULL,
    used_at TEXT,
    device_type TEXT NOT NULL DEFAULT 'server',
    is_crown_jewel INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    event_time TEXT NOT NULL,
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
    notify INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_alerts_status_last_seen ON alerts(status, last_seen);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_group ON alerts(rule_id, group_key);

CREATE TABLE IF NOT EXISTS rules (
    id TEXT PRIMARY KEY,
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
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    totp_secret TEXT,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_active_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mfa_challenges (
    challenge_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    details_json TEXT NOT NULL DEFAULT '{}'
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
    received_at TEXT NOT NULL,
    device_id TEXT NOT NULL,
    source_tag TEXT NOT NULL,
    reason TEXT NOT NULL,
    raw_record TEXT NOT NULL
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
        self._conn = sqlite3.connect(raw_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    @property
    def rules_version(self) -> int:
        with self._lock:
            return self._rules_version

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.executescript(_SCHEMA_SQL)
            now_iso = _format_utc_iso(_utc_now())
            for rule in builtin_rules():
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO rules
                        (id, title, version, status, severity, builtin, rule_json, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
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

    # --- Enrolment tokens & devices ---

    def create_enrolment_token(
        self,
        *,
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
                    (token_hash, expires_at, used_at, device_type, is_crown_jewel, created_by)
                VALUES (?, ?, NULL, ?, ?, ?)
                """,
                (token_hash, expires_at, dtype, 1 if is_crown_jewel else 0, created_by),
            )
            self._conn.commit()
        return plaintext, {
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
            self._conn.execute(
                """
                INSERT INTO devices
                    (id, hostname, os, device_type, is_crown_jewel, revoked, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    device_id,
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
                    (id, hostname, os, device_type, is_crown_jewel, cert_serial, cert_expires_at, revoked, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    did,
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

    def get_device(self, device_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
            return self._row_to_device(row) if row is not None else None

    def list_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM devices ORDER BY id ASC").fetchall()
            return [self._row_to_device(r) for r in rows]

    def revoke_device(
        self,
        device_id: str,
        *,
        actor: str = "system",
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Revoke a device and its active certificate while preserving event and alert history."""
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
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
                )
                self._conn.commit()
            updated = self._conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
            return self._row_to_device(updated)

    # --- Events ---

    def _insert_event_locked(self, event: NormalizedEvent) -> bool:
        cur = self._conn.execute(
            """
            INSERT OR IGNORE INTO events (
                event_id, event_time, ingest_time, device_id, os, severity,
                user, src_ip, event_code, source, category, action, message, event_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.event_id,
                _format_utc_iso(event.event_time),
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

    def get_event(self, event_id: str) -> NormalizedEvent | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT event_json FROM events WHERE event_id = ?", (event_id,)
            ).fetchone()
        if row is None:
            return None
        return NormalizedEvent.model_validate_json(row["event_json"])

    def list_event_ids(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute("SELECT event_id FROM events").fetchall()
        return [r["event_id"] for r in rows]

    def list_events(self, *, device_id: str | None = None, limit: int = 100) -> list[NormalizedEvent]:
        with self._lock:
            if device_id is not None:
                rows = self._conn.execute(
                    "SELECT event_json FROM events WHERE device_id = ? ORDER BY event_time DESC LIMIT ?",
                    (device_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT event_json FROM events ORDER BY event_time DESC LIMIT ?", (limit,)
                ).fetchall()
        return [NormalizedEvent.model_validate_json(r["event_json"]) for r in rows]

    # --- Alerts ---

    def _upsert_alert_locked(self, alert: Alert) -> None:
        self._conn.execute(
            """
            INSERT INTO alerts (
                id, rule_id, title, severity, status, device_id, group_key, user,
                count, first_seen, last_seen, assignee, version,
                history_json, attack_ids_json, event_ids_json,
                device_hostname, device_os, target_user, reason, notify
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                severity = excluded.severity,
                status = excluded.status,
                count = excluded.count,
                first_seen = excluded.first_seen,
                last_seen = excluded.last_seen,
                assignee = excluded.assignee,
                version = excluded.version,
                history_json = excluded.history_json,
                event_ids_json = excluded.event_ids_json,
                reason = excluded.reason,
                notify = excluded.notify
            """,
            (
                alert.alert_id,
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
            ),
        )

    def upsert_alert(self, alert: Alert) -> None:
        with self._lock:
            self._upsert_alert_locked(alert)
            self._conn.commit()

    def get_alert(self, alert_id: str) -> Alert | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return self._row_to_alert(row) if row is not None else None

    def list_alerts(self, *, device_id: str | None = None) -> list[Alert]:
        with self._lock:
            if device_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM alerts WHERE device_id = ? ORDER BY last_seen DESC",
                    (device_id,),
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM alerts ORDER BY last_seen DESC").fetchall()
        return [self._row_to_alert(r) for r in rows]

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> Alert:
        return Alert(
            alert_id=row["id"],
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
        )

    # --- Rules ---

    def list_rules(self) -> list[Rule]:
        with self._lock:
            rows = self._conn.execute("SELECT rule_json FROM rules ORDER BY id ASC").fetchall()
        return [Rule.model_validate_json(r["rule_json"]) for r in rows]

    def get_rule(self, rule_id: str) -> Rule | None:
        with self._lock:
            row = self._conn.execute("SELECT rule_json FROM rules WHERE id = ?", (rule_id,)).fetchone()
        return Rule.model_validate_json(row["rule_json"]) if row is not None else None

    def upsert_rule(self, rule: Rule, *, now: datetime | None = None) -> None:
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO rules (id, title, version, status, severity, builtin, rule_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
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
    ) -> dict[str, Any]:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO users (username, password_hash, role, totp_secret, failed_attempts, locked_until)
                VALUES (?, ?, ?, ?, 0, NULL)
                """,
                (username, password_hash, role, totp_secret),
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
    ) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            if row is not None:
                return dict(row)
            return self.create_user(username, password_hash, role, totp_secret)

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
                "SELECT failed_attempts FROM users WHERE username = ?", (username,)
            ).fetchone()
            if row is None:
                return 0, None
            attempts = int(row["failed_attempts"]) + 1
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

    def create_mfa_challenge(
        self,
        challenge_hash: str,
        username: str,
        role: str,
        *,
        ttl_seconds: int = 300,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts = _utc_now(now)
        ts_iso = _format_utc_iso(ts)
        exp_iso = _format_utc_iso(ts + timedelta(seconds=ttl_seconds))
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO mfa_challenges (challenge_hash, username, role, created_at, expires_at, used_at)
                VALUES (?, ?, ?, ?, ?, NULL)
                """,
                (challenge_hash, username, role, ts_iso, exp_iso),
            )
            self._conn.commit()
        return {
            "challenge_hash": challenge_hash,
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
                    (session_id_hash, username, role, csrf_token, created_at, last_active_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (session_id_hash, username, role, csrf_token, ts_iso, ts_iso, exp_iso),
            )
            self._conn.commit()
        return {
            "session_id_hash": session_id_hash,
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
    ) -> int:
        cur = self._conn.execute(
            """
            INSERT INTO audit_logs (timestamp, actor, action, target, details_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (ts_iso, actor, action, target, json.dumps(_sanitize_details(details))),
        )
        return int(cur.lastrowid)

    def append_audit_log(
        self,
        *,
        actor: str,
        action: str,
        target: str | None = None,
        details: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> int:
        """Append an immutable audit log record (redacting secret keys if present)."""
        ts_iso = _format_utc_iso(_utc_now(now))
        with self._lock:
            row_id = self._append_audit_locked(
                ts_iso=ts_iso, actor=actor, action=action, target=target, details=details
            )
            self._conn.commit()
            return row_id

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            {
                "id": r["id"],
                "timestamp": r["timestamp"],
                "actor": r["actor"],
                "action": r["action"],
                "target": r["target"],
                "details": json.loads(r["details_json"]),
            }
            for r in rows
        ]

    # --- Dead-letter queue ---

    def _insert_dead_letter_locked(
        self,
        *,
        ts_iso: str,
        device_id: str,
        source_tag: str,
        reason: str,
        raw_record: str,
    ) -> int:
        cur = self._conn.execute(
            """
            INSERT INTO dead_letters (received_at, device_id, source_tag, reason, raw_record)
            VALUES (?, ?, ?, ?, ?)
            """,
            (ts_iso, device_id, source_tag, reason, raw_record),
        )
        return int(cur.lastrowid)

    def insert_dead_letter(
        self,
        *,
        device_id: str,
        source_tag: str,
        reason: str,
        raw_record: str,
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
    ) -> int:
        """Atomically persist normalised events (deduped), alerts, and dead letters."""
        ts_iso = _format_utc_iso(_utc_now(received_at))
        inserted = 0
        with self._lock:
            try:
                for event in events:
                    if self._insert_event_locked(event):
                        inserted += 1
                for alert in alerts:
                    self._upsert_alert_locked(alert)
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
                    )
                self._conn.commit()
            except Exception:
                try:
                    self._conn.rollback()
                except sqlite3.Error:
                    pass
                raise
        return inserted

    def list_dead_letters(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM dead_letters ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
