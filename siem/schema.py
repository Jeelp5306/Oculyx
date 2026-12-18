"""Common Event Schema v1.0 and deterministic event_id helper."""

from __future__ import annotations

import hashlib
import ipaddress
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field, PrivateAttr, field_validator, model_validator

MAX_RAW_BYTES = 65536
MAX_COMMAND_LINE_BYTES = 32768
MAX_MESSAGE_BYTES = 8192
CLOCK_SKEW_THRESHOLD = timedelta(minutes=5)


class DeviceOS(StrEnum):
    WINDOWS = "windows"
    LINUX = "linux"
    MACOS = "macos"
    ANDROID = "android"


class Category(StrEnum):
    AUTHENTICATION = "authentication"
    ACCOUNT = "account"
    PROCESS = "process"
    PERSISTENCE = "persistence"
    AUDIT = "audit"
    SYSTEM = "system"
    NETWORK = "network"
    OTHER = "other"


class Action(StrEnum):
    LOGON_SUCCESS = "logon_success"
    LOGON_FAILED = "logon_failed"
    ACCOUNT_CREATED = "account_created"
    GROUP_MEMBER_ADDED = "group_member_added"
    PROCESS_STARTED = "process_started"
    SERVICE_INSTALLED = "service_installed"
    TASK_CREATED = "task_created"
    AUDIT_LOG_CLEARED = "audit_log_cleared"
    SYSTEM_START = "system_start"
    SYSTEM_STOP = "system_stop"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


def _normalize_utc(value: datetime | str) -> datetime:
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _format_utc_iso(value: datetime | str) -> str:
    return _normalize_utc(value).isoformat().replace("+00:00", "Z")


def _utc_now(now: datetime | None = None) -> datetime:
    return _normalize_utc(now) if now is not None else datetime.now(timezone.utc)


def _truncate_utf8(value: str, max_bytes: int) -> tuple[str, bool]:
    encoded = value.encode("utf-8")
    if len(encoded) <= max_bytes:
        return value, False
    # Ignore an incomplete trailing multi-byte sequence at the cut boundary.
    return encoded[:max_bytes].decode("utf-8", errors="ignore"), True


def compute_event_id(
    device_id: str,
    source: str,
    key: str | int,
    event_time: datetime | str,
) -> str:
    """Compute deterministic SHA-256 hex event_id from canonical UTC event_time."""
    event_time_iso = _format_utc_iso(event_time)
    payload = f"{device_id}|{source}|{key}|{event_time_iso}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class DeviceInfo(BaseModel):
    id: str = Field(min_length=1)
    hostname: str = Field(min_length=1)
    os: DeviceOS
    tenant_id: str = Field(default="default", min_length=1)


class GroupInfo(BaseModel):
    name: str | None = None
    sid: str | None = None


class ProcessInfo(BaseModel):
    command_line: str | None = None
    _truncated: bool = PrivateAttr(default=False)

    @model_validator(mode="after")
    def _enforce_limits(self) -> ProcessInfo:
        if self.command_line is not None:
            self.command_line, self._truncated = _truncate_utf8(
                self.command_line, MAX_COMMAND_LINE_BYTES
            )
        return self


class NormalizedEvent(BaseModel):
    event_id: str = Field(min_length=1)
    schema_version: Literal["1.0"] = "1.0"
    tenant_id: str = Field(default="default", min_length=1)
    event_time: datetime
    ingest_time: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    device: DeviceInfo
    source: str = Field(min_length=1)
    event_code: str | None = None
    category: Category
    action: Action
    user: str | None = None
    target_user: str | None = None
    group: GroupInfo | None = None
    src_ip: str | None = None
    process: ProcessInfo | None = None
    object_name: str | None = None
    severity: Severity
    rule_ids: list[str] = Field(default_factory=list)
    flags: list[str] = Field(default_factory=list)
    message: str
    raw: str

    @field_validator("event_time", "ingest_time", mode="after")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        return _normalize_utc(value)

    @field_validator("src_ip", mode="before")
    @classmethod
    def _normalize_ip(cls, value: object) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        if not text or text == "-":
            return None
        return str(ipaddress.ip_address(text))

    @model_validator(mode="after")
    def _apply_safety_limits_and_flags(self) -> NormalizedEvent:
        was_truncated = bool(self.process and self.process._truncated)

        self.message, msg_truncated = _truncate_utf8(self.message, MAX_MESSAGE_BYTES)
        self.raw, raw_truncated = _truncate_utf8(self.raw, MAX_RAW_BYTES)

        if (was_truncated or msg_truncated or raw_truncated) and "truncated" not in self.flags:
            self.flags.append("truncated")

        if (self.event_time - self.ingest_time) > CLOCK_SKEW_THRESHOLD and "clock_skew" not in self.flags:
            self.flags.append("clock_skew")

        return self
