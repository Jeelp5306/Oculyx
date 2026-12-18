"""Linux and Windows log normalisers with dead-letter queue fallback."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ValidationError

from siem.schema import (
    Action,
    Category,
    DeviceInfo,
    GroupInfo,
    NormalizedEvent,
    ProcessInfo,
    Severity,
    compute_event_id,
)

# Linux journald patterns (anchored so embedded forged lines cannot match)
_SSHD_FAILED_RE = re.compile(
    r"^Failed password for (?:invalid user )?(?P<user>\S+) from (?P<src_ip>[0-9a-fA-F:.]+) port \d+ ssh2$"
)
_SSHD_ACCEPTED_RE = re.compile(
    r"^Accepted (?:password|publickey) for (?P<user>\S+) from (?P<src_ip>[0-9a-fA-F:.]+) port \d+(?:\s+ssh2.*)?$"
)
_USERADD_RE = re.compile(r"new user: name=([^,\s]+)")
_GROUP_ADD_RE = re.compile(r"add '([^']+)' to (?:shadow )?group '([^']+)'")

# Linux auditd patterns
_AUDIT_TYPE_RE = re.compile(r"\btype=([A-Z0-9_]+)\b")
_AUDIT_MSG_TS_RE = re.compile(r"\bmsg=audit\((\d+(?:\.\d+)?):(\d+)\)")
_AUDIT_KV_RE = re.compile(r'(\w+)=(?:"([^"]*)"|([^\s]+))')

_SSHD_PROGRAMS = frozenset({"sshd", "sshd-session"})
_SYSMON_CHANNELS = frozenset({"microsoft-windows-sysmon/operational", "sysmon"})


class NormalisationError(ValueError):
    """Raised when a raw record cannot be normalised."""


class DeadLetterRecord(BaseModel):
    """Unparseable or malformed record routed to the dead-letter queue."""

    source_tag: str
    device_id: str
    reason: str
    raw: Any


def _sanitize_text(value: object) -> str | None:
    """Escape embedded line breaks (S-05) so a single log cannot forge extra events."""
    if value is None:
        return None
    text = str(value).rstrip("\r\n")
    return (
        text.replace("\r\n", "\\n")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _serialize_raw(record: Any) -> str:
    if isinstance(record, str):
        return _sanitize_text(record) or ""
    dumped = json.dumps(record, separators=(",", ":"), ensure_ascii=False, sort_keys=True, default=str)
    return dumped.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def _parse_timestamp(value: Any, *, microseconds: bool = False) -> datetime:
    if value is None or isinstance(value, bool):
        raise NormalisationError("missing event_time")
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        ts = float(value)
        if microseconds or ts >= 1e14:
            ts /= 1_000_000.0
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    if isinstance(value, str):
        s = value.strip()
        if not s:
            raise NormalisationError("empty event_time")
        if s.isdigit():
            ts = float(s)
            if microseconds or ts >= 1e14:
                ts /= 1_000_000.0
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        try:
            dt = datetime.fromisoformat(s)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError as exc:
            raise NormalisationError(f"invalid event_time: {s}") from exc
    raise NormalisationError(f"unsupported event_time type: {type(value).__name__}")


def _extract_event_time(record: dict[str, Any]) -> datetime:
    for key in ("TimeCreated", "event_time", "@timestamp", "date", "timestamp"):
        if key in record and record[key] is not None:
            val = record[key]
            if isinstance(val, dict) and "SystemTime" in val:
                val = val["SystemTime"]
            return _parse_timestamp(val)
    for key in ("_SOURCE_REALTIME_TIMESTAMP", "__REALTIME_TIMESTAMP"):
        if key in record and record[key] is not None:
            return _parse_timestamp(record[key], microseconds=True)
    raise NormalisationError("missing event_time")


def _detect_host_mismatch(record: dict[str, Any], device: DeviceInfo) -> list[str]:
    payload_device_id = record.get("device_id")
    if isinstance(record.get("device"), dict):
        payload_device_id = payload_device_id or record["device"].get("id")
    if payload_device_id and str(payload_device_id).strip() != device.id:
        return ["host_mismatch"]

    for key in ("_HOSTNAME", "Computer", "ComputerName", "hostname", "host", "node"):
        val = record.get(key)
        if isinstance(val, str) and val.strip():
            if val.strip().lower() != device.hostname.strip().lower():
                return ["host_mismatch"]
            break
    return []


def _syslog_severity(priority: Any) -> Severity:
    if priority is None or isinstance(priority, bool):
        return Severity.LOW
    try:
        level = int(str(priority).strip())
    except ValueError:
        return Severity.LOW
    if 0 <= level <= 2:
        return Severity.HIGH
    if level == 3:
        return Severity.MEDIUM
    return Severity.LOW


def _normalise_journald(
    record: Any, device: DeviceInfo, ingest_time: datetime
) -> NormalizedEvent:
    if not isinstance(record, dict):
        raise NormalisationError("linux.journald record must be a JSON object")

    event_time = _extract_event_time(record)
    msg_raw = record.get("MESSAGE") if "MESSAGE" in record else record.get("message")
    if msg_raw is None or not isinstance(msg_raw, str):
        raise NormalisationError("missing journald MESSAGE")
    message = _sanitize_text(msg_raw) or ""

    # Program MUST come from journald metadata, never from message text (anti-spoofing)
    program = None
    for key in ("SYSLOG_IDENTIFIER", "_COMM", "program", "source"):
        val = _sanitize_text(record.get(key))
        if val:
            program = val
            break
    source = program or "journald"

    category = Category.OTHER
    action = Action.UNKNOWN
    user: str | None = None
    target_user: str | None = None
    src_ip: str | None = None
    group: GroupInfo | None = None

    prog_lower = source.lower()
    if prog_lower in _SSHD_PROGRAMS:
        if m := _SSHD_FAILED_RE.match(message):
            category = Category.AUTHENTICATION
            action = Action.LOGON_FAILED
            user = _sanitize_text(m.group("user"))
            src_ip = m.group("src_ip")
        elif m := _SSHD_ACCEPTED_RE.match(message):
            category = Category.AUTHENTICATION
            action = Action.LOGON_SUCCESS
            user = _sanitize_text(m.group("user"))
            src_ip = m.group("src_ip")
    elif prog_lower == "useradd":
        if m := _USERADD_RE.search(message):
            category = Category.ACCOUNT
            action = Action.ACCOUNT_CREATED
            target_user = _sanitize_text(m.group(1))
    elif prog_lower in {"usermod", "gpasswd"}:
        if m := _GROUP_ADD_RE.search(message):
            category = Category.ACCOUNT
            action = Action.GROUP_MEMBER_ADDED
            target_user = _sanitize_text(m.group(1))
            group = GroupInfo(name=_sanitize_text(m.group(2)))

    raw = _serialize_raw(record)
    return NormalizedEvent(
        event_id=compute_event_id(device.id, source, raw, event_time),
        tenant_id=device.tenant_id,
        event_time=event_time,
        ingest_time=ingest_time,
        device=device,
        source=source,
        category=category,
        action=action,
        user=user,
        target_user=target_user,
        group=group,
        src_ip=src_ip,
        severity=_syslog_severity(record.get("PRIORITY")),
        flags=_detect_host_mismatch(record, device),
        message=message,
        raw=raw,
    )


def _normalise_auditd(
    record: Any, device: DeviceInfo, ingest_time: datetime
) -> NormalizedEvent:
    if isinstance(record, str):
        line = _sanitize_text(record) or ""
        meta: dict[str, Any] = {}
    elif isinstance(record, dict):
        meta = record
        text_field = record.get("log") or record.get("message") or record.get("raw")
        line = _sanitize_text(text_field) or ""
    else:
        raise NormalisationError("linux.auditd record must be a string or object")

    type_match = _AUDIT_TYPE_RE.search(line)
    audit_type = (type_match.group(1) if type_match else _sanitize_text(meta.get("type"))) or None
    if not audit_type:
        raise NormalisationError("missing auditd record type")

    ts_match = _AUDIT_MSG_TS_RE.search(line)
    if ts_match:
        event_time = _parse_timestamp(float(ts_match.group(1)))
    elif meta:
        event_time = _extract_event_time(meta)
    else:
        raise NormalisationError("missing auditd timestamp")

    kv = {k: (q if q != "" else u) for k, q, u in _AUDIT_KV_RE.findall(line)}
    category = Category.OTHER
    action = Action.UNKNOWN
    user: str | None = None
    target_user: str | None = None
    process: ProcessInfo | None = None

    if audit_type == "ADD_USER" or (
        audit_type == "USER_MGMT" and kv.get("op") in {"add-user", "adding-user", "adding"}
    ):
        category = Category.ACCOUNT
        action = Action.ACCOUNT_CREATED
        target_user = _sanitize_text(kv.get("acct") or kv.get("id"))
    elif audit_type == "EXECVE":
        category = Category.PROCESS
        action = Action.PROCESS_STARTED
        args = [kv[k] for k in sorted(kv, key=lambda x: int(x[1:]) if x.startswith("a") and x[1:].isdigit() else 9999) if k.startswith("a") and k[1:].isdigit()]
        cmd = " ".join(args) if args else None
        if cmd:
            process = ProcessInfo(command_line=_sanitize_text(cmd))
    elif audit_type == "SYSCALL" and kv.get("syscall") in {"59", "execve"}:
        category = Category.PROCESS
        action = Action.PROCESS_STARTED
        cmd = kv.get("exe") or kv.get("comm")
        if cmd:
            process = ProcessInfo(command_line=_sanitize_text(cmd))
        user = _sanitize_text(kv.get("uid"))

    raw = _serialize_raw(record)
    message = line or f"auditd {audit_type}"
    return NormalizedEvent(
        event_id=compute_event_id(device.id, "auditd", raw, event_time),
        tenant_id=device.tenant_id,
        event_time=event_time,
        ingest_time=ingest_time,
        device=device,
        source="auditd",
        event_code=audit_type,
        category=category,
        action=action,
        user=user,
        target_user=target_user,
        process=process,
        severity=Severity.LOW,
        flags=_detect_host_mismatch(meta, device) if meta else [],
        message=message,
        raw=raw,
    )


def _lookup_userdata(user_data: dict[str, Any], *keys: str) -> str | None:
    """Look up actor fields in UserData (directly or one level under an event wrapper)."""
    containers: list[dict[str, Any]] = [user_data]
    containers.extend(v for v in user_data.values() if isinstance(v, dict))
    for container in containers:
        for key in keys:
            val = container.get(key)
            if val is not None and str(val).strip():
                return _sanitize_text(val)
    return None


def _normalise_windows(
    record: Any, device: DeviceInfo, ingest_time: datetime
) -> NormalizedEvent:
    if not isinstance(record, dict):
        raise NormalisationError("windows.eventlog record must be a JSON object")

    system = record.get("System") if isinstance(record.get("System"), dict) else {}
    event_data = record.get("EventData") if isinstance(record.get("EventData"), dict) else {}
    user_data = record.get("UserData") if isinstance(record.get("UserData"), dict) else {}

    # Event time (supports top-level or System.TimeCreated.SystemTime)
    ts_val = None
    for src_dict in (record, system):
        for key in ("TimeCreated", "event_time", "@timestamp", "date", "timestamp"):
            if key in src_dict and src_dict[key] is not None:
                ts_val = src_dict[key]
                if isinstance(ts_val, dict):
                    ts_val = ts_val.get("SystemTime") or ts_val.get("@SystemTime")
                break
        if ts_val is not None:
            break
    event_time = _parse_timestamp(ts_val)

    channel = (
        record.get("Channel")
        or system.get("Channel")
        or record.get("channel")
        or record.get("source")
    )
    provider = record.get("ProviderName") or record.get("provider")
    if not provider and isinstance(system.get("Provider"), dict):
        provider = system["Provider"].get("Name") or system["Provider"].get("@Name")

    source = _sanitize_text(channel or provider)
    if not source:
        raise NormalisationError("missing Windows Channel/source")

    raw_event_id = record.get("EventID") if "EventID" in record else system.get("EventID")
    if raw_event_id is None:
        raw_event_id = record.get("event_code")
    if isinstance(raw_event_id, dict):
        raw_event_id = raw_event_id.get("Value") or raw_event_id.get("#text")
    if raw_event_id is None or isinstance(raw_event_id, bool):
        raise NormalisationError("missing Windows EventID")
    event_code = _sanitize_text(str(raw_event_id).strip())
    if not event_code or not event_code.isdigit():
        raise NormalisationError(f"invalid Windows EventID: {event_code}")

    record_id = (
        record.get("EventRecordID")
        if record.get("EventRecordID") is not None
        else system.get("EventRecordID")
    )
    if record_id is None:
        record_id = record.get("RecordNumber")
    if record_id is None or str(record_id).strip() == "":
        raise NormalisationError("missing Windows EventRecordID")

    src_lower = source.lower()
    is_security = src_lower in {"security", "microsoft-windows-security-auditing"}
    is_system = src_lower in {"system", "service control manager"}
    is_sysmon = src_lower in _SYSMON_CHANNELS or src_lower == "microsoft-windows-sysmon"

    category = Category.OTHER
    action = Action.UNKNOWN
    user: str | None = None
    target_user: str | None = None
    group: GroupInfo | None = None
    src_ip: str | None = None
    process: ProcessInfo | None = None
    object_name: str | None = None

    if is_security and event_code == "4624":
        category, action = Category.AUTHENTICATION, Action.LOGON_SUCCESS
        user = _sanitize_text(event_data.get("TargetUserName"))
        src_ip = event_data.get("IpAddress")
    elif is_security and event_code == "4625":
        category, action = Category.AUTHENTICATION, Action.LOGON_FAILED
        user = _sanitize_text(event_data.get("TargetUserName"))
        src_ip = event_data.get("IpAddress")
    elif is_security and event_code == "4720":
        category, action = Category.ACCOUNT, Action.ACCOUNT_CREATED
        user = _sanitize_text(event_data.get("SubjectUserName"))
        target_user = _sanitize_text(event_data.get("TargetUserName"))
    elif is_security and event_code in {"4728", "4732", "4756"}:
        category, action = Category.ACCOUNT, Action.GROUP_MEMBER_ADDED
        user = _sanitize_text(event_data.get("SubjectUserName"))
        target_user = _sanitize_text(event_data.get("MemberSid") or event_data.get("MemberName"))
        g_name = _sanitize_text(event_data.get("TargetUserName"))
        g_sid = _sanitize_text(event_data.get("TargetSid"))
        if g_name or g_sid:
            group = GroupInfo(name=g_name, sid=g_sid)
    elif is_security and event_code == "4688":
        category, action = Category.PROCESS, Action.PROCESS_STARTED
        user = _sanitize_text(event_data.get("SubjectUserName"))
        cmd = _sanitize_text(event_data.get("CommandLine"))
        if cmd:
            process = ProcessInfo(command_line=cmd)
    elif is_sysmon and event_code == "1":
        category, action = Category.PROCESS, Action.PROCESS_STARTED
        user = _sanitize_text(event_data.get("User"))
        cmd = _sanitize_text(event_data.get("CommandLine"))
        if cmd:
            process = ProcessInfo(command_line=cmd)
    elif is_security and event_code == "4698":
        category, action = Category.PERSISTENCE, Action.TASK_CREATED
        user = _sanitize_text(event_data.get("SubjectUserName"))
        object_name = _sanitize_text(event_data.get("TaskName"))
    elif is_system and event_code == "7045":
        category, action = Category.PERSISTENCE, Action.SERVICE_INSTALLED
        user = _sanitize_text(event_data.get("AccountName") or event_data.get("SubjectUserName"))
        object_name = _sanitize_text(event_data.get("ServiceName"))
    elif is_security and event_code == "1102":
        category, action = Category.AUDIT, Action.AUDIT_LOG_CLEARED
        # Event 1102 puts actor in UserData, never EventData
        user = _lookup_userdata(user_data, "SubjectUserName", "AccountName", "User")

    message = _sanitize_text(record.get("Message") or record.get("message"))
    if not message:
        message = f"Windows {source} event {event_code}"

    # Combine top-level and System for host mismatch detection
    host_probe = {**system, **record}
    return NormalizedEvent(
        event_id=compute_event_id(device.id, source, str(record_id).strip(), event_time),
        tenant_id=device.tenant_id,
        event_time=event_time,
        ingest_time=ingest_time,
        device=device,
        source=source,
        event_code=event_code,
        category=category,
        action=action,
        user=user,
        target_user=target_user,
        group=group,
        src_ip=src_ip,
        process=process,
        object_name=object_name,
        severity=Severity.LOW,
        flags=_detect_host_mismatch(host_probe, device),
        message=message,
        raw=_serialize_raw(record),
    )


def _normalise_android(
    record: Any, device: DeviceInfo, ingest_time: datetime
) -> NormalizedEvent:
    """Normalise an Android SecurityLog / logcat JSON event."""
    if not isinstance(record, dict):
        raise NormalisationError("android.security record must be a JSON object")

    if record.get("timeNanos") is not None and not isinstance(record.get("timeNanos"), bool):
        try:
            event_time = datetime.fromtimestamp(float(record["timeNanos"]) / 1_000_000_000.0, tz=timezone.utc)
        except (TypeError, ValueError, OSError) as exc:
            raise NormalisationError(f"invalid Android timeNanos: {record.get('timeNanos')}") from exc
    else:
        event_time = _extract_event_time(record)

    raw_tag = record.get("tag") or record.get("event_code") or record.get("source")
    tag = _sanitize_text(raw_tag)
    if not tag:
        raise NormalisationError("missing Android security tag")

    category = Category.OTHER
    action = Action.UNKNOWN
    severity = Severity.LOW
    user: str | None = None
    process: ProcessInfo | None = None

    tag_up = tag.upper()
    if tag_up in {"TAG_KEYGUARD_DISMISS_AUTH_ATTEMPT", "210007"}:
        category = Category.AUTHENTICATION
        res = record.get("result") if "result" in record else record.get("success")
        ok = res is True or str(res).strip().lower() in {"1", "true", "success"}
        action = Action.LOGON_SUCCESS if ok else Action.LOGON_FAILED
        severity = Severity.LOW if ok else Severity.MEDIUM
        user = _sanitize_text(record.get("user") or record.get("actor"))
    elif tag_up in {"TAG_APP_PROCESS_START", "210005"}:
        category = Category.PROCESS
        action = Action.PROCESS_STARTED
        cmd = _sanitize_text(record.get("process") or record.get("command_line") or record.get("package"))
        if cmd:
            process = ProcessInfo(command_line=cmd)
        if record.get("uid") is not None:
            user = _sanitize_text(record.get("uid"))
    elif tag_up in {"TAG_OS_STARTUP", "210009"}:
        category, action = Category.SYSTEM, Action.SYSTEM_START
    elif tag_up in {"TAG_OS_SHUTDOWN", "210010"}:
        category, action = Category.SYSTEM, Action.SYSTEM_STOP
    elif tag_up.startswith("TAG_CERT_") or tag_up in {"210029", "TAG_ADB_SHELL_INTERACTIVE", "210001"}:
        category = Category.AUDIT
        severity = Severity.MEDIUM

    if isinstance(record.get("severity"), str):
        sev_str = record["severity"].strip().lower()
        if sev_str in {"critical", "high", "medium", "low"}:
            severity = Severity(sev_str)

    message = _sanitize_text(record.get("message") or record.get("MESSAGE")) or f"Android {tag}"
    raw = _serialize_raw(record)
    sec_id = record.get("id") if record.get("id") is not None else record.get("security_event_id")
    id_key = str(sec_id).strip() if sec_id is not None and str(sec_id).strip() else raw
    source = _sanitize_text(record.get("source")) or "android.security"

    return NormalizedEvent(
        event_id=compute_event_id(device.id, source, id_key, event_time),
        tenant_id=device.tenant_id,
        event_time=event_time,
        ingest_time=ingest_time,
        device=device,
        source=source,
        event_code=tag,
        category=category,
        action=action,
        user=user,
        process=process,
        severity=severity,
        flags=_detect_host_mismatch(record, device),
        message=message,
        raw=raw,
    )


_PARSERS = {
    "linux.journald": _normalise_journald,
    "linux.auditd": _normalise_auditd,
    "windows.eventlog": _normalise_windows,
    "android.security": _normalise_android,
}


def normalize_record(
    record: Any,
    device: DeviceInfo,
    source_tag: str,
    ingest_time: datetime | None = None,
) -> NormalizedEvent:
    """Normalise a single raw OS record using verified device context."""
    parser = _PARSERS.get(source_tag)
    if parser is None:
        raise NormalisationError(f"unsupported source_tag: {source_tag}")
    now = ingest_time or datetime.now(timezone.utc)
    try:
        return parser(record, device, now)
    except ValidationError as exc:
        raise NormalisationError(str(exc)) from exc


def normalize_batch(
    records: Iterable[Any],
    device: DeviceInfo,
    source_tag: str,
    ingest_time: datetime | None = None,
) -> tuple[list[NormalizedEvent], list[DeadLetterRecord]]:
    """Normalise a batch of records, routing malformed entries to dead_letters."""
    now = ingest_time or datetime.now(timezone.utc)
    events: list[NormalizedEvent] = []
    dead_letters: list[DeadLetterRecord] = []

    for record in records:
        try:
            events.append(normalize_record(record, device, source_tag, ingest_time=now))
        except NormalisationError as exc:
            dead_letters.append(
                DeadLetterRecord(
                    source_tag=source_tag,
                    device_id=device.id,
                    reason=str(exc),
                    raw=record,
                )
            )
    return events, dead_letters
