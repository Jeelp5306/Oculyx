"""Unit tests for Common Event Schema v1.0 and deterministic event_id."""

import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from siem.schema import (
    MAX_COMMAND_LINE_BYTES,
    MAX_MESSAGE_BYTES,
    MAX_RAW_BYTES,
    Action,
    Category,
    DeviceOS,
    NormalizedEvent,
    Severity,
    compute_event_id,
)


def _base_event(**overrides: object) -> dict[str, object]:
    event_time = "2026-12-08T06:35:00Z"
    data: dict[str, object] = {
        "event_id": compute_event_id("dev-0007", "sshd", "raw-line", event_time),
        "schema_version": "1.0",
        "event_time": event_time,
        "ingest_time": "2026-12-08T06:35:02Z",
        "device": {"id": "dev-0007", "hostname": "web-01", "os": "linux"},
        "source": "sshd",
        "category": "authentication",
        "action": "logon_failed",
        "user": "admin",
        "src_ip": "203.0.113.7",
        "severity": "low",
        "rule_ids": [],
        "message": "Failed password for invalid user admin from 203.0.113.7 port 51522 ssh2",
        "raw": "<original journald record>",
    }
    data.update(overrides)
    return data


def test_valid_linux_and_windows_events() -> None:
    linux_event = NormalizedEvent(**_base_event())
    assert linux_event.schema_version == "1.0"
    assert linux_event.device.os == DeviceOS.LINUX
    assert linux_event.category == Category.AUTHENTICATION
    assert linux_event.action == Action.LOGON_FAILED
    assert linux_event.severity == Severity.LOW
    assert linux_event.flags == []
    assert linux_event.event_time.tzinfo == timezone.utc

    win_event = NormalizedEvent(
        **_base_event(
            event_id=compute_event_id("dev-0042", "Security", "9912", "2026-12-08T06:40:11Z"),
            event_time="2026-12-08T06:40:11Z",
            ingest_time="2026-12-08T06:40:13Z",
            device={"id": "dev-0042", "hostname": "pc-lab-01", "os": "windows"},
            source="Security",
            event_code="4732",
            category="account",
            action="group_member_added",
            user="itadmin",
            target_user="S-1-5-21-1001",
            group={"name": "Administrators", "sid": "S-1-5-32-544"},
            src_ip="-",
            process={"command_line": "net localgroup Administrators testuser /add"},
            object_name="Administrators",
            severity="medium",
            rule_ids=["R005"],
            message="A member was added to a security-enabled local group.",
        )
    )
    assert win_event.src_ip is None
    assert win_event.group is not None and win_event.group.sid == "S-1-5-32-544"
    assert win_event.process is not None
    assert win_event.process.command_line == "net localgroup Administrators testuser /add"
    dumped = win_event.model_dump(mode="json")
    assert dumped["event_time"] == "2026-12-08T06:40:11Z"


def test_invalid_enum_ip_and_schema_version_rejected() -> None:
    with pytest.raises(ValidationError):
        NormalizedEvent(**_base_event(schema_version="2.0"))

    with pytest.raises(ValidationError):
        NormalizedEvent(**_base_event(severity="urgent"))

    with pytest.raises(ValidationError):
        NormalizedEvent(**_base_event(src_ip="not-an-ip"))


@pytest.mark.parametrize(
    ("field", "limit"),
    [
        ("raw", MAX_RAW_BYTES),
        ("message", MAX_MESSAGE_BYTES),
    ],
)
def test_truncation_and_flag_on_raw_and_message(field: str, limit: int) -> None:
    exact = NormalizedEvent(**_base_event(**{field: "x" * limit}))
    assert "truncated" not in exact.flags
    assert len(getattr(exact, field).encode("utf-8")) == limit

    oversized = NormalizedEvent(**_base_event(**{field: "x" * (limit + 100)}))
    assert "truncated" in oversized.flags
    assert len(getattr(oversized, field).encode("utf-8")) == limit
    assert len(getattr(oversized, field)) <= limit


def test_truncation_on_process_command_line_and_multibyte_utf8() -> None:
    exact = NormalizedEvent(
        **_base_event(process={"command_line": "a" * MAX_COMMAND_LINE_BYTES})
    )
    assert "truncated" not in exact.flags

    # Multi-byte UTF-8 ("é" is 2 bytes) exceeding 32 KB limit
    oversized = NormalizedEvent(
        **_base_event(
            process={"command_line": "é" * (MAX_COMMAND_LINE_BYTES // 2 + 10)},
            flags=["truncated"],
        )
    )
    assert oversized.process is not None
    assert len(oversized.process.command_line.encode("utf-8")) <= MAX_COMMAND_LINE_BYTES
    assert oversized.flags.count("truncated") == 1


def test_clock_skew_flagging_and_utc_normalization() -> None:
    ingest = datetime(2026, 12, 8, 6, 35, 0, tzinfo=timezone.utc)

    # Exactly 5 minutes ahead should NOT be flagged
    at_limit = NormalizedEvent(
        **_base_event(
            event_time=ingest + timedelta(minutes=5),
            ingest_time=ingest,
        )
    )
    assert "clock_skew" not in at_limit.flags

    # > 5 minutes ahead (using a +02:00 offset that is still 5m1s ahead in UTC)
    skewed_plus_2 = (ingest + timedelta(minutes=5, seconds=1)).astimezone(
        timezone(timedelta(hours=2))
    )
    skewed = NormalizedEvent(
        **_base_event(
            event_time=skewed_plus_2.isoformat(),
            ingest_time=ingest,
        )
    )
    assert skewed.event_time.tzinfo == timezone.utc
    assert skewed.event_time == ingest + timedelta(minutes=5, seconds=1)
    assert "clock_skew" in skewed.flags


def test_compute_event_id_deterministic_and_utc_canonical() -> None:
    expected = hashlib.sha256(
        b"dev-0007|sshd|raw-record|2026-12-08T06:35:00Z"
    ).hexdigest()

    from_z = compute_event_id("dev-0007", "sshd", "raw-record", "2026-12-08T06:35:00Z")
    from_offset = compute_event_id(
        "dev-0007", "sshd", "raw-record", "2026-12-08T08:35:00+02:00"
    )
    from_dt = compute_event_id(
        "dev-0007",
        "sshd",
        "raw-record",
        datetime(2026, 12, 8, 6, 35, 0, tzinfo=timezone.utc),
    )
    from_naive = compute_event_id(
        "dev-0007",
        "sshd",
        "raw-record",
        datetime(2026, 12, 8, 6, 35, 0),
    )

    assert from_z == expected
    assert from_offset == expected
    assert from_dt == expected
    assert from_naive == expected

    different_key = compute_event_id("dev-0007", "sshd", "other-record", "2026-12-08T06:35:00Z")
    assert different_key != expected
