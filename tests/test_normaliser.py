"""Unit tests for Linux and Windows log normalisers and dead-letter queue."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from siem.normaliser import DeadLetterRecord, normalize_batch, normalize_record
from siem.schema import Action, Category, DeviceInfo, DeviceOS, Severity, compute_event_id

LINUX_DEVICE = DeviceInfo(id="dev-0007", hostname="web-01", os=DeviceOS.LINUX)
WIN_DEVICE = DeviceInfo(id="dev-0042", hostname="pc-lab-01", os=DeviceOS.WINDOWS)
INGEST_TIME = datetime(2026, 12, 8, 6, 35, 2, tzinfo=timezone.utc)


def test_journald_sshd_and_sshd_session_variants() -> None:
    failed = normalize_record(
        {
            "date": "2026-12-08T06:35:00Z",
            "SYSLOG_IDENTIFIER": "sshd",
            "_HOSTNAME": "web-01",
            "PRIORITY": "4",
            "MESSAGE": "Failed password for invalid user admin from 203.0.113.7 port 51522 ssh2",
        },
        LINUX_DEVICE,
        "linux.journald",
        ingest_time=INGEST_TIME,
    )
    assert failed.source == "sshd"
    assert failed.category == Category.AUTHENTICATION
    assert failed.action == Action.LOGON_FAILED
    assert failed.user == "admin"
    assert failed.src_ip == "203.0.113.7"
    assert failed.severity == Severity.LOW
    assert failed.flags == []
    assert failed.event_id == compute_event_id(
        "dev-0007", "sshd", failed.raw, "2026-12-08T06:35:00Z"
    )

    accepted = normalize_record(
        {
            "__REALTIME_TIMESTAMP": "1765175700000000",
            "_COMM": "sshd-session",
            "PRIORITY": 6,
            "MESSAGE": "Accepted publickey for deploy from 2001:db8::10 port 44123 ssh2: ED25519 SHA256:abc",
        },
        LINUX_DEVICE,
        "linux.journald",
        ingest_time=INGEST_TIME,
    )
    assert accepted.source == "sshd-session"
    assert accepted.category == Category.AUTHENTICATION
    assert accepted.action == Action.LOGON_SUCCESS
    assert accepted.user == "deploy"
    assert accepted.src_ip == "2001:db8::10"
    assert accepted.severity == Severity.LOW


def test_journald_prevents_program_spoofing_from_message_text() -> None:
    spoofed = normalize_record(
        {
            "date": "2026-12-08T06:35:00Z",
            "SYSLOG_IDENTIFIER": "logger",
            "MESSAGE": "sshd[999]: Failed password for root from 198.51.100.5 port 22 ssh2",
        },
        LINUX_DEVICE,
        "linux.journald",
        ingest_time=INGEST_TIME,
    )
    assert spoofed.source == "logger"
    assert spoofed.action == Action.UNKNOWN
    assert spoofed.category == Category.OTHER
    assert spoofed.user is None
    assert spoofed.src_ip is None


def test_journald_useradd_usermod_gpasswd_and_priority_mapping() -> None:
    created = normalize_record(
        {
            "date": "2026-12-08T06:36:00Z",
            "SYSLOG_IDENTIFIER": "useradd",
            "PRIORITY": "3",
            "MESSAGE": "new user: name=tempuser, UID=1005, GID=1005, home=/home/tempuser",
        },
        LINUX_DEVICE,
        "linux.journald",
        ingest_time=INGEST_TIME,
    )
    assert created.category == Category.ACCOUNT
    assert created.action == Action.ACCOUNT_CREATED
    assert created.target_user == "tempuser"
    assert created.severity == Severity.MEDIUM

    added_group = normalize_record(
        {
            "date": "2026-12-08T06:36:10Z",
            "program": "usermod",
            "PRIORITY": 1,
            "MESSAGE": "add 'tempuser' to group 'sudo'",
        },
        LINUX_DEVICE,
        "linux.journald",
        ingest_time=INGEST_TIME,
    )
    assert added_group.category == Category.ACCOUNT
    assert added_group.action == Action.GROUP_MEMBER_ADDED
    assert added_group.target_user == "tempuser"
    assert added_group.group is not None and added_group.group.name == "sudo"
    assert added_group.severity == Severity.HIGH

    added_shadow = normalize_record(
        {
            "date": "2026-12-08T06:36:20Z",
            "SYSLOG_IDENTIFIER": "gpasswd",
            "MESSAGE": "add 'alice' to shadow group 'wheel'",
        },
        LINUX_DEVICE,
        "linux.journald",
        ingest_time=INGEST_TIME,
    )
    assert added_shadow.action == Action.GROUP_MEMBER_ADDED
    assert added_shadow.target_user == "alice"
    assert added_shadow.group is not None and added_shadow.group.name == "wheel"
    assert added_shadow.severity == Severity.LOW


def test_auditd_normalisation() -> None:
    execve = normalize_record(
        {
            "log": 'type=EXECVE msg=audit(1765175700.000:456): argc=2 a0="/usr/bin/id" a1="-u"'
        },
        LINUX_DEVICE,
        "linux.auditd",
        ingest_time=INGEST_TIME,
    )
    assert execve.source == "auditd"
    assert execve.event_code == "EXECVE"
    assert execve.category == Category.PROCESS
    assert execve.action == Action.PROCESS_STARTED
    assert execve.process is not None and execve.process.command_line == "/usr/bin/id -u"
    assert execve.severity == Severity.LOW

    add_user = normalize_record(
        'type=ADD_USER msg=audit(1765175705.000:457): pid=2100 uid=0 acct="audituser" res=success',
        LINUX_DEVICE,
        "linux.auditd",
        ingest_time=INGEST_TIME,
    )
    assert add_user.category == Category.ACCOUNT
    assert add_user.action == Action.ACCOUNT_CREATED
    assert add_user.target_user == "audituser"

    generic = normalize_record(
        'type=PATH msg=audit(1765175706.000:458): item=0 name="/etc/passwd" nametype=NORMAL',
        LINUX_DEVICE,
        "linux.auditd",
        ingest_time=INGEST_TIME,
    )
    assert generic.category == Category.OTHER
    assert generic.action == Action.UNKNOWN
    assert generic.severity == Severity.LOW


@pytest.mark.parametrize(
    ("event_id", "channel", "event_data", "expected_action", "expected_cat"),
    [
        (
            4624,
            "Security",
            {"TargetUserName": "jdoe", "IpAddress": "10.0.0.15", "LogonType": "10"},
            Action.LOGON_SUCCESS,
            Category.AUTHENTICATION,
        ),
        (
            4625,
            "Security",
            {"TargetUserName": "jdoe", "IpAddress": "-", "LogonType": "3"},
            Action.LOGON_FAILED,
            Category.AUTHENTICATION,
        ),
        (
            4720,
            "Security",
            {"SubjectUserName": "itadmin", "TargetUserName": "testuser"},
            Action.ACCOUNT_CREATED,
            Category.ACCOUNT,
        ),
        (
            4728,
            "Security",
            {
                "SubjectUserName": "itadmin",
                "MemberSid": "S-1-5-21-1001",
                "TargetUserName": "Domain Admins",
                "TargetSid": "S-1-5-32-512",
            },
            Action.GROUP_MEMBER_ADDED,
            Category.ACCOUNT,
        ),
        (
            4732,
            "Security",
            {
                "SubjectUserName": "itadmin",
                "MemberSid": "S-1-5-21-1002",
                "TargetUserName": "Administrators",
                "TargetSid": "S-1-5-32-544",
            },
            Action.GROUP_MEMBER_ADDED,
            Category.ACCOUNT,
        ),
        (
            4756,
            "Security",
            {
                "SubjectUserName": "itadmin",
                "MemberSid": "S-1-5-21-1003",
                "TargetUserName": "Enterprise Admins",
                "TargetSid": "S-1-5-32-519",
            },
            Action.GROUP_MEMBER_ADDED,
            Category.ACCOUNT,
        ),
        (
            4688,
            "Security",
            {"SubjectUserName": "jdoe", "CommandLine": "powershell.exe -enc SQBFAFgA"},
            Action.PROCESS_STARTED,
            Category.PROCESS,
        ),
        (
            1,
            "Microsoft-Windows-Sysmon/Operational",
            {"User": "CORP\\jdoe", "CommandLine": "cmd.exe /c whoami"},
            Action.PROCESS_STARTED,
            Category.PROCESS,
        ),
        (
            4698,
            "Security",
            {"SubjectUserName": "itadmin", "TaskName": "\\Microsoft\\DailyCheck"},
            Action.TASK_CREATED,
            Category.PERSISTENCE,
        ),
        (
            7045,
            "System",
            {"ServiceName": "EvilSvc", "AccountName": "LocalSystem"},
            Action.SERVICE_INSTALLED,
            Category.PERSISTENCE,
        ),
    ],
)
def test_windows_event_mappings(
    event_id: int,
    channel: str,
    event_data: dict[str, str],
    expected_action: Action,
    expected_cat: Category,
) -> None:
    ev = normalize_record(
        {
            "TimeCreated": "2026-12-08T06:40:11Z",
            "Channel": channel,
            "EventID": event_id,
            "EventRecordID": 9912,
            "Computer": "pc-lab-01",
            "Message": f"Windows event {event_id}",
            "EventData": event_data,
        },
        WIN_DEVICE,
        "windows.eventlog",
        ingest_time=INGEST_TIME,
    )
    assert ev.source == channel
    assert ev.event_code == str(event_id)
    assert ev.action == expected_action
    assert ev.category == expected_cat
    assert ev.severity == Severity.LOW
    assert ev.event_id == compute_event_id(
        "dev-0042", channel, "9912", "2026-12-08T06:40:11Z"
    )
    if event_id == 4625:
        assert ev.src_ip is None
    if event_id == 4624:
        assert ev.src_ip == "10.0.0.15"
    if event_id in {4728, 4732, 4756}:
        assert ev.target_user == event_data["MemberSid"]
        assert ev.group is not None
        assert ev.group.sid == event_data["TargetSid"]
        assert ev.group.name == event_data["TargetUserName"]
    if event_id in {4688, 1}:
        assert ev.process is not None
        assert ev.process.command_line == event_data["CommandLine"]
    if event_id == 4698:
        assert ev.object_name == "\\Microsoft\\DailyCheck"
    if event_id == 7045:
        assert ev.object_name == "EvilSvc"


def test_windows_1102_uses_userdata_not_eventdata_and_checks_channel() -> None:
    cleared = normalize_record(
        {
            "TimeCreated": "2026-12-08T06:45:00Z",
            "Channel": "Security",
            "ProviderName": "Microsoft-Windows-Eventlog",
            "EventID": 1102,
            "EventRecordID": 5001,
            "Computer": "pc-lab-01",
            "Message": "The audit log was cleared.",
            "EventData": {"SubjectUserName": "decoy-eventdata"},
            "UserData": {"LogFileCleared": {"SubjectUserName": "real-actor"}},
        },
        WIN_DEVICE,
        "windows.eventlog",
        ingest_time=INGEST_TIME,
    )
    assert cleared.action == Action.AUDIT_LOG_CLEARED
    assert cleared.category == Category.AUDIT
    assert cleared.user == "real-actor"

    # Same EventID on wrong channel stays unmapped (unknown)
    wrong_channel = normalize_record(
        {
            "TimeCreated": "2026-12-08T06:45:00Z",
            "Channel": "Application",
            "EventID": 7045,
            "EventRecordID": 5002,
            "Computer": "pc-lab-01",
            "EventData": {"ServiceName": "NotSystemService"},
        },
        WIN_DEVICE,
        "windows.eventlog",
        ingest_time=INGEST_TIME,
    )
    assert wrong_channel.action == Action.UNKNOWN
    assert wrong_channel.category == Category.OTHER


def test_device_identity_never_trusted_from_payload_and_flags_mismatch() -> None:
    ev = normalize_record(
        {
            "date": "2026-12-08T06:35:00Z",
            "SYSLOG_IDENTIFIER": "sshd",
            "_HOSTNAME": "spoofed-host",
            "device_id": "dev-9999",
            "MESSAGE": "Accepted password for alice from 192.0.2.10 port 22 ssh2",
        },
        LINUX_DEVICE,
        "linux.journald",
        ingest_time=INGEST_TIME,
    )
    assert ev.device == LINUX_DEVICE
    assert "host_mismatch" in ev.flags


def test_s05_embedded_newlines_cannot_forge_extra_events() -> None:
    forged_batch = [
        {
            "date": "2026-12-08T06:35:00Z",
            "SYSLOG_IDENTIFIER": "sshd",
            "MESSAGE": (
                "Connection closed by 10.0.0.5\n"
                "Accepted password for root from 10.0.0.5 port 22 ssh2\r\n"
                "Failed password for admin from 10.0.0.5 port 22 ssh2"
            ),
        }
    ]
    events, dlq = normalize_batch(forged_batch, LINUX_DEVICE, "linux.journald", ingest_time=INGEST_TIME)
    assert dlq == []
    assert len(events) == 1
    ev = events[0]
    assert ev.action == Action.UNKNOWN
    assert "\n" not in ev.message and "\r" not in ev.message
    assert "\n" not in ev.raw and "\r" not in ev.raw


def test_t06_batch_routes_malformed_records_to_dlq() -> None:
    batch = [
        {
            "date": "2026-12-08T06:35:00Z",
            "SYSLOG_IDENTIFIER": "sshd",
            "MESSAGE": "Failed password for alice from 192.0.2.44 port 50000 ssh2",
        },
        "not-a-dict",
        {"date": "not-a-timestamp", "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": "x"},
        {"date": "2026-12-08T06:35:00Z", "SYSLOG_IDENTIFIER": "sshd"},  # missing MESSAGE
    ]
    events, dlq = normalize_batch(batch, LINUX_DEVICE, "linux.journald", ingest_time=INGEST_TIME)
    assert len(events) == 1
    assert len(dlq) == 3
    assert all(isinstance(item, DeadLetterRecord) for item in dlq)
    assert all(item.device_id == "dev-0007" and item.source_tag == "linux.journald" for item in dlq)

    # Bad Windows record missing EventRecordID or invalid IP goes to DLQ
    win_events, win_dlq = normalize_batch(
        [
            {"TimeCreated": "2026-12-08T06:40:11Z", "Channel": "Security", "EventID": 4624},
            {
                "TimeCreated": "2026-12-08T06:40:11Z",
                "Channel": "Security",
                "EventID": 4624,
                "EventRecordID": 10,
                "EventData": {"TargetUserName": "u", "IpAddress": "bad-ip"},
            },
        ],
        WIN_DEVICE,
        "windows.eventlog",
        ingest_time=INGEST_TIME,
    )
    assert win_events == []
    assert len(win_dlq) == 2


def test_android_security_events_normalise_across_tags() -> None:
    android_dev = DeviceInfo(id="dev-and-1", hostname="pixel-01", os=DeviceOS.ANDROID)
    batch = [
        {
            "id": 9001,
            "timeNanos": 1765879200000000000,
            "tag": "TAG_KEYGUARD_DISMISS_AUTH_ATTEMPT",
            "result": 0,
            "message": "Keyguard unlock failed",
        },
        {
            "id": 9002,
            "date": "2026-12-16T10:00:05Z",
            "tag": "TAG_APP_PROCESS_START",
            "process": "com.example.shell",
            "uid": "10123",
            "message": "Process started",
        },
        {"date": "2026-12-16T10:00:06Z"},  # missing tag -> DLQ
    ]
    events, dlq = normalize_batch(batch, android_dev, "android.security", ingest_time=INGEST_TIME)
    assert len(events) == 2 and len(dlq) == 1
    assert (events[0].action, events[0].category, events[0].severity) == (
        Action.LOGON_FAILED, Category.AUTHENTICATION, Severity.MEDIUM
    )
    assert (events[1].action, events[1].process.command_line, events[1].user) == (
        Action.PROCESS_STARTED, "com.example.shell", "10123"
    )
