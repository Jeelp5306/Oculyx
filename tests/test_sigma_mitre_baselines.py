"""Tests for US-014: Sigma import (F2.1), MITRE heatmap (F2.2), Rule replay & exclusions (F2.3), and Baselines (F2.4)."""

from __future__ import annotations

import io
import zipfile
from datetime import datetime, timedelta, timezone

import pyotp
from fastapi.testclient import TestClient

from siem.auth import UserRole, create_user
from siem.dashboard_api import create_dashboard_app
from siem.detection import DetectionEngine, RuleStatus
from siem.schema import (
    Action,
    Category,
    DeviceInfo,
    DeviceOS,
    NormalizedEvent,
    ProcessInfo,
    Severity,
)
from siem.storage import Storage


def _mk_user(
    storage: Storage, username: str, role: UserRole, tenant_id: str = "default"
) -> dict[str, str]:
    pw = f"{username}-P@ssw0rd!"
    rec = create_user(storage, username, pw, role, tenant_id=tenant_id)
    return {"username": username, "password": pw, "totp_secret": rec["totp_secret"]}


def _login(client: TestClient, user: dict[str, str], now: datetime) -> dict[str, str]:
    client.cookies.clear()
    res = client.post(
        "/v1/auth/login",
        json={"username": user["username"], "password": user["password"]},
    )
    assert res.status_code == 200
    code = pyotp.TOTP(user["totp_secret"]).at(now)
    mfa = client.post(
        "/v1/auth/mfa",
        json={"challenge_token": res.json()["challenge_token"], "code": code},
    )
    assert mfa.status_code == 200
    return {"X-CSRF-Token": mfa.json()["csrf_token"]}


def _ev(
    *,
    event_id: str,
    tenant_id: str = "default",
    event_time: datetime,
    device_id: str = "dev-1",
    hostname: str = "srv-01",
    os_name: DeviceOS = DeviceOS.WINDOWS,
    source: str = "Security",
    event_code: str | None = "4625",
    category: Category = Category.AUTHENTICATION,
    action: Action = Action.LOGON_FAILED,
    user: str | None = "alice",
    target_user: str | None = None,
    src_ip: str | None = "10.0.0.5",
    severity: Severity = Severity.MEDIUM,
    command_line: str | None = None,
    object_name: str | None = None,
    message: str = "event",
) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=event_id,
        tenant_id=tenant_id,
        event_time=event_time,
        ingest_time=event_time,
        device=DeviceInfo(id=device_id, hostname=hostname, os=os_name, tenant_id=tenant_id),
        source=source,
        event_code=event_code,
        category=category,
        action=action,
        user=user,
        target_user=target_user,
        src_ip=src_ip,
        process=ProcessInfo(command_line=command_line) if command_line else None,
        object_name=object_name,
        severity=severity,
        message=message,
        raw=message,
    )


def test_sigma_import_single_multidoc_zip_bulk_enable_and_mitre_coverage() -> None:
    now = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    analyst = _mk_user(storage, "analyst1", UserRole.ANALYST)
    app = create_dashboard_app(storage, clock=lambda: now)
    client = TestClient(app, base_url="https://testserver")
    csrf = _login(client, analyst, now)

    # Verify T1110 cell is initially uncovered (blind spot)
    cov_before = client.get("/v1/mitre/coverage").json()
    assert cov_before["cells"]["T1110"]["enabled_rule_count"] == 0
    assert cov_before["cells"]["T1110"]["covered"] is False

    # 1) Single Sigma YAML with attack.t1110 + modifiers + filter
    single_yaml = """
title: Brute Force RDP Failures
id: sigma-win-t1110
status: stable
level: high
logsource:
  product: windows
  service: security
tags:
  - attack.credential_access
  - attack.t1110
detection:
  selection:
    EventID: 4625
    TargetUserName|startswith: adm
  filter_local:
    IpAddress: 127.0.0.1
  condition: selection and not filter_local
"""
    res1 = client.post("/v1/rules/sigma/import", json={"yaml": single_yaml}, headers=csrf)
    assert res1.status_code == 200
    body1 = res1.json()
    assert body1["imported_count"] == 1
    assert body1["unsupported_count"] == 0
    assert body1["imported"][0]["attack"] == ["T1110"]

    # T1110 cell in MITRE coverage updates immediately
    cov_after = client.get("/v1/mitre/coverage").json()
    t1110_cell = cov_after["cells"]["T1110"]
    assert t1110_cell["enabled_rule_count"] == 1
    assert t1110_cell["covered"] is True
    assert any(r["id"] == "sigma-win-t1110" for r in t1110_cell["rules"])

    # Verify imported rule actually evaluates against NormalizedEvent
    imported_rule = storage.get_rule("sigma-win-t1110")
    assert imported_rule is not None
    engine = DetectionEngine(rules=[imported_rule])
    match_res = engine.process_event(
        _ev(event_id="ev-s1", event_time=now, user="admin_ops", src_ip="203.0.113.10")
    )
    assert len(match_res.alerts) == 1
    nomatch_res = engine.process_event(
        _ev(event_id="ev-s2", event_time=now, user="admin_ops", src_ip="127.0.0.1")
    )
    assert len(nomatch_res.alerts) == 0

    # 2) Multi-document YAML: 10 valid Windows/Linux Sigma rules (>=80%) + 2 unsupported with explicit reasons
    multi_yaml = """
title: Certutil Download
id: sigma-w1
level: high
logsource: {product: windows, category: process_creation}
tags: [attack.t1105]
detection:
  sel:
    CommandLine|contains|all: [certutil, -urlcache]
  condition: sel
---
title: Encoded Powershell Execution
id: sigma-w2
level: high
logsource: {product: windows, category: process_creation}
tags: [attack.t1059.001]
detection:
  sel_img:
    Image|endswith: '\\powershell.exe'
  sel_cmd:
    CommandLine|re: '\\s-enc\\s'
  condition: sel_img and sel_cmd
---
title: Windows Service Creation
id: sigma-w3
level: medium
logsource: {product: windows, service: system}
tags: [attack.t1543.003]
detection:
  sel:
    EventID: 7045
    ServiceName|contains: psexec
  condition: sel
---
title: Scheduled Task Created
id: sigma-w4
level: medium
logsource: {product: windows, service: security}
tags: [attack.t1053.005]
detection:
  sel:
    EventID: 4698
    TaskName|startswith: '\\Microsoft\\'
  condition: sel
---
title: Linux SSH Brute Force Keywords
id: sigma-l1
level: medium
logsource: {product: linux, service: sshd}
tags: [attack.t1110.001]
detection:
  keywords:
    - Failed password
    - Invalid user
  condition: keywords
---
title: Linux Curl Pipe Shell
id: sigma-l2
level: critical
logsource: {product: linux, category: process_creation}
tags: [attack.t1059.004]
detection:
  sel1:
    CommandLine|contains: curl
  sel2:
    CommandLine|contains: '| sh'
  condition: all of sel*
---
title: Linux Auditd Execve Netcat
id: sigma-l3
level: high
logsource: {product: linux, service: auditd}
tags: [attack.t1059]
detection:
  sel:
    CommandLine|contains: '*ncat*'
  condition: sel
---
title: Windows Account Created By Non-System
id: sigma-w5
level: low
logsource: {product: windows, service: security}
tags: [attack.t1136.001]
detection:
  sel:
    EventID: 4720
  filt:
    User: SYSTEM
  condition: sel and not filt
---
title: Linux Sudoers Edit
id: sigma-l4
level: high
logsource: {product: linux, service: syslog}
tags: [attack.t1548]
detection:
  sel_a:
    Message|contains: visudo
  sel_b:
    Message|contains: /etc/sudoers
  condition: 1 of sel*
---
title: Windows Threshold Logon Spike
id: sigma-w6
level: high
logsource: {product: windows, service: security}
tags: [attack.t1110]
detection:
  sel:
    EventID: 4625
  timeframe: 5m
  condition: sel | count() by TargetUserName > 5
---
title: AWS CloudTrail Console Login
id: sigma-unsup-aws
level: medium
logsource: {product: aws, service: cloudtrail}
detection:
  sel:
    EventID: ConsoleLogin
  condition: sel
---
title: Sysmon Named Pipe Rule
id: sigma-unsup-pipe
level: high
logsource: {product: windows, service: sysmon}
detection:
  sel:
    PipeName|contains: evilpipe
  condition: sel
"""
    res2 = client.post("/v1/rules/sigma/import", json={"yaml": multi_yaml}, headers=csrf)
    assert res2.status_code == 200
    body2 = res2.json()
    assert body2["imported_count"] == 10
    assert body2["unsupported_count"] == 2
    assert (body2["imported_count"] / (body2["imported_count"] + body2["unsupported_count"])) >= 0.80
    unsup_by_id = {u["id"]: u for u in body2["unsupported"]}
    assert "aws" in unsup_by_id["sigma-unsup-aws"]["reason"].lower()
    assert "pipename" in unsup_by_id["sigma-unsup-pipe"]["reason"].lower()

    # Source filtering on MITRE coverage (only linux.journald vs windows.eventlog)
    cov_linux = client.get("/v1/mitre/coverage?sources=linux.journald").json()
    assert cov_linux["cells"]["T1105"]["enabled_rule_count"] == 0
    assert cov_linux["cells"]["T1059.004"]["enabled_rule_count"] >= 1

    # 3) ZIP bundle upload in draft status + bulk-enable by logsource and tag
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr(
            "linux/ssh_suspicious.yml",
            """
title: ZIP Linux SSH Rule
id: sigma-zip-1
level: medium
logsource: {product: linux, service: sshd}
tags: [attack.t1078, custom.zip]
detection:
  sel:
    Message|contains: Accepted publickey
  condition: sel
""",
        )
        zf.writestr(
            "windows/task.yaml",
            """
title: ZIP Windows Task Rule
id: sigma-zip-2
level: high
logsource: {product: windows, service: security}
tags: [attack.t1053.005, custom.win]
detection:
  sel:
    EventID: 4698
  condition: sel
""",
        )

    res3 = client.post(
        "/v1/rules/sigma/import?status=draft",
        files={"file": ("sigma_bundle.zip", zip_buf.getvalue(), "application/zip")},
        headers=csrf,
    )
    assert res3.status_code == 200
    assert res3.json()["imported_count"] == 2
    assert storage.get_rule("sigma-zip-1").status == RuleStatus.DRAFT

    # Bulk enable by logsource (linux/sshd)
    be1 = client.post(
        "/v1/rules/sigma/bulk-enable",
        json={"logsource": {"product": "linux", "service": "sshd"}, "status": "active"},
        headers=csrf,
    )
    assert be1.status_code == 200
    assert "sigma-zip-1" in be1.json()["rule_ids"]
    assert storage.get_rule("sigma-zip-1").status == RuleStatus.ACTIVE
    assert storage.get_rule("sigma-zip-2").status == RuleStatus.DRAFT

    # Bulk enable by tag
    be2 = client.post(
        "/v1/rules/sigma/bulk-enable",
        json={"tag": "custom.win", "status": "active"},
        headers=csrf,
    )
    assert be2.status_code == 200
    assert "sigma-zip-2" in be2.json()["rule_ids"]
    assert storage.get_rule("sigma-zip-2").status == RuleStatus.ACTIVE


def test_historical_rule_replay_and_exclusion_tuning() -> None:
    now = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
    storage = Storage(":memory:")
    analyst = _mk_user(storage, "analyst1", UserRole.ANALYST)
    other_admin = _mk_user(storage, "tenantb", UserRole.TENANT_ADMIN, tenant_id="tenant-b")
    storage.ensure_tenant("tenant-b", "Tenant B")
    app = create_dashboard_app(storage, clock=lambda: now)
    client = TestClient(app, base_url="https://testserver")
    csrf = _login(client, analyst, now)

    # Seed 7 days of historical events: svc_backup triggers frequently, alice triggers twice
    events: list[NormalizedEvent] = []
    for day_offset in range(7):
        ts = now - timedelta(days=day_offset, hours=2)
        events.append(
            _ev(
                event_id=f"ev-svc-{day_offset}",
                event_time=ts,
                user="svc_backup",
                src_ip="10.0.0.50",
                action=Action.LOGON_FAILED,
                message="Failed password for svc_backup",
            )
        )
    events.append(
        _ev(
            event_id="ev-alice-1",
            event_time=now - timedelta(days=1, hours=1),
            user="alice",
            src_ip="203.0.113.5",
            action=Action.LOGON_FAILED,
            message="Failed password for alice",
        )
    )
    events.append(
        _ev(
            event_id="ev-tenantb-1",
            tenant_id="tenant-b",
            event_time=now - timedelta(days=1),
            user="bob_b",
            action=Action.LOGON_FAILED,
            message="Failed password for bob_b",
        )
    )
    storage.persist_ingest_batch(events=events, alerts=[], dead_letters=[], received_at=now)

    # Create a draft rule and replay it over 7 days
    create_res = client.post(
        "/v1/rules",
        json={
            "id": "C-REPLAY-1",
            "title": "Any Failed Logon",
            "status": "draft",
            "severity": "medium",
            "condition": "action = logon_failed",
        },
        headers={**_login(client, _mk_user(storage, "admin1", UserRole.ADMIN), now)},
    )
    assert create_res.status_code == 201

    csrf = _login(client, analyst, now)
    replay_res = client.post(
        "/v1/rules/replay",
        json={"rule_id": "C-REPLAY-1", "days": 7},
        headers=csrf,
    )
    assert replay_res.status_code == 200
    data = replay_res.json()
    assert data["hit_count"] == 8  # 7 svc_backup + 1 alice (tenant-b excluded)
    assert len(data["hits_per_day"]) >= 7
    assert sum(d["count"] for d in data["hits_per_day"]) == 8
    assert any(
        e["entity_type"] == "user" and e["entity"] == "svc_backup" and e["count"] == 7
        for e in data["top_entities"]
    )
    assert len(data["sample_events"]) == 8
    assert data["estimated_alerts_per_day"] > 0

    # One-click exclusion tuning: exclude svc_backup
    excl_res = client.post(
        "/v1/rules/C-REPLAY-1/exclusions",
        json={"field": "user", "value": "svc_backup"},
        headers=csrf,
    )
    assert excl_res.status_code == 200
    assert excl_res.json()["exclusions"] == [{"field": "user", "value": "svc_backup", "op": "equals"}]

    # Re-run replay: svc_backup no longer matches, only alice remains
    replay_after = client.post(
        "/v1/rules/replay",
        json={"rule_id": "C-REPLAY-1", "days": 7},
        headers=csrf,
    )
    assert replay_after.status_code == 200
    assert replay_after.json()["hit_count"] == 1
    assert replay_after.json()["sample_events"][0]["user"] == "alice"

    # Cross-tenant isolation check (cannot see or modify default-tenant rule)
    csrf_b = _login(client, other_admin, now)
    cross_res = client.post(
        "/v1/rules/C-REPLAY-1/exclusions",
        json={"field": "user", "value": "alice"},
        headers=csrf_b,
    )
    assert cross_res.status_code == 404
    cross_switch = client.post(
        "/v1/rules/C-REPLAY-1/exclusions?tenant_id=default",
        json={"field": "user", "value": "alice"},
        headers=csrf_b,
    )
    assert cross_switch.status_code == 403


def test_baselines_14_day_learning_anomalies_and_expected_suppression() -> None:
    # Day 15 time: 03:12 IST on 2026-12-15 -> 2026-12-14 21:42 UTC
    day15_off_hours_utc = datetime(2026, 12, 14, 21, 42, tzinfo=timezone.utc)
    now = day15_off_hours_utc + timedelta(minutes=5)

    storage = Storage(":memory:")
    analyst = _mk_user(storage, "analyst1", UserRole.ANALYST)
    app = create_dashboard_app(storage, clock=lambda: now)
    client = TestClient(app, base_url="https://testserver")
    csrf = _login(client, analyst, now)

    # 14-day synthetic learning period: rohan logs in at 10:00-17:00 IST from India (10.0.0.5),
    # runs sshd & systemd, ~2 events/day.
    # 10:30 IST == 05:00 UTC
    learning_events: list[dict[str, object]] = []
    base_utc = datetime(2026, 12, 1, 5, 0, tzinfo=timezone.utc)
    for d in range(14):
        day_dt = base_utc + timedelta(days=d)
        # Login event at 10:30 IST (and on odd days 17:30 IST = 12:00 UTC)
        login_dt = day_dt if d % 2 == 0 else day_dt + timedelta(hours=7)
        learning_events.append(
            _ev(
                event_id=f"learn-login-{d}",
                event_time=login_dt,
                device_id="dev-lin-1",
                hostname="app-01",
                os_name=DeviceOS.LINUX,
                source="sshd",
                event_code=None,
                category=Category.AUTHENTICATION,
                action=Action.LOGON_SUCCESS,
                user="rohan",
                src_ip="10.0.0.5",
                command_line="/usr/sbin/sshd -D",
                message="Accepted publickey for rohan",
            ).model_dump(mode="json")
        )
        learning_events.append(
            _ev(
                event_id=f"learn-proc-{d}",
                event_time=login_dt + timedelta(minutes=5),
                device_id="dev-lin-1",
                hostname="app-01",
                os_name=DeviceOS.LINUX,
                source="auditd",
                event_code="EXECVE",
                category=Category.PROCESS,
                action=Action.PROCESS_STARTED,
                user=None,
                src_ip=None,
                command_line="/usr/lib/systemd/systemd --user",
                message="systemd",
            ).model_dump(mode="json")
        )

    # Evaluate first 10 days -> immature, zero anomalies
    r_immature = client.post(
        "/v1/baselines/evaluate",
        json={"events": learning_events[:20], "learning_days": 14},
        headers=csrf,
    )
    assert r_immature.status_code == 200
    assert r_immature.json()["anomaly_count"] == 0

    b_imm = client.get("/v1/baselines?entity_id=rohan&metric=login_hours").json()["items"][0]
    assert b_imm["is_mature"] is False
    assert b_imm["maturity_days"] == 10

    # Complete remaining 4 days -> now 14 days mature
    r_learn = client.post(
        "/v1/baselines/evaluate",
        json={"events": learning_events[20:], "learning_days": 14},
        headers=csrf,
    )
    assert r_learn.status_code == 200
    assert r_learn.json()["anomaly_count"] == 0

    b_mat = client.get("/v1/baselines?entity_id=rohan&metric=login_hours").json()["items"][0]
    assert b_mat["is_mature"] is True
    assert b_mat["maturity_days"] == 14
    assert b_mat["maturity_pct"] == 100

    # Day 15: Off-hours login (03:12 IST) + first-time country (198.51.100.44 -> RU) + rare process (ncat)
    # plus volume spike (25 events on day 15 vs 2/day baseline)
    day15_events = [
        _ev(
            event_id="day15-offhours-ru",
            event_time=day15_off_hours_utc,
            device_id="dev-lin-1",
            hostname="app-01",
            os_name=DeviceOS.LINUX,
            source="sshd",
            event_code=None,
            category=Category.AUTHENTICATION,
            action=Action.LOGON_SUCCESS,
            user="rohan",
            src_ip="198.51.100.44",
            command_line="/usr/bin/ncat -e /bin/sh",
            message="Accepted password for rohan",
        ).model_dump(mode="json")
    ]
    for i in range(24):
        day15_events.append(
            _ev(
                event_id=f"day15-vol-{i}",
                event_time=day15_off_hours_utc + timedelta(minutes=10 + i),
                device_id="dev-lin-1",
                hostname="app-01",
                os_name=DeviceOS.LINUX,
                source="auditd",
                event_code="EXECVE",
                category=Category.PROCESS,
                action=Action.PROCESS_STARTED,
                user=None,
                src_ip=None,
                command_line="/usr/sbin/sshd -D",
                message="sshd",
            ).model_dump(mode="json")
        )

    r_anom = client.post(
        "/v1/baselines/evaluate",
        json={"events": day15_events, "learning_days": 14, "sensitivity": 1.0},
        headers=csrf,
    )
    assert r_anom.status_code == 200
    anom_body = r_anom.json()
    by_metric = {a["metric"]: a for a in anom_body["anomalies"]}
    assert "login_hours" in by_metric
    assert "usual:" in by_metric["login_hours"]["why"]
    assert "03:12 IST" in by_metric["login_hours"]["why"]
    assert "source_countries" in by_metric
    assert "'RU'" in by_metric["source_countries"]["why"]
    assert "rare_processes" in by_metric
    assert "ncat" in by_metric["rare_processes"]["why"]
    assert "event_volume" in by_metric
    assert "z=" in by_metric["event_volume"]["why"]

    # Alerts were persisted in storage with plain-English reason
    alerts = client.get("/v1/alerts").json()["items"]
    off_alerts = [a for a in alerts if a["rule_id"] == "ANOMALY-OFF_HOURS"]
    assert len(off_alerts) == 1
    assert "03:12 IST" in off_alerts[0]["reason"]

    # Mark 03:12 IST login_hours as expected -> repeat 03:12 IST login must NOT alert
    exp_res = client.post(
        "/v1/baselines/expected",
        json={
            "entity_type": "user",
            "entity_id": "rohan",
            "metric": "login_hours",
            "value": "03:12 IST",
        },
        headers=csrf,
    )
    assert exp_res.status_code == 200
    assert 3 in exp_res.json()["stats"]["expected_hours"]

    repeat_ev = _ev(
        event_id="day16-offhours-expected",
        event_time=day15_off_hours_utc + timedelta(days=1),
        device_id="dev-lin-1",
        hostname="app-01",
        os_name=DeviceOS.LINUX,
        source="sshd",
        event_code=None,
        category=Category.AUTHENTICATION,
        action=Action.LOGON_SUCCESS,
        user="rohan",
        src_ip="10.0.0.5",
        message="Accepted publickey for rohan",
    ).model_dump(mode="json")

    r_repeat = client.post(
        "/v1/baselines/evaluate",
        json={"events": [repeat_ev], "learning_days": 14},
        headers=csrf,
    )
    assert r_repeat.status_code == 200
    assert r_repeat.json()["anomaly_count"] == 0
