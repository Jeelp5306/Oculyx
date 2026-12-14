"""Entity anomaly baselines & detections (F2.4): login hours, countries, hosts, volume, rare processes."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import math
import re
from typing import Any

from siem.detection import Alert, DeviceContext, adjust_severity_for_asset
from siem.intel import GeoResolver
from siem.schema import Action, NormalizedEvent, Severity, _format_utc_iso, _normalize_utc
from siem.storage import Storage

DEFAULT_LEARNING_DAYS = 14
DEFAULT_WINDOW = "30d"
DEFAULT_TZ_OFFSET_MINUTES = 330  # IST (+05:30)
DEFAULT_TZ_LABEL = "IST"

BASELINE_METRICS = frozenset(
    {"login_hours", "source_countries", "hosts_accessed", "event_volume", "rare_processes"}
)

_HOUR_STR_RE = re.compile(r"^\s*(\d{1,2})(?::\d{2})?")


def _to_local(dt: datetime, tz_offset_minutes: int) -> datetime:
    utc_dt = _normalize_utc(dt)
    return utc_dt.astimezone(timezone(timedelta(minutes=tz_offset_minutes)))


def _extract_proc_name(command_line: str | None) -> str | None:
    if not command_line:
        return None
    text = command_line.strip()
    if not text:
        return None
    if text[0] in {'"', "'"}:
        end = text.find(text[0], 1)
        token = text[1:end] if end > 1 else text[1:].split()[0]
    else:
        token = text.split()[0]
    token = token.replace("\\", "/").rstrip("/")
    name = token.rsplit("/", 1)[-1].strip().lower()
    return name or None


def _parse_hour_value(value: Any) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        hour = value
    else:
        m = _HOUR_STR_RE.match(str(value))
        if not m:
            raise ValueError(f"Invalid hour value for login_hours baseline: {value!r}")
        hour = int(m.group(1))
    if not (0 <= hour <= 23):
        raise ValueError(f"Hour out of range (0-23): {hour}")
    return hour


def _enrich_baseline(row: dict[str, Any], *, learning_days: int = DEFAULT_LEARNING_DAYS) -> dict[str, Any]:
    sample_days = int(row.get("sample_days") or 0)
    req_days = max(1, int(learning_days))
    return {
        **row,
        "learning_days": req_days,
        "maturity_days": sample_days,
        "is_mature": sample_days >= req_days,
        "maturity_pct": min(100, round((sample_days / req_days) * 100)),
    }


def _build_anomaly_alert(
    *,
    tenant_id: str,
    rule_id: str,
    rule_title: str,
    attack_ids: list[str],
    base_severity: Severity,
    event: NormalizedEvent,
    reason: str,
    metric: str,
    entity_type: str,
    entity_id: str,
    observed_value: Any,
    usual_value: Any,
    sensitivity: float,
    device_context: DeviceContext | None = None,
) -> Alert:
    cj = device_context.is_crown_jewel if device_context else False
    crit = device_context.criticality if device_context else 3
    pii = device_context.holds_personal_data if device_context else False
    sev = adjust_severity_for_asset(
        base_severity,
        is_crown_jewel=cj,
        criticality=crit,
        holds_personal_data=pii,
    )
    return Alert(
        tenant_id=tenant_id,
        rule_id=rule_id,
        rule_title=rule_title,
        attack_ids=attack_ids,
        severity=sev,
        device_id=event.device.id,
        device_hostname=event.device.hostname,
        device_os=event.device.os,
        user=event.user,
        target_user=event.target_user,
        group_key=f"{entity_type}:{entity_id}|{metric}",
        count=1,
        first_seen=event.event_time,
        last_seen=event.event_time,
        reason=reason,
        event_ids=[event.event_id],
        metadata={
            "why": reason,
            "reason": reason,
            "metric": metric,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "observed_value": observed_value,
            "usual": usual_value,
            "sensitivity": sensitivity,
        },
    )


def _compute_volume_stats(hist_counts: list[int]) -> tuple[float, float, float]:
    if not hist_counts:
        return 0.0, 0.0, 0.0
    mean = sum(hist_counts) / len(hist_counts)
    variance = sum((c - mean) ** 2 for c in hist_counts) / len(hist_counts)
    std = math.sqrt(variance)
    alpha = 0.3
    ewma = float(hist_counts[0])
    for c in hist_counts[1:]:
        ewma = alpha * float(c) + (1.0 - alpha) * ewma
    return mean, std, ewma


def evaluate_baselines(
    storage: Storage,
    events: list[NormalizedEvent] | None = None,
    *,
    tenant_id: str = "default",
    learning_days: int = DEFAULT_LEARNING_DAYS,
    sensitivity: float = 1.0,
    window: str = DEFAULT_WINDOW,
    tz_offset_minutes: int = DEFAULT_TZ_OFFSET_MINUTES,
    tz_label: str = DEFAULT_TZ_LABEL,
    geo_resolver: GeoResolver | None = None,
    device_contexts: dict[str, DeviceContext] | None = None,
    persist_alerts: bool = True,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Update entity baselines from events and emit anomaly alerts with plain-English reasons."""
    check_now = _normalize_utc(now) if now else datetime.now(timezone.utc)
    sens = max(0.2, min(5.0, float(sensitivity)))
    geo = geo_resolver or GeoResolver()
    ordered_events = sorted(events or [], key=lambda e: (_normalize_utc(e.event_time), e.event_id))

    # In-memory cache of loaded baselines keyed by (entity_type, entity_id, metric)
    cache: dict[tuple[str, str, str], dict[str, Any]] = {}
    dirty: set[tuple[str, str, str]] = set()

    def load_stats(entity_type: str, entity_id: str, metric: str, default_stats: dict[str, Any]) -> dict[str, Any]:
        key = (entity_type, entity_id, metric)
        if key not in cache:
            existing = storage.get_baseline(
                tenant_id=tenant_id,
                entity_type=entity_type,
                entity_id=entity_id,
                metric=metric,
                window=window,
            )
            stats = dict(existing["stats"]) if existing else dict(default_stats)
            stats.setdefault("days", [])
            cache[key] = stats
        return cache[key]

    anomalies: list[dict[str, Any]] = []
    alerts: list[Alert] = []
    existing_alerts = storage.list_alerts(tenant_id=tenant_id)
    seen_anomaly_keys: set[tuple[str, str, str]] = {
        (a.rule_id, a.group_key, eid)
        for a in existing_alerts
        if a.rule_id.startswith("ANOMALY-")
        for eid in a.event_ids
    }

    # Track per-device daily volume batch counts
    device_day_events: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)

    def _mark_seen(stats: dict[str, Any], event_id: str) -> bool:
        seen = stats.setdefault("seen_ids", [])
        if event_id in seen:
            return False
        seen.append(event_id)
        if len(seen) > 2000:
            del seen[: len(seen) - 2000]
        return True

    for ev in ordered_events:
        ev_tid = ev.tenant_id or tenant_id
        if ev_tid != tenant_id:
            continue
        utc_dt = _normalize_utc(ev.event_time)
        local_dt = _to_local(utc_dt, tz_offset_minutes)
        day_str = local_dt.date().isoformat()
        dev_ctx = device_contexts.get(ev.device.id) if device_contexts else None
        device_day_events[(ev.device.id, day_str)].append(ev)

        if ev.user:
            ukey = ev.user.strip().lower()

            # 1. hosts_accessed (user -> hosts)
            h_stats = load_stats("user", ukey, "hosts_accessed", {"days": [], "hosts": {}, "expected_hosts": []})
            if _mark_seen(h_stats, ev.event_id):
                host_val = ev.device.hostname.strip().lower()
                if day_str not in h_stats["days"]:
                    h_stats["days"].append(day_str)
                h_stats["hosts"][host_val] = int(h_stats["hosts"].get(host_val, 0)) + 1
                dirty.add(("user", ukey, "hosts_accessed"))

            # 2. login_hours & source_countries on authentication events
            if ev.action in {Action.LOGON_SUCCESS, Action.LOGON_FAILED}:
                local_dt = _to_local(utc_dt, tz_offset_minutes)
                local_day = local_dt.date().isoformat()
                local_hour = local_dt.hour
                lh_stats = load_stats(
                    "user",
                    ukey,
                    "login_hours",
                    {"days": [], "hour_counts": {}, "expected_hours": []},
                )
                prior_days = [d for d in lh_stats["days"] if d != local_day]
                is_mature = len(prior_days) >= learning_days or len(lh_stats["days"]) >= learning_days
                expected_hours = {int(h) for h in lh_stats.get("expected_hours", [])}
                observed_hours = [int(h) for h in lh_stats.get("hour_counts", {}).keys()]

                if is_mature and observed_hours and local_hour not in expected_hours:
                    min_h = min(observed_hours)
                    max_h = max(observed_hours)
                    grace = round(max(0.0, (sens - 1.0) * 2.0))
                    in_usual = (min_h - grace) <= local_hour <= (max_h + grace)
                    if not in_usual:
                        usual_desc = f"{min_h:02d}:00-{min(24, max_h + 1):02d}:00 {tz_label}"
                        this_desc = f"{local_dt.strftime('%H:%M')} {tz_label}"
                        reason = f"Off-hours login for {ev.user} (usual: {usual_desc}, this: {this_desc})"
                        alert = _build_anomaly_alert(
                            tenant_id=tenant_id,
                            rule_id="ANOMALY-OFF_HOURS",
                            rule_title=f"Anomalous off-hours login for {ev.user}",
                            attack_ids=["T1078"],
                            base_severity=Severity.MEDIUM,
                            event=ev,
                            reason=reason,
                            metric="login_hours",
                            entity_type="user",
                            entity_id=ukey,
                            observed_value=this_desc,
                            usual_value=usual_desc,
                            sensitivity=sens,
                            device_context=dev_ctx,
                        )
                        anomalies.append(
                            {
                                "alert_id": alert.alert_id,
                                "rule_id": alert.rule_id,
                                "metric": "login_hours",
                                "entity_type": "user",
                                "entity_id": ukey,
                                "why": reason,
                                "reason": reason,
                                "usual": usual_desc,
                                "observed": this_desc,
                            }
                        )
                        dedup_key = (alert.rule_id, alert.group_key, ev.event_id)
                        if dedup_key not in seen_anomaly_keys:
                            seen_anomaly_keys.add(dedup_key)
                            alerts.append(alert)
                    elif _mark_seen(lh_stats, ev.event_id):
                        if local_day not in lh_stats["days"]:
                            lh_stats["days"].append(local_day)
                        lh_stats["hour_counts"][str(local_hour)] = int(lh_stats["hour_counts"].get(str(local_hour), 0)) + 1
                        dirty.add(("user", ukey, "login_hours"))
                elif _mark_seen(lh_stats, ev.event_id):
                    if local_day not in lh_stats["days"]:
                        lh_stats["days"].append(local_day)
                    lh_stats["hour_counts"][str(local_hour)] = int(lh_stats["hour_counts"].get(str(local_hour), 0)) + 1
                    dirty.add(("user", ukey, "login_hours"))

                # source_countries
                if ev.src_ip:
                    country = str(geo.resolve(ev.src_ip).get("country") or "UNK")
                    sc_stats = load_stats(
                        "user",
                        ukey,
                        "source_countries",
                        {"days": [], "countries": {}, "expected_countries": []},
                    )
                    sc_mature = len(sc_stats["days"]) >= learning_days
                    known_c = set(sc_stats.get("countries", {}).keys())
                    expected_c = set(sc_stats.get("expected_countries", []))
                    if sc_mature and known_c and country not in known_c and country not in expected_c:
                        usual_list = sorted(known_c)
                        reason = f"First-time country login for {ev.user} (usual: {usual_list}, this: '{country}')"
                        alert = _build_anomaly_alert(
                            tenant_id=tenant_id,
                            rule_id="ANOMALY-NEW_COUNTRY",
                            rule_title=f"First-time country login for {ev.user} ({country})",
                            attack_ids=["T1078"],
                            base_severity=Severity.HIGH,
                            event=ev,
                            reason=reason,
                            metric="source_countries",
                            entity_type="user",
                            entity_id=ukey,
                            observed_value=country,
                            usual_value=usual_list,
                            sensitivity=sens,
                            device_context=dev_ctx,
                        )
                        anomalies.append(
                            {
                                "alert_id": alert.alert_id,
                                "rule_id": alert.rule_id,
                                "metric": "source_countries",
                                "entity_type": "user",
                                "entity_id": ukey,
                                "why": reason,
                                "reason": reason,
                                "usual": usual_list,
                                "observed": country,
                            }
                        )
                        dedup_key = (alert.rule_id, alert.group_key, ev.event_id)
                        if dedup_key not in seen_anomaly_keys:
                            seen_anomaly_keys.add(dedup_key)
                            alerts.append(alert)
                    elif _mark_seen(sc_stats, ev.event_id):
                        if local_day not in sc_stats["days"]:
                            sc_stats["days"].append(local_day)
                        sc_stats["countries"][country] = int(sc_stats["countries"].get(country, 0)) + 1
                        dirty.add(("user", ukey, "source_countries"))

        # 3. rare_processes (device -> process executables)
        if ev.process and ev.process.command_line:
            proc_name = _extract_proc_name(ev.process.command_line)
            if proc_name:
                rp_stats = load_stats(
                    "device",
                    ev.device.id,
                    "rare_processes",
                    {"days": [], "processes": {}, "expected_processes": []},
                )
                rp_mature = len(rp_stats["days"]) >= learning_days
                known_p = set(rp_stats.get("processes", {}).keys())
                expected_p = set(rp_stats.get("expected_processes", []))
                if rp_mature and known_p and proc_name not in known_p and proc_name not in expected_p and sens <= 2.5:
                    usual_procs = sorted(known_p)[:10]
                    reason = f"Rare process '{proc_name}' on {ev.device.hostname} (usual: {usual_procs}, this: '{proc_name}')"
                    alert = _build_anomaly_alert(
                        tenant_id=tenant_id,
                        rule_id="ANOMALY-RARE_PROCESS",
                        rule_title=f"Rare process '{proc_name}' on {ev.device.hostname}",
                        attack_ids=["T1059"],
                        base_severity=Severity.MEDIUM,
                        event=ev,
                        reason=reason,
                        metric="rare_processes",
                        entity_type="device",
                        entity_id=ev.device.id,
                        observed_value=proc_name,
                        usual_value=usual_procs,
                        sensitivity=sens,
                        device_context=dev_ctx,
                    )
                    anomalies.append(
                        {
                            "alert_id": alert.alert_id,
                            "rule_id": alert.rule_id,
                            "metric": "rare_processes",
                            "entity_type": "device",
                            "entity_id": ev.device.id,
                            "why": reason,
                            "reason": reason,
                            "usual": usual_procs,
                            "observed": proc_name,
                        }
                    )
                    dedup_key = (alert.rule_id, alert.group_key, ev.event_id)
                    if dedup_key not in seen_anomaly_keys:
                        seen_anomaly_keys.add(dedup_key)
                        alerts.append(alert)
                elif _mark_seen(rp_stats, ev.event_id):
                    if day_str not in rp_stats["days"]:
                        rp_stats["days"].append(day_str)
                    rp_stats["processes"][proc_name] = int(rp_stats["processes"].get(proc_name, 0)) + 1
                    dirty.add(("device", ev.device.id, "rare_processes"))

    # 4. event_volume (per device daily counts, EWMA & z-score)
    for (dev_id, day_str), day_evs in sorted(device_day_events.items()):
        v_stats = load_stats(
            "device",
            dev_id,
            "event_volume",
            {"days": [], "daily_counts": {}, "mean": 0.0, "std": 0.0, "ewma": 0.0, "expected_max": None},
        )
        new_evs = [ev for ev in day_evs if _mark_seen(v_stats, ev.event_id)]
        daily_counts: dict[str, int] = v_stats["daily_counts"]
        prior_days = sorted(d for d in daily_counts if d < day_str)
        today_count = int(daily_counts.get(day_str, 0)) + len(new_evs)

        if len(prior_days) >= learning_days:
            hist = [int(daily_counts[d]) for d in prior_days]
            mean, std, ewma = _compute_volume_stats(hist)
            z_score = (today_count - mean) / max(std, 1.0)
            expected_max = v_stats.get("expected_max")
            above_expected = expected_max is None or today_count > int(expected_max)
            if above_expected and z_score > (3.0 * sens) and today_count > max(ewma * (2.0 * sens), 5):
                sample_ev = day_evs[-1]
                dev_ctx = device_contexts.get(dev_id) if device_contexts else None
                reason = (
                    f"Event volume spike on {sample_ev.device.hostname} "
                    f"(usual: mean {mean:.1f}/day, ewma {ewma:.1f}/day, this: {today_count}/day, z={z_score:.1f})"
                )
                alert = _build_anomaly_alert(
                    tenant_id=tenant_id,
                    rule_id="ANOMALY-VOLUME_SPIKE",
                    rule_title=f"Event volume spike on {sample_ev.device.hostname}",
                    attack_ids=["T1499"],
                    base_severity=Severity.MEDIUM,
                    event=sample_ev,
                    reason=reason,
                    metric="event_volume",
                    entity_type="device",
                    entity_id=dev_id,
                    observed_value=today_count,
                    usual_value={"mean": round(mean, 2), "ewma": round(ewma, 2), "std": round(std, 2)},
                    sensitivity=sens,
                    device_context=dev_ctx,
                )
                anomalies.append(
                    {
                        "alert_id": alert.alert_id,
                        "rule_id": alert.rule_id,
                        "metric": "event_volume",
                        "entity_type": "device",
                        "entity_id": dev_id,
                        "why": reason,
                        "reason": reason,
                        "usual": {"mean": round(mean, 2), "ewma": round(ewma, 2), "std": round(std, 2)},
                        "observed": today_count,
                    }
                )
                dedup_key = (alert.rule_id, alert.group_key, sample_ev.event_id)
                if dedup_key not in seen_anomaly_keys:
                    seen_anomaly_keys.add(dedup_key)
                    alerts.append(alert)

        if new_evs:
            daily_counts[day_str] = today_count
            if day_str not in v_stats["days"]:
                v_stats["days"].append(day_str)
            all_counts = [int(daily_counts[d]) for d in sorted(daily_counts)]
            mean, std, ewma = _compute_volume_stats(all_counts)
            v_stats["mean"] = round(mean, 3)
            v_stats["std"] = round(std, 3)
            v_stats["ewma"] = round(ewma, 3)
            dirty.add(("device", dev_id, "event_volume"))

    updated_baselines: list[dict[str, Any]] = []
    for entity_type, entity_id, metric in sorted(dirty):
        stats = cache[(entity_type, entity_id, metric)]
        stats["days"] = sorted(set(stats.get("days", [])))
        saved = storage.upsert_baseline(
            tenant_id=tenant_id,
            entity_type=entity_type,
            entity_id=entity_id,
            metric=metric,
            window=window,
            stats=stats,
            sample_days=len(stats["days"]),
            now=check_now,
        )
        updated_baselines.append(_enrich_baseline(saved, learning_days=learning_days))

    if persist_alerts and alerts:
        for alert in alerts:
            storage.upsert_alert(alert)

    return {
        "evaluated_events": len(ordered_events),
        "updated_baselines": len(updated_baselines),
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "alerts": [a.model_dump(mode="json") for a in alerts],
        "baselines": updated_baselines,
        "evaluated_at": _format_utc_iso(check_now),
    }


def mark_baseline_expected(
    storage: Storage,
    *,
    tenant_id: str,
    entity_type: str,
    entity_id: str,
    metric: str,
    value: Any,
    window: str = DEFAULT_WINDOW,
    learning_days: int = DEFAULT_LEARNING_DAYS,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Mark an anomalous observation as expected so future matching events update the baseline."""
    etype = entity_type.strip().lower()
    eid = entity_id.strip().lower() if etype == "user" else entity_id.strip()
    m = metric.strip().lower()
    if m not in BASELINE_METRICS:
        raise ValueError(f"Unsupported baseline metric: {metric!r}")

    existing = storage.get_baseline(
        tenant_id=tenant_id, entity_type=etype, entity_id=eid, metric=m, window=window
    )
    stats = dict(existing["stats"]) if existing else {"days": []}
    sample_days = int(existing["sample_days"]) if existing else len(stats.get("days", []))

    if m == "login_hours":
        hour = _parse_hour_value(value)
        exp = set(int(h) for h in stats.get("expected_hours", []))
        exp.add(hour)
        stats["expected_hours"] = sorted(exp)
        hc = dict(stats.get("hour_counts", {}))
        hc[str(hour)] = max(1, int(hc.get(str(hour), 0)))
        stats["hour_counts"] = hc
    elif m == "source_countries":
        code = str(value).strip().upper()
        if not code:
            raise ValueError("Expected country code cannot be empty")
        exp = set(str(c).upper() for c in stats.get("expected_countries", []))
        exp.add(code)
        stats["expected_countries"] = sorted(exp)
        countries = dict(stats.get("countries", {}))
        countries[code] = max(1, int(countries.get(code, 0)))
        stats["countries"] = countries
    elif m == "hosts_accessed":
        host = str(value).strip().lower()
        if not host:
            raise ValueError("Expected host cannot be empty")
        exp = set(str(h).lower() for h in stats.get("expected_hosts", []))
        exp.add(host)
        stats["expected_hosts"] = sorted(exp)
        hosts = dict(stats.get("hosts", {}))
        hosts[host] = max(1, int(hosts.get(host, 0)))
        stats["hosts"] = hosts
    elif m == "rare_processes":
        proc = _extract_proc_name(str(value)) or str(value).strip().lower()
        if not proc:
            raise ValueError("Expected process name cannot be empty")
        exp = set(str(p).lower() for p in stats.get("expected_processes", []))
        exp.add(proc)
        stats["expected_processes"] = sorted(exp)
        procs = dict(stats.get("processes", {}))
        procs[proc] = max(1, int(procs.get(proc, 0)))
        stats["processes"] = procs
    elif m == "event_volume":
        val_num = int(float(value))
        prev = stats.get("expected_max")
        stats["expected_max"] = max(int(prev), val_num) if prev is not None else val_num

    saved = storage.upsert_baseline(
        tenant_id=tenant_id,
        entity_type=etype,
        entity_id=eid,
        metric=m,
        window=window,
        stats=stats,
        sample_days=sample_days,
        now=now,
    )
    return _enrich_baseline(saved, learning_days=learning_days)


def list_enriched_baselines(
    storage: Storage,
    *,
    tenant_id: str | None = None,
    entity_type: str | None = None,
    entity_id: str | None = None,
    metric: str | None = None,
    learning_days: int = DEFAULT_LEARNING_DAYS,
    limit: int = 500,
) -> list[dict[str, Any]]:
    rows = storage.list_baselines(
        tenant_id=tenant_id,
        entity_type=entity_type,
        entity_id=entity_id,
        metric=metric,
        limit=limit,
    )
    return [_enrich_baseline(r, learning_days=learning_days) for r in rows]
