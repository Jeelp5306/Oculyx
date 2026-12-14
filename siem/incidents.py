"""Incident grouping, MITRE tactic-chain storytelling (F1.1), and entity investigation (F1.2)."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from siem.detection import Alert, _max_severity, adjust_severity_for_asset
from siem.intel import GeoResolver
from siem.schema import NormalizedEvent, Severity, _format_utc_iso, _normalize_utc
from siem.storage import Storage

SUPPORTED_ENTITY_TYPES = frozenset({"ip", "user", "host", "domain", "hash"})

TACTIC_CHAIN_ORDER: tuple[str, ...] = (
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Exfiltration",
    "Impact",
)

_TACTIC_RANK: dict[str, int] = {name: idx for idx, name in enumerate(TACTIC_CHAIN_ORDER)}
_TACTIC_RANK["Command and Control"] = _TACTIC_RANK["Lateral Movement"]

_TECHNIQUE_TACTIC: dict[str, str] = {
    "T1190": "Initial Access",
    "T1133": "Initial Access",
    "T1078": "Initial Access",
    "T1566": "Initial Access",
    "T1059": "Execution",
    "T1204": "Execution",
    "T1047": "Execution",
    "T1053": "Persistence",
    "T1136": "Persistence",
    "T1543": "Persistence",
    "T1547": "Persistence",
    "T1098": "Privilege Escalation",
    "T1548": "Privilege Escalation",
    "T1068": "Privilege Escalation",
    "T1027": "Defense Evasion",
    "T1070": "Defense Evasion",
    "T1562": "Defense Evasion",
    "T1685": "Defense Evasion",
    "T1110": "Credential Access",
    "T1003": "Credential Access",
    "T1555": "Credential Access",
    "T1082": "Discovery",
    "T1087": "Discovery",
    "T1046": "Discovery",
    "T1021": "Lateral Movement",
    "T1570": "Lateral Movement",
    "T1071": "Command and Control",
    "T1560": "Collection",
    "T1005": "Collection",
    "T1041": "Exfiltration",
    "T1048": "Exfiltration",
    "T1486": "Impact",
    "T1489": "Impact",
    "T1490": "Impact",
}

_RULE_TACTIC_FALLBACK: dict[str, str] = {
    "R001": "Defense Evasion",
    "R002": "Credential Access",
    "R003": "Initial Access",
    "R004": "Persistence",
    "R005": "Privilege Escalation",
    "R006": "Execution",
    "R007": "Persistence",
    "R008": "Impact",
    "IOC-MATCH": "Command and Control",
}


class IncidentOperationError(ValueError):
    """Raised when an incident merge or split request is invalid."""


def alert_tactic(alert: Alert) -> str:
    """Resolve the primary MITRE ATT&CK tactic name for an alert."""
    if alert.rule_id in _RULE_TACTIC_FALLBACK:
        return _RULE_TACTIC_FALLBACK[alert.rule_id]
    for tech in alert.attack_ids:
        base = tech.split(".", 1)[0].upper()
        if base in _TECHNIQUE_TACTIC:
            return _TECHNIQUE_TACTIC[base]
    title_low = alert.rule_title.lower()
    for tactic in TACTIC_CHAIN_ORDER:
        if tactic.lower() in title_low:
            return tactic
    return "Execution"


def tactic_rank(tactic: str) -> int:
    return _TACTIC_RANK.get(tactic, len(TACTIC_CHAIN_ORDER))


def _sort_alerts_for_chain(alerts: list[Alert]) -> list[Alert]:
    return sorted(
        alerts,
        key=lambda a: (_normalize_utc(a.first_seen), tactic_rank(alert_tactic(a)), a.alert_id),
    )


def _entity_key(etype: str, value: str) -> tuple[str, str]:
    t = etype.strip().lower()
    v = value.strip()
    if t in {"user", "host", "domain", "hash"}:
        return (t, v.lower())
    return (t, v)


def extract_alert_entities(
    alert: Alert, events_by_id: dict[str, NormalizedEvent]
) -> list[tuple[str, str]]:
    """Extract normalized (type, value) entities from an alert and its linked events."""
    seen: dict[tuple[str, str], tuple[str, str]] = {}

    def _add(etype: str, raw_val: Any) -> None:
        if raw_val is None:
            return
        val = str(raw_val).strip()
        if not val or val == "-":
            return
        k = _entity_key(etype, val)
        if k not in seen:
            seen[k] = (k[0], val)

    _add("host", alert.device_hostname or alert.device_id)
    _add("device", alert.device_id)
    _add("user", alert.user)
    _add("user", alert.target_user)

    meta = alert.metadata or {}
    if meta.get("src_ip"):
        _add("ip", meta["src_ip"])
    ind_type = str(meta.get("indicator_type") or "").strip().lower()
    ind_val = meta.get("indicator")
    if ind_val and ind_type in {"ip", "domain", "hash", "sha256", "md5"}:
        mapped_type = "hash" if ind_type in {"sha256", "md5"} else ind_type
        _add(mapped_type, ind_val)

    for eid in alert.event_ids:
        ev = events_by_id.get(eid)
        if ev is None:
            continue
        _add("host", ev.device.hostname)
        _add("user", ev.user)
        _add("user", ev.target_user)
        _add("ip", ev.src_ip)

    return list(seen.values())


def _describe_alert_step(alert: Alert, events_by_id: dict[str, NormalizedEvent]) -> str:
    """Produce a concise plain-English step phrase for one alert in an attack chain."""
    linked = [events_by_id[eid] for eid in alert.event_ids if eid in events_by_id]
    ips = sorted({ev.src_ip for ev in linked if ev.src_ip})
    if not ips and alert.metadata.get("indicator_type") == "ip" and alert.metadata.get("indicator"):
        ips = [str(alert.metadata["indicator"])]
    ip_str = ips[0] if ips else None
    actor = alert.user or (linked[0].user if linked else None)
    target = alert.target_user or (linked[0].target_user if linked else None)
    host = alert.device_hostname or alert.device_id

    if alert.rule_id == "R002":
        parts = ["Brute force"]
        if ip_str:
            parts.append(f"from {ip_str}")
        if actor:
            parts.append(f"against {actor}")
        return " ".join(parts) + f" on {host}"
    if alert.rule_id == "R003":
        who = actor or "unknown user"
        src = f" from {ip_str}" if ip_str else ""
        return f"Successful login as {who}{src} on {host}"
    if alert.rule_id == "R004":
        return f"New account created ({target or 'unknown'}) on {host}"
    if alert.rule_id == "R005":
        return f"Privileged group change for {target or actor or 'account'} on {host}"
    if alert.rule_id == "R006":
        return f"Encoded PowerShell executed by {actor or 'unknown'} on {host}"
    if alert.rule_id == "R007":
        return f"Persistence service/task installed on {host}"
    if alert.rule_id == "R001":
        return f"Audit log cleared by {actor or 'unknown'} on {host}"
    if alert.rule_id == "R008":
        return f"Device {host} stopped reporting"

    ctx_parts = [alert.rule_title]
    if actor:
        ctx_parts.append(f"user={actor}")
    if ip_str:
        ctx_parts.append(f"ip={ip_str}")
    ctx_parts.append(f"host={host}")
    return " ".join(ctx_parts)


def build_incident_timeline(
    alerts: list[Alert],
    events_by_id: dict[str, NormalizedEvent],
) -> list[dict[str, Any]]:
    """Build sorted attack-chain timeline steps linking alerts to timestamps, tactics, and events."""
    ordered = _sort_alerts_for_chain(alerts)
    steps: list[dict[str, Any]] = []
    for idx, alert in enumerate(ordered, start=1):
        tactic = alert_tactic(alert)
        steps.append(
            {
                "step": idx,
                "timestamp": _format_utc_iso(alert.first_seen),
                "last_seen": _format_utc_iso(alert.last_seen),
                "tactic": tactic,
                "attack_ids": list(alert.attack_ids),
                "rule_id": alert.rule_id,
                "alert_id": alert.alert_id,
                "severity": str(alert.severity),
                "title": alert.rule_title,
                "summary": _describe_alert_step(alert, events_by_id),
                "count": alert.count,
                "device_hostname": alert.device_hostname,
                "user": alert.user or alert.target_user,
                "event_ids": list(alert.event_ids),
            }
        )
    return steps


def generate_story_text(
    alerts: list[Alert],
    events_by_id: dict[str, NormalizedEvent],
) -> str:
    """Generate a readable, ordered plain-English attack-chain story from sorted alerts."""
    steps = build_incident_timeline(alerts, events_by_id)
    if not steps:
        return "No alerts linked to this incident."
    chain = " -> ".join(s["summary"] for s in steps)
    details = "\n".join(
        f"{s['step']}. [{s['timestamp']}] ({s['tactic']}) {s['summary']} "
        f"[alert={s['alert_id']}, events={','.join(s['event_ids'][:5]) or 'none'}]"
        for s in steps
    )
    return f"{chain}\n{details}"


def _compute_incident_severity(storage: Storage, alerts: list[Alert]) -> Severity:
    """Take max severity across alerts and apply single-pass asset criticality boost if unboosted."""
    best = Severity.LOW
    asset_cache: dict[tuple[str, str], dict[str, Any] | None] = {}
    rule_cache: dict[str, Any] = {}

    for alert in alerts:
        sev = alert.severity
        key = (alert.tenant_id, alert.device_hostname or alert.device_id)
        if key not in asset_cache:
            asset_cache[key] = storage.find_asset_for_device(alert.tenant_id, key[1])
        asset = asset_cache[key]
        if asset is not None:
            if alert.rule_id not in rule_cache:
                rule_cache[alert.rule_id] = storage.get_rule(
                    alert.rule_id, tenant_id=alert.tenant_id
                )
            base_rule = rule_cache[alert.rule_id]
            already_boosted = base_rule is not None and sev != base_rule.severity
            if not already_boosted:
                sev = adjust_severity_for_asset(
                    sev,
                    criticality=int(asset.get("criticality", 3)),
                    holds_personal_data=bool(asset.get("holds_personal_data", False)),
                )
        best = _max_severity(best, sev)
    return best


def _build_incident_title(alerts: list[Alert], entities: list[tuple[str, str]]) -> str:
    ordered = _sort_alerts_for_chain(alerts)
    if len(ordered) == 1:
        host = ordered[0].device_hostname or ordered[0].device_id
        return f"{ordered[0].rule_title} on {host}"
    first_tactic = alert_tactic(ordered[0])
    last_tactic = alert_tactic(ordered[-1])
    hosts = [v for t, v in entities if t == "host"]
    users = [v for t, v in entities if t == "user"]
    anchor = hosts[0] if hosts else (users[0] if users else ordered[0].device_id)
    if first_tactic != last_tactic:
        return f"{anchor}: {first_tactic} -> {last_tactic} ({len(ordered)} alerts)"
    return f"{anchor}: {ordered[0].rule_title} chain ({len(ordered)} alerts)"


def _refresh_incident_record(
    storage: Storage,
    *,
    incident_id: str,
    tenant_id: str,
    alerts: list[Alert],
    status: str = "open",
    title: str | None = None,
    created_at: str | None = None,
    now: datetime | None = None,
) -> tuple[dict[str, Any], list[str], list[tuple[str, str]]]:
    ts_iso = _format_utc_iso(_normalize_utc(now) if now else datetime.now(timezone.utc))
    all_event_ids = [eid for a in alerts for eid in a.event_ids]
    events = storage.get_events_by_ids(all_event_ids, tenant_id=tenant_id)
    events_by_id = {ev.event_id: ev for ev in events}

    ent_map: dict[tuple[str, str], tuple[str, str]] = {}
    for alert in alerts:
        for etype, eval_str in extract_alert_entities(alert, events_by_id):
            k = _entity_key(etype, eval_str)
            if k not in ent_map:
                ent_map[k] = (k[0], eval_str)
    entities = list(ent_map.values())

    first_dt = min(_normalize_utc(a.first_seen) for a in alerts)
    last_dt = max(_normalize_utc(a.last_seen) for a in alerts)
    sev = _compute_incident_severity(storage, alerts)
    story = generate_story_text(alerts, events_by_id)
    inc_title = title.strip() if title and title.strip() else _build_incident_title(alerts, entities)

    record = {
        "id": incident_id,
        "tenant_id": tenant_id,
        "title": inc_title,
        "severity": str(sev),
        "status": status,
        "first_seen": _format_utc_iso(first_dt),
        "last_seen": _format_utc_iso(last_dt),
        "story_text": story,
        "created_at": created_at or ts_iso,
        "updated_at": ts_iso,
    }
    return record, [a.alert_id for a in alerts], entities


def group_alerts_into_incidents(
    storage: Storage,
    alerts: list[Alert],
    *,
    events: list[NormalizedEvent] | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Group new/updated alerts into open incidents by shared entity within tenant window."""
    if not alerts:
        return []

    check_now = _normalize_utc(now) if now else datetime.now(timezone.utc)
    events_by_id: dict[str, NormalizedEvent] = {ev.event_id: ev for ev in (events or [])}
    missing_eids = [
        eid for a in alerts for eid in a.event_ids if eid not in events_by_id
    ]
    if missing_eids:
        for ev in storage.get_events_by_ids(missing_eids):
            events_by_id[ev.event_id] = ev

    open_cache: dict[str, list[dict[str, Any]]] = {}
    window_cache: dict[str, timedelta] = {}
    touched_ids: dict[str, str] = {}

    def _get_window(tid: str) -> timedelta:
        if tid not in window_cache:
            tenant = storage.get_tenant(tid)
            mins = int(tenant["grouping_window_minutes"]) if tenant else 60
            window_cache[tid] = timedelta(minutes=max(1, mins))
        return window_cache[tid]

    def _get_open(tid: str) -> list[dict[str, Any]]:
        if tid not in open_cache:
            items = storage.list_open_incidents_with_entities(tid)
            for item in items:
                item["_ent_keys"] = {
                    _entity_key(e["type"], e["value"]) for e in item["entities"]
                }
                item["_first_dt"] = _normalize_utc(item["first_seen"])
                item["_last_dt"] = _normalize_utc(item["last_seen"])
            open_cache[tid] = items
        return open_cache[tid]

    for alert in sorted(alerts, key=lambda a: (_normalize_utc(a.first_seen), a.alert_id)):
        tid = alert.tenant_id or "default"
        window = _get_window(tid)
        open_list = _get_open(tid)
        alert_ents = extract_alert_entities(alert, events_by_id)
        alert_ent_keys = {_entity_key(t, v) for t, v in alert_ents}
        a_first = _normalize_utc(alert.first_seen)
        a_last = _normalize_utc(alert.last_seen)

        existing_inc_id = storage.find_incident_id_for_alert(alert.alert_id)
        target_inc: dict[str, Any] | None = None

        if existing_inc_id:
            for cand in open_list:
                if cand["id"] == existing_inc_id:
                    target_inc = cand
                    break
            if target_inc is None:
                # Alert already belongs to a non-open incident; leave it there.
                continue
        else:
            best_score = 0
            for cand in open_list:
                if a_first > cand["_last_dt"] + window or a_last < cand["_first_dt"] - window:
                    continue
                overlap = len(alert_ent_keys & cand["_ent_keys"])
                if overlap > best_score:
                    best_score = overlap
                    target_inc = cand

        if target_inc is None:
            inc_id = f"inc-{uuid4().hex[:12]}"
            target_inc = {
                "id": inc_id,
                "tenant_id": tid,
                "status": "open",
                "created_at": _format_utc_iso(check_now),
                "alert_ids": [alert.alert_id],
                "entities": [{"type": t, "value": v} for t, v in alert_ents],
                "_ent_keys": set(alert_ent_keys),
                "_first_dt": a_first,
                "_last_dt": a_last,
            }
            open_list.insert(0, target_inc)
        else:
            if alert.alert_id not in target_inc["alert_ids"]:
                target_inc["alert_ids"].append(alert.alert_id)
            target_inc["_ent_keys"].update(alert_ent_keys)
            target_inc["_first_dt"] = min(target_inc["_first_dt"], a_first)
            target_inc["_last_dt"] = max(target_inc["_last_dt"], a_last)

        touched_ids[target_inc["id"]] = tid

    updated_incidents: list[dict[str, Any]] = []
    for inc_id, tid in touched_ids.items():
        inc_state = next(i for i in open_cache[tid] if i["id"] == inc_id)
        inc_alerts = storage.list_alerts_by_ids(inc_state["alert_ids"], tenant_id=tid)
        if not inc_alerts:
            continue
        record, alert_ids, entities = _refresh_incident_record(
            storage,
            incident_id=inc_id,
            tenant_id=tid,
            alerts=inc_alerts,
            status=inc_state.get("status", "open"),
            created_at=inc_state.get("created_at"),
            now=check_now,
        )
        updated_incidents.append(storage.upsert_incident(record, alert_ids, entities))

    return updated_incidents


def get_incident_detail(
    storage: Storage,
    incident_id: str,
    *,
    tenant_id: str | None = None,
) -> dict[str, Any] | None:
    """Return full incident details including sorted alerts, timeline, and related events."""
    inc = storage.get_incident(incident_id, tenant_id=tenant_id)
    if inc is None:
        return None
    alerts = storage.list_alerts_by_ids(inc["alert_ids"], tenant_id=inc["tenant_id"])
    all_event_ids = list(dict.fromkeys(eid for a in alerts for eid in a.event_ids))
    events = storage.get_events_by_ids(all_event_ids, tenant_id=inc["tenant_id"])
    events_by_id = {ev.event_id: ev for ev in events}
    timeline = build_incident_timeline(alerts, events_by_id)
    return {
        **inc,
        "alerts": [a.model_dump(mode="json") for a in _sort_alerts_for_chain(alerts)],
        "timeline": timeline,
        "related_events": [ev.model_dump(mode="json") for ev in events],
    }


def merge_incidents(
    storage: Storage,
    tenant_id: str | None,
    target_id: str,
    source_ids: list[str],
    *,
    actor: str = "system",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Merge one or more source incidents into target_id within the same tenant."""
    clean_sources = [sid for sid in dict.fromkeys(source_ids) if sid != target_id]
    if not clean_sources:
        raise IncidentOperationError("At least one distinct source incident ID is required.")

    target = storage.get_incident(target_id, tenant_id=tenant_id)
    if target is None:
        raise KeyError(f"Incident '{target_id}' was not found.")

    eff_tid = target["tenant_id"]
    all_alert_ids = list(target["alert_ids"])
    for sid in clean_sources:
        src = storage.get_incident(sid, tenant_id=eff_tid)
        if src is None:
            raise KeyError(f"Source incident '{sid}' was not found in tenant '{eff_tid}'.")
        all_alert_ids.extend(src["alert_ids"])

    alerts = storage.list_alerts_by_ids(list(dict.fromkeys(all_alert_ids)), tenant_id=eff_tid)
    if not alerts:
        raise IncidentOperationError("Cannot merge incidents with zero alerts.")

    record, alert_ids, entities = _refresh_incident_record(
        storage,
        incident_id=target_id,
        tenant_id=eff_tid,
        alerts=alerts,
        status=target.get("status", "open"),
        created_at=target.get("created_at"),
        now=now,
    )
    return storage.merge_incidents_tx(
        target_record=record,
        alert_ids=alert_ids,
        entities=entities,
        delete_ids=clean_sources,
        actor=actor,
        now=now,
    )


def split_incident(
    storage: Storage,
    tenant_id: str | None,
    incident_id: str,
    alert_ids: list[str],
    *,
    title: str | None = None,
    actor: str = "system",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Split selected alert_ids out of incident_id into a new incident."""
    source = storage.get_incident(incident_id, tenant_id=tenant_id)
    if source is None:
        raise KeyError(f"Incident '{incident_id}' was not found.")

    move_set = set(alert_ids)
    current_set = set(source["alert_ids"])
    if not move_set or not move_set.issubset(current_set):
        raise IncidentOperationError("alert_ids must be a non-empty subset of the incident alerts.")
    remaining_ids = [aid for aid in source["alert_ids"] if aid not in move_set]
    if not remaining_ids:
        raise IncidentOperationError("Cannot move all alerts out of the source incident.")

    eff_tid = source["tenant_id"]
    rem_alerts = storage.list_alerts_by_ids(remaining_ids, tenant_id=eff_tid)
    new_alerts = storage.list_alerts_by_ids(list(move_set), tenant_id=eff_tid)

    src_rec, src_aids, src_ents = _refresh_incident_record(
        storage,
        incident_id=incident_id,
        tenant_id=eff_tid,
        alerts=rem_alerts,
        status=source.get("status", "open"),
        created_at=source.get("created_at"),
        now=now,
    )
    new_id = f"inc-{uuid4().hex[:12]}"
    new_rec, new_aids, new_ents = _refresh_incident_record(
        storage,
        incident_id=new_id,
        tenant_id=eff_tid,
        alerts=new_alerts,
        status="open",
        title=title,
        now=now,
    )
    updated_src, created_new = storage.split_incident_tx(
        source_record=src_rec,
        source_alerts=src_aids,
        source_entities=src_ents,
        new_record=new_rec,
        new_alerts=new_aids,
        new_entities=new_ents,
        actor=actor,
        now=now,
    )
    return {"source_incident": updated_src, "new_incident": created_new}


# --- One-Click Entity Investigation (F1.2) ---


def _build_entity_timeline(
    events: list[NormalizedEvent], alerts: list[Alert], *, order: str = "asc"
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for ev in events:
        items.append(
            {
                "kind": "event",
                "timestamp": _format_utc_iso(ev.event_time),
                "id": ev.event_id,
                "severity": str(ev.severity),
                "title": f"{ev.category}/{ev.action}",
                "summary": ev.message,
                "device_id": ev.device.id,
                "device_hostname": ev.device.hostname,
                "user": ev.user,
                "src_ip": ev.src_ip,
                "source": ev.source,
            }
        )
    for al in alerts:
        items.append(
            {
                "kind": "alert",
                "timestamp": _format_utc_iso(al.first_seen),
                "id": al.alert_id,
                "severity": str(al.severity),
                "title": al.rule_title,
                "summary": f"{al.rule_id} ({al.status}, count={al.count})",
                "device_id": al.device_id,
                "device_hostname": al.device_hostname,
                "user": al.user or al.target_user,
                "rule_id": al.rule_id,
                "attack_ids": list(al.attack_ids),
            }
        )
    reverse = order.lower() == "desc"
    items.sort(key=lambda item: (item["timestamp"], 0 if item["kind"] == "event" else 1), reverse=reverse)
    return items


def investigate_entity(
    storage: Storage,
    entity_type: str,
    value: str,
    *,
    tenant_id: str | None = None,
    geo_resolver: GeoResolver | None = None,
    limit: int = 500,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return full entity profile: summary, timeline, alerts, incidents, geo, intel, assets, peers."""
    check_now = _normalize_utc(now) if now else datetime.now(timezone.utc)
    etype = entity_type.strip().lower()
    if etype not in SUPPORTED_ENTITY_TYPES:
        raise ValueError(f"Unsupported entity type '{entity_type}'.")
    val = value.strip()
    data = storage.query_entity_records(etype, val, tenant_id=tenant_id, limit=limit)
    events: list[NormalizedEvent] = data["events"]
    alerts: list[Alert] = data["alerts"]
    incidents: list[dict[str, Any]] = data["incidents"]
    assets: list[dict[str, Any]] = data["assets"]
    devices: list[dict[str, Any]] = data["devices"]
    iocs: list[dict[str, Any]] = data["iocs"]

    timestamps: list[datetime] = [
        *(_normalize_utc(ev.event_time) for ev in events),
        *(_normalize_utc(al.first_seen) for al in alerts),
        *(_normalize_utc(al.last_seen) for al in alerts),
    ]
    first_seen = _format_utc_iso(min(timestamps)) if timestamps else None
    last_seen = _format_utc_iso(max(timestamps)) if timestamps else None

    geo = (geo_resolver or GeoResolver()).resolve(val) if etype == "ip" else None

    active_iocs = [
        ioc
        for ioc in iocs
        if not ioc.get("expires_at")
        or _normalize_utc(ioc["expires_at"]) > check_now
    ]
    max_conf = max((int(i["confidence"]) for i in active_iocs), default=0)
    intel_verdict = {
        "verdict": "malicious" if active_iocs else "unknown",
        "max_confidence": max_conf,
        "matches": active_iocs,
    }

    peer_ips: Counter[str] = Counter()
    peer_users: Counter[str] = Counter()
    peer_hosts: Counter[str] = Counter()
    val_low = val.lower()

    for ev in events:
        if ev.src_ip and not (etype == "ip" and ev.src_ip == val):
            peer_ips[ev.src_ip] += 1
        for u in (ev.user, ev.target_user):
            if u and not (etype == "user" and u.lower() == val_low):
                peer_users[u] += 1
        if ev.device.hostname and not (etype == "host" and ev.device.hostname.lower() == val_low):
            peer_hosts[ev.device.hostname] += 1
    for al in alerts:
        for u in (al.user, al.target_user):
            if u and not (etype == "user" and u.lower() == val_low):
                peer_users[u] += 1
        if al.device_hostname and not (etype == "host" and al.device_hostname.lower() == val_low):
            peer_hosts[al.device_hostname] += 1

    timeline = _build_entity_timeline(events, alerts, order="asc")
    return {
        "entity": {"type": etype, "value": val},
        "summary": {
            "first_seen": first_seen,
            "last_seen": last_seen,
            "event_count": len(events),
            "alert_count": len(alerts),
            "incident_count": len(incidents),
            "open_alerts": sum(1 for a in alerts if str(a.status) in {"new", "acknowledged"}),
        },
        "timeline": timeline,
        "related_alerts": [a.model_dump(mode="json") for a in alerts],
        "related_incidents": incidents,
        "geo": geo,
        "intel_verdict": intel_verdict,
        "asset_info": assets[0] if len(assets) == 1 else (assets or None),
        "devices": devices,
        "top_peers": {
            "ips": [{"value": k, "count": c} for k, c in peer_ips.most_common(10)],
            "users": [{"value": k, "count": c} for k, c in peer_users.most_common(10)],
            "hosts": [{"value": k, "count": c} for k, c in peer_hosts.most_common(10)],
        },
    }


def get_entity_timeline(
    storage: Storage,
    entity_type: str,
    value: str,
    *,
    tenant_id: str | None = None,
    order: str = "asc",
    limit: int = 500,
) -> dict[str, Any]:
    """Return chronological event + alert timeline for an entity."""
    etype = entity_type.strip().lower()
    if etype not in SUPPORTED_ENTITY_TYPES:
        raise ValueError(f"Unsupported entity type '{entity_type}'.")
    data = storage.query_entity_records(etype, value.strip(), tenant_id=tenant_id, limit=limit)
    items = _build_entity_timeline(data["events"], data["alerts"], order=order)
    return {
        "entity": {"type": etype, "value": value.strip()},
        "total": len(items),
        "items": items,
    }
