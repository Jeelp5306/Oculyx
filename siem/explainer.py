"""Redacted plain-English Alert & Incident explainer (F1.3) with local LLM & static fallback."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime
from typing import Any

import httpx

from siem.detection import Alert, Rule
from siem.incidents import alert_tactic, get_incident_detail
from siem.schema import NormalizedEvent
from siem.storage import Storage

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(authorization\s*[:=]\s*(?:bearer|basic|token)?\s*)[^\s,;\"']+|"
    r"\b(bearer\s+)[A-Za-z0-9._~+/=-]{6,}|"
    r"\b(basic\s+)[A-Za-z0-9+/=]{6,}"
)
_KV_SECRET_RE = re.compile(
    r"(?i)(['\"]?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|session[_-]?id|private[_-]?key|client[_-]?secret|cookie)['\"]?"
    r"\s*(?:[:=]|--?\s*|\s+is\s+)\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)"
)
_CLI_FLAG_SECRET_RE = re.compile(
    r"(?i)(--(?:password|passwd|token|secret|api-key|apikey)\s+)(?:\"[^\"]*\"|'[^']*'|[^\s]+)"
)
_TOKEN_SHAPE_RE = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|"
    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_AADHAAR_RE = re.compile(r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")

_TECHNIQUE_DESCRIPTIONS: dict[str, str] = {
    "T1685.005": "Indicator/Audit Log Clearing — adversaries clear security logs to hide activity.",
    "T1685": "System/Telemetry Silence — host stopped reporting expected telemetry.",
    "T1110.001": "Password Guessing / Brute Force — repeated authentication failures against an account.",
    "T1078": "Valid Accounts — successful authentication following suspicious attempts.",
    "T1136.001": "Create Local Account — new local user account created for persistence.",
    "T1136.002": "Create Domain Account — new domain user account created.",
    "T1098.007": "Additional Local or Domain Groups — privileged group membership added.",
    "T1059.001": "PowerShell — encoded or obfuscated PowerShell command execution.",
    "T1027.010": "Command Obfuscation — base64/encoded command payload.",
    "T1543.003": "Windows Service — new system service installed for persistence.",
    "T1053.005": "Scheduled Task — new scheduled task registered for execution/persistence.",
    "T1071": "Application Layer Protocol — communication matching a known threat-intel IOC.",
}


def redact_text(text: str) -> str:
    """Strip credentials, tokens, private keys, and PII (emails, Aadhaar, PAN) from text."""
    if not text:
        return text
    out = _PEM_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    out = _AUTH_HEADER_RE.sub(
        lambda m: f"{m.group(1) or m.group(2) or m.group(3)}[REDACTED_TOKEN]", out
    )
    out = _CLI_FLAG_SECRET_RE.sub(r"\1[REDACTED_SECRET]", out)
    out = _KV_SECRET_RE.sub(r"\1[REDACTED_SECRET]", out)
    out = _TOKEN_SHAPE_RE.sub("[REDACTED_TOKEN]", out)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = _AADHAAR_RE.sub("[REDACTED_AADHAAR]", out)
    out = _PAN_RE.sub("[REDACTED_PAN]", out)
    return out


def redact_payload(obj: Any) -> Any:
    """Recursively redact sensitive strings inside dicts/lists."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {k: redact_payload(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_payload(v) for v in obj]
    return obj


def _redact_event_preview(events: list[NormalizedEvent], limit: int = 5) -> list[dict[str, Any]]:
    previews: list[dict[str, Any]] = []
    for ev in events[:limit]:
        previews.append(
            {
                "event_id": ev.event_id,
                "timestamp": ev.event_time.isoformat().replace("+00:00", "Z"),
                "source": ev.source,
                "category": str(ev.category),
                "action": str(ev.action),
                "user": redact_text(ev.user) if ev.user else None,
                "src_ip": ev.src_ip,
                "message": redact_text(ev.message),
                "command_line": (
                    redact_text(ev.process.command_line)
                    if ev.process and ev.process.command_line
                    else None
                ),
                "raw": redact_text(ev.raw[:500]),
            }
        )
    return previews


def _parse_llm_json(raw_text: str) -> dict[str, Any] | None:
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.DOTALL).strip()
    try:
        parsed = json.loads(text)
    except ValueError:
        match = re.search(r"\{[\s\S]*\}", text)
        if not match:
            return None
        try:
            parsed = json.loads(match.group(0))
        except ValueError:
            return None
    if not isinstance(parsed, dict):
        return None
    if not parsed.get("why_fired"):
        return None
    benign = parsed.get("benign_causes") or []
    steps = parsed.get("next_steps") or []
    return {
        "why_fired": str(parsed["why_fired"]),
        "severity_reasoning": str(parsed.get("severity_reasoning") or ""),
        "benign_causes": [str(x) for x in benign] if isinstance(benign, list) else [str(benign)],
        "next_steps": [str(x) for x in steps] if isinstance(steps, list) else [str(steps)],
    }


def _call_local_llm(
    context: dict[str, Any],
    *,
    llm_url: str,
    llm_model: str,
    llm_client: httpx.Client | None = None,
) -> dict[str, Any] | None:
    redacted_ctx = redact_payload(context)
    prompt = (
        "You are a SOC analyst assistant. Given ONLY the redacted alert/incident JSON below, "
        "respond with a JSON object containing keys: why_fired (string), severity_reasoning (string), "
        "benign_causes (array of strings), next_steps (array of strings).\n\n"
        f"{json.dumps(redacted_ctx, separators=(',', ':'))}"
    )

    url = llm_url.rstrip("/")
    is_openai = url.endswith("/chat/completions") or "/v1/" in url
    if is_openai:
        endpoint = url if url.endswith("/chat/completions") else f"{url}/v1/chat/completions"
        req_body: dict[str, Any] = {
            "model": llm_model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.1,
        }
    else:
        endpoint = url if url.endswith(("/api/generate", "/api/chat")) else f"{url}/api/generate"
        if endpoint.endswith("/api/chat"):
            req_body = {
                "model": llm_model,
                "messages": [{"role": "user", "content": prompt}],
                "stream": False,
            }
        else:
            req_body = {"model": llm_model, "prompt": prompt, "stream": False}

    owns_client = llm_client is None
    client = llm_client or httpx.Client(timeout=8.0)
    try:
        resp = client.post(endpoint, json=req_body)
        if resp.status_code >= 400:
            return None
        data = resp.json()
        raw_reply = ""
        if isinstance(data, dict):
            if "response" in data:
                raw_reply = str(data["response"])
            elif isinstance(data.get("message"), dict):
                raw_reply = str(data["message"].get("content") or "")
            elif isinstance(data.get("choices"), list) and data["choices"]:
                msg = data["choices"][0].get("message") or {}
                raw_reply = str(msg.get("content") or data["choices"][0].get("text") or "")
            elif "why_fired" in data:
                return _parse_llm_json(json.dumps(data))
        return _parse_llm_json(raw_reply)
    except (httpx.HTTPError, ValueError, KeyError):
        return None
    finally:
        if owns_client:
            client.close()


def _static_alert_explanation(
    alert: Alert,
    rule: Rule | None,
    asset: dict[str, Any] | None,
    previews: list[dict[str, Any]],
) -> dict[str, Any]:
    tactic = alert_tactic(alert)
    tech_notes = [
        f"{tid}: {_TECHNIQUE_DESCRIPTIONS[tid]}"
        for tid in alert.attack_ids
        if tid in _TECHNIQUE_DESCRIPTIONS
    ]
    actor_str = f" involving user '{redact_text(alert.user)}'" if alert.user else ""
    target_str = f" targeting '{redact_text(alert.target_user)}'" if alert.target_user else ""
    why_parts = [
        f"Rule {alert.rule_id} ({alert.rule_title}) fired {alert.count} time(s) on host "
        f"'{alert.device_hostname or alert.device_id}' ({alert.device_os}){actor_str}{target_str} "
        f"under MITRE ATT&CK tactic '{tactic}'."
    ]
    if rule and rule.condition:
        why_parts.append(f"Matched condition: {rule.condition}.")
    if tech_notes:
        why_parts.append(" ".join(tech_notes))

    sev_reasons = [f"Alert severity is '{str(alert.severity).upper()}'."]
    if rule and str(alert.severity) != str(rule.severity):
        sev_reasons.append(
            f"Elevated from rule baseline '{rule.severity}' due to asset criticality/crown-jewel context."
        )
    if asset:
        sev_reasons.append(
            f"Asset criticality={asset.get('criticality', 3)}/5, "
            f"environment='{asset.get('environment', 'prod')}', "
            f"holds_personal_data={bool(asset.get('holds_personal_data', False))}."
        )

    benign = list(rule.false_positives) if rule and rule.false_positives else [
        "Authorized administrative or automated maintenance activity."
    ]
    next_steps: list[str] = []
    if rule and rule.playbook:
        next_steps.append(rule.playbook)
    next_steps.extend(
        [
            f"Inspect entity timeline for host '{alert.device_hostname or alert.device_id}'"
            + (f" and user '{redact_text(alert.user)}'." if alert.user else "."),
            "Verify whether the action corresponds to an approved change ticket.",
            "Escalate to an Incident / Case or isolate the endpoint if unauthorized.",
        ]
    )
    return {
        "why_fired": " ".join(why_parts),
        "severity_reasoning": " ".join(sev_reasons),
        "benign_causes": benign,
        "next_steps": next_steps,
        "source": "template",
        "redacted_preview": previews,
    }


def _static_incident_explanation(
    detail: dict[str, Any],
    previews: list[dict[str, Any]],
) -> dict[str, Any]:
    timeline = detail.get("timeline") or []
    tactics = list(dict.fromkeys(step["tactic"] for step in timeline))
    entities = detail.get("entities") or []
    ent_summary = ", ".join(f"{e['type']}={redact_text(e['value'])}" for e in entities[:6])

    why = (
        f"Incident '{detail['title']}' correlates {len(timeline)} alert(s) across "
        f"{' -> '.join(tactics) if tactics else 'related activity'} "
        f"between {detail['first_seen']} and {detail['last_seen']}."
    )
    if ent_summary:
        why += f" Shared entities: {ent_summary}."

    sev_reason = (
        f"Incident severity is '{str(detail['severity']).upper()}' (highest asset-adjusted "
        f"severity across {len(timeline)} grouped alerts)."
    )
    benign = [
        "Coordinated legitimate administrative workflow spanning multiple steps (e.g., server provisioning + account setup).",
        "Automated vulnerability scanner or configuration management run.",
    ]
    next_steps = [
        "Review each ordered step in the incident timeline and pivot on shared IP/user/host entities.",
        "Contain compromised credentials or block confirmed malicious source IPs.",
        "Split unrelated alerts or merge related incidents if scope changes.",
    ]
    return {
        "why_fired": why,
        "severity_reasoning": sev_reason,
        "benign_causes": benign,
        "next_steps": next_steps,
        "source": "template",
        "redacted_preview": previews,
    }


def explain_alert(
    storage: Storage,
    alert_id: str,
    *,
    tenant_id: str | None = None,
    llm_url: str | None = None,
    llm_model: str | None = None,
    llm_client: httpx.Client | None = None,
    refresh: bool = False,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Return cached or freshly generated redacted explanation for an alert."""
    alert = storage.get_alert(alert_id, tenant_id=tenant_id)
    if alert is None:
        return None

    eff_url = (llm_url if llm_url is not None else os.environ.get("SIEM_LLM_URL", "")).strip()
    eff_model = (llm_model or os.environ.get("SIEM_LLM_MODEL", "llama3.2")).strip()
    cache_key = f"alert:{alert.alert_id}:v{alert.version}:c{alert.count}:llm{1 if eff_url else 0}"

    if not refresh:
        cached = storage.get_explanation_cache(cache_key, tenant_id=alert.tenant_id)
        if cached is not None:
            return cached

    rule = storage.get_rule(alert.rule_id, tenant_id=alert.tenant_id)
    asset = storage.find_asset_for_device(alert.tenant_id, alert.device_hostname or alert.device_id)
    events = storage.get_events_by_ids(alert.event_ids, tenant_id=alert.tenant_id)
    previews = _redact_event_preview(events)

    result: dict[str, Any] | None = None
    if eff_url:
        context = {
            "kind": "alert",
            "alert_id": alert.alert_id,
            "rule_id": alert.rule_id,
            "rule_title": alert.rule_title,
            "tactic": alert_tactic(alert),
            "attack_ids": alert.attack_ids,
            "severity": str(alert.severity),
            "count": alert.count,
            "device": {"hostname": alert.device_hostname, "os": str(alert.device_os)},
            "user": alert.user,
            "target_user": alert.target_user,
            "asset": {
                "criticality": asset.get("criticality"),
                "holds_personal_data": asset.get("holds_personal_data"),
                "environment": asset.get("environment"),
            }
            if asset
            else None,
            "rule_metadata": {
                "condition": rule.condition if rule else None,
                "false_positives": rule.false_positives if rule else [],
                "playbook": rule.playbook if rule else "",
            },
            "matching_events": previews,
        }
        llm_out = _call_local_llm(
            context, llm_url=eff_url, llm_model=eff_model, llm_client=llm_client
        )
        if llm_out is not None:
            result = {**llm_out, "source": "ai", "redacted_preview": previews}

    if result is None:
        result = _static_alert_explanation(alert, rule, asset, previews)

    storage.set_explanation_cache(cache_key, alert.tenant_id, result, now=now)
    return {**result, "cached": False}


def explain_incident(
    storage: Storage,
    incident_id: str,
    *,
    tenant_id: str | None = None,
    llm_url: str | None = None,
    llm_model: str | None = None,
    llm_client: httpx.Client | None = None,
    refresh: bool = False,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Return cached or freshly generated redacted explanation for an incident."""
    detail = get_incident_detail(storage, incident_id, tenant_id=tenant_id)
    if detail is None:
        return None

    eff_url = (llm_url if llm_url is not None else os.environ.get("SIEM_LLM_URL", "")).strip()
    eff_model = (llm_model or os.environ.get("SIEM_LLM_MODEL", "llama3.2")).strip()
    cache_key = (
        f"incident:{detail['id']}:u{detail['updated_at']}:a{detail['alert_count']}:llm{1 if eff_url else 0}"
    )

    if not refresh:
        cached = storage.get_explanation_cache(cache_key, tenant_id=detail["tenant_id"])
        if cached is not None:
            return cached

    all_eids = list(
        dict.fromkeys(eid for step in detail.get("timeline", []) for eid in step.get("event_ids", []))
    )
    events = storage.get_events_by_ids(all_eids, tenant_id=detail["tenant_id"])
    previews = _redact_event_preview(events)

    result: dict[str, Any] | None = None
    if eff_url:
        context = {
            "kind": "incident",
            "incident_id": detail["id"],
            "title": detail["title"],
            "severity": detail["severity"],
            "first_seen": detail["first_seen"],
            "last_seen": detail["last_seen"],
            "entities": detail["entities"],
            "story_text": detail["story_text"],
            "timeline": detail["timeline"],
            "matching_events": previews,
        }
        llm_out = _call_local_llm(
            context, llm_url=eff_url, llm_model=eff_model, llm_client=llm_client
        )
        if llm_out is not None:
            result = {**llm_out, "source": "ai", "redacted_preview": previews}

    if result is None:
        result = _static_incident_explanation(detail, previews)

    storage.set_explanation_cache(cache_key, detail["tenant_id"], result, now=now)
    return {**result, "cached": False}
