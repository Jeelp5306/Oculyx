"""Playbook automation (F3.1): triggers, safety allowlist, dry-run, approval gate, and rollback."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

import httpx

from siem.schema import _format_utc_iso
from siem.storage import Storage

SUPPORTED_ACTIONS = frozenset(
    {"block_ip", "disable_user", "isolate_host", "notify", "create_ticket", "run_enrichment"}
)
HIGH_IMPACT_ACTIONS = frozenset({"block_ip", "disable_user", "isolate_host"})
REVERSIBLE_INVERSE: dict[str, str] = {
    "block_ip": "unblock_ip",
    "disable_user": "enable_user",
    "isolate_host": "unisolate_host",
}
ACTION_TARGET_TYPES: dict[str, str] = {
    "block_ip": "ip",
    "disable_user": "user",
    "isolate_host": "host",
    "notify": "channel",
    "create_ticket": "ticket",
    "run_enrichment": "indicator",
}

_PROTECTED_USERS = frozenset(
    {
        "root",
        "administrator",
        "admin",
        "system",
        "localservice",
        "networkservice",
        "krbtgt",
        "ceo",
        "ciso",
        "domain admins",
    }
)
_SERVICE_ACCOUNT_RE = re.compile(r"^(?:svc[-_].+|service[-_].+|.+[-_]svc|.+[$])$", re.IGNORECASE)
_DC_HOST_RE = re.compile(r"^(?:dc[-_\d]*|.*[-_]dc\d*|.*domain[-_]?controller.*)$", re.IGNORECASE)


class PlaybookError(RuntimeError):
    """Base error for playbook operations."""


class PlaybookSafetyError(PlaybookError):
    """Raised when a target is protected by the safety allowlist."""


class PlaybookValidationError(PlaybookError):
    """Raised on invalid playbook action, target, or confirmation."""


class PlaybookConflictError(PlaybookError):
    """Raised on invalid run state transitions (e.g. approving non-pending or rolling back twice)."""


def _utc_now(now: datetime | None = None) -> datetime:
    return now if now is not None else datetime.now(timezone.utc)


def _normalize_user_token(value: str) -> str:
    clean = value.strip()
    if "\\" in clean:
        clean = clean.split("\\", 1)[1]
    return clean.lower()


def _infer_target_type(action: str, explicit_type: str | None) -> str:
    if explicit_type and explicit_type.strip():
        return explicit_type.strip().lower()
    return ACTION_TARGET_TYPES.get(action, "entity")


def check_safety_allowlist(
    storage: Storage,
    tenant_id: str,
    *,
    action: str,
    target_type: str,
    target: str,
) -> tuple[bool, str | None]:
    """Return (is_protected, reason) for a playbook action target."""
    clean_target = target.strip()
    if not clean_target:
        return False, None
    ttype = target_type.strip().lower()
    act = action.strip().lower()

    # 1. Explicit tenant allowlist entries
    entries = storage.list_playbook_allowlist(tenant_id=tenant_id)
    for entry in entries:
        etype = str(entry["entity_type"]).strip().lower()
        eval_val = str(entry["value"]).strip()
        if etype in {"ip", "cidr"} and (ttype == "ip" or act == "block_ip"):
            try:
                ip_obj = ipaddress.ip_address(clean_target)
                if etype == "ip" and str(ipaddress.ip_address(eval_val)) == str(ip_obj):
                    return True, entry.get("reason") or f"IP '{clean_target}' is on the tenant safety allowlist."
                if etype == "cidr" and ip_obj in ipaddress.ip_network(eval_val, strict=False):
                    return True, entry.get("reason") or f"IP '{clean_target}' falls in allowlisted CIDR '{eval_val}'."
            except ValueError:
                pass
        elif etype in {"host", "device"} and (ttype in {"host", "device"} or act == "isolate_host"):
            if eval_val.lower() == clean_target.lower():
                return True, entry.get("reason") or f"Host '{clean_target}' is on the tenant safety allowlist."
        elif etype in {"user", "account"} and (ttype == "user" or act == "disable_user"):
            if _normalize_user_token(eval_val) == _normalize_user_token(clean_target):
                return True, entry.get("reason") or f"Account '{clean_target}' is on the tenant safety allowlist."

    # 2. Built-in protected IP ranges (loopback, link-local, unspecified, multicast, RFC1918)
    if ttype == "ip" or act == "block_ip":
        try:
            ip_obj = ipaddress.ip_address(clean_target)
        except ValueError:
            return True, f"Invalid IP target '{clean_target}'."
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
            return True, f"Refusing to block protected infrastructure/loopback IP '{clean_target}'."
        if ip_obj.is_private and not _is_rfc5737_doc_ip(ip_obj):
            return True, f"Refusing to block private RFC1918/internal IP '{clean_target}'."
        for asset in storage.list_assets(tenant_id=tenant_id):
            if str(ip_obj) in {str(i) for i in asset.get("ips", [])}:
                tags = {str(t).lower() for t in asset.get("tags", [])}
                if asset.get("asset_type") == "domain_controller" or tags & {"dc", "domain_controller", "protected", "allowlist"}:
                    return True, f"IP '{clean_target}' belongs to protected asset '{asset['hostname']}'."

    # 3. Domain Controllers and protected host assets
    if ttype in {"host", "device"} or act == "isolate_host":
        if _DC_HOST_RE.match(clean_target):
            return True, f"Refusing to isolate Domain Controller '{clean_target}'."
        for asset in storage.list_assets(tenant_id=tenant_id):
            if asset["hostname"].lower() == clean_target.lower() or asset["id"] == clean_target:
                tags = {str(t).lower() for t in asset.get("tags", [])}
                if asset.get("asset_type") == "domain_controller" or tags & {"dc", "domain_controller", "protected", "allowlist"}:
                    return True, f"Refusing action on protected/DC asset '{asset['hostname']}'."

    # 4. Protected, admin, and service accounts
    if ttype == "user" or act == "disable_user":
        norm_user = _normalize_user_token(clean_target)
        if norm_user in _PROTECTED_USERS or _SERVICE_ACCOUNT_RE.match(norm_user):
            return True, f"Refusing to disable protected/service/admin account '{clean_target}'."

    return False, None


def _is_rfc5737_doc_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip_obj.version != 4:
        return False
    return any(
        ip_obj in net
        for net in (
            ipaddress.ip_network("192.0.2.0/24"),
            ipaddress.ip_network("198.51.100.0/24"),
            ipaddress.ip_network("203.0.113.0/24"),
        )
    )


class PlaybookAdapterRegistry:
    """Safe pluggable local/webhook adapter registry for playbook step execution & rollback."""

    def __init__(self, *, http_client: httpx.Client | None = None) -> None:
        self._http_client = http_client
        self.blocked_ips: dict[str, set[str]] = {}
        self.disabled_users: dict[str, set[str]] = {}
        self.isolated_hosts: dict[str, set[str]] = {}
        self.custom_handlers: dict[str, Callable[[str, str, dict[str, Any]], dict[str, Any]]] = {}

    def execute(
        self,
        *,
        tenant_id: str,
        action: str,
        target: str,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        if action in self.custom_handlers:
            return self.custom_handlers[action](tenant_id, target, params)

        if action == "block_ip":
            bucket = self.blocked_ips.setdefault(tenant_id, set())
            was_blocked = target in bucket
            bucket.add(target)
            return {"status": "executed", "adapter": "local_firewall_sim", "target": target, "was_blocked": was_blocked}

        if action == "unblock_ip":
            self.blocked_ips.setdefault(tenant_id, set()).discard(target)
            return {"status": "rolled_back", "adapter": "local_firewall_sim", "target": target}

        if action == "disable_user":
            bucket = self.disabled_users.setdefault(tenant_id, set())
            was_disabled = target.lower() in bucket
            bucket.add(target.lower())
            return {"status": "executed", "adapter": "local_identity_sim", "target": target, "was_disabled": was_disabled}

        if action == "enable_user":
            self.disabled_users.setdefault(tenant_id, set()).discard(target.lower())
            return {"status": "rolled_back", "adapter": "local_identity_sim", "target": target}

        if action == "isolate_host":
            bucket = self.isolated_hosts.setdefault(tenant_id, set())
            was_isolated = target.lower() in bucket
            bucket.add(target.lower())
            return {"status": "executed", "adapter": "local_edr_sim", "target": target, "was_isolated": was_isolated}

        if action == "unisolate_host":
            self.isolated_hosts.setdefault(tenant_id, set()).discard(target.lower())
            return {"status": "rolled_back", "adapter": "local_edr_sim", "target": target}

        if action in {"notify", "create_ticket", "run_enrichment"}:
            webhook_url = str(params.get("webhook_url") or "").strip()
            if webhook_url and self._http_client is not None:
                resp = self._http_client.post(
                    webhook_url,
                    json={"tenant_id": tenant_id, "action": action, "target": target, "params": params},
                    timeout=5.0,
                )
                return {"status": "executed", "adapter": "webhook", "http_status": resp.status_code, "target": target}
            return {"status": "executed", "adapter": f"local_{action}_sim", "target": target}

        raise PlaybookValidationError(f"Unsupported playbook action '{action}'.")


def playbook_matches_trigger(
    playbook: dict[str, Any],
    *,
    rule_id: str | None = None,
    severity: str | None = None,
    entity_types: set[str] | None = None,
) -> bool:
    """Evaluate whether a playbook trigger matches an alert or incident context."""
    if not playbook.get("enabled", True):
        return False
    trigger = playbook.get("trigger") or {}
    rule_ids = {str(r) for r in trigger.get("rule_ids", []) if r}
    if rule_ids and (not rule_id or rule_id not in rule_ids):
        return False
    severities = {str(s).lower() for s in trigger.get("severities", []) if s}
    if severities and (not severity or severity.lower() not in severities):
        return False
    req_entities = {str(e).lower() for e in trigger.get("entity_types", []) if e}
    if req_entities and not (entity_types and (req_entities & {e.lower() for e in entity_types})):
        return False
    return True


def _resolve_context_target(
    storage: Storage,
    *,
    tenant_id: str,
    action: str,
    explicit_target: str | None,
    step: dict[str, Any],
    alert_id: str | None,
    incident_id: str | None,
) -> str:
    step_target = str(step.get("target") or explicit_target or "").strip()
    if step_target:
        return step_target

    if alert_id:
        alert = storage.get_alert(alert_id, tenant_id=tenant_id)
        if alert is not None:
            if action == "block_ip" and alert.event_ids:
                evs = storage.get_events_by_ids(alert.event_ids[:1], tenant_id=tenant_id)
                if evs and evs[0].src_ip:
                    return evs[0].src_ip
            if action == "disable_user" and (alert.target_user or alert.user):
                return str(alert.target_user or alert.user)
            if action == "isolate_host":
                return alert.device_hostname or alert.device_id
            return alert.device_hostname or alert.user or alert.device_id

    if incident_id:
        inc = storage.get_incident(incident_id, tenant_id=tenant_id)
        if inc is not None:
            entities = inc.get("entities", [])
            want_type = _infer_target_type(action, None)
            for ent in entities:
                if ent.get("type") == want_type and ent.get("value"):
                    return str(ent["value"])
            if entities:
                return str(entities[0]["value"])
    return ""


def _validate_steps(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not steps:
        raise PlaybookValidationError("Playbook must define at least one step.")
    cleaned: list[dict[str, Any]] = []
    for raw in steps:
        action = str(raw.get("action") or "").strip().lower()
        if action not in SUPPORTED_ACTIONS:
            raise PlaybookValidationError(f"Unsupported playbook action '{action}'.")
        cleaned.append(
            {
                "action": action,
                "target_type": _infer_target_type(action, raw.get("target_type")),
                "target": str(raw.get("target") or "").strip() or None,
                "params": dict(raw.get("params") or {}),
            }
        )
    return cleaned


def create_or_update_playbook(
    storage: Storage,
    *,
    tenant_id: str,
    name: str,
    trigger: dict[str, Any],
    steps: list[dict[str, Any]],
    enabled: bool = True,
    auto_approve: bool = False,
    actor: str = "system",
    playbook_id: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    ts = _utc_now(now)
    cleaned_steps = _validate_steps(steps)
    saved = storage.upsert_playbook(
        playbook_id=playbook_id,
        tenant_id=tenant_id,
        name=name.strip(),
        trigger=dict(trigger),
        steps=cleaned_steps,
        enabled=enabled,
        auto_approve=auto_approve,
        now=ts,
    )
    storage.append_audit_log(
        actor=actor,
        action="playbook.upsert",
        target=saved["id"],
        details={"name": saved["name"], "auto_approve": saved["auto_approve"], "enabled": saved["enabled"]},
        tenant_id=tenant_id,
        now=ts,
    )
    return saved


def _execute_steps(
    *,
    tenant_id: str,
    resolved_steps: list[dict[str, Any]],
    registry: PlaybookAdapterRegistry,
    ts_iso: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    logs: list[dict[str, Any]] = []
    rollback_steps: list[dict[str, Any]] = []
    for idx, step in enumerate(resolved_steps, start=1):
        action = step["action"]
        target = step["target"]
        res = registry.execute(
            tenant_id=tenant_id,
            action=action,
            target=target,
            params=step["params"],
        )
        logs.append(
            {
                "step": idx,
                "action": action,
                "target_type": step["target_type"],
                "target": target,
                "timestamp": ts_iso,
                "result": res,
            }
        )
        inverse = REVERSIBLE_INVERSE.get(action)
        if inverse:
            rollback_steps.append(
                {
                    "action": inverse,
                    "original_action": action,
                    "target_type": step["target_type"],
                    "target": target,
                    "params": step["params"],
                    "previous_state": res,
                }
            )
    return logs, {"steps": rollback_steps}


def run_playbook(
    storage: Storage,
    playbook_id: str,
    *,
    tenant_id: str | None = None,
    target: str | None = None,
    target_type: str | None = None,
    alert_id: str | None = None,
    incident_id: str | None = None,
    dry_run: bool = False,
    require_approval: bool | None = None,
    actor: str = "system",
    registry: PlaybookAdapterRegistry | None = None,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Validate safety allowlist, then dry-run, queue for approval, or execute a playbook."""
    ts = _utc_now(now)
    ts_iso = _format_utc_iso(ts)
    playbook = storage.get_playbook(playbook_id, tenant_id=tenant_id)
    if playbook is None:
        return None
    pb_tid = playbook["tenant_id"]
    if not playbook["enabled"]:
        raise PlaybookValidationError(f"Playbook '{playbook_id}' is disabled.")

    steps = playbook["steps"]
    resolved_steps: list[dict[str, Any]] = []
    for step in steps:
        action = str(step["action"]).lower()
        step_ttype = _infer_target_type(action, target_type or step.get("target_type"))
        step_target = _resolve_context_target(
            storage,
            tenant_id=pb_tid,
            action=action,
            explicit_target=target,
            step=step,
            alert_id=alert_id,
            incident_id=incident_id,
        )
        if action in HIGH_IMPACT_ACTIONS and not step_target:
            raise PlaybookValidationError(f"Action '{action}' requires a target.")
        is_protected, reason = check_safety_allowlist(
            storage,
            pb_tid,
            action=action,
            target_type=step_ttype,
            target=step_target,
        )
        if is_protected:
            storage.append_audit_log(
                actor=actor,
                action="playbook.allowlist_refused",
                target=step_target or playbook_id,
                details={
                    "playbook_id": playbook_id,
                    "action": action,
                    "target_type": step_ttype,
                    "reason": reason,
                },
                tenant_id=pb_tid,
                now=ts,
            )
            raise PlaybookSafetyError(reason or f"Target '{step_target}' is protected by safety allowlist.")
        resolved_steps.append(
            {
                "action": action,
                "target_type": step_ttype,
                "target": step_target,
                "params": dict(step.get("params") or {}),
            }
        )

    primary_target = resolved_steps[0]["target"] if resolved_steps else (target or "")
    primary_ttype = resolved_steps[0]["target_type"] if resolved_steps else (target_type or "")

    if dry_run:
        dry_logs = [
            {
                "step": idx,
                "action": s["action"],
                "target_type": s["target_type"],
                "target": s["target"],
                "timestamp": ts_iso,
                "result": {
                    "status": "dry_run",
                    "would_execute": f"{s['action']}({s['target']})",
                    "reversible_via": REVERSIBLE_INVERSE.get(s["action"]),
                },
            }
            for idx, s in enumerate(resolved_steps, start=1)
        ]
        run = storage.create_playbook_run(
            tenant_id=pb_tid,
            playbook_id=playbook_id,
            alert_id=alert_id,
            incident_id=incident_id,
            target_type=primary_ttype,
            target=primary_target,
            status="dry_run",
            dry_run=True,
            rollback={"steps": []},
            log=dry_logs,
            now=ts,
        )
        storage.append_audit_log(
            actor=actor,
            action="playbook.dry_run",
            target=run["id"],
            details={"playbook_id": playbook_id, "target": primary_target},
            tenant_id=pb_tid,
            now=ts,
        )
        return run

    has_high_impact = any(s["action"] in HIGH_IMPACT_ACTIONS for s in resolved_steps)
    needs_approval = (
        require_approval
        if require_approval is not None
        else (has_high_impact and not playbook.get("auto_approve", False))
    )

    if needs_approval:
        planned_logs = [
            {
                "step": idx,
                "action": s["action"],
                "target_type": s["target_type"],
                "target": s["target"],
                "timestamp": ts_iso,
                "result": {
                    "status": "pending_approval",
                    "planned_action": f"{s['action']}({s['target']})",
                    "params": s["params"],
                },
            }
            for idx, s in enumerate(resolved_steps, start=1)
        ]
        run = storage.create_playbook_run(
            tenant_id=pb_tid,
            playbook_id=playbook_id,
            alert_id=alert_id,
            incident_id=incident_id,
            target_type=primary_ttype,
            target=primary_target,
            status="pending_approval",
            dry_run=False,
            rollback={"planned_steps": resolved_steps, "steps": []},
            log=planned_logs,
            now=ts,
        )
        storage.append_audit_log(
            actor=actor,
            action="playbook.pending_approval",
            target=run["id"],
            details={"playbook_id": playbook_id, "target": primary_target},
            tenant_id=pb_tid,
            now=ts,
        )
        return run

    adapter = registry or PlaybookAdapterRegistry()
    logs, rollback_info = _execute_steps(
        tenant_id=pb_tid,
        resolved_steps=resolved_steps,
        registry=adapter,
        ts_iso=ts_iso,
    )
    run = storage.create_playbook_run(
        tenant_id=pb_tid,
        playbook_id=playbook_id,
        alert_id=alert_id,
        incident_id=incident_id,
        target_type=primary_ttype,
        target=primary_target,
        status="completed",
        dry_run=False,
        approver=actor if playbook.get("auto_approve") else None,
        approved_at=ts if playbook.get("auto_approve") else None,
        rollback=rollback_info,
        log=logs,
        now=ts,
    )
    storage.append_audit_log(
        actor=actor,
        action="playbook.execute",
        target=run["id"],
        details={"playbook_id": playbook_id, "target": primary_target, "auto_approved": True},
        tenant_id=pb_tid,
        now=ts,
    )
    return run


def approve_playbook_run(
    storage: Storage,
    run_id: str,
    *,
    tenant_id: str | None = None,
    approver: str,
    confirm: bool = True,
    comment: str | None = None,
    registry: PlaybookAdapterRegistry | None = None,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Approve and execute a pending playbook run after re-verifying the safety allowlist."""
    ts = _utc_now(now)
    ts_iso = _format_utc_iso(ts)
    if not confirm:
        raise PlaybookValidationError("Explicit confirmation (confirm=true) is required to approve.")
    run = storage.get_playbook_run(run_id, tenant_id=tenant_id)
    if run is None:
        return None
    if run["status"] != "pending_approval":
        raise PlaybookConflictError(
            f"Playbook run '{run_id}' cannot be approved from status '{run['status']}'."
        )

    pb_tid = run["tenant_id"]
    planned_steps = list(run["rollback"].get("planned_steps") or [])
    for s in planned_steps:
        is_protected, reason = check_safety_allowlist(
            storage,
            pb_tid,
            action=s["action"],
            target_type=s["target_type"],
            target=s["target"],
        )
        if is_protected:
            storage.append_audit_log(
                actor=approver,
                action="playbook.allowlist_refused",
                target=s["target"] or run_id,
                details={"run_id": run_id, "action": s["action"], "reason": reason},
                tenant_id=pb_tid,
                now=ts,
            )
            raise PlaybookSafetyError(reason or "Target is protected by safety allowlist.")

    adapter = registry or PlaybookAdapterRegistry()
    exec_logs, rollback_info = _execute_steps(
        tenant_id=pb_tid,
        resolved_steps=planned_steps,
        registry=adapter,
        ts_iso=ts_iso,
    )
    combined_log = list(run["log"]) + [
        {
            "event": "approved",
            "approver": approver,
            "comment": comment,
            "timestamp": ts_iso,
        },
        *exec_logs,
    ]
    updated = storage.update_playbook_run(
        run_id,
        tenant_id=pb_tid,
        status="completed",
        approver=approver,
        approved_at=ts,
        rollback=rollback_info,
        log=combined_log,
        now=ts,
    )
    storage.append_audit_log(
        actor=approver,
        action="playbook.approve",
        target=run_id,
        details={"playbook_id": run["playbook_id"], "target": run["target"], "comment": comment},
        tenant_id=pb_tid,
        now=ts,
    )
    return updated


def rollback_playbook_run(
    storage: Storage,
    run_id: str,
    *,
    tenant_id: str | None = None,
    actor: str,
    reason: str | None = None,
    registry: PlaybookAdapterRegistry | None = None,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Undo reversible actions recorded for a completed playbook run."""
    ts = _utc_now(now)
    ts_iso = _format_utc_iso(ts)
    run = storage.get_playbook_run(run_id, tenant_id=tenant_id)
    if run is None:
        return None
    if run["status"] != "completed":
        raise PlaybookConflictError(
            f"Playbook run '{run_id}' cannot be rolled back from status '{run['status']}'."
        )
    rollback_steps = list(run["rollback"].get("steps") or [])
    if not rollback_steps:
        raise PlaybookValidationError(f"Playbook run '{run_id}' has no reversible actions.")

    pb_tid = run["tenant_id"]
    adapter = registry or PlaybookAdapterRegistry()
    rb_logs: list[dict[str, Any]] = []
    for idx, step in enumerate(reversed(rollback_steps), start=1):
        res = adapter.execute(
            tenant_id=pb_tid,
            action=step["action"],
            target=step["target"],
            params=dict(step.get("params") or {}),
        )
        rb_logs.append(
            {
                "rollback_step": idx,
                "action": step["action"],
                "target_type": step["target_type"],
                "target": step["target"],
                "timestamp": ts_iso,
                "reason": reason,
                "result": res,
            }
        )

    updated = storage.update_playbook_run(
        run_id,
        tenant_id=pb_tid,
        status="rolled_back",
        rolled_back_by=actor,
        rolled_back_at=ts,
        log=list(run["log"]) + rb_logs,
        now=ts,
    )
    storage.append_audit_log(
        actor=actor,
        action="playbook.rollback",
        target=run_id,
        details={"playbook_id": run["playbook_id"], "target": run["target"], "reason": reason},
        tenant_id=pb_tid,
        now=ts,
    )
    return updated
