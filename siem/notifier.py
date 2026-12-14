"""Notifications & Throttling (F6.4): multi-channel routing, Fernet secrets, dedup, and Telegram ack."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets as pysecrets
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from siem.cases import update_case_record
from siem.detection import AlertStatus
from siem.intel import decrypt_api_key, encrypt_api_key
from siem.schema import _format_utc_iso, _normalize_utc
from siem.storage import Storage

SUPPORTED_CHANNEL_TYPES = frozenset({"webhook", "email", "slack", "telegram", "whatsapp"})
_SECRET_CONFIG_KEYS = frozenset(
    {
        "bot_token",
        "auth_token",
        "api_key",
        "smtp_password",
        "password",
        "webhook_secret",
        "secret",
        "token",
    }
)
_FALLBACK_CALLBACK_KEY = pysecrets.token_hex(32)


class NotificationError(RuntimeError):
    """Base error for notification operations."""


class NotificationValidationError(NotificationError):
    """Raised on invalid notification channel, rule, or callback."""


class NotificationAuthError(NotificationError):
    """Raised when Telegram callback signature or bot secret verification fails."""


def _utc_now(now: datetime | None = None) -> datetime:
    return _normalize_utc(now) if now is not None else datetime.now(timezone.utc)


def _callback_hmac_key(secret: str | None = None) -> bytes:
    raw = (
        secret
        or os.environ.get("SIEM_TELEGRAM_CALLBACK_SECRET")
        or os.environ.get("SIEM_SECRET_KEY")
        or _FALLBACK_CALLBACK_KEY
    )
    return hashlib.sha256(raw.encode("utf-8")).digest()


def sign_telegram_callback(
    target_type: str,
    target_id: str,
    tenant_id: str,
    *,
    secret: str | None = None,
) -> str:
    """Create a compact signed Telegram callback_data string (<=64 bytes)."""
    payload = f"{target_type}:{target_id}:{tenant_id}"
    sig = hmac.new(_callback_hmac_key(secret), payload.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    return f"ack:{payload}:{sig}"


def verify_telegram_callback(
    callback_data: str,
    *,
    candidate_secrets: list[str] | None = None,
) -> tuple[str, str, str]:
    """Verify signed callback_data and return (target_type, target_id, tenant_id)."""
    parts = callback_data.strip().split(":")
    if len(parts) != 5 or parts[0] != "ack":
        raise NotificationAuthError("Malformed Telegram callback payload.")
    _, target_type, target_id, tenant_id, provided_sig = parts
    if target_type not in {"alert", "incident", "case"} or not target_id or not tenant_id:
        raise NotificationAuthError("Invalid Telegram callback target.")
    payload = f"{target_type}:{target_id}:{tenant_id}"
    keys: list[str | None] = [*(candidate_secrets or []), None]
    for sec in keys:
        expected = hmac.new(
            _callback_hmac_key(sec), payload.encode("utf-8"), hashlib.sha256
        ).hexdigest()[:16]
        if hmac.compare_digest(provided_sig, expected):
            return target_type, target_id, tenant_id
    raise NotificationAuthError("Invalid Telegram callback signature.")


def split_channel_secrets(config: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """Separate sensitive config fields into Fernet-encrypted JSON."""
    clean_cfg: dict[str, Any] = {}
    extracted: dict[str, Any] = {}
    for k, v in config.items():
        if str(k).lower() in _SECRET_CONFIG_KEYS and v is not None and str(v) != "":
            extracted[str(k)] = str(v)
        else:
            clean_cfg[str(k)] = v
    secrets_enc = encrypt_api_key(json.dumps(extracted, sort_keys=True)) if extracted else None
    return clean_cfg, secrets_enc


def decrypt_channel_secrets(channel: dict[str, Any]) -> dict[str, str]:
    """Decrypt channel secrets for internal delivery only."""
    raw = decrypt_api_key(channel.get("secrets_enc"))
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return {str(k): str(v) for k, v in parsed.items()} if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


def redact_channel(channel: dict[str, Any]) -> dict[str, Any]:
    """Return channel metadata without exposing encrypted or plaintext secrets."""
    has_secrets = bool(channel.get("secrets_enc"))
    cleaned = {k: v for k, v in channel.items() if k != "secrets_enc"}
    cleaned["has_secrets"] = has_secrets
    return cleaned


def upsert_channel(
    storage: Storage,
    *,
    tenant_id: str,
    name: str,
    channel_type: str,
    enabled: bool = True,
    config: dict[str, Any] | None = None,
    channel_id: str | None = None,
    actor: str = "system",
    now: datetime | None = None,
) -> dict[str, Any]:
    ts = _utc_now(now)
    ctype = channel_type.strip().lower()
    if ctype not in SUPPORTED_CHANNEL_TYPES:
        raise NotificationValidationError(f"Unsupported channel_type '{channel_type}'.")
    clean_cfg, secrets_enc = split_channel_secrets(config or {})
    saved = storage.upsert_notification_channel(
        channel_id=channel_id,
        tenant_id=tenant_id,
        name=name.strip(),
        channel_type=ctype,
        enabled=enabled,
        config=clean_cfg,
        secrets_enc=secrets_enc,
        keep_existing_secrets=channel_id is not None and secrets_enc is None,
        now=ts,
    )
    storage.append_audit_log(
        actor=actor,
        action="notification.channel_upsert",
        target=saved["id"],
        details={"channel_type": ctype, "enabled": enabled, "has_secrets": bool(saved.get("secrets_enc"))},
        tenant_id=tenant_id,
        now=ts,
    )
    return redact_channel(saved)


def upsert_rule(
    storage: Storage,
    *,
    tenant_id: str,
    name: str,
    channel_id: str,
    enabled: bool = True,
    severities: list[str] | None = None,
    rule_ids: list[str] | None = None,
    asset_tags: list[str] | None = None,
    throttle_max_count: int = 5,
    throttle_window_seconds: int = 300,
    rule_id: str | None = None,
    actor: str = "system",
    now: datetime | None = None,
) -> dict[str, Any]:
    ts = _utc_now(now)
    if storage.get_notification_channel(channel_id, tenant_id=tenant_id) is None:
        raise NotificationValidationError(f"Notification channel '{channel_id}' not found.")
    saved = storage.upsert_notification_rule(
        rule_id=rule_id,
        tenant_id=tenant_id,
        name=name.strip(),
        channel_id=channel_id,
        enabled=enabled,
        severities=[s.strip().lower() for s in (severities or []) if s.strip()],
        rule_ids=[r.strip() for r in (rule_ids or []) if r.strip()],
        asset_tags=[t.strip().lower() for t in (asset_tags or []) if t.strip()],
        throttle_max_count=max(1, int(throttle_max_count)),
        throttle_window_seconds=max(1, int(throttle_window_seconds)),
        now=ts,
    )
    storage.append_audit_log(
        actor=actor,
        action="notification.rule_upsert",
        target=saved["id"],
        details={
            "channel_id": channel_id,
            "throttle_max_count": saved["throttle_max_count"],
            "throttle_window_seconds": saved["throttle_window_seconds"],
        },
        tenant_id=tenant_id,
        now=ts,
    )
    return saved


def _rule_matches(
    rule: dict[str, Any],
    *,
    severity: str,
    rule_id: str | None,
    asset_tags: set[str],
) -> bool:
    if not rule.get("enabled", True):
        return False
    sevs = {str(s).lower() for s in rule.get("severities", []) if s}
    if sevs and severity.lower() not in sevs:
        return False
    rids = {str(r) for r in rule.get("rule_ids", []) if r}
    if rids and (not rule_id or rule_id not in rids):
        return False
    tags = {str(t).lower() for t in rule.get("asset_tags", []) if t}
    if tags and not (tags & asset_tags):
        return False
    return True


def _build_channel_payload(
    channel: dict[str, Any],
    secrets: dict[str, str],
    *,
    title: str,
    severity: str,
    story: str,
    target_type: str,
    target_id: str,
    link: str | None,
) -> dict[str, Any]:
    ctype = channel["channel_type"]
    cfg = channel.get("config") or {}
    summary = f"[{severity.upper()}] {title}" + (f" - {story}" if story else "")
    base = {
        "title": title,
        "severity": severity,
        "story": story,
        "target_type": target_type,
        "target_id": target_id,
        "link": link or f"/{target_type}s/{target_id}",
    }
    if ctype == "telegram":
        callback_data = sign_telegram_callback(
            target_type,
            target_id,
            channel["tenant_id"],
            secret=secrets.get("webhook_secret") or secrets.get("bot_token"),
        )
        return {
            **base,
            "chat_id": cfg.get("chat_id"),
            "text": f"{summary}\nLink: {base['link']}",
            "reply_markup": {
                "inline_keyboard": [[{"text": "Acknowledge", "callback_data": callback_data}]]
            },
        }
    if ctype == "slack":
        return {
            **base,
            "channel": cfg.get("channel"),
            "text": summary,
        }
    if ctype == "whatsapp":
        return {
            **base,
            "to": cfg.get("to"),
            "body": f"{summary} ({base['link']})",
        }
    if ctype == "email":
        return {
            **base,
            "to": cfg.get("to"),
            "from": cfg.get("from", "siem@localhost"),
            "subject": f"[SIEM {severity.upper()}] {title}",
            "body": f"{summary}\n\nTarget: {target_type} {target_id}\nLink: {base['link']}",
        }
    return base


def _deliver_via_transport(
    channel: dict[str, Any],
    payload: dict[str, Any],
    secrets: dict[str, str],
    *,
    transport: Callable[[dict[str, Any], dict[str, Any], dict[str, str]], Any] | None = None,
    http_client: httpx.Client | None = None,
) -> tuple[str, str | None]:
    if transport is not None:
        try:
            transport(redact_channel(channel), payload, secrets)
            return "sent", None
        except Exception as exc:
            return "failed", str(exc)

    url = str((channel.get("config") or {}).get("url") or "").strip()
    if http_client is not None and url:
        try:
            resp = http_client.post(url, json=payload, timeout=5.0)
            if 200 <= resp.status_code < 300:
                return "sent", None
            return "failed", f"HTTP {resp.status_code}"
        except Exception as exc:
            return "failed", str(exc)

    return "sent", None


def dispatch_notification(
    storage: Storage,
    *,
    tenant_id: str,
    title: str,
    severity: str = "medium",
    story: str = "",
    target_type: str = "incident",
    target_id: str = "",
    rule_id: str | None = None,
    asset_tags: list[str] | None = None,
    dedup_key: str | None = None,
    channel_id: str | None = None,
    throttle_max_count: int | None = None,
    throttle_window_seconds: int | None = None,
    link: str | None = None,
    transport: Callable[[dict[str, Any], dict[str, Any], dict[str, str]], Any] | None = None,
    http_client: httpx.Client | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Route a notification through matching rules, apply throttling/dedup, and log deliveries."""
    ts = _utc_now(now)
    tags_set = {t.strip().lower() for t in (asset_tags or []) if t.strip()}
    targets: list[tuple[dict[str, Any] | None, dict[str, Any], int, int]] = []

    if channel_id:
        ch = storage.get_notification_channel(channel_id, tenant_id=tenant_id)
        if ch is not None and ch["enabled"]:
            targets.append(
                (
                    None,
                    ch,
                    max(1, int(throttle_max_count or 5)),
                    max(1, int(throttle_window_seconds or 300)),
                )
            )
    else:
        for rule in storage.list_notification_rules(tenant_id=tenant_id, enabled=True):
            if not _rule_matches(rule, severity=severity, rule_id=rule_id, asset_tags=tags_set):
                continue
            ch = storage.get_notification_channel(rule["channel_id"], tenant_id=tenant_id)
            if ch is None or not ch["enabled"]:
                continue
            targets.append(
                (
                    rule,
                    ch,
                    max(1, int(throttle_max_count or rule["throttle_max_count"])),
                    max(1, int(throttle_window_seconds or rule["throttle_window_seconds"])),
                )
            )

    deliveries: list[dict[str, Any]] = []
    for rule, channel, max_count, window_sec in targets:
        eff_dedup = dedup_key or f"{tenant_id}:{channel['id']}:{target_type}:{rule_id or target_id or title}"
        since_iso = _format_utc_iso(ts - timedelta(seconds=window_sec))
        recent = storage.count_recent_notification_deliveries(
            tenant_id=tenant_id,
            channel_id=channel["id"],
            dedup_key=eff_dedup,
            since_iso=since_iso,
        )
        secrets = decrypt_channel_secrets(channel)
        payload = _build_channel_payload(
            channel,
            secrets,
            title=title,
            severity=severity,
            story=story,
            target_type=target_type,
            target_id=target_id,
            link=link,
        )
        if recent >= max_count:
            rec = storage.record_notification_delivery(
                tenant_id=tenant_id,
                channel_id=channel["id"],
                rule_id=rule["id"] if rule else None,
                channel_type=channel["channel_type"],
                dedup_key=eff_dedup,
                target_type=target_type,
                target_id=target_id,
                status="throttled",
                payload=payload,
                error_message=f"Throttled after {recent} deliveries within {window_sec}s window.",
                attempts=0,
                now=ts,
            )
            deliveries.append(rec)
            continue

        delivery_status, err = _deliver_via_transport(
            channel,
            payload,
            secrets,
            transport=transport,
            http_client=http_client,
        )
        rec = storage.record_notification_delivery(
            tenant_id=tenant_id,
            channel_id=channel["id"],
            rule_id=rule["id"] if rule else None,
            channel_type=channel["channel_type"],
            dedup_key=eff_dedup,
            target_type=target_type,
            target_id=target_id,
            status=delivery_status,
            payload=payload,
            error_message=err,
            attempts=1,
            now=ts,
        )
        deliveries.append(rec)

    return deliveries


def handle_telegram_ack_callback(
    storage: Storage,
    *,
    callback_data: str,
    actor: str = "telegram_user",
    header_secret: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify a signed Telegram inline ack callback and acknowledge the linked alert/incident/case."""
    ts = _utc_now(now)
    parts = callback_data.strip().split(":")
    tenant_hint = parts[3] if len(parts) == 5 else None

    candidate_secrets: list[str] = []
    expected_header_secrets: list[str] = []
    for ch in storage.list_notification_channels(tenant_id=tenant_hint, enabled=True):
        if ch["channel_type"] != "telegram":
            continue
        sec = decrypt_channel_secrets(ch)
        for k in ("webhook_secret", "bot_token"):
            if sec.get(k):
                candidate_secrets.append(sec[k])
        if sec.get("webhook_secret"):
            expected_header_secrets.append(sec["webhook_secret"])

    if expected_header_secrets and header_secret is not None:
        if not any(hmac.compare_digest(header_secret, exp) for exp in expected_header_secrets):
            storage.append_audit_log(
                actor=actor,
                action="notification.telegram_ack_denied",
                target="telegram_callback",
                details={"reason": "invalid_bot_secret_header"},
                tenant_id=tenant_hint or "default",
                now=ts,
            )
            raise NotificationAuthError("Invalid Telegram bot secret header.")

    try:
        target_type, target_id, tenant_id = verify_telegram_callback(
            callback_data, candidate_secrets=candidate_secrets
        )
    except NotificationAuthError:
        storage.append_audit_log(
            actor=actor,
            action="notification.telegram_ack_denied",
            target="telegram_callback",
            details={"reason": "invalid_callback_signature"},
            tenant_id=tenant_hint or "default",
            now=ts,
        )
        raise

    updated_obj: dict[str, Any] | None = None
    if target_type == "alert":
        existing = storage.get_alert(target_id, tenant_id=tenant_id)
        if existing is None:
            raise NotificationValidationError(f"Alert '{target_id}' not found.")
        next_status = (
            AlertStatus.ACKNOWLEDGED
            if existing.status == AlertStatus.NEW
            else existing.status
        )
        updated_alert = storage.update_alert(
            target_id,
            tenant_id=tenant_id,
            version=existing.version,
            status=next_status,
            reason=f"Acknowledged via Telegram by {actor}",
            actor=actor,
            now=ts,
        )
        assert updated_alert is not None
        updated_obj = updated_alert.model_dump(mode="json")
    elif target_type == "incident":
        existing_inc = storage.get_incident(target_id, tenant_id=tenant_id)
        if existing_inc is None:
            raise NotificationValidationError(f"Incident '{target_id}' not found.")
        next_status = "acknowledged" if existing_inc["status"] == "open" else existing_inc["status"]
        updated_obj = storage.update_incident_status(
            target_id,
            tenant_id=tenant_id,
            status=next_status,
            actor=actor,
            now=ts,
        )
    elif target_type == "case":
        existing_case = storage.get_case(target_id, tenant_id=tenant_id)
        if existing_case is None:
            raise NotificationValidationError(f"Case '{target_id}' not found.")
        next_status = "investigating" if existing_case["status"] == "open" else existing_case["status"]
        updated_obj = update_case_record(
            storage,
            target_id,
            tenant_id=tenant_id,
            status=next_status,
            actor=actor,
            now=ts,
        )
        storage.add_case_note(
            tenant_id=tenant_id,
            case_id=target_id,
            author=actor,
            body=f"Case acknowledged via Telegram inline action by {actor}.",
            note_type="telegram_ack",
            now=ts,
        )

    storage.append_audit_log(
        actor=actor,
        action="notification.telegram_ack",
        target=target_id,
        details={"target_type": target_type, "channel": "telegram"},
        tenant_id=tenant_id,
        now=ts,
    )
    return {
        "acknowledged": True,
        "target_type": target_type,
        "target_id": target_id,
        "tenant_id": tenant_id,
        "record": updated_obj,
    }
