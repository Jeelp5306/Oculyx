"""Safe Query DSL validation, deterministic/LLM NL-to-DSL translation, and parameterized execution."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from siem.intel import GeoResolver
from siem.schema import DeviceOS, NormalizedEvent, Severity, _format_utc_iso, _normalize_utc

if TYPE_CHECKING:
    from siem.storage import Storage

ALLOWED_FIELDS = frozenset(
    {
        "severity",
        "os",
        "device_id",
        "hostname",
        "user",
        "target_user",
        "src_ip",
        "event_code",
        "source",
        "category",
        "action",
        "q",
        "country",
        "external_ip",
    }
)
ALLOWED_OPS = frozenset({"eq", "neq", "in", "contains"})
TIME_RANGE_DURATIONS: dict[str, timedelta] = {
    "15m": timedelta(minutes=15),
    "1h": timedelta(hours=1),
    "6h": timedelta(hours=6),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}

_VALID_SEVERITIES = frozenset(str(s) for s in Severity)
_VALID_OS = frozenset(str(o) for o in DeviceOS)

_UNSAFE_NL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r";\s*(?:drop|delete|insert|update|alter|truncate)\b", re.IGNORECASE),
    re.compile(r"\bunion\s+(?:all\s+)?select\b", re.IGNORECASE),
    re.compile(r"\bor\s+1\s*=\s*1\b", re.IGNORECASE),
    re.compile(r"_(?:exists|missing)_:|script_fields", re.IGNORECASE),
    re.compile(r"<\s*script\b", re.IGNORECASE),
)

_COUNTRY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:russia|russian)\b", re.IGNORECASE), "RU"),
    (re.compile(r"\b(?:china|chinese)\b", re.IGNORECASE), "CN"),
    (re.compile(r"(?:\b(?:from|in)\s+(?:the\s+)?(?:us|usa)\b|\bunited\s+states\b)", re.IGNORECASE), "US"),
    (re.compile(r"\b(?:germany|german)\b", re.IGNORECASE), "DE"),
    (re.compile(r"\b(?:netherlands|dutch)\b", re.IGNORECASE), "NL"),
    (re.compile(r"\bsingapore\b", re.IGNORECASE), "SG"),
    (re.compile(r"(?:\b(?:from|in)\s+(?:the\s+)?uk\b|\bunited\s+kingdom\b)", re.IGNORECASE), "GB"),
    (re.compile(r"\bjapan\b", re.IGNORECASE), "JP"),
    (re.compile(r"\bbrazil\b", re.IGNORECASE), "BR"),
)

_KNOWN_WIN_CODES_RE = re.compile(r"\b(4624|4625|4720|4728|4732|4756|4688|4698|7045|1102)\b")
_EVENT_CODE_RE = re.compile(r"\b(?:event[_\s]?(?:code|id)|code)\s*(?:=|:|\bis\b)?\s*(\d{3,5})\b", re.IGNORECASE)
_IP_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
_TARGET_USER_RE = re.compile(r"\btarget[_\s]+user\s*(?:=|:|\bis\b)?\s*([A-Za-z0-9_.@-]+)\b", re.IGNORECASE)
_USER_RE = re.compile(r"\b(?:by\s+user|for\s+user|as\s+user|user(?:name)?)\s*(?:=|:|\bis\b)?\s*([A-Za-z0-9_.@-]+)\b", re.IGNORECASE)
_HOST_RE = re.compile(r"\b(?:on\s+host|host(?:name)?|server)\s*(?:=|:|\bis\b)?\s*([A-Za-z0-9_.-]+)\b", re.IGNORECASE)
_DEVICE_RE = re.compile(r"\bdevice(?:_id)?\s*(?:=|:|\bis\b)?\s*([A-Za-z0-9_.-]+)\b", re.IGNORECASE)
_SOURCE_EXPLICIT_RE = re.compile(r"\bsource\s*(?:=|:|\bis\b)?\s*([A-Za-z0-9_.-]+)\b", re.IGNORECASE)
_SOURCE_KNOWN_RE = re.compile(r"\b(journald|auditd|sshd|sysmon)\b", re.IGNORECASE)
_CATEGORY_RE = re.compile(
    r"\bcategory\s*(?:=|:|\bis\b)?\s*(authentication|account|process|persistence|audit|system|network|other)\b",
    re.IGNORECASE,
)
_LIMIT_RE = re.compile(r"\b(?:limit|top|first)\s+(\d{1,4})\b", re.IGNORECASE)
_TIME_NUM_RE = re.compile(
    r"\b(?:last|past)\s+(\d+)\s*(minutes?|mins?|m|hours?|hrs?|h|days?|d)\b",
    re.IGNORECASE,
)

_STOP_WORDS = frozenset(
    {
        "show", "me", "find", "get", "list", "search", "for", "all", "events", "event",
        "logs", "log", "from", "the", "a", "an", "in", "on", "of", "to", "with", "and",
        "or", "by", "where", "that", "are", "is", "were", "was", "please",
    }
)


class NLTranslationError(ValueError):
    """Raised when natural-language translation fails validation or cannot parse."""

    def __init__(self, reason: str, message: str | None = None) -> None:
        super().__init__(message or reason)
        self.reason = reason


ScalarVal = str | int | float | bool


def _coerce_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    raise ValueError("external_ip requires a boolean value (true/false)")


class QueryFilter(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: str
    op: str
    value: ScalarVal | list[ScalarVal]

    @field_validator("field")
    @classmethod
    def _validate_field(cls, value: str) -> str:
        if value not in ALLOWED_FIELDS:
            raise ValueError(f"Unsupported query field: {value!r}")
        return value

    @field_validator("op")
    @classmethod
    def _validate_op(cls, value: str) -> str:
        if value not in ALLOWED_OPS:
            raise ValueError(f"Unsupported query operator: {value!r}")
        return value

    @model_validator(mode="after")
    def _validate_value(self) -> QueryFilter:
        if self.op == "in":
            if not isinstance(self.value, list) or not (1 <= len(self.value) <= 50):
                raise ValueError("Operator 'in' requires a non-empty list of up to 50 scalar values")
            if self.field == "external_ip":
                raise ValueError("Operator 'in' is not supported for 'external_ip'")
            cleaned: list[ScalarVal] = []
            for item in self.value:
                if isinstance(item, (list, dict)) or item is None:
                    raise ValueError("Invalid list item in 'in' filter")
                s = str(item).strip()
                if len(s) > 512:
                    raise ValueError("Filter value too long")
                if self.field == "severity":
                    s = s.lower()
                    if s not in _VALID_SEVERITIES:
                        raise ValueError(f"Invalid severity: {item!r}")
                    cleaned.append(s)
                elif self.field == "os":
                    s = s.lower()
                    if s not in _VALID_OS:
                        raise ValueError(f"Invalid os: {item!r}")
                    cleaned.append(s)
                elif self.field == "country":
                    cleaned.append(s.upper())
                else:
                    cleaned.append(item if isinstance(item, (int, float, bool)) else s)
            self.value = cleaned
            return self

        if isinstance(self.value, (list, dict)) or self.value is None:
            raise ValueError(f"Operator '{self.op}' requires a scalar value")
        if isinstance(self.value, str) and len(self.value) > 512:
            raise ValueError("Filter value exceeds 512 characters")

        if self.field == "external_ip":
            if self.op not in {"eq", "neq"}:
                raise ValueError("Field 'external_ip' only supports 'eq' or 'neq'")
            self.value = _coerce_bool(self.value)
        elif self.field == "severity" and self.op in {"eq", "neq"}:
            low = str(self.value).strip().lower()
            if low not in _VALID_SEVERITIES:
                raise ValueError(f"Invalid severity: {self.value!r}")
            self.value = low
        elif self.field == "os" and self.op in {"eq", "neq"}:
            low = str(self.value).strip().lower()
            if low not in _VALID_OS:
                raise ValueError(f"Invalid os: {self.value!r}")
            self.value = low
        elif self.field == "country" and self.op in {"eq", "neq"}:
            self.value = str(self.value).strip().upper()
        elif isinstance(self.value, str):
            self.value = self.value.strip()
        return self


class QueryDSL(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filters: list[QueryFilter] = Field(default_factory=list, max_length=25)
    time_range: Literal["15m", "1h", "6h", "24h", "7d", "30d", "custom"] = "24h"
    from_time: datetime | None = None
    to_time: datetime | None = None
    limit: int = Field(default=50, ge=1, le=500)
    sort: Literal["desc", "asc"] = "desc"

    @field_validator("from_time", "to_time", mode="after")
    @classmethod
    def _ensure_utc(cls, value: datetime | None) -> datetime | None:
        return _normalize_utc(value) if value is not None else None

    @model_validator(mode="after")
    def _validate_times(self) -> QueryDSL:
        if self.time_range == "custom":
            if self.from_time is None or self.to_time is None:
                raise ValueError("time_range='custom' requires both from_time and to_time")
        if self.from_time is not None and self.to_time is not None and self.from_time > self.to_time:
            raise ValueError("from_time must be <= to_time")
        return self


def _format_dsl_val(val: ScalarVal) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    s = str(val)
    if not s or any(ch.isspace() or ch in '()"=' for ch in s):
        escaped = s.replace('"', '\\"')
        return f'"{escaped}"'
    return s


def render_dsl_text(dsl: QueryDSL) -> str:
    """Render a QueryDSL instance into a human-readable, editable query string."""
    parts: list[str] = []
    for f in dsl.filters:
        if f.op == "eq":
            parts.append(f"{f.field}={_format_dsl_val(f.value)}")  # type: ignore[arg-type]
        elif f.op == "neq":
            parts.append(f"{f.field}!={_format_dsl_val(f.value)}")  # type: ignore[arg-type]
        elif f.op == "contains":
            parts.append(f"{f.field}~{_format_dsl_val(f.value)}")  # type: ignore[arg-type]
        elif f.op == "in":
            joined = ", ".join(_format_dsl_val(v) for v in f.value)  # type: ignore[union-attr]
            parts.append(f"{f.field} IN ({joined})")
    if dsl.time_range == "custom" and dsl.from_time and dsl.to_time:
        parts.append(f"from={_format_utc_iso(dsl.from_time)}")
        parts.append(f"to={_format_utc_iso(dsl.to_time)}")
    else:
        parts.append(f"time={dsl.time_range}")
    return " AND ".join(parts)


def _add_filter(filters: list[QueryFilter], field: str, op: str, value: Any) -> None:
    candidate = QueryFilter(field=field, op=op, value=value)
    if candidate not in filters:
        filters.append(candidate)


def _extract_time_range(
    text: str, now: datetime
) -> tuple[Literal["15m", "1h", "6h", "24h", "7d", "30d", "custom"], datetime | None, datetime | None]:
    low = text.lower()
    if re.search(r"\btoday\b", low):
        start_of_day = now.replace(hour=0, minute=0, second=0, microsecond=0)
        return "custom", start_of_day, now

    if m := _TIME_NUM_RE.search(low):
        num = max(1, int(m.group(1)))
        unit = m.group(2).lower()
        if unit.startswith("m"):
            if num == 15:
                return "15m", None, None
            if num == 60:
                return "1h", None, None
            return "custom", now - timedelta(minutes=num), now
        if unit.startswith("h"):
            if num == 1:
                return "1h", None, None
            if num == 6:
                return "6h", None, None
            if num == 24:
                return "24h", None, None
            return "custom", now - timedelta(hours=num), now
        if unit.startswith("d"):
            if num == 1:
                return "24h", None, None
            if num == 7:
                return "7d", None, None
            if num == 30:
                return "30d", None, None
            return "custom", now - timedelta(days=num), now

    if re.search(r"\b(?:last|past)\s+hour\b", low):
        return "1h", None, None
    if re.search(r"\b(?:last|past)\s+day\b", low):
        return "24h", None, None
    if re.search(r"\b(?:last|past)\s+week\b", low):
        return "7d", None, None
    if re.search(r"\b(?:last|past)\s+month\b", low):
        return "30d", None, None
    return "24h", None, None


def translate_nl_to_dsl(text: str, *, now: datetime | None = None) -> tuple[QueryDSL, str]:
    """Deterministically translate an analyst NL search phrase into a validated QueryDSL."""
    cleaned = text.strip()
    if not cleaned or not re.search(r"[A-Za-z0-9]", cleaned):
        raise NLTranslationError("empty_query", "Search text cannot be empty.")

    for pat in _UNSAFE_NL_PATTERNS:
        if pat.search(cleaned):
            raise NLTranslationError("unsafe_query_syntax", "Query text contains unsupported or unsafe syntax.")

    check_now = _normalize_utc(now) if now is not None else datetime.now(timezone.utc)
    filters: list[QueryFilter] = []
    time_range, from_time, to_time = _extract_time_range(cleaned, check_now)

    limit = 50
    if m := _LIMIT_RE.search(cleaned):
        limit = min(max(int(m.group(1)), 1), 500)

    sort: Literal["desc", "asc"] = "asc" if re.search(r"\b(?:oldest\s+first|chronological|ascending)\b", cleaned, re.IGNORECASE) else "desc"

    # Geo & external/internal IP
    outside_india = bool(re.search(r"\b(?:outside\s+(?:india|in)|non[-\s]?india|foreign)\b", cleaned, re.IGNORECASE))
    if outside_india:
        _add_filter(filters, "country", "neq", "IN")
        _add_filter(filters, "external_ip", "eq", True)
    else:
        if re.search(r"\bexternal(?:\s+ips?)?\b", cleaned, re.IGNORECASE):
            _add_filter(filters, "external_ip", "eq", True)
        elif re.search(r"\binternal(?:\s+ips?)?\b", cleaned, re.IGNORECASE):
            _add_filter(filters, "external_ip", "eq", False)

        for c_pat, c_code in _COUNTRY_PATTERNS:
            if c_pat.search(cleaned):
                _add_filter(filters, "country", "eq", c_code)
                break
        else:
            if re.search(r"\b(?:from|in|inside)\s+india\b", cleaned, re.IGNORECASE):
                _add_filter(filters, "country", "eq", "IN")

    # OS
    if re.search(r"\b(?:windows|win)\b", cleaned, re.IGNORECASE):
        _add_filter(filters, "os", "eq", "windows")
    elif re.search(r"\b(?:linux|ubuntu|debian|centos|rhel)\b", cleaned, re.IGNORECASE):
        _add_filter(filters, "os", "eq", "linux")
    elif re.search(r"\b(?:macos|mac)\b", cleaned, re.IGNORECASE):
        _add_filter(filters, "os", "eq", "macos")

    # Severity
    if re.search(r"\b(?:critical\s+(?:and|or)\s+high|high\s+(?:and|or)\s+critical)\b", cleaned, re.IGNORECASE):
        _add_filter(filters, "severity", "in", ["critical", "high"])
    else:
        sevs = list(dict.fromkeys(m.lower() for m in re.findall(r"\b(critical|high|medium|low)\b", cleaned, re.IGNORECASE)))
        if len(sevs) == 1:
            _add_filter(filters, "severity", "eq", sevs[0])
        elif len(sevs) > 1:
            _add_filter(filters, "severity", "in", sevs)

    # Actions & attack intents
    if re.search(r"\b(?:failed\s+log(?:in|on)s?|logon[_\s]+failed|auth(?:entication)?\s+fail(?:ure|ed)|brute\s*force|bad\s+passwords?|invalid\s+log(?:in|on)s?)\b", cleaned, re.IGNORECASE):
        _add_filter(filters, "action", "eq", "logon_failed")
    elif re.search(r"\b(?:success(?:ful)?\s+log(?:in|on)s?|accepted\s+log(?:in|on)s?|logon[_\s]+success|logged\s+in)\b", cleaned, re.IGNORECASE):
        _add_filter(filters, "action", "eq", "logon_success")
    elif re.search(r"\b(?:account\s+created|new\s+(?:user|account)s?|user\s+created|created\s+account|useradd)\b", cleaned, re.IGNORECASE):
        _add_filter(filters, "action", "eq", "account_created")
    elif re.search(r"\b(?:privileged\s+group|group\s+member\s+added|added\s+to\s+(?:sudo|wheel|admin(?:istrators)?|domain\s+admins)|privilege\s+escalation)\b", cleaned, re.IGNORECASE):
        _add_filter(filters, "action", "eq", "group_member_added")
    elif re.search(r"\b(?:audit\s+log\s+cleared|cleared\s+audit\s+log|security\s+log\s+cleared|log\s+cleared)\b", cleaned, re.IGNORECASE):
        _add_filter(filters, "action", "eq", "audit_log_cleared")
    elif re.search(r"\b(?:service\s+installed|new\s+service|installed\s+service)\b", cleaned, re.IGNORECASE):
        _add_filter(filters, "action", "eq", "service_installed")
    elif re.search(r"\b(?:scheduled\s+task|task\s+created|schtasks)\b", cleaned, re.IGNORECASE):
        _add_filter(filters, "action", "eq", "task_created")
    elif re.search(r"\b(?:process\s+started|process\s+execution)\b", cleaned, re.IGNORECASE):
        _add_filter(filters, "action", "eq", "process_started")

    if re.search(r"(?:\b(?:encoded\s+powershell|powershell\s+encoded(?:\s+commands?)?|encodedcommand)\b|(?:^|\s)-enc\b)", cleaned, re.IGNORECASE):
        _add_filter(filters, "q", "contains", "powershell")
        _add_filter(filters, "q", "contains", "-enc")

    # Event code
    if m := _EVENT_CODE_RE.search(cleaned):
        _add_filter(filters, "event_code", "eq", m.group(1))
    elif m := _KNOWN_WIN_CODES_RE.search(cleaned):
        _add_filter(filters, "event_code", "eq", m.group(1))

    # IP address
    for ip_m in _IP_RE.finditer(cleaned):
        candidate_ip = ip_m.group(1)
        try:
            ipaddress.ip_address(candidate_ip)
        except ValueError:
            continue
        _add_filter(filters, "src_ip", "eq", candidate_ip)
        break

    # Users
    if m := _TARGET_USER_RE.search(cleaned):
        _add_filter(filters, "target_user", "eq", m.group(1))
    elif m := _USER_RE.search(cleaned):
        cand = m.group(1)
        if cand.lower() not in _STOP_WORDS:
            _add_filter(filters, "user", "eq", cand)

    # Host / device
    if m := _HOST_RE.search(cleaned):
        cand = m.group(1)
        if cand.lower() not in {"windows", "linux", "macos", "today"}:
            _add_filter(filters, "hostname", "eq", cand)
    if m := _DEVICE_RE.search(cleaned):
        cand = m.group(1)
        if cand.lower() not in _STOP_WORDS:
            _add_filter(filters, "device_id", "eq", cand)

    # Source / category
    if m := _SOURCE_EXPLICIT_RE.search(cleaned):
        _add_filter(filters, "source", "contains", m.group(1))
    elif m := _SOURCE_KNOWN_RE.search(cleaned):
        _add_filter(filters, "source", "contains", m.group(1).lower())

    if m := _CATEGORY_RE.search(cleaned):
        _add_filter(filters, "category", "eq", m.group(1).lower())

    source = "deterministic"
    if not filters:
        # Check if user only specified time words + stop words (e.g. "show me all from the")
        tokens = [
            t for t in re.findall(r"[A-Za-z0-9_.-]+", cleaned.lower())
            if t not in _STOP_WORDS
        ]
        if not tokens:
            raise NLTranslationError("unparseable_nl", "Could not extract any search filters from query.")
        # Safe plain-text fallback
        _add_filter(filters, "q", "contains", cleaned)
        source = "fallback_q"

    dsl = QueryDSL(
        filters=filters,
        time_range=time_range,
        from_time=from_time,
        to_time=to_time,
        limit=limit,
        sort=sort,
    )
    return dsl, source


def _translate_via_llm(
    text: str,
    *,
    llm_url: str,
    llm_model: str,
    llm_client: httpx.Client | None = None,
) -> QueryDSL:
    prompt = (
        "Translate the SIEM search request into strict JSON matching QueryDSL:\n"
        f"Allowed fields: {sorted(ALLOWED_FIELDS)}\n"
        f"Allowed ops: {sorted(ALLOWED_OPS)}\n"
        'Allowed time_range: ["15m","1h","6h","24h","7d","30d","custom"]\n'
        "Examples:\n"
        'Input: "failed logins from outside India last 24h"\n'
        'Output: {"filters":[{"field":"action","op":"eq","value":"logon_failed"},{"field":"country","op":"neq","value":"IN"},{"field":"external_ip","op":"eq","value":true}],"time_range":"24h","limit":50,"sort":"desc"}\n'
        f"Input: {json.dumps(text)}\n"
        "Output JSON only:"
    )
    url = llm_url.rstrip("/")
    is_openai = url.endswith("/chat/completions") or "/v1/" in url
    if is_openai:
        endpoint = url if url.endswith("/chat/completions") else f"{url}/v1/chat/completions"
        req_body: dict[str, Any] = {
            "model": llm_model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.0,
        }
    else:
        endpoint = url if url.endswith(("/api/generate", "/api/chat")) else f"{url}/api/generate"
        req_body = (
            {"model": llm_model, "messages": [{"role": "user", "content": prompt}], "stream": False}
            if endpoint.endswith("/api/chat")
            else {"model": llm_model, "prompt": prompt, "stream": False}
        )

    owns_client = llm_client is None
    client = llm_client or httpx.Client(timeout=8.0)
    try:
        resp = client.post(endpoint, json=req_body)
        resp.raise_for_status()
        data = resp.json()
    finally:
        if owns_client:
            client.close()

    raw_reply = ""
    if isinstance(data, dict):
        if "filters" in data:
            return QueryDSL.model_validate(data)
        if "response" in data:
            raw_reply = str(data["response"])
        elif isinstance(data.get("message"), dict):
            raw_reply = str(data["message"].get("content") or "")
        elif isinstance(data.get("choices"), list) and data["choices"]:
            msg = data["choices"][0].get("message") or {}
            raw_reply = str(msg.get("content") or data["choices"][0].get("text") or "")

    try:
        parsed = json.loads(raw_reply)
    except ValueError:
        m = re.search(r"\{.*\}", raw_reply, re.DOTALL)
        if not m:
            raise ValueError("LLM did not return valid JSON")
        parsed = json.loads(m.group(0))
    return QueryDSL.model_validate(parsed)


def translate_nl_search(
    storage: Storage,
    text: str,
    *,
    tenant_id: str | None = None,
    username: str = "system",
    now: datetime | None = None,
    llm_client: httpx.Client | None = None,
) -> tuple[QueryDSL, str]:
    """Translate NL text via optional validated LLM or deterministic rules, logging failures."""
    check_now = _normalize_utc(now) if now is not None else datetime.now(timezone.utc)
    log_tid = tenant_id or "default"
    llm_url = os.environ.get("SIEM_LLM_URL", "").strip()
    llm_model = os.environ.get("SIEM_LLM_MODEL", "llama3.1").strip() or "llama3.1"

    if llm_url:
        try:
            dsl = _translate_via_llm(text, llm_url=llm_url, llm_model=llm_model, llm_client=llm_client)
            return dsl, "llm"
        except httpx.HTTPError:
            pass
        except Exception as exc:
            storage.record_nl_search_failure(
                tenant_id=log_tid,
                username=username,
                raw_text=text,
                reason=f"llm_invalid_dsl: {exc}",
                now=check_now,
            )
            raise NLTranslationError(
                "llm_invalid_dsl",
                f"Generated query failed schema validation: {exc}",
            ) from exc

    try:
        dsl, source = translate_nl_to_dsl(text, now=check_now)
    except NLTranslationError as exc:
        storage.record_nl_search_failure(
            tenant_id=log_tid,
            username=username,
            raw_text=text,
            reason=exc.reason,
            now=check_now,
        )
        raise

    if source == "fallback_q":
        words = text.strip().split()
        if len(words) >= 3 or re.match(r"^(?:show|find|list|get|search|what|who|which|give)\b", text.strip(), re.IGNORECASE):
            storage.record_nl_search_failure(
                tenant_id=log_tid,
                username=username,
                raw_text=text,
                reason="no_structured_match_q_fallback",
                now=check_now,
            )
    return dsl, source


def _match_geo_filter(event: NormalizedEvent, f: QueryFilter, geo: GeoResolver) -> bool:
    if f.field == "external_ip":
        want_ext = bool(f.value)
        is_ext = bool(event.src_ip) and not bool(geo.resolve(event.src_ip).get("is_internal"))
        return (is_ext == want_ext) if f.op == "eq" else (is_ext != want_ext)

    # country
    if not event.src_ip:
        return False
    resolved_country = str(geo.resolve(event.src_ip).get("country") or "").upper()
    if f.op == "eq":
        return resolved_country == str(f.value).upper()
    if f.op == "neq":
        return resolved_country != str(f.value).upper()
    if f.op == "in":
        return resolved_country in {str(v).upper() for v in f.value}  # type: ignore[union-attr]
    if f.op == "contains":
        return str(f.value).upper() in resolved_country
    return False


def execute_dsl_search(
    storage: Storage,
    tenant_id: str | None,
    dsl: QueryDSL,
    *,
    geo_resolver: GeoResolver | None = None,
    now: datetime | None = None,
) -> tuple[list[NormalizedEvent], int]:
    """Execute a validated QueryDSL against Storage using strictly parameterized SQL."""
    check_now = _normalize_utc(now) if now is not None else datetime.now(timezone.utc)
    if dsl.time_range == "custom":
        assert dsl.from_time is not None and dsl.to_time is not None
        time_from, time_to = dsl.from_time, dsl.to_time
    else:
        time_to = check_now
        time_from = check_now - TIME_RANGE_DURATIONS[dsl.time_range]

    geo_filters = [f for f in dsl.filters if f.field in {"country", "external_ip"}]
    sql_filters = [f for f in dsl.filters if f.field not in {"country", "external_ip"}]

    require_src_ip = any(
        f.field == "country" or (f.field == "external_ip" and ((f.op == "eq" and f.value is True) or (f.op == "neq" and f.value is False)))
        for f in geo_filters
    )

    if not geo_filters:
        return storage.query_events_dsl(
            tenant_id=tenant_id,
            time_from=time_from,
            time_to=time_to,
            filters=sql_filters,
            limit=dsl.limit,
            sort=dsl.sort,
        )

    # Fetch SQL-filtered candidates (capped safely) and apply GeoResolver filters in Python
    candidates, _ = storage.query_events_dsl(
        tenant_id=tenant_id,
        time_from=time_from,
        time_to=time_to,
        filters=sql_filters,
        require_src_ip=require_src_ip,
        limit=5000,
        sort=dsl.sort,
    )
    geo = geo_resolver or GeoResolver()
    matched = [
        ev for ev in candidates
        if all(_match_geo_filter(ev, gf, geo) for gf in geo_filters)
    ]
    return matched[: dsl.limit], len(matched)
