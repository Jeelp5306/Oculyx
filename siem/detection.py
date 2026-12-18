"""MITRE ATT&CK v19 detection engine, starter rules R001-R008, and alert grouping."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator, model_validator

from siem.schema import (
    Action,
    DeviceOS,
    NormalizedEvent,
    Severity,
    _normalize_utc,
)

LATE_EVENT_THRESHOLD = timedelta(hours=24)
ALERT_QUIET_TIMEOUT = timedelta(hours=1)
R002_WINDOW = timedelta(minutes=5)
R002_THRESHOLD = 10
R003_WINDOW = timedelta(minutes=10)
MAX_SUPPRESSION_DURATION = timedelta(days=30)

# Exact R006 encoded PowerShell regex from docs/detection-rules.md
R006_ENCODED_POWERSHELL_RE = re.compile(
    r"(?i)(powershell|pwsh)(\.exe)?\b.*?\s[-/–—―]e(c|n(c(o(d(e(d(c(o(m(m(a(n(d)?)?)?)?)?)?)?)?)?)?)?)?)?\s+[\"']?[A-Za-z0-9+/=]{16,}"
)

_WINDOWS_SECURITY_SOURCES = frozenset({"security", "microsoft-windows-security-auditing"})
_LINUX_PRIV_GROUPS = frozenset({"sudo", "wheel", "admin"})
_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


class RuleStatus(StrEnum):
    DRAFT = "draft"
    TESTING = "testing"
    ACTIVE = "active"
    DISABLED = "disabled"


class AlertStatus(StrEnum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


class DeviceType(StrEnum):
    SERVER = "server"
    LAPTOP = "laptop"
    PHONE = "phone"


HEARTBEAT_THRESHOLDS: dict[DeviceType, timedelta] = {
    DeviceType.SERVER: timedelta(minutes=5),
    DeviceType.LAPTOP: timedelta(hours=24),
    DeviceType.PHONE: timedelta(hours=24),
}


class AlertConflictError(ValueError):
    """Raised when an alert update supplies a stale version."""


class AlertValidationError(ValueError):
    """Raised when an alert transition is invalid (e.g. missing close reason)."""


class RuleConditionError(ValueError):
    """Raised when a custom rule condition expression is invalid."""


class DeviceContext(BaseModel):
    """Asset metadata used for crown-jewel / asset criticality escalation and R008 heartbeat checks."""

    id: str = Field(min_length=1)
    tenant_id: str = Field(default="default", min_length=1)
    hostname: str = ""
    os: DeviceOS = DeviceOS.LINUX
    device_type: DeviceType = DeviceType.SERVER
    is_crown_jewel: bool = False
    criticality: int = Field(default=3, ge=1, le=5)
    holds_personal_data: bool = False
    last_seen: datetime | None = None
    status: str = "online"

    @field_validator("last_seen", mode="after")
    @classmethod
    def _ensure_utc(cls, value: datetime | None) -> datetime | None:
        return _normalize_utc(value) if value is not None else None


class AlertHistoryEntry(BaseModel):
    """Immutable audit entry for an alert status/assignee change."""

    timestamp: datetime
    actor: str
    status: AlertStatus
    assignee: str | None = None
    reason: str | None = None

    @field_validator("timestamp", mode="after")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        return _normalize_utc(value)


class Alert(BaseModel):
    """Grouped security alert with optimistic locking version and history."""

    alert_id: str = Field(default_factory=lambda: f"alt-{uuid4().hex[:12]}")
    tenant_id: str = Field(default="default", min_length=1)
    rule_id: str
    rule_title: str
    attack_ids: list[str] = Field(default_factory=list)
    severity: Severity
    device_id: str
    device_hostname: str
    device_os: DeviceOS
    user: str | None = None
    target_user: str | None = None
    group_key: str
    count: int = 1
    first_seen: datetime
    last_seen: datetime
    status: AlertStatus = AlertStatus.NEW
    assignee: str | None = None
    reason: str | None = None
    version: int = 1
    event_ids: list[str] = Field(default_factory=list)
    notify: bool = True
    history: list[AlertHistoryEntry] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("first_seen", "last_seen", mode="after")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        return _normalize_utc(value)


class Rule(BaseModel):
    """Detection rule definition compatible with built-in and custom rules."""

    id: str = Field(min_length=1)
    tenant_id: str = Field(default="default", min_length=1)
    title: str = Field(min_length=1)
    version: int = 1
    status: RuleStatus = RuleStatus.ACTIVE
    severity: Severity
    attack: list[str] = Field(default_factory=list)
    data_source: list[str] = Field(default_factory=list)
    condition: str = ""
    group_by: list[str] = Field(default_factory=lambda: ["device"])
    window_seconds: int | None = None
    threshold: int = Field(default=1, ge=1)
    false_positives: list[str] = Field(default_factory=list)
    exclusions: list[dict[str, str]] = Field(default_factory=list)
    logsource: dict[str, str] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    test: str = ""
    playbook: str = ""
    builtin: bool = False

    @model_validator(mode="after")
    def _validate_condition_syntax(self) -> Rule:
        if not self.builtin and self.condition.strip():
            _compile_condition(self.condition)
        return self


class SuppressionRule(BaseModel):
    """Time-bounded suppression rule (max 30 days) for narrow false-positive tuning."""

    id: str = Field(min_length=1)
    rule_id: str | None = None
    owner: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime
    device_id: str | None = None
    user: str | None = None
    target_user: str | None = None
    src_ip: str | None = None
    object_name: str | None = None
    command_line_regex: str | None = None

    @field_validator("created_at", "expires_at", mode="after")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        return _normalize_utc(value)

    @model_validator(mode="after")
    def _validate_bounds(self) -> SuppressionRule:
        if self.expires_at - self.created_at > MAX_SUPPRESSION_DURATION:
            raise ValueError("suppression expiry cannot exceed 30 days from creation")
        if not any(
            [
                self.rule_id,
                self.device_id,
                self.user,
                self.target_user,
                self.src_ip,
                self.object_name,
                self.command_line_regex,
            ]
        ):
            raise ValueError("suppression rule must specify at least one narrow match field")
        if self.command_line_regex is not None:
            re.compile(self.command_line_regex)
        return self

    def matches(self, rule_id: str, event: NormalizedEvent, at_time: datetime) -> bool:
        if _normalize_utc(at_time) > self.expires_at:
            return False
        if self.rule_id and self.rule_id != rule_id:
            return False
        if self.device_id and self.device_id != event.device.id:
            return False
        if self.user and (event.user or "").lower() != self.user.lower():
            return False
        if self.target_user and (event.target_user or "").lower() != self.target_user.lower():
            return False
        if self.src_ip and event.src_ip != self.src_ip:
            return False
        if self.object_name and (event.object_name or "").lower() != self.object_name.lower():
            return False
        if self.command_line_regex:
            cmd = event.process.command_line if event.process else None
            if not cmd or not re.search(self.command_line_regex, cmd):
                return False
        return True


class DetectionResult(BaseModel):
    """Outcome of running detection on a single event."""

    event: NormalizedEvent
    alerts: list[Alert] = Field(default_factory=list)
    deduplicated: bool = False
    suppressed_rules: list[str] = Field(default_factory=list)


def escalate_crown_jewel(severity: Severity, is_crown_jewel: bool) -> Severity:
    """Escalate Medium -> High and High -> Critical on crown-jewel assets."""
    if not is_crown_jewel:
        return severity
    if severity == Severity.MEDIUM:
        return Severity.HIGH
    if severity == Severity.HIGH:
        return Severity.CRITICAL
    return severity


def adjust_severity_for_asset(
    severity: Severity,
    *,
    is_crown_jewel: bool = False,
    criticality: int = 3,
    holds_personal_data: bool = False,
) -> Severity:
    """Single-pass asset severity adjustment: criticality>=4 / personal-data raises low->med->high->crit."""
    if criticality >= 4 or holds_personal_data:
        if severity == Severity.LOW:
            return Severity.MEDIUM
        if severity == Severity.MEDIUM:
            return Severity.HIGH
        if severity == Severity.HIGH:
            return Severity.CRITICAL
        return severity
    return escalate_crown_jewel(severity, is_crown_jewel)


def _max_severity(a: Severity, b: Severity) -> Severity:
    return a if _SEVERITY_ORDER[a] >= _SEVERITY_ORDER[b] else b


def _extract_field(event: NormalizedEvent, field: str) -> str | None:
    parts = field.split(".")
    if parts == ["device", "id"] or parts == ["device"]:
        return event.device.id
    if parts == ["device", "hostname"] or parts in (["host"], ["hostname"]):
        return event.device.hostname
    if parts == ["device", "os"] or parts == ["os"]:
        return str(event.device.os)
    if parts == ["group", "name"]:
        return event.group.name if event.group else None
    if parts == ["group", "sid"]:
        return event.group.sid if event.group else None
    if parts == ["process", "command_line"]:
        return event.process.command_line if event.process else None
    if len(parts) == 1:
        val = getattr(event, parts[0], None)
        if val is None or isinstance(val, (list, dict, BaseModel)):
            return None
        return str(val)
    return None


def _compute_group_key(event: NormalizedEvent, group_by: list[str]) -> str:
    parts: list[str] = []
    for key in group_by:
        if key == "device":
            parts.append(event.device.id)
        elif key in {"user", "target_user"}:
            val = getattr(event, key, None) or ""
            parts.append(val.lower())
        elif key == "group":
            if event.group:
                parts.append((event.group.sid or event.group.name or "").lower())
            else:
                parts.append("")
        else:
            parts.append((_extract_field(event, key) or "").lower())
    return "|".join(parts)


# --- Safe recursive-descent expression parser for custom rule conditions ---

_TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<LPAREN>\()
      | (?P<RPAREN>\))
      | (?P<COMMA>,)
      | (?P<OP>==|!=|~=|=)
      | (?P<STRING>"(?:\\.|[^"])*"|'(?:\\.|[^'])*')
      | (?P<IDENT>[A-Za-z_][A-Za-z0-9_.-]*|[0-9]+(?:\.[0-9]+)*)
    )""",
    re.VERBOSE,
)

_KEYWORDS = {"AND", "OR", "NOT", "IN", "CONTAINS", "STARTSWITH", "ENDSWITH", "REGEX"}


def _tokenize_condition(expr: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        if expr[pos].isspace():
            pos += 1
            continue
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise RuleConditionError(f"unexpected character in condition near: {expr[pos:pos+20]!r}")
        pos = m.end()
        kind = m.lastgroup
        raw = m.group(kind)  # type: ignore[arg-type]
        if kind == "STRING":
            val = raw[1:-1].replace('\\"', '"').replace("\\'", "'")
            tokens.append(("VALUE", val))
        elif kind == "IDENT":
            upper = raw.upper()
            if upper in _KEYWORDS:
                tokens.append((upper, upper))
            else:
                tokens.append(("IDENT", raw))
        else:
            tokens.append((kind, raw))  # type: ignore[arg-type]
    return tokens


def _compile_condition(expr: str) -> Callable[[NormalizedEvent], bool]:
    tokens = _tokenize_condition(expr)
    if not tokens:
        raise RuleConditionError("empty rule condition")
    idx = 0

    def peek() -> tuple[str, str] | None:
        return tokens[idx] if idx < len(tokens) else None

    def consume(expected: str | None = None) -> tuple[str, str]:
        nonlocal idx
        tok = peek()
        if tok is None:
            raise RuleConditionError("unexpected end of condition")
        if expected and tok[0] != expected:
            raise RuleConditionError(f"expected {expected}, got {tok[1]!r}")
        idx += 1
        return tok

    def parse_or() -> Callable[[NormalizedEvent], bool]:
        left = parse_and()
        while (tok := peek()) and tok[0] == "OR":
            consume("OR")
            right = parse_and()
            left = (lambda a, b: lambda e: a(e) or b(e))(left, right)
        return left

    def parse_and() -> Callable[[NormalizedEvent], bool]:
        left = parse_not()
        while (tok := peek()) and tok[0] == "AND":
            consume("AND")
            right = parse_not()
            left = (lambda a, b: lambda e: a(e) and b(e))(left, right)
        return left

    def parse_not() -> Callable[[NormalizedEvent], bool]:
        if (tok := peek()) and tok[0] == "NOT":
            consume("NOT")
            inner = parse_not()
            return lambda e: not inner(e)
        return parse_primary()

    def parse_primary() -> Callable[[NormalizedEvent], bool]:
        tok = peek()
        if tok and tok[0] == "LPAREN":
            consume("LPAREN")
            inner = parse_or()
            consume("RPAREN")
            return inner
        return parse_predicate()

    def _read_value() -> str:
        tok = consume()
        if tok[0] in {"VALUE", "IDENT"}:
            return tok[1]
        raise RuleConditionError(f"expected value, got {tok[1]!r}")

    def parse_predicate() -> Callable[[NormalizedEvent], bool]:
        field_tok = consume("IDENT")
        field = field_tok[1]
        op_tok = consume()
        op = op_tok[1] if op_tok[0] == "OP" else op_tok[0]
        case_fold_field = field in {"user", "target_user"}

        if op in {"=", "==", "!="}:
            expected = _read_value()
            negate = op == "!="

            def _cmp(ev: NormalizedEvent, f: str = field, exp: str = expected, neg: bool = negate, cf: bool = case_fold_field) -> bool:
                actual = _extract_field(ev, f)
                if actual is None:
                    matched = False
                elif cf:
                    matched = actual.lower() == exp.lower()
                else:
                    matched = actual == exp
                return (not matched) if neg else matched

            return _cmp

        if op == "IN":
            consume("LPAREN")
            items: list[str] = [_read_value()]
            while (nxt := peek()) and nxt[0] == "COMMA":
                consume("COMMA")
                items.append(_read_value())
            consume("RPAREN")
            item_set = frozenset(i.lower() if case_fold_field else i for i in items)

            def _in(ev: NormalizedEvent, f: str = field, allowed: frozenset[str] = item_set, cf: bool = case_fold_field) -> bool:
                actual = _extract_field(ev, f)
                if actual is None:
                    return False
                return (actual.lower() if cf else actual) in allowed

            return _in

        if op == "CONTAINS":
            needle = _read_value().lower()

            def _contains(ev: NormalizedEvent, f: str = field, sub: str = needle) -> bool:
                actual = _extract_field(ev, f)
                return sub in actual.lower() if actual is not None else False

            return _contains

        if op == "STARTSWITH":
            prefix = _read_value().lower()

            def _startswith(ev: NormalizedEvent, f: str = field, pfx: str = prefix) -> bool:
                actual = _extract_field(ev, f)
                return actual.lower().startswith(pfx) if actual is not None else False

            return _startswith

        if op == "ENDSWITH":
            suffix = _read_value().lower()

            def _endswith(ev: NormalizedEvent, f: str = field, sfx: str = suffix) -> bool:
                actual = _extract_field(ev, f)
                return actual.lower().endswith(sfx) if actual is not None else False

            return _endswith

        if op in {"REGEX", "~="}:
            pattern = re.compile(_read_value())

            def _regex(ev: NormalizedEvent, f: str = field, pat: re.Pattern[str] = pattern) -> bool:
                actual = _extract_field(ev, f)
                return bool(pat.search(actual)) if actual is not None else False

            return _regex

        raise RuleConditionError(f"unsupported operator: {op!r}")

    fn = parse_or()
    if idx != len(tokens):
        raise RuleConditionError(f"unexpected trailing token: {tokens[idx][1]!r}")
    return fn


# --- Built-in R001-R008 definitions ---

def builtin_rules() -> list[Rule]:
    """Return the 8 starter MITRE ATT&CK Enterprise v19 rules (R001-R008)."""
    return [
        Rule(
            id="R001",
            title="Windows audit log cleared",
            severity=Severity.CRITICAL,
            attack=["T1685.005"],
            data_source=["windows.eventlog"],
            condition='source = Security AND event_code = "1102"',
            group_by=["device"],
            false_positives=["Approved maintenance", "Lab rebuilds"],
            test="A-01",
            builtin=True,
        ),
        Rule(
            id="R002",
            title="Repeated failed logins",
            severity=Severity.HIGH,
            attack=["T1110.001"],
            data_source=["windows.eventlog", "linux.journald"],
            condition="action = logon_failed",
            group_by=["device", "user"],
            window_seconds=int(R002_WINDOW.total_seconds()),
            threshold=R002_THRESHOLD,
            false_positives=["Saved old password in a script, service or phone"],
            test="A-02, T-08",
            builtin=True,
        ),
        Rule(
            id="R003",
            title="Failed logins followed by success",
            severity=Severity.CRITICAL,
            attack=["T1110.001", "T1078"],
            data_source=["windows.eventlog", "linux.journald"],
            condition="R002 fired AND action = logon_success within 10m",
            group_by=["device", "user"],
            window_seconds=int(R003_WINDOW.total_seconds()),
            threshold=1,
            false_positives=["User finally remembering a password"],
            test="A-03",
            builtin=True,
        ),
        Rule(
            id="R004",
            title="Account created",
            severity=Severity.MEDIUM,
            attack=["T1136.001", "T1136.002"],
            data_source=["windows.eventlog", "linux.journald", "linux.auditd"],
            condition="action = account_created",
            group_by=["device", "target_user"],
            false_positives=["Onboarding", "Software creating service accounts"],
            test="A-04",
            builtin=True,
        ),
        Rule(
            id="R005",
            title="Account added to a privileged group",
            severity=Severity.HIGH,
            attack=["T1098.007"],
            data_source=["windows.eventlog", "linux.journald"],
            condition="action = group_member_added AND privileged_group",
            group_by=["device", "target_user", "group"],
            false_positives=["Approved IT changes"],
            test="A-04",
            builtin=True,
        ),
        Rule(
            id="R006",
            title="PowerShell encoded command",
            severity=Severity.HIGH,
            attack=["T1059.001", "T1027.010"],
            data_source=["windows.eventlog"],
            condition="process.command_line REGEX encoded_powershell",
            group_by=["device", "user"],
            false_positives=["Management and deployment tools"],
            test="A-05",
            builtin=True,
        ),
        Rule(
            id="R007",
            title="New service or scheduled task",
            severity=Severity.MEDIUM,
            attack=["T1543.003", "T1053.005"],
            data_source=["windows.eventlog"],
            condition="action IN (service_installed, task_created)",
            group_by=["device", "object_name"],
            false_positives=["Software installs and updates"],
            test="A-06",
            builtin=True,
        ),
        Rule(
            id="R008",
            title="Device stopped reporting",
            severity=Severity.MEDIUM,
            attack=["T1685"],
            data_source=["heartbeat"],
            condition="heartbeat_silence",
            group_by=["device"],
            false_positives=["Shutdown", "Sleep", "Network outage"],
            test="A-07, T-12",
            builtin=True,
        ),
    ]


def _match_r001(event: NormalizedEvent) -> bool:
    return (
        event.source.lower() in _WINDOWS_SECURITY_SOURCES
        and event.event_code == "1102"
    )


def _match_r004(event: NormalizedEvent) -> bool:
    return event.action == Action.ACCOUNT_CREATED


def _match_r005(event: NormalizedEvent) -> bool:
    if event.action != Action.GROUP_MEMBER_ADDED or event.group is None:
        return False
    if event.device.os == DeviceOS.WINDOWS:
        sid = (event.group.sid or "").strip()
        return sid == "S-1-5-32-544" or sid.endswith("-512") or sid.endswith("-519")
    if event.device.os == DeviceOS.LINUX:
        name = (event.group.name or "").strip().lower()
        return name in _LINUX_PRIV_GROUPS
    return False


def _match_r006(event: NormalizedEvent) -> bool:
    cmd = event.process.command_line if event.process else None
    return bool(cmd and R006_ENCODED_POWERSHELL_RE.search(cmd))


def _match_r007(event: NormalizedEvent) -> bool:
    return event.action in {Action.SERVICE_INSTALLED, Action.TASK_CREATED}


_SIMPLE_BUILTIN_MATCHERS: dict[str, Callable[[NormalizedEvent], bool]] = {
    "R001": _match_r001,
    "R004": _match_r004,
    "R005": _match_r005,
    "R006": _match_r006,
    "R007": _match_r007,
}


_CASE_INSENSITIVE_EXCLUSION_FIELDS = frozenset(
    {"user", "target_user", "device.hostname", "host", "hostname", "object_name"}
)


def _event_matches_exclusions(rule: Rule, event: NormalizedEvent) -> bool:
    for excl in rule.exclusions:
        field = str(excl.get("field") or "").strip()
        raw_val = excl.get("value")
        if not field or raw_val is None:
            continue
        actual = _extract_field(event, field)
        if actual is None:
            continue
        val = str(raw_val)
        op = str(excl.get("op") or "equals").strip().lower()
        if op == "contains":
            if val.lower() in actual.lower():
                return True
        elif op == "startswith":
            if actual.lower().startswith(val.lower()):
                return True
        elif op == "endswith":
            if actual.lower().endswith(val.lower()):
                return True
        elif field in _CASE_INSENSITIVE_EXCLUSION_FIELDS:
            if actual.lower() == val.lower():
                return True
        elif actual == val:
            return True
    return False


class DetectionEngine:
    """Stateful MITRE ATT&CK v19 detection engine."""

    def __init__(
        self,
        rules: Iterable[Rule] | None = None,
        suppressions: Iterable[SuppressionRule] | None = None,
        *,
        alert_loader: Callable[[str], Alert | None] | None = None,
        event_exists_checker: Callable[[str], bool] | None = None,
        max_seen_event_ids: int = 100_000,
    ) -> None:
        # Returns the stored copy of an alert, so triage done outside the engine is respected.
        self.alert_loader = alert_loader
        self._event_exists_checker = event_exists_checker
        self._max_seen_event_ids = max(1, int(max_seen_event_ids))
        self._rules: dict[str, Rule] = {}
        self._compiled_custom: dict[str, Callable[[NormalizedEvent], bool]] = {}
        for rule in rules if rules is not None else builtin_rules():
            self.upsert_rule(rule)

        self._suppressions: list[SuppressionRule] = list(suppressions or [])
        self._devices: dict[str, DeviceContext] = {}
        self._seen_event_ids: set[str] = set()
        self._seen_order: deque[str] = deque()
        # (rule_id, group_key) -> sorted list of (event_time, event_id)
        self._windows: dict[tuple[str, str], list[tuple[datetime, str]]] = defaultdict(list)
        # (tenant_id, device_id, user_lower) -> latest event_time when R002 fired
        self._r002_fired_at: dict[tuple[str, str, str], datetime] = {}
        # alert_id -> Alert
        self._alerts: dict[str, Alert] = {}
        # (tenant_id, rule_id, group_key) -> latest alert_id
        self._latest_alert_by_key: dict[tuple[str, str, str], str] = {}

    @property
    def rules(self) -> list[Rule]:
        return list(self._rules.values())

    @property
    def alerts(self) -> list[Alert]:
        return list(self._alerts.values())

    @property
    def suppressions(self) -> list[SuppressionRule]:
        return list(self._suppressions)

    def register_device(self, device: DeviceContext) -> None:
        self._devices[device.id] = device

    def upsert_rule(self, rule: Rule) -> None:
        if not rule.builtin and rule.condition.strip():
            self._compiled_custom[rule.id] = _compile_condition(rule.condition)
        self._rules[rule.id] = rule

    def sync_rules(self, rules: Iterable[Rule]) -> None:
        """Replace rule definitions from persistent storage while keeping runtime state."""
        self._rules.clear()
        self._compiled_custom.clear()
        for rule in rules:
            self.upsert_rule(rule)

    def load_state(
        self,
        *,
        alerts: Iterable[Alert] = (),
        seen_event_ids: Iterable[str] = (),
    ) -> None:
        """Hydrate bounded seen event IDs and existing alerts from persistent storage."""
        for eid in seen_event_ids:
            self._record_seen_event_id(eid)
        for alert in alerts:
            self._alerts[alert.alert_id] = alert
            key = (alert.tenant_id, alert.rule_id, alert.group_key)
            prev_id = self._latest_alert_by_key.get(key)
            prev = self._alerts.get(prev_id) if prev_id else None
            if prev is None or alert.last_seen >= prev.last_seen:
                self._latest_alert_by_key[key] = alert.alert_id

    def _record_seen_event_id(self, event_id: str) -> None:
        if event_id in self._seen_event_ids:
            return
        while len(self._seen_event_ids) >= self._max_seen_event_ids and self._seen_order:
            oldest = self._seen_order.popleft()
            self._seen_event_ids.discard(oldest)
        self._seen_order.append(event_id)
        self._seen_event_ids.add(event_id)

    def has_seen_event(self, event_id: str) -> bool:
        if event_id in self._seen_event_ids:
            return True
        return bool(self._event_exists_checker and self._event_exists_checker(event_id))

    def discard_seen_event_ids(self, event_ids: Iterable[str]) -> None:
        self._seen_event_ids.difference_update(event_ids)

    def get_alert(self, alert_id: str) -> Alert | None:
        return self._alerts.get(alert_id)

    def update_alert_status(
        self,
        alert_id: str,
        *,
        version: int,
        status: AlertStatus | None = None,
        assignee: str | None = None,
        reason: str | None = None,
        actor: str = "system",
        now: datetime | None = None,
    ) -> Alert:
        """Update alert status/assignee with optimistic locking and immutable history."""
        alert = self._alerts.get(alert_id)
        if alert is None:
            raise KeyError(f"unknown alert_id: {alert_id}")
        if alert.version != version:
            raise AlertConflictError(
                f"version conflict for {alert_id}: expected {alert.version}, got {version}"
            )
        next_status = status or alert.status
        if next_status in {AlertStatus.CLOSED, AlertStatus.FALSE_POSITIVE} and not (
            reason and reason.strip()
        ):
            raise AlertValidationError("reason is required when closing or marking false_positive")

        ts = _normalize_utc(now) if now else datetime.now(timezone.utc)
        alert.status = next_status
        if assignee is not None:
            alert.assignee = assignee
        if reason is not None:
            alert.reason = reason.strip()
        alert.version += 1
        alert.history.append(
            AlertHistoryEntry(
                timestamp=ts,
                actor=actor,
                status=alert.status,
                assignee=alert.assignee,
                reason=alert.reason,
            )
        )
        return alert

    def _is_suppressed(self, rule_id: str, event: NormalizedEvent, at_time: datetime) -> bool:
        return any(s.matches(rule_id, event, at_time) for s in self._suppressions)

    def _record_window_event(
        self,
        key: tuple[str, str],
        event_time: datetime,
        event_id: str,
        window: timedelta,
        threshold: int,
    ) -> list[str] | None:
        """Insert event into time-ordered window and return contributing event_ids if threshold crossed."""
        entries = self._windows[key]
        entries.append((event_time, event_id))
        entries.sort(key=lambda item: item[0])

        # Prune entries well past the 24h late horizon relative to newest timestamp
        cutoff = entries[-1][0] - max(LATE_EVENT_THRESHOLD + window, timedelta(hours=25))
        while entries and entries[0][0] < cutoff:
            entries.pop(0)

        # Find any sliding window of length <= window that includes this event and meets threshold
        target = (event_time, event_id)
        left = 0
        for right in range(len(entries)):
            while entries[right][0] - entries[left][0] > window:
                left += 1
            if right - left + 1 >= threshold:
                slice_entries = entries[left : right + 1]
                if target in slice_entries:
                    return [eid for _, eid in slice_entries]
        return None

    def _refresh_triage(self, alert: Alert) -> None:
        """Copy analyst-owned fields from the stored alert onto the in-memory one."""
        stored = self.alert_loader(alert.alert_id) if self.alert_loader is not None else None
        if stored is None:
            return
        alert.status = stored.status
        alert.assignee = stored.assignee
        alert.reason = stored.reason
        alert.version = stored.version
        alert.history = stored.history

    def _upsert_alert(
        self,
        *,
        tenant_id: str = "default",
        rule: Rule,
        group_key: str,
        severity: Severity,
        device_id: str,
        device_hostname: str,
        device_os: DeviceOS,
        user: str | None,
        target_user: str | None,
        match_time: datetime,
        linked_event_ids: list[str],
    ) -> Alert:
        key = (tenant_id, rule.id, group_key)
        existing_id = self._latest_alert_by_key.get(key)
        existing = self._alerts.get(existing_id) if existing_id else None
        if existing is not None:
            self._refresh_triage(existing)

        can_group = (
            existing is not None
            and existing.status in {AlertStatus.NEW, AlertStatus.ACKNOWLEDGED}
            and (match_time - existing.last_seen) <= ALERT_QUIET_TIMEOUT
            and (existing.first_seen - match_time) <= ALERT_QUIET_TIMEOUT
        )

        if can_group and existing is not None:
            existing.count += 1
            existing.first_seen = min(existing.first_seen, match_time)
            existing.last_seen = max(existing.last_seen, match_time)
            existing.severity = _max_severity(existing.severity, severity)
            seen = set(existing.event_ids)
            for eid in linked_event_ids:
                if eid not in seen:
                    existing.event_ids.append(eid)
                    seen.add(eid)
            return existing

        alert = Alert(
            tenant_id=tenant_id,
            rule_id=rule.id,
            rule_title=rule.title,
            attack_ids=list(rule.attack),
            severity=severity,
            device_id=device_id,
            device_hostname=device_hostname,
            device_os=device_os,
            user=user,
            target_user=target_user,
            group_key=group_key,
            count=1,
            first_seen=match_time,
            last_seen=match_time,
            event_ids=list(dict.fromkeys(linked_event_ids)),
            notify=(rule.status == RuleStatus.ACTIVE),
        )
        self._alerts[alert.alert_id] = alert
        self._latest_alert_by_key[key] = alert.alert_id
        return alert

    def _evaluate_custom_rule(
        self, rule: Rule, event: NormalizedEvent, *, is_late: bool
    ) -> tuple[bool, list[str]]:
        if rule.threshold > 1 and is_late:
            return False, []
        matcher = self._compiled_custom.get(rule.id)
        if matcher is None:
            return False, []
        if not matcher(event):
            return False, []
        if rule.threshold <= 1:
            return True, [event.event_id]

        group_key = _compute_group_key(event, rule.group_by or ["device"])
        window = timedelta(seconds=rule.window_seconds or 300)
        linked = self._record_window_event(
            (rule.id, f"{event.tenant_id}|{group_key}"),
            event.event_time,
            event.event_id,
            window,
            rule.threshold,
        )
        return (True, linked) if linked else (False, [])

    def process_event(
        self,
        event: NormalizedEvent,
        *,
        device_context: DeviceContext | None = None,
        is_crown_jewel: bool | None = None,
    ) -> DetectionResult:
        """Evaluate all active/testing rules against one normalized event."""
        if self.has_seen_event(event.event_id):
            return DetectionResult(event=event, alerts=[], deduplicated=True)
        self._record_seen_event_id(event.event_id)

        tenant_id = event.tenant_id or (event.device.tenant_id if event.device else "default")
        ctx = device_context or self._devices.get(event.device.id)
        crown_jewel = (
            is_crown_jewel
            if is_crown_jewel is not None
            else (ctx.is_crown_jewel if ctx is not None else False)
        )
        criticality = ctx.criticality if ctx is not None else 3
        holds_personal_data = ctx.holds_personal_data if ctx is not None else False

        is_late = (event.ingest_time - event.event_time) > LATE_EVENT_THRESHOLD
        if is_late and "late" not in event.flags:
            event.flags.append("late")

        matched_alerts: list[Alert] = []
        suppressed_rules: list[str] = []
        r002_fired_now = False

        for rule in self._rules.values():
            if rule.status not in {RuleStatus.ACTIVE, RuleStatus.TESTING}:
                continue
            if not rule.builtin and rule.tenant_id not in {tenant_id, "default"}:
                continue
            if rule.id == "R008":
                continue
            if _event_matches_exclusions(rule, event):
                continue

            matched = False
            linked_ids: list[str] = [event.event_id]

            if rule.builtin:
                if rule.id in _SIMPLE_BUILTIN_MATCHERS:
                    matched = _SIMPLE_BUILTIN_MATCHERS[rule.id](event)
                elif rule.id == "R002":
                    if (
                        not is_late
                        and event.action == Action.LOGON_FAILED
                        and event.user
                    ):
                        gkey = _compute_group_key(event, rule.group_by)
                        window_ids = self._record_window_event(
                            ("R002", f"{tenant_id}|{gkey}"),
                            event.event_time,
                            event.event_id,
                            R002_WINDOW,
                            rule.threshold,
                        )
                        if window_ids is not None:
                            matched = True
                            linked_ids = window_ids
                            r002_fired_now = True
                elif rule.id == "R003":
                    if (
                        not is_late
                        and event.action == Action.LOGON_SUCCESS
                        and event.user
                    ):
                        fired_at = self._r002_fired_at.get(
                            (tenant_id, event.device.id, event.user.lower())
                        )
                        if fired_at is not None and timedelta(0) <= (
                            event.event_time - fired_at
                        ) <= R003_WINDOW:
                            matched = True
                else:
                    matched, linked_ids = self._evaluate_custom_rule(
                        rule, event, is_late=is_late
                    )
            else:
                matched, linked_ids = self._evaluate_custom_rule(
                    rule, event, is_late=is_late
                )

            if not matched:
                continue

            if self._is_suppressed(rule.id, event, event.ingest_time):
                suppressed_rules.append(rule.id)
                continue

            if r002_fired_now and rule.id == "R002" and event.user:
                ukey = (tenant_id, event.device.id, event.user.lower())
                prev = self._r002_fired_at.get(ukey)
                if prev is None or event.event_time > prev:
                    self._r002_fired_at[ukey] = event.event_time

            if rule.id not in event.rule_ids:
                event.rule_ids.append(rule.id)

            event.severity = _max_severity(event.severity, rule.severity)
            alert_sev = adjust_severity_for_asset(
                rule.severity,
                is_crown_jewel=crown_jewel,
                criticality=criticality,
                holds_personal_data=holds_personal_data,
            )

            group_key = _compute_group_key(event, rule.group_by)
            alert = self._upsert_alert(
                tenant_id=tenant_id,
                rule=rule,
                group_key=group_key,
                severity=alert_sev,
                device_id=event.device.id,
                device_hostname=event.device.hostname,
                device_os=event.device.os,
                user=event.user,
                target_user=event.target_user,
                match_time=event.event_time,
                linked_event_ids=linked_ids,
            )
            matched_alerts.append(alert)

        # Asset weighting applies once to final event severity (baseline or rule-raised)
        event.severity = adjust_severity_for_asset(
            event.severity,
            is_crown_jewel=crown_jewel,
            criticality=criticality,
            holds_personal_data=holds_personal_data,
        )

        return DetectionResult(
            event=event,
            alerts=matched_alerts,
            deduplicated=False,
            suppressed_rules=suppressed_rules,
        )

    def process_batch(
        self,
        events: Iterable[NormalizedEvent],
        *,
        device_contexts: dict[str, DeviceContext] | None = None,
    ) -> list[DetectionResult]:
        """Process a sequence of normalized events in order."""
        results: list[DetectionResult] = []
        for ev in events:
            ctx = device_contexts.get(ev.device.id) if device_contexts else None
            results.append(self.process_event(ev, device_context=ctx))
        return results

    def evaluate_heartbeat_silence(
        self,
        devices: Iterable[DeviceContext],
        now: datetime | None = None,
    ) -> list[Alert]:
        """Evaluate R008 heartbeat silence across devices (Server > 5m, Laptop/Phone > 24h)."""
        rule = self._rules.get("R008")
        if rule is None or rule.status not in {RuleStatus.ACTIVE, RuleStatus.TESTING}:
            return []

        check_time = _normalize_utc(now) if now else datetime.now(timezone.utc)
        alerts: list[Alert] = []
        for dev in devices:
            if dev.status == "revoked" or dev.last_seen is None:
                continue
            threshold = HEARTBEAT_THRESHOLDS[dev.device_type]
            if (check_time - dev.last_seen) > threshold:
                sev = adjust_severity_for_asset(
                    rule.severity,
                    is_crown_jewel=dev.is_crown_jewel,
                    criticality=dev.criticality,
                    holds_personal_data=dev.holds_personal_data,
                )
                alert = self._upsert_alert(
                    tenant_id=dev.tenant_id,
                    rule=rule,
                    group_key=dev.id,
                    severity=sev,
                    device_id=dev.id,
                    device_hostname=dev.hostname or dev.id,
                    device_os=dev.os,
                    user=None,
                    target_user=None,
                    match_time=check_time,
                    linked_event_ids=[],
                )
                alerts.append(alert)
        return alerts


def evaluate_heartbeat_silence(
    devices: Iterable[DeviceContext],
    now: datetime | None = None,
    *,
    engine: DetectionEngine | None = None,
) -> list[Alert]:
    """Convenience wrapper to evaluate R008 heartbeat silence."""
    target_engine = engine or DetectionEngine()
    return target_engine.evaluate_heartbeat_silence(devices, now=now)


def replay_rule(
    rule: Rule,
    events: Iterable[NormalizedEvent],
    *,
    device_contexts: dict[str, DeviceContext] | None = None,
) -> list[DetectionResult]:
    """Replay a single rule (even in draft/testing) against sample events (T-16)."""
    replay_copy = rule.model_copy(update={"status": RuleStatus.ACTIVE})
    sandbox_engine = DetectionEngine(rules=[replay_copy])
    cloned_events = [ev.model_copy(deep=True) for ev in events]
    return sandbox_engine.process_batch(cloned_events, device_contexts=device_contexts)


def summarize_replay(
    rule: Rule,
    events: Iterable[NormalizedEvent],
    *,
    time_from: datetime,
    time_to: datetime,
    device_contexts: dict[str, DeviceContext] | None = None,
    sample_limit: int = 20,
) -> dict[str, Any]:
    """Replay a rule over a historical time window and compute F2.3 tuning metrics."""
    from collections import Counter

    start_utc = _normalize_utc(time_from)
    end_utc = _normalize_utc(time_to)
    event_list = list(events)
    results = replay_rule(rule, event_list, device_contexts=device_contexts)

    hits_by_day: dict[str, int] = {}
    cur_date = start_utc.date()
    end_date = end_utc.date()
    while cur_date <= end_date:
        hits_by_day[cur_date.isoformat()] = 0
        cur_date += timedelta(days=1)

    entity_counts: Counter[tuple[str, str]] = Counter()
    alerts_by_id: dict[str, Alert] = {}
    sample_events: list[dict[str, Any]] = []
    hit_count = 0

    for res in results:
        if not res.alerts:
            continue
        hit_count += 1
        ev = res.event
        day_key = ev.event_time.date().isoformat()
        hits_by_day[day_key] = hits_by_day.get(day_key, 0) + 1
        if ev.user:
            entity_counts[("user", ev.user)] += 1
        if ev.device.hostname:
            entity_counts[("host", ev.device.hostname)] += 1
        if ev.src_ip:
            entity_counts[("ip", ev.src_ip)] += 1
        for alert in res.alerts:
            alerts_by_id[alert.alert_id] = alert
        if len(sample_events) < sample_limit:
            sample_events.append(
                {
                    "event_id": ev.event_id,
                    "event_time": ev.event_time.isoformat().replace("+00:00", "Z"),
                    "device_id": ev.device.id,
                    "device_hostname": ev.device.hostname,
                    "user": ev.user,
                    "target_user": ev.target_user,
                    "src_ip": ev.src_ip,
                    "source": ev.source,
                    "event_code": ev.event_code,
                    "action": str(ev.action),
                    "command_line": ev.process.command_line if ev.process else None,
                    "object_name": ev.object_name,
                    "message": ev.message,
                }
            )

    span_days = max(1.0, (end_utc - start_utc).total_seconds() / 86400.0)
    return {
        "rule_id": rule.id,
        "rule_title": rule.title,
        "days": round(span_days, 2),
        "from": start_utc.isoformat().replace("+00:00", "Z"),
        "to": end_utc.isoformat().replace("+00:00", "Z"),
        "events_scanned": len(event_list),
        "hit_count": hit_count,
        "alert_count": len(alerts_by_id),
        "estimated_alerts_per_day": round(len(alerts_by_id) / span_days, 2),
        "hits_per_day": [{"date": d, "count": c} for d, c in sorted(hits_by_day.items())],
        "top_entities": [
            {"entity_type": etype, "entity": eval_, "count": cnt}
            for (etype, eval_), cnt in entity_counts.most_common(10)
        ],
        "sample_events": sample_events,
    }
