"""Sigma YAML/ZIP rule importer (F2.1) and MITRE ATT&CK coverage heatmap (F2.2)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import io
import re
from typing import Any
import zipfile

import yaml

from siem.detection import Rule, RuleConditionError, RuleStatus
from siem.schema import Severity, _format_utc_iso, _normalize_utc
from siem.storage import Storage

_MAX_ZIP_FILES = 500
_MAX_ZIP_UNCOMPRESSED_BYTES = 20 * 1024 * 1024

_SUPPORTED_PRODUCTS = frozenset({"", "windows", "linux"})
_SUPPORTED_CATEGORIES = frozenset(
    {
        "",
        "process_creation",
        "authentication",
        "account",
        "audit",
        "persistence",
        "service",
        "scheduled_task",
        "sysmon",
    }
)

_SIGMA_FIELD_MAP: dict[str, str] = {
    "eventid": "event_code",
    "event_code": "event_code",
    "commandline": "process.command_line",
    "image": "process.command_line",
    "originalfilename": "process.command_line",
    "process.command_line": "process.command_line",
    "exe": "process.command_line",
    "comm": "process.command_line",
    "user": "user",
    "username": "user",
    "subjectusername": "user",
    "accountname": "user",
    "uid": "user",
    "targetusername": "__user_or_target__",
    "target_user": "target_user",
    "membername": "target_user",
    "acct": "target_user",
    "ipaddress": "src_ip",
    "sourceip": "src_ip",
    "src_ip": "src_ip",
    "rhost": "src_ip",
    "clientaddress": "src_ip",
    "channel": "source",
    "provider_name": "source",
    "providername": "source",
    "source": "source",
    "syslog_identifier": "source",
    "servicename": "object_name",
    "taskname": "object_name",
    "object_name": "object_name",
    "computer": "device.hostname",
    "computername": "device.hostname",
    "hostname": "device.hostname",
    "host": "device.hostname",
    "device.hostname": "device.hostname",
    "targetsid": "group.sid",
    "group.sid": "group.sid",
    "groupname": "group.name",
    "group.name": "group.name",
    "message": "message",
    "raw": "raw",
    "category": "category",
    "action": "action",
}

_SUPPORTED_MODIFIERS = frozenset({"contains", "startswith", "endswith", "re", "all", "windash"})
_LEVEL_MAP: dict[str, Severity] = {
    "informational": Severity.LOW,
    "info": Severity.LOW,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

_ATTACK_TECH_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_TIMEFRAME_RE = re.compile(r"^(\d+)\s*([smhd])$", re.IGNORECASE)
_COUNT_COND_RE = re.compile(
    r"^(?P<base>.+?)\s*\|\s*count\((?P<field>[^)]*)\)\s*(?:by\s+(?P<group>[^\s><=]+)\s*)?(?P<op>>=|<=|>|<|=|==)\s*(?P<num>\d+)\s*$",
    re.IGNORECASE,
)

# MITRE ATT&CK Enterprise matrix catalog (tactics in kill-chain order -> techniques)
MITRE_TACTICS: tuple[tuple[str, str, tuple[tuple[str, str], ...]], ...] = (
    ("TA0043", "Reconnaissance", (("T1595", "Active Scanning"), ("T1592", "Gather Victim Host Information"))),
    ("TA0042", "Resource Development", (("T1588", "Obtain Capabilities"),)),
    ("TA0001", "Initial Access", (("T1190", "Exploit Public-Facing Application"), ("T1133", "External Remote Services"), ("T1078", "Valid Accounts"), ("T1566", "Phishing"))),
    ("TA0002", "Execution", (("T1059", "Command and Scripting Interpreter"), ("T1059.001", "PowerShell"), ("T1059.004", "Unix Shell"), ("T1047", "WMI"), ("T1204", "User Execution"))),
    ("TA0003", "Persistence", (("T1053", "Scheduled Task/Job"), ("T1053.005", "Scheduled Task"), ("T1136", "Create Account"), ("T1136.001", "Local Account"), ("T1136.002", "Domain Account"), ("T1543", "Create or Modify System Process"), ("T1543.003", "Windows Service"), ("T1547", "Boot or Logon Autostart"))),
    ("TA0004", "Privilege Escalation", (("T1098", "Account Manipulation"), ("T1098.007", "Additional Local/Domain Groups"), ("T1548", "Abuse Elevation Control Mechanism"), ("T1068", "Exploitation for Privilege Escalation"))),
    ("TA0005", "Defense Evasion", (("T1027", "Obfuscated Files or Information"), ("T1027.010", "Command Obfuscation"), ("T1070", "Indicator Removal"), ("T1562", "Impair Defenses"), ("T1685", "Modify System Process/Logs"), ("T1685.005", "Clear Audit Logs"))),
    ("TA0006", "Credential Access", (("T1110", "Brute Force"), ("T1110.001", "Password Guessing"), ("T1003", "OS Credential Dumping"), ("T1555", "Credentials from Password Stores"))),
    ("TA0007", "Discovery", (("T1082", "System Information Discovery"), ("T1087", "Account Discovery"), ("T1046", "Network Service Discovery"))),
    ("TA0008", "Lateral Movement", (("T1021", "Remote Services"), ("T1570", "Lateral Tool Transfer"))),
    ("TA0009", "Collection", (("T1560", "Archive Collected Data"), ("T1005", "Data from Local System"))),
    ("TA0011", "Command and Control", (("T1071", "Application Layer Protocol"), ("T1105", "Ingress Tool Transfer"))),
    ("TA0010", "Exfiltration", (("T1041", "Exfiltration Over C2 Channel"), ("T1048", "Exfiltration Over Alternative Protocol"))),
    ("TA0040", "Impact", (("T1486", "Data Encrypted for Impact"), ("T1489", "Service Stop"), ("T1490", "Inhibit System Recovery"), ("T1685", "Heartbeat Silence"))),
)

_TECHNIQUE_LOOKUP: dict[str, tuple[str, str]] = {}
for _tid, _tname, _techs in MITRE_TACTICS:
    for _tech_id, _tech_name in _techs:
        _TECHNIQUE_LOOKUP.setdefault(_tech_id, (_tname, _tech_name))

_SIGMA_TACTIC_TAG_MAP: dict[str, str] = {
    "reconnaissance": "Reconnaissance",
    "resource_development": "Resource Development",
    "initial_access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege_escalation": "Privilege Escalation",
    "defense_evasion": "Defense Evasion",
    "credential_access": "Credential Access",
    "discovery": "Discovery",
    "lateral_movement": "Lateral Movement",
    "collection": "Collection",
    "command_and_control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


class UnsupportedSigmaError(ValueError):
    """Raised when a Sigma rule uses unsupported features or invalid syntax."""


def _quote(val: str) -> str:
    escaped = val.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _glob_to_regex(pattern: str) -> str:
    parts: list[str] = ["(?i)^"]
    for ch in pattern:
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    parts.append("$")
    return "".join(parts)


def _expand_windash(values: list[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        out.append(v)
        if "-" in v:
            out.append(v.replace("-", "/"))
        elif "/" in v:
            out.append(v.replace("/", "-"))
    return list(dict.fromkeys(out))


def _compile_field_value(target_field: str, op: str, value: str) -> str:
    if target_field == "__user_or_target__":
        return f"({_compile_field_value('user', op, value)} OR {_compile_field_value('target_user', op, value)})"
    return f"{target_field} {op} {_quote(value)}"


def _compile_single_value(target_field: str, raw_val: Any, mods: set[str]) -> str:
    if raw_val is None:
        raise UnsupportedSigmaError("Null value in Sigma selection is unsupported")
    val = str(raw_val)
    if "re" in mods:
        re.compile(val)
        return _compile_field_value(target_field, "REGEX", val)
    if "contains" in mods:
        return _compile_field_value(target_field, "CONTAINS", val)
    if "startswith" in mods:
        return _compile_field_value(target_field, "STARTSWITH", val)
    if "endswith" in mods:
        return _compile_field_value(target_field, "ENDSWITH", val)

    # Default Sigma wildcard matching when no explicit string modifier
    if "*" in val or "?" in val:
        if val in {"*", "?"}:
            return _compile_field_value(target_field, "!=", "")
        if val.startswith("*") and val.endswith("*") and "*" not in val[1:-1] and "?" not in val[1:-1]:
            return _compile_field_value(target_field, "CONTAINS", val[1:-1])
        if val.endswith("*") and "*" not in val[:-1] and "?" not in val[:-1]:
            return _compile_field_value(target_field, "STARTSWITH", val[:-1])
        if val.startswith("*") and "*" not in val[1:] and "?" not in val[1:]:
            return _compile_field_value(target_field, "ENDSWITH", val[1:])
        return _compile_field_value(target_field, "REGEX", _glob_to_regex(val))

    return _compile_field_value(target_field, "=", val)


def _compile_field_expr(field_spec: str, raw_value: Any) -> str:
    parts = [p.strip() for p in field_spec.split("|") if p.strip()]
    if not parts:
        raise UnsupportedSigmaError("Empty field name in Sigma selection")
    raw_field = parts[0].lower()
    mods = {m.lower() for m in parts[1:]}
    bad_mods = mods - _SUPPORTED_MODIFIERS
    if bad_mods:
        raise UnsupportedSigmaError(f"Unsupported Sigma modifier(s): {', '.join(sorted(bad_mods))}")

    target_field = _SIGMA_FIELD_MAP.get(raw_field)
    if target_field is None:
        raise UnsupportedSigmaError(f"Unsupported Sigma field: {parts[0]}")

    values = raw_value if isinstance(raw_value, list) else [raw_value]
    if not values:
        raise UnsupportedSigmaError(f"Empty value list for field: {parts[0]}")
    str_values = [str(v) for v in values if v is not None]
    if not str_values:
        raise UnsupportedSigmaError(f"Null values for field: {parts[0]}")
    if "windash" in mods:
        str_values = _expand_windash(str_values)

    clauses = [_compile_single_value(target_field, v, mods) for v in str_values]
    if len(clauses) == 1:
        return clauses[0]
    joiner = " AND " if "all" in mods else " OR "
    return f"({joiner.join(clauses)})"


def _compile_selection_block(block: Any) -> str:
    if isinstance(block, dict):
        if not block:
            raise UnsupportedSigmaError("Empty selection dictionary")
        clauses = [_compile_field_expr(str(k), v) for k, v in block.items()]
        return clauses[0] if len(clauses) == 1 else f"({' AND '.join(clauses)})"
    if isinstance(block, list):
        if not block:
            raise UnsupportedSigmaError("Empty selection list")
        if all(isinstance(item, dict) for item in block):
            clauses = [_compile_selection_block(item) for item in block]
            return clauses[0] if len(clauses) == 1 else f"({' OR '.join(clauses)})"
        # Keyword list
        clauses = [
            f"(message CONTAINS {_quote(str(item))} OR raw CONTAINS {_quote(str(item))})"
            for item in block
            if item is not None
        ]
        if not clauses:
            raise UnsupportedSigmaError("Empty keyword selection")
        return clauses[0] if len(clauses) == 1 else f"({' OR '.join(clauses)})"
    if isinstance(block, str):
        return f"(message CONTAINS {_quote(block)} OR raw CONTAINS {_quote(block)})"
    raise UnsupportedSigmaError(f"Unsupported selection structure: {type(block).__name__}")


def _glob_match_names(pattern: str, names: list[str]) -> list[str]:
    if pattern == "them":
        return list(names)
    rx = re.compile("^" + re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".") + "$")
    matched = [n for n in names if rx.match(n)]
    if not matched:
        raise UnsupportedSigmaError(f"Condition pattern '{pattern}' matched no selections")
    return matched


_COND_TOK_RE = re.compile(r"\s*(?:(\()|(\))|([A-Za-z0-9_*?.-]+))")


def _compile_sigma_condition(cond_str: str, compiled_blocks: dict[str, str]) -> str:
    raw_tokens: list[str] = []
    pos = 0
    while pos < len(cond_str):
        if cond_str[pos].isspace():
            pos += 1
            continue
        m = _COND_TOK_RE.match(cond_str, pos)
        if not m:
            raise UnsupportedSigmaError(f"Unsupported condition syntax near: {cond_str[pos:pos+24]!r}")
        pos = m.end()
        raw_tokens.append(m.group(1) or m.group(2) or m.group(3))

    if not raw_tokens:
        raise UnsupportedSigmaError("Empty Sigma detection condition")

    names = list(compiled_blocks.keys())
    idx = 0

    def peek(offset: int = 0) -> str | None:
        return raw_tokens[idx + offset] if idx + offset < len(raw_tokens) else None

    def consume() -> str:
        nonlocal idx
        tok = raw_tokens[idx]
        idx += 1
        return tok

    def parse_or() -> str:
        left = parse_and()
        while (tok := peek()) and tok.lower() == "or":
            consume()
            right = parse_and()
            left = f"({left} OR {right})"
        return left

    def parse_and() -> str:
        left = parse_not()
        while (tok := peek()) and tok.lower() == "and":
            consume()
            right = parse_not()
            left = f"({left} AND {right})"
        return left

    def parse_not() -> str:
        if (tok := peek()) and tok.lower() == "not":
            consume()
            return f"(NOT {parse_not()})"
        return parse_primary()

    def parse_primary() -> str:
        tok = peek()
        if tok is None:
            raise UnsupportedSigmaError("Unexpected end of Sigma condition")
        if tok == "(":
            consume()
            inner = parse_or()
            if peek() != ")":
                raise UnsupportedSigmaError("Unclosed '(' in Sigma condition")
            consume()
            return f"({inner})"
        if tok in {"1", "all"} and (peek(1) or "").lower() == "of" and peek(2) is not None:
            quant = consume().lower()
            consume()  # "of"
            pattern = consume()
            matched = _glob_match_names(pattern, names)
            joiner = " OR " if quant == "1" else " AND "
            parts = [compiled_blocks[m] for m in matched]
            return parts[0] if len(parts) == 1 else f"({joiner.join(parts)})"
        ident = consume()
        if ident not in compiled_blocks:
            raise UnsupportedSigmaError(f"Unknown selection '{ident}' in Sigma condition")
        return compiled_blocks[ident]

    expr = parse_or()
    if idx != len(raw_tokens):
        raise UnsupportedSigmaError(f"Unsupported trailing token '{raw_tokens[idx]}' in condition")
    return expr


def _parse_timeframe(raw: Any) -> int | None:
    if raw is None:
        return None
    m = _TIMEFRAME_RE.match(str(raw).strip())
    if not m:
        raise UnsupportedSigmaError(f"Unsupported Sigma timeframe: {raw!r}")
    num = int(m.group(1))
    unit = m.group(2).lower()
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return num * mult


def _map_logsource(logsource: dict[str, Any]) -> tuple[list[str], str | None]:
    product = str(logsource.get("product") or "").strip().lower()
    service = str(logsource.get("service") or "").strip().lower()
    category = str(logsource.get("category") or "").strip().lower()

    if product not in _SUPPORTED_PRODUCTS:
        raise UnsupportedSigmaError(f"Unsupported logsource product: {logsource.get('product')}")
    if category not in _SUPPORTED_CATEGORIES:
        raise UnsupportedSigmaError(f"Unsupported logsource category: {logsource.get('category')}")

    data_sources: list[str] = []
    os_constraint: str | None = None
    if product == "windows":
        data_sources = ["windows.eventlog"]
        os_constraint = 'device.os = "windows"'
    elif product == "linux":
        data_sources = ["linux.auditd"] if service == "auditd" else ["linux.journald", "linux.auditd"]
        os_constraint = 'device.os = "linux"'
    elif service in {"security", "sysmon", "system", "powershell"}:
        data_sources = ["windows.eventlog"]
    elif service == "auditd":
        data_sources = ["linux.auditd"]
    elif service in {"sshd", "auth", "syslog"}:
        data_sources = ["linux.journald"]
    else:
        data_sources = ["windows.eventlog", "linux.journald"]

    return data_sources, os_constraint


def convert_sigma_doc(
    doc: Any,
    *,
    tenant_id: str = "default",
    default_status: RuleStatus = RuleStatus.ACTIVE,
) -> Rule:
    """Convert a parsed Sigma YAML dict into an internal Rule or raise UnsupportedSigmaError."""
    if not isinstance(doc, dict):
        raise UnsupportedSigmaError("Sigma document must be a YAML mapping")

    title = str(doc.get("title") or "").strip()
    if not title:
        raise UnsupportedSigmaError("Missing required Sigma 'title'")

    detection = doc.get("detection")
    if not isinstance(detection, dict) or not detection.get("condition"):
        raise UnsupportedSigmaError("Missing Sigma 'detection' or 'detection.condition'")

    logsource = doc.get("logsource") if isinstance(doc.get("logsource"), dict) else {}
    data_sources, os_constraint = _map_logsource(logsource)

    cond_raw = detection["condition"]
    if isinstance(cond_raw, list):
        raise UnsupportedSigmaError("Multiple condition expressions in one Sigma rule are unsupported")
    cond_str = str(cond_raw).strip()

    threshold = 1
    window_seconds: int | None = None
    group_by = ["device"]
    if "|" in cond_str:
        cm = _COUNT_COND_RE.match(cond_str)
        if not cm:
            raise UnsupportedSigmaError(f"Unsupported Sigma aggregation condition: {cond_str}")
        cond_str = cm.group("base").strip()
        op = cm.group("op")
        num = int(cm.group("num"))
        if op not in {">", ">="}:
            raise UnsupportedSigmaError(f"Unsupported count operator '{op}' in Sigma condition")
        threshold = num + 1 if op == ">" else max(1, num)
        window_seconds = _parse_timeframe(detection.get("timeframe")) or 300
        grp = cm.group("group")
        if grp:
            mapped_grp = _SIGMA_FIELD_MAP.get(grp.strip().lower(), grp.strip().lower())
            if mapped_grp != "__user_or_target__":
                group_by = ["device", mapped_grp]

    compiled_blocks: dict[str, str] = {}
    for key, block in detection.items():
        if key in {"condition", "timeframe"}:
            continue
        compiled_blocks[str(key)] = _compile_selection_block(block)

    if not compiled_blocks:
        raise UnsupportedSigmaError("Sigma detection has no selection blocks")

    condition = _compile_sigma_condition(cond_str, compiled_blocks)
    if os_constraint:
        condition = f"({os_constraint} AND {condition})"

    raw_tags = [str(t).strip() for t in (doc.get("tags") or []) if str(t).strip()]
    attack_ids: list[str] = []
    for tag in raw_tags:
        m = _ATTACK_TECH_RE.match(tag)
        if m:
            tid = m.group(1).upper()
            if tid not in attack_ids:
                attack_ids.append(tid)

    level = str(doc.get("level") or "medium").strip().lower()
    severity = _LEVEL_MAP.get(level, Severity.MEDIUM)

    sigma_status = str(doc.get("status") or "").strip().lower()
    rule_status = RuleStatus.DISABLED if sigma_status in {"deprecated", "unsupported"} else default_status

    raw_id = str(doc.get("id") or "").strip()
    if raw_id:
        rule_id = raw_id
    else:
        digest = hashlib.sha256(f"{tenant_id}:{title}".encode("utf-8")).hexdigest()[:10]
        rule_id = f"SIGMA-{digest}"

    fps = [str(f) for f in (doc.get("falsepositives") or []) if str(f).strip()]
    clean_logsource = {
        str(k): str(v)
        for k, v in logsource.items()
        if k in {"product", "service", "category"} and v is not None
    }

    try:
        return Rule(
            id=rule_id,
            tenant_id=tenant_id,
            title=title,
            version=1,
            status=rule_status,
            severity=severity,
            attack=attack_ids,
            data_source=data_sources,
            condition=condition,
            group_by=group_by,
            window_seconds=window_seconds,
            threshold=threshold,
            false_positives=fps,
            logsource=clean_logsource,
            tags=raw_tags,
            builtin=False,
        )
    except (RuleConditionError, re.error, ValueError) as exc:
        raise UnsupportedSigmaError(f"Failed to compile Sigma rule: {exc}") from exc


def _tenant_safe_rule_id(rule: Rule, storage: Storage) -> str:
    """Return the rule's own ID, or a stable per-tenant ID if another owner already holds it.

    Public Sigma rules share UUIDs, so several tenants routinely import the same ID.
    """
    owner = storage.get_rule_owner(rule.id)
    if owner is None or owner == (rule.tenant_id, False):
        return rule.id
    digest = hashlib.sha256(f"{rule.tenant_id}:{rule.id}".encode("utf-8")).hexdigest()[:16]
    return f"SIGMA-{digest}"


def import_sigma_documents(
    docs_with_names: list[tuple[str, Any]],
    storage: Storage,
    *,
    tenant_id: str = "default",
    default_status: RuleStatus = RuleStatus.ACTIVE,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Import parsed Sigma documents into Storage, reporting imported and unsupported rules."""
    imported: list[dict[str, Any]] = []
    unsupported: list[dict[str, Any]] = []

    for source_name, doc in docs_with_names:
        if doc is None:
            continue
        title = str(doc.get("title") or source_name) if isinstance(doc, dict) else source_name
        raw_id = str(doc.get("id")) if isinstance(doc, dict) and doc.get("id") else None
        try:
            rule = convert_sigma_doc(doc, tenant_id=tenant_id, default_status=default_status)
            rule = rule.model_copy(update={"id": _tenant_safe_rule_id(rule, storage)})
            storage.upsert_rule(rule, now=now)
            imported.append(rule.model_dump(mode="json"))
        except UnsupportedSigmaError as exc:
            unsupported.append({"title": title, "id": raw_id, "source": source_name, "reason": str(exc)})

    return {
        "imported_count": len(imported),
        "unsupported_count": len(unsupported),
        "imported": imported,
        "unsupported": unsupported,
        "rules_version": storage.rules_version,
    }


def import_sigma_yaml_text(
    yaml_text: str,
    storage: Storage,
    *,
    tenant_id: str = "default",
    default_status: RuleStatus = RuleStatus.ACTIVE,
    source_name: str = "inline.yml",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Parse single or multi-document Sigma YAML text and import into Storage."""
    try:
        docs = list(yaml.safe_load_all(yaml_text))
    except yaml.YAMLError as exc:
        return {
            "imported_count": 0,
            "unsupported_count": 1,
            "imported": [],
            "unsupported": [{"title": source_name, "id": None, "source": source_name, "reason": f"Invalid YAML: {exc}"}],
            "rules_version": storage.rules_version,
        }
    return import_sigma_documents(
        [(source_name, d) for d in docs if d is not None],
        storage,
        tenant_id=tenant_id,
        default_status=default_status,
        now=now,
    )


def import_sigma_zip_bytes(
    raw_bytes: bytes,
    storage: Storage,
    *,
    tenant_id: str = "default",
    default_status: RuleStatus = RuleStatus.ACTIVE,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Extract .yml/.yaml files from a ZIP bundle (zip-bomb bounded) and import Sigma rules."""
    docs_with_names: list[tuple[str, Any]] = []
    pre_unsupported: list[dict[str, Any]] = []

    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir() and i.filename.lower().endswith((".yml", ".yaml"))]
            if len(infos) > _MAX_ZIP_FILES:
                raise ValueError(f"ZIP contains too many YAML files ({len(infos)} > {_MAX_ZIP_FILES})")
            total_bytes = 0
            for info in infos:
                if "__MACOSX/" in info.filename:
                    continue
                total_bytes += info.file_size
                if total_bytes > _MAX_ZIP_UNCOMPRESSED_BYTES:
                    raise ValueError("Uncompressed Sigma ZIP exceeds 20 MB limit")
                content = zf.read(info).decode("utf-8", errors="replace")
                try:
                    for doc in yaml.safe_load_all(content):
                        if doc is not None:
                            docs_with_names.append((info.filename, doc))
                except yaml.YAMLError as exc:
                    pre_unsupported.append(
                        {"title": info.filename, "id": None, "source": info.filename, "reason": f"Invalid YAML: {exc}"}
                    )
    except (zipfile.BadZipFile, ValueError) as exc:
        raise ValueError(f"Invalid Sigma ZIP bundle: {exc}") from exc

    res = import_sigma_documents(
        docs_with_names,
        storage,
        tenant_id=tenant_id,
        default_status=default_status,
        now=now,
    )
    if pre_unsupported:
        res["unsupported"].extend(pre_unsupported)
        res["unsupported_count"] = len(res["unsupported"])
    return res


def bulk_enable_sigma_rules(
    storage: Storage,
    *,
    tenant_id: str,
    logsource: dict[str, str] | None = None,
    tag: str | None = None,
    target_status: RuleStatus = RuleStatus.ACTIVE,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Bulk-enable (or switch status of) Sigma/custom rules matching logsource or tag."""
    updated: list[str] = []
    tag_norm = tag.strip().lower() if tag else None
    ls_filter = {str(k).lower(): str(v).lower() for k, v in (logsource or {}).items() if v}

    for rule in storage.list_rules(tenant_id=tenant_id):
        if rule.builtin or rule.tenant_id != tenant_id:
            continue
        if ls_filter:
            rls = {str(k).lower(): str(v).lower() for k, v in rule.logsource.items()}
            if not all(rls.get(k) == v for k, v in ls_filter.items()):
                continue
        if tag_norm:
            tags_low = {t.lower() for t in rule.tags} | {a.lower() for a in rule.attack} | {f"attack.{a.lower()}" for a in rule.attack}
            if tag_norm not in tags_low:
                continue
        if rule.status != target_status:
            new_rule = rule.model_copy(update={"status": target_status, "version": rule.version + 1})
            storage.upsert_rule(new_rule, now=now)
            updated.append(new_rule.id)

    return {"updated_count": len(updated), "rule_ids": updated, "status": str(target_status)}


def _infer_tactic_from_rule(rule: Rule) -> str:
    for tag in rule.tags:
        low = tag.lower()
        if low.startswith("attack."):
            suffix = low[len("attack.") :]
            if suffix in _SIGMA_TACTIC_TAG_MAP:
                return _SIGMA_TACTIC_TAG_MAP[suffix]
    return "Execution"


def build_mitre_coverage(
    storage: Storage,
    *,
    tenant_id: str | None = None,
    sources: list[str] | None = None,
    recent_hours: int = 24,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build the MITRE ATT&CK tactics x techniques coverage matrix (F2.2)."""
    check_now = _normalize_utc(now) if now else datetime.now(timezone.utc)
    since = check_now - timedelta(hours=max(1, recent_hours))
    available_sources = storage.list_available_data_sources(tenant_id=tenant_id)
    source_filter = {s.strip().lower() for s in (sources or []) if s and s.strip()}

    rules = storage.list_rules(tenant_id=tenant_id)
    hits_by_rule = storage.count_recent_alerts_by_rule(tenant_id=tenant_id, since=since)

    # Catalog cells keyed by (tactic_name, tech_id)
    catalog_order: list[tuple[str, str, str]] = []
    tactic_techs: dict[str, list[tuple[str, str]]] = {}
    for _tid, tactic_name, techs in MITRE_TACTICS:
        tactic_techs[tactic_name] = list(techs)
        catalog_order.append((_tid, tactic_name, ""))

    cell_rules: dict[str, list[Rule]] = {}
    extra_tech_names: dict[str, tuple[str, str]] = {}

    for rule in rules:
        if rule.status != RuleStatus.ACTIVE:
            continue
        rule_sources = {ds.lower() for ds in rule.data_source}
        if source_filter and rule_sources and not (rule_sources & source_filter):
            continue
        for tech in rule.attack:
            tid = tech.strip().upper()
            if not tid:
                continue
            cell_rules.setdefault(tid, []).append(rule)
            if tid not in _TECHNIQUE_LOOKUP and tid not in extra_tech_names:
                tactic_name = _infer_tactic_from_rule(rule)
                extra_tech_names[tid] = (tactic_name, tid)
                tactic_techs.setdefault(tactic_name, []).append((tid, tid))

    cells: dict[str, dict[str, Any]] = {}
    tactics_out: list[dict[str, Any]] = []

    for tactic_id, tactic_name, _ in MITRE_TACTICS:
        tech_items: list[dict[str, Any]] = []
        for tech_id, tech_name in tactic_techs.get(tactic_name, []):
            matched_rules = cell_rules.get(tech_id, [])
            recent_hits = sum(hits_by_rule.get(r.id, 0) for r in matched_rules)
            ds_union = sorted({ds for r in matched_rules for ds in r.data_source})
            cell = {
                "technique_id": tech_id,
                "name": tech_name,
                "tactic": tactic_name,
                "enabled_rule_count": len(matched_rules),
                "covered": len(matched_rules) > 0,
                "recent_hits": recent_hits,
                "data_sources": ds_union,
                "rules": [
                    {
                        "id": r.id,
                        "title": r.title,
                        "status": str(r.status),
                        "severity": str(r.severity),
                        "data_source": list(r.data_source),
                    }
                    for r in matched_rules
                ],
            }
            cells[tech_id] = cell
            tech_items.append(cell)
        tactics_out.append({"id": tactic_id, "name": tactic_name, "techniques": tech_items})

    total = len(cells)
    covered = sum(1 for c in cells.values() if c["covered"])
    return {
        "tactics": tactics_out,
        "cells": cells,
        "available_sources": available_sources,
        "applied_sources": sorted(source_filter),
        "summary": {
            "total_techniques": total,
            "covered_techniques": covered,
            "blind_spots": total - covered,
            "coverage_pct": round((covered / total) * 100.0, 1) if total else 0.0,
        },
        "generated_at": _format_utc_iso(check_now),
    }
