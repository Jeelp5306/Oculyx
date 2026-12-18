"""Threat intelligence feeds, IOC matching with TTL cache, and aggregated Geo attack map."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import ipaddress
import os
import re
import secrets
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from cryptography.fernet import Fernet, InvalidToken

from siem.detection import (
    Alert,
    DeviceContext,
    Rule,
    RuleStatus,
    _max_severity,
    adjust_severity_for_asset,
)
from siem.schema import NormalizedEvent, Severity, _format_utc_iso, _normalize_utc
from siem.storage import Storage

SUPPORTED_PROVIDERS = frozenset({"abuseipdb", "otx", "virustotal", "misp"})
_FALLBACK_FERNET_KEY = Fernet.generate_key()
_SECRET_FILE_LOCK = threading.Lock()
_PERSISTENT_SECRET_DIR: Path | None = None

_STIX_PATTERN_RE = re.compile(
    r"\[\s*(?P<obj>[a-z0-9_-]+):(?P<attr>[a-z0-9_.'-]+)\s*=\s*['\"](?P<val>[^'\"]+)['\"]\s*\]",
    re.IGNORECASE,
)
_URL_DOMAIN_RE = re.compile(r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")

_WINDOW_DURATIONS: dict[str, timedelta] = {
    "1h": timedelta(hours=1),
    "6h": timedelta(hours=6),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}

_PUBLIC_CITIES: tuple[dict[str, Any], ...] = (
    {"country": "US", "country_name": "United States", "city": "Ashburn", "lat": 39.0438, "lon": -77.4874},
    {"country": "CN", "country_name": "China", "city": "Beijing", "lat": 39.9042, "lon": 116.4074},
    {"country": "RU", "country_name": "Russia", "city": "Moscow", "lat": 55.7558, "lon": 37.6173},
    {"country": "DE", "country_name": "Germany", "city": "Frankfurt", "lat": 50.1109, "lon": 8.6821},
    {"country": "NL", "country_name": "Netherlands", "city": "Amsterdam", "lat": 52.3676, "lon": 4.9041},
    {"country": "SG", "country_name": "Singapore", "city": "Singapore", "lat": 1.3521, "lon": 103.8198},
    {"country": "GB", "country_name": "United Kingdom", "city": "London", "lat": 51.5072, "lon": -0.1276},
    {"country": "IN", "country_name": "India", "city": "Mumbai", "lat": 19.0760, "lon": 72.8777},
    {"country": "JP", "country_name": "Japan", "city": "Tokyo", "lat": 35.6762, "lon": 139.6503},
    {"country": "BR", "country_name": "Brazil", "city": "Sao Paulo", "lat": -23.5505, "lon": -46.6333},
)

_DEFAULT_PREFIX_GEO: tuple[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, dict[str, Any]], ...] = (
    (ipaddress.ip_network("203.0.113.0/24"), _PUBLIC_CITIES[1]),
    (ipaddress.ip_network("198.51.100.0/24"), _PUBLIC_CITIES[2]),
    (ipaddress.ip_network("192.0.2.0/24"), _PUBLIC_CITIES[0]),
)


def configure_persistent_secret_dir(directory: str | Path | None) -> None:
    """Set the directory where .siem_secret.key is stored when env keys are unset."""
    global _PERSISTENT_SECRET_DIR
    if directory is None:
        _PERSISTENT_SECRET_DIR = None
        return
    _PERSISTENT_SECRET_DIR = Path(directory)


def _secret_file_path() -> Path | None:
    explicit = os.environ.get("SIEM_SECRET_KEY_FILE", "").strip()
    if explicit:
        return Path(explicit)
    if _PERSISTENT_SECRET_DIR is not None:
        return _PERSISTENT_SECRET_DIR / ".siem_secret.key"
    db_path = os.environ.get("SIEM_DB_PATH", "").strip()
    if db_path and db_path != ":memory:" and not db_path.startswith("file:"):
        return Path(db_path).resolve().parent / ".siem_secret.key"
    return None


def get_secret_material(preferred_env: str | None = None) -> str | None:
    """Return configured secret key from env, or a persistent 0600 key file if disk-backed."""
    if preferred_env:
        val = os.environ.get(preferred_env)
        if val:
            return val
    raw = os.environ.get("SIEM_INTEL_KEY") or os.environ.get("SIEM_SECRET_KEY")
    if raw:
        return raw
    secret_path = _secret_file_path()
    if secret_path is None:
        return None
    with _SECRET_FILE_LOCK:
        if secret_path.is_file():
            existing = secret_path.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        secret_path.parent.mkdir(parents=True, exist_ok=True)
        generated = secrets.token_urlsafe(32)
        secret_path.unlink(missing_ok=True)
        with open(
            os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
            "w",
            encoding="utf-8",
        ) as fh:
            fh.write(generated)
        return generated


def _get_fernet() -> Fernet:
    raw_secret = get_secret_material()
    if raw_secret:
        digest = hashlib.sha256(raw_secret.encode("utf-8")).digest()
        return Fernet(base64.urlsafe_b64encode(digest))
    return Fernet(_FALLBACK_FERNET_KEY)


def encrypt_api_key(plaintext: str) -> str:
    """Encrypt a threat-intel API key for storage."""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_api_key(ciphertext: str | None) -> str | None:
    """Decrypt a stored threat-intel API key."""
    if not ciphertext:
        return None
    try:
        return _get_fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except InvalidToken:
        return None


def redact_connector(connector: dict[str, Any]) -> dict[str, Any]:
    """Return connector metadata without exposing encrypted or plaintext API keys."""
    has_key = bool(connector.get("api_key_enc"))
    cleaned = {k: v for k, v in connector.items() if k != "api_key_enc"}
    cleaned["has_api_key"] = has_key
    cleaned["api_key"] = "[REDACTED]" if has_key else None
    return cleaned


class TTLCache:
    """Thread-safe TTL cache for IOC lookups."""

    def __init__(self, default_ttl_seconds: int = 300) -> None:
        self.default_ttl_seconds = max(1, int(default_ttl_seconds))
        self._entries: dict[tuple[str, str, str], tuple[float, list[dict[str, Any]]]] = {}
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(self, tenant_id: str, indicator_type: str, indicator: str) -> list[dict[str, Any]] | None:
        key = (tenant_id, indicator_type, indicator)
        now = time.monotonic()
        with self._lock:
            item = self._entries.get(key)
            if item is None:
                self.misses += 1
                return None
            exp, value = item
            if now >= exp:
                self._entries.pop(key, None)
                self.misses += 1
                return None
            self.hits += 1
            return value

    def set(
        self,
        tenant_id: str,
        indicator_type: str,
        indicator: str,
        value: list[dict[str, Any]],
        ttl_seconds: int | None = None,
    ) -> None:
        ttl = max(1, int(ttl_seconds or self.default_ttl_seconds))
        key = (tenant_id, indicator_type, indicator)
        with self._lock:
            self._entries[key] = (time.monotonic() + ttl, value)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


class IntelConnector:
    """Base pluggable threat-intel connector with rate limiting and backoff."""

    provider: str = "base"

    def __init__(
        self,
        *,
        rate_limit_per_min: int = 60,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.25,
    ) -> None:
        self.rate_limit_per_min = max(1, rate_limit_per_min)
        self.max_retries = max(0, max_retries)
        self.backoff_base_seconds = max(0.0, backoff_base_seconds)
        self._calls: list[float] = []
        self._lock = threading.Lock()

    def _allow_call(self) -> bool:
        now = time.monotonic()
        with self._lock:
            self._calls = [t for t in self._calls if now - t < 60.0]
            if len(self._calls) >= self.rate_limit_per_min:
                return False
            self._calls.append(now)
            return True

    def _build_request(
        self, indicator_type: str, indicator: str, api_key: str, base_url: str | None
    ) -> tuple[str, dict[str, str], dict[str, Any]] | None:
        raise NotImplementedError

    def _parse_response(self, data: dict[str, Any], indicator_type: str, indicator: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def lookup(
        self,
        indicator_type: str,
        indicator: str,
        *,
        api_key: str | None,
        base_url: str | None = None,
    ) -> dict[str, Any] | None:
        if not api_key or not self._allow_call():
            return None
        req = self._build_request(indicator_type, indicator, api_key, base_url)
        if req is None:
            return None
        url, headers, params = req
        for attempt in range(self.max_retries + 1):
            try:
                resp = httpx.get(url, headers=headers, params=params, timeout=5.0)
                if resp.status_code == 200:
                    return self._parse_response(resp.json(), indicator_type, indicator)
                if resp.status_code in {429, 500, 502, 503, 504} and attempt < self.max_retries:
                    time.sleep(self.backoff_base_seconds * (2**attempt))
                    continue
                return None
            except httpx.HTTPError:
                if attempt < self.max_retries:
                    time.sleep(self.backoff_base_seconds * (2**attempt))
                    continue
                return None
        return None


class AbuseIPDBConnector(IntelConnector):
    provider = "abuseipdb"

    def _build_request(self, indicator_type: str, indicator: str, api_key: str, base_url: str | None):
        if indicator_type != "ip":
            return None
        url = (base_url or "https://api.abuseipdb.com/api/v2/check").rstrip("/")
        return url, {"Key": api_key, "Accept": "application/json"}, {"ipAddress": indicator}

    def _parse_response(self, data: dict[str, Any], indicator_type: str, indicator: str) -> dict[str, Any] | None:
        score = int(data.get("data", {}).get("abuseConfidenceScore", 0))
        if score <= 0:
            return None
        return {"indicator_type": indicator_type, "indicator": indicator, "source": "abuseipdb", "confidence": score}


class AlienVaultOTXConnector(IntelConnector):
    provider = "otx"

    def _build_request(self, indicator_type: str, indicator: str, api_key: str, base_url: str | None):
        section = {"ip": "IPv4", "domain": "domain", "hash": "file"}.get(indicator_type)
        if not section:
            return None
        root = (base_url or "https://otx.alienvault.com/api/v1").rstrip("/")
        return f"{root}/indicators/{section}/{indicator}/general", {"X-OTX-API-KEY": api_key}, {}

    def _parse_response(self, data: dict[str, Any], indicator_type: str, indicator: str) -> dict[str, Any] | None:
        pulses = int(data.get("pulse_info", {}).get("count", 0))
        if pulses <= 0:
            return None
        return {
            "indicator_type": indicator_type,
            "indicator": indicator,
            "source": "otx",
            "confidence": min(100, 60 + pulses * 10),
        }


class VirusTotalConnector(IntelConnector):
    provider = "virustotal"

    def _build_request(self, indicator_type: str, indicator: str, api_key: str, base_url: str | None):
        path = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}.get(indicator_type)
        if not path:
            return None
        root = (base_url or "https://www.virustotal.com/api/v3").rstrip("/")
        return f"{root}/{path}/{indicator}", {"x-apikey": api_key}, {}

    def _parse_response(self, data: dict[str, Any], indicator_type: str, indicator: str) -> dict[str, Any] | None:
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        if malicious <= 0:
            return None
        return {
            "indicator_type": indicator_type,
            "indicator": indicator,
            "source": "virustotal",
            "confidence": min(100, 55 + malicious * 8),
        }


class MISPConnector(IntelConnector):
    provider = "misp"

    def _build_request(self, indicator_type: str, indicator: str, api_key: str, base_url: str | None):
        if not base_url:
            return None
        root = base_url.rstrip("/")
        return f"{root}/attributes/restSearch", {"Authorization": api_key, "Accept": "application/json"}, {"value": indicator}

    def _parse_response(self, data: dict[str, Any], indicator_type: str, indicator: str) -> dict[str, Any] | None:
        attrs = data.get("response", {}).get("Attribute", [])
        if not attrs:
            return None
        return {"indicator_type": indicator_type, "indicator": indicator, "source": "misp", "confidence": 85}


CONNECTOR_REGISTRY: dict[str, type[IntelConnector]] = {
    "abuseipdb": AbuseIPDBConnector,
    "otx": AlienVaultOTXConnector,
    "virustotal": VirusTotalConnector,
    "misp": MISPConnector,
}


def parse_assets_csv(csv_text: str) -> list[dict[str, Any]]:
    """Parse asset inventory CSV rows into normalized upsert dicts."""
    reader = csv.DictReader(io.StringIO(csv_text.strip()))
    items: list[dict[str, Any]] = []
    for raw_row in reader:
        row = {str(k).strip().lower(): (v or "").strip() for k, v in raw_row.items() if k is not None}
        hostname = row.get("hostname") or row.get("host") or row.get("name")
        if not hostname:
            continue
        ips_raw = row.get("ips") or row.get("ip") or ""
        ips = [p.strip() for p in re.split(r"[;,\s|]+", ips_raw) if p.strip()]
        tags_raw = row.get("tags") or ""
        tags = [p.strip() for p in re.split(r"[;,\s|]+", tags_raw) if p.strip()]
        crit_raw = row.get("criticality") or "3"
        try:
            crit = max(1, min(5, int(crit_raw)))
        except ValueError:
            crit = 3
        pii_raw = row.get("holds_personal_data") or row.get("personal_data") or ""
        holds_pii = pii_raw.lower() in {"1", "true", "yes", "y"} or any(
            t.lower() in {"personal-data", "pii", "dpdp"} for t in tags
        )
        items.append(
            {
                "hostname": hostname,
                "ips": ips,
                "owner": row.get("owner") or None,
                "os": row.get("os") or "unknown",
                "asset_type": row.get("asset_type") or row.get("type") or "server",
                "environment": row.get("environment") or row.get("env") or "prod",
                "criticality": crit,
                "tags": tags,
                "holds_personal_data": holds_pii,
            }
        )
    return items


def parse_iocs_csv(csv_text: str, *, default_source: str = "csv-import") -> list[dict[str, Any]]:
    """Parse threat-intel IOC CSV rows."""
    reader = csv.DictReader(io.StringIO(csv_text.strip()))
    items: list[dict[str, Any]] = []
    for raw_row in reader:
        row = {str(k).strip().lower(): (v or "").strip() for k, v in raw_row.items() if k is not None}
        indicator = row.get("indicator") or row.get("value") or row.get("ioc")
        if not indicator:
            continue
        itype = (row.get("indicator_type") or row.get("type") or "").lower()
        if not itype:
            try:
                ipaddress.ip_address(indicator)
                itype = "ip"
            except ValueError:
                itype = "hash" if (_SHA256_RE.fullmatch(indicator) or _MD5_RE.fullmatch(indicator)) else "domain"
        if itype in {"ipv4", "ipv6", "ip_address"}:
            itype = "ip"
        elif itype in {"sha256", "md5", "sha1"}:
            itype = "hash"
        try:
            conf = max(0, min(100, int(row.get("confidence") or 80)))
        except ValueError:
            conf = 80
        try:
            ttl = max(60, int(row.get("ttl_seconds") or 86400))
        except ValueError:
            ttl = 86400
        tags = [p.strip() for p in re.split(r"[;,\s|]+", row.get("tags") or "") if p.strip()]
        items.append(
            {
                "indicator_type": itype,
                "indicator": indicator,
                "source": row.get("source") or default_source,
                "confidence": conf,
                "tags": tags,
                "ttl_seconds": ttl,
            }
        )
    return items


def parse_stix_bundle(bundle: dict[str, Any], *, default_source: str = "stix-import") -> list[dict[str, Any]]:
    """Parse a STIX 2.1 JSON bundle into normalized IOC records."""
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        raise ValueError("STIX bundle must contain an 'objects' list")
    items: list[dict[str, Any]] = []
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pattern = str(obj.get("pattern") or "")
        matches = list(_STIX_PATTERN_RE.finditer(pattern))
        if not matches:
            continue
        conf = int(obj.get("confidence", 85))
        labels = obj.get("labels") or obj.get("indicator_types") or []
        tags = [str(t) for t in labels if str(t).strip()]
        source = str(obj.get("created_by_ref") or obj.get("name") or default_source)
        expires_at = obj.get("valid_until")
        for m in matches:
            stix_obj = m.group("obj").lower()
            val = m.group("val").strip()
            if stix_obj in {"ipv4-addr", "ipv6-addr"}:
                itype = "ip"
            elif stix_obj == "domain-name":
                itype = "domain"
            elif stix_obj == "url":
                dm = _URL_DOMAIN_RE.search(val)
                itype = "domain"
                val = dm.group(1) if dm else val
            elif stix_obj == "file":
                itype = "hash"
            else:
                continue
            items.append(
                {
                    "indicator_type": itype,
                    "indicator": val,
                    "source": source,
                    "confidence": max(0, min(100, conf)),
                    "tags": tags,
                    "ttl_seconds": 86400,
                    "expires_at": expires_at,
                }
            )
    return items


def _extract_event_indicators(event: NormalizedEvent) -> list[tuple[str, str]]:
    candidates: list[tuple[str, str]] = []
    if event.src_ip:
        candidates.append(("ip", event.src_ip))
    text_blobs = [
        event.object_name or "",
        event.message or "",
        event.process.command_line if event.process and event.process.command_line else "",
    ]
    joined = " ".join(text_blobs)
    for m in _URL_DOMAIN_RE.findall(joined):
        candidates.append(("domain", m.lower()))
    for m in _SHA256_RE.findall(joined):
        candidates.append(("hash", m.lower()))
    for m in _MD5_RE.findall(joined):
        candidates.append(("hash", m.lower()))
    return list(dict.fromkeys(candidates))


class IntelMatcher:
    """IOC matcher with TTL caching and ingest-time alert generation."""

    def __init__(self, *, ttl_seconds: int = 300, confidence_threshold: int = 70) -> None:
        self.cache = TTLCache(default_ttl_seconds=ttl_seconds)
        self.confidence_threshold = confidence_threshold

    def lookup_indicator(
        self,
        storage: Storage,
        *,
        tenant_id: str,
        indicator_type: str,
        indicator: str,
        now: datetime | None = None,
        connectors: dict[str, IntelConnector] | None = None,
    ) -> list[dict[str, Any]]:
        cached = self.cache.get(tenant_id, indicator_type, indicator)
        if cached is not None:
            return cached

        matches = storage.find_matching_iocs(
            tenant_id=tenant_id,
            indicator_type=indicator_type,
            indicator=indicator,
            now=now,
        )
        if not matches and connectors:
            for cfg in storage.list_intel_connectors(tenant_id=tenant_id):
                if not cfg["enabled"]:
                    continue
                conn = connectors.get(cfg["provider"])
                if conn is None:
                    continue
                res = conn.lookup(
                    indicator_type,
                    indicator,
                    api_key=decrypt_api_key(cfg.get("api_key_enc")),
                    base_url=cfg.get("base_url"),
                )
                if res is not None:
                    saved = storage.upsert_ioc(
                        tenant_id=tenant_id,
                        indicator_type=res["indicator_type"],
                        indicator=res["indicator"],
                        source=res["source"],
                        confidence=res["confidence"],
                        ttl_seconds=cfg.get("ttl_seconds", 3600),
                        now=now,
                    )
                    matches.append(saved)

        self.cache.set(tenant_id, indicator_type, indicator, matches)
        return matches

    def match_events(
        self,
        storage: Storage,
        events: list[NormalizedEvent],
        *,
        device_context: DeviceContext | None = None,
        now: datetime | None = None,
        existing_alerts: dict[str, Alert] | None = None,
        connectors: dict[str, IntelConnector] | None = None,
    ) -> list[Alert]:
        """Match normalized events against active tenant IOCs and generate high-confidence alerts."""
        alerts: dict[str, Alert] = {}
        by_group: dict[str, Alert] = {}
        if existing_alerts:
            for alert in existing_alerts.values():
                if alert.rule_id == "IOC-MATCH":
                    by_group[f"{alert.tenant_id}|{alert.group_key}"] = alert

        cj = device_context.is_crown_jewel if device_context else False
        crit = device_context.criticality if device_context else 3
        pii = device_context.holds_personal_data if device_context else False

        for event in events:
            tid = event.tenant_id or "default"
            for itype, ival in _extract_event_indicators(event):
                matches = self.lookup_indicator(
                    storage,
                    tenant_id=tid,
                    indicator_type=itype,
                    indicator=ival,
                    now=now,
                    connectors=connectors,
                )
                high_conf = [m for m in matches if m["confidence"] >= self.confidence_threshold]
                if not high_conf:
                    continue
                top = max(high_conf, key=lambda m: m["confidence"])
                base_sev = Severity.HIGH if top["confidence"] >= 90 else Severity.MEDIUM
                alert_sev = adjust_severity_for_asset(
                    base_sev,
                    is_crown_jewel=cj,
                    criticality=crit,
                    holds_personal_data=pii,
                )
                if "IOC-MATCH" not in event.rule_ids:
                    event.rule_ids.append("IOC-MATCH")
                event.severity = _max_severity(event.severity, alert_sev)

                gkey = f"{event.device.id}|{itype}:{ival}"
                cache_key = f"{tid}|{gkey}"
                if cache_key in by_group:
                    alert = by_group[cache_key]
                    alert.count += 1
                    alert.last_seen = max(alert.last_seen, event.event_time)
                    alert.severity = _max_severity(alert.severity, alert_sev)
                    if event.event_id not in alert.event_ids:
                        alert.event_ids.append(event.event_id)
                else:
                    alert = Alert(
                        tenant_id=tid,
                        rule_id="IOC-MATCH",
                        rule_title=(
                            f"Threat Intel IOC Match ({top['source']}, confidence {top['confidence']}): "
                            f"{ival}"
                        ),
                        attack_ids=["T1071"],
                        severity=alert_sev,
                        device_id=event.device.id,
                        device_hostname=event.device.hostname,
                        device_os=event.device.os,
                        user=event.user,
                        target_user=event.target_user,
                        group_key=gkey,
                        count=1,
                        first_seen=event.event_time,
                        last_seen=event.event_time,
                        event_ids=[event.event_id],
                        metadata={
                            "indicator": ival,
                            "indicator_type": itype,
                            "source": top["source"],
                            "confidence": top["confidence"],
                            "tags": top.get("tags", []),
                        },
                    )
                    by_group[cache_key] = alert
                alerts[alert.alert_id] = alert

        return list(alerts.values())


_INTERNAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


class GeoResolver:
    """Offline/configurable IP-to-geo resolver with private-IP Local/IN handling."""

    def __init__(self, overrides: dict[str, dict[str, Any]] | None = None) -> None:
        self._overrides: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, dict[str, Any]]] = [
            (ipaddress.ip_network(cidr, strict=False), meta)
            for cidr, meta in (overrides or {}).items()
        ]

    def resolve(self, ip_str: str) -> dict[str, Any]:
        try:
            addr = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return {"country": "UNK", "country_name": "Unknown", "city": "Unknown", "lat": 0.0, "lon": 0.0, "is_internal": False}

        for net, meta in self._overrides:
            if addr.version == net.version and addr in net:
                return {**meta, "is_internal": False}
        for net, meta in _DEFAULT_PREFIX_GEO:
            if addr.version == net.version and addr in net:
                return {**meta, "is_internal": False}

        if any(addr.version == n.version and addr in n for n in _INTERNAL_NETS) or addr.is_multicast:
            return {
                "country": "IN",
                "country_name": "Local/IN",
                "city": "Local/IN",
                "lat": 20.5937,
                "lon": 78.9629,
                "is_internal": True,
            }

        idx = int.from_bytes(hashlib.sha256(str(addr).encode("utf-8")).digest()[:2], "big") % len(_PUBLIC_CITIES)
        return {**_PUBLIC_CITIES[idx], "is_internal": False}


def build_threat_map(
    storage: Storage,
    *,
    tenant_id: str | None = None,
    window: str = "24h",
    severity: Severity | None = None,
    event_type: str | None = None,
    demo: bool = False,
    resolver: GeoResolver | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build aggregated country/city threat-map counts + live high-severity feed."""
    check_now = _normalize_utc(now) if now else datetime.now(timezone.utc)
    delta = _WINDOW_DURATIONS.get(window, timedelta(hours=24))
    geo = resolver or GeoResolver()

    if demo:
        demo_locs = [
            {"country": "CN", "country_name": "China", "city": "Beijing", "lat": 39.9042, "lon": 116.4074, "count": 42, "critical": 6, "high": 14, "medium": 15, "low": 7, "unique_ips": 5, "is_internal": False},
            {"country": "RU", "country_name": "Russia", "city": "Moscow", "lat": 55.7558, "lon": 37.6173, "count": 29, "critical": 4, "high": 11, "medium": 10, "low": 4, "unique_ips": 3, "is_internal": False},
            {"country": "US", "country_name": "United States", "city": "Ashburn", "lat": 39.0438, "lon": -77.4874, "count": 18, "critical": 1, "high": 5, "medium": 8, "low": 4, "unique_ips": 4, "is_internal": False},
            {"country": "IN", "country_name": "Local/IN", "city": "Local/IN", "lat": 20.5937, "lon": 78.9629, "count": 12, "critical": 0, "high": 2, "medium": 4, "low": 6, "unique_ips": 3, "is_internal": True},
        ]
        if severity is not None:
            sev_key = str(severity)
            demo_locs = [
                {**loc, "count": loc[sev_key]}
                for loc in demo_locs
                if loc[sev_key] > 0
            ]
        return {
            "demo": True,
            "window": window,
            "generated_at": _format_utc_iso(check_now),
            "locations": demo_locs,
            "live_feed": [
                {
                    "event_id": "demo-001",
                    "event_time": _format_utc_iso(check_now - timedelta(minutes=2)),
                    "src_ip": "203.0.113.99",
                    "country": "CN",
                    "city": "Beijing",
                    "severity": "critical",
                    "category": "authentication",
                    "message": "[DEMO] Brute-force SSH login burst from 203.0.113.99",
                },
                {
                    "event_id": "demo-002",
                    "event_time": _format_utc_iso(check_now - timedelta(minutes=5)),
                    "src_ip": "198.51.100.42",
                    "country": "RU",
                    "city": "Moscow",
                    "severity": "high",
                    "category": "process",
                    "message": "[DEMO] Suspicious outbound C2 beacon to 198.51.100.42",
                },
            ],
            "summary": {
                "total_events": sum(loc["count"] for loc in demo_locs),
                "unique_ips": sum(loc["unique_ips"] for loc in demo_locs),
                "countries_count": len({loc["country"] for loc in demo_locs}),
            },
        }

    rows = storage.list_events_for_threat_map(
        tenant_id=tenant_id,
        since=check_now - delta,
        until=check_now,
        severity=severity,
        event_type=event_type,
    )
    buckets: dict[tuple[str, str], dict[str, Any]] = {}
    ips_by_loc: dict[tuple[str, str], set[str]] = defaultdict(set)
    all_ips: set[str] = set()
    live_feed: list[dict[str, Any]] = []

    for row in rows:
        ip_str = str(row["src_ip"])
        info = geo.resolve(ip_str)
        bkey = (info["country"], info["city"])
        if bkey not in buckets:
            buckets[bkey] = {
                "country": info["country"],
                "country_name": info["country_name"],
                "city": info["city"],
                "lat": info["lat"],
                "lon": info["lon"],
                "is_internal": info["is_internal"],
                "count": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
            }
        b = buckets[bkey]
        b["count"] += 1
        sev_str = str(row["severity"])
        if sev_str in {"critical", "high", "medium", "low"}:
            b[sev_str] += 1
        ips_by_loc[bkey].add(ip_str)
        all_ips.add(ip_str)

        if sev_str in {"critical", "high"} and len(live_feed) < 20:
            live_feed.append(
                {
                    "event_id": row["event_id"],
                    "event_time": row["event_time"],
                    "src_ip": ip_str,
                    "country": info["country"],
                    "city": info["city"],
                    "severity": sev_str,
                    "category": row["category"],
                    "message": row["message"],
                }
            )

    locations = []
    for bkey, item in buckets.items():
        item["unique_ips"] = len(ips_by_loc[bkey])
        locations.append(item)
    locations.sort(key=lambda x: x["count"], reverse=True)

    return {
        "demo": False,
        "window": window,
        "generated_at": _format_utc_iso(check_now),
        "locations": locations,
        "live_feed": live_feed,
        "summary": {
            "total_events": len(rows),
            "unique_ips": len(all_ips),
            "countries_count": len({loc["country"] for loc in locations}),
        },
    }
