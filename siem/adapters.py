"""OpenSearch, Kafka/Redpanda, and worker pipeline adapters."""

from __future__ import annotations

import base64
import json
import os
import re
import threading
from collections import defaultdict, deque
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

import httpx
from pydantic import BaseModel, Field

from siem.detection import Alert, DetectionEngine, DeviceContext, DeviceType
from siem.normaliser import DeadLetterRecord, normalize_batch
from siem.schema import DeviceInfo, DeviceOS, NormalizedEvent, Severity, _format_utc_iso, _normalize_utc
from siem.storage import Storage, StorageUnavailableError

_INDEX_DATE_RE = re.compile(r"(\d{4})\.(\d{2})\.(\d{2})$")


def _encode_search_cursor(sort_values: list[Any]) -> str:
    raw = json.dumps(sort_values, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_search_cursor(cursor: str) -> list[Any]:
    padded = cursor + "=" * (-len(cursor) % 4)
    data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    if not isinstance(data, list) or len(data) != 2:
        raise ValueError("invalid OpenSearch cursor")
    return data


@dataclass(frozen=True)
class OpenSearchConfig:
    url: str
    index_prefix: str = "siem-events"
    retention_days: int = 180
    timeout_seconds: float = 10.0

    @classmethod
    def from_env(cls) -> OpenSearchConfig | None:
        url = os.environ.get("SIEM_OPENSEARCH_URL", "").strip()
        if not url:
            return None
        prefix = os.environ.get("SIEM_OPENSEARCH_PREFIX", "siem-events").strip() or "siem-events"
        retention = int(os.environ.get("SIEM_OPENSEARCH_RETENTION_DAYS", "180"))
        return cls(url=url.rstrip("/"), index_prefix=prefix, retention_days=retention)


class OpenSearchAdapter:
    """Dependency-light OpenSearch HTTP indexer, plain-text search builder, and retention pruner."""

    def __init__(
        self,
        config: OpenSearchConfig | str,
        *,
        client: httpx.Client | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.config = (
            OpenSearchConfig(url=config.rstrip("/"))
            if isinstance(config, str)
            else config
        )
        self._owns_client = client is None
        self._client = client or httpx.Client(
            base_url=self.config.url,
            timeout=self.config.timeout_seconds,
            transport=transport,
        )

    @classmethod
    def from_env(cls) -> OpenSearchAdapter | None:
        cfg = OpenSearchConfig.from_env()
        return cls(cfg) if cfg is not None else None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def daily_index_name(self, event_time: datetime | str) -> str:
        dt = _normalize_utc(event_time)
        return f"{self.config.index_prefix}-{dt.strftime('%Y.%m.%d')}"

    def build_bulk_payload(self, events: Sequence[NormalizedEvent]) -> bytes:
        """Build NDJSON _bulk payload using event_id as _id for idempotency."""
        lines: list[str] = []
        for ev in events:
            action = {
                "index": {
                    "_index": self.daily_index_name(ev.event_time),
                    "_id": ev.event_id,
                }
            }
            lines.append(json.dumps(action, separators=(",", ":")))
            lines.append(ev.model_dump_json())
        if not lines:
            return b""
        return ("\n".join(lines) + "\n").encode("utf-8")

    def index_events(self, events: Sequence[NormalizedEvent]) -> int:
        if not events:
            return 0
        payload = self.build_bulk_payload(events)
        try:
            resp = self._client.post(
                "/_bulk",
                content=payload,
                headers={"Content-Type": "application/x-ndjson"},
            )
            resp.raise_for_status()
            body = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise StorageUnavailableError(f"OpenSearch bulk index failed: {exc}") from exc

        if body.get("errors"):
            raise StorageUnavailableError("OpenSearch bulk index reported item errors.")
        return len(events)

    @staticmethod
    def build_search_body(
        *,
        time_from: datetime,
        time_to: datetime,
        severity: Severity | None = None,
        os_name: DeviceOS | None = None,
        device_id: str | None = None,
        user: str | None = None,
        src_ip: str | None = None,
        event_code: str | None = None,
        q: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """Build a safe OpenSearch Query DSL body; never emits query_string or simple_query_string."""
        filters: list[dict[str, Any]] = [
            {
                "range": {
                    "event_time": {
                        "gte": _format_utc_iso(time_from),
                        "lte": _format_utc_iso(time_to),
                    }
                }
            }
        ]
        if severity is not None:
            filters.append({"term": {"severity": str(severity)}})
        if os_name is not None:
            filters.append({"term": {"device.os": str(os_name)}})
        if device_id:
            filters.append({"term": {"device.id": device_id}})
        if user:
            filters.append({"term": {"user.keyword": user}})
        if src_ip:
            filters.append({"term": {"src_ip": src_ip}})
        if event_code:
            filters.append({"term": {"event_code": event_code}})

        must: list[dict[str, Any]] = []
        if q is not None and q != "":
            must.append(
                {
                    "multi_match": {
                        "query": q,
                        "fields": [
                            "message",
                            "raw",
                            "user",
                            "src_ip",
                            "event_code",
                            "device.id",
                            "source",
                        ],
                        "type": "best_fields",
                        "operator": "and",
                        "lenient": True,
                    }
                }
            )

        body: dict[str, Any] = {
            "size": limit,
            "query": {"bool": {"filter": filters, "must": must}},
            "sort": [{"event_time": "desc"}, {"event_id": "desc"}],
        }
        if cursor is not None:
            body["search_after"] = _decode_search_cursor(cursor)
        return body

    def search_events(
        self,
        *,
        time_from: datetime,
        time_to: datetime,
        severity: Severity | None = None,
        os_name: DeviceOS | None = None,
        device_id: str | None = None,
        user: str | None = None,
        src_ip: str | None = None,
        event_code: str | None = None,
        q: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[NormalizedEvent], str | None]:
        body = self.build_search_body(
            time_from=time_from,
            time_to=time_to,
            severity=severity,
            os_name=os_name,
            device_id=device_id,
            user=user,
            src_ip=src_ip,
            event_code=event_code,
            q=q,
            limit=limit + 1,
            cursor=cursor,
        )
        try:
            resp = self._client.post(f"/{self.config.index_prefix}-*/_search", json=body)
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
        except (httpx.HTTPError, ValueError) as exc:
            raise StorageUnavailableError(f"OpenSearch search failed: {exc}") from exc

        has_more = len(hits) > limit
        page_hits = hits[:limit]
        items = [NormalizedEvent.model_validate(hit["_source"]) for hit in page_hits]
        next_cursor = None
        if has_more and page_hits and isinstance(page_hits[-1].get("sort"), list):
            next_cursor = _encode_search_cursor(page_hits[-1]["sort"])
        return items, next_cursor

    def prune_expired_indices(
        self,
        *,
        now: datetime | None = None,
        retention_days: int | None = None,
    ) -> list[str]:
        """Delete daily event indices older than retention_days (default 180)."""
        ref_date = (_normalize_utc(now) if now else datetime.now(timezone.utc)).date()
        keep_days = self.config.retention_days if retention_days is None else retention_days
        cutoff = ref_date - timedelta(days=keep_days)
        try:
            resp = self._client.get(f"/_cat/indices/{self.config.index_prefix}-*?format=json")
            resp.raise_for_status()
            rows = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise StorageUnavailableError(f"OpenSearch index listing failed: {exc}") from exc

        deleted: list[str] = []
        prefix_dash = f"{self.config.index_prefix}-"
        for row in rows:
            name = str(row.get("index", ""))
            if not name.startswith(prefix_dash):
                continue
            match = _INDEX_DATE_RE.search(name)
            if not match:
                continue
            idx_date = datetime(
                int(match.group(1)), int(match.group(2)), int(match.group(3)), tzinfo=timezone.utc
            ).date()
            if idx_date < cutoff:
                try:
                    del_resp = self._client.delete(f"/{name}")
                    del_resp.raise_for_status()
                    deleted.append(name)
                except httpx.HTTPError as exc:
                    raise StorageUnavailableError(
                        f"OpenSearch index delete failed for {name}: {exc}"
                    ) from exc
        return deleted


@dataclass(frozen=True)
class KafkaConfig:
    brokers: str
    raw_topic: str = "raw-events"
    normalised_topic: str = "normalised-events"
    dlq_topic: str = "dead-letter-events"

    @classmethod
    def from_env(cls) -> KafkaConfig | None:
        brokers = os.environ.get("SIEM_KAFKA_BROKERS", "").strip()
        if not brokers:
            return None
        return cls(
            brokers=brokers,
            raw_topic=os.environ.get("SIEM_RAW_TOPIC", "raw-events").strip() or "raw-events",
            normalised_topic=(
                os.environ.get("SIEM_NORMALISED_TOPIC", "normalised-events").strip()
                or "normalised-events"
            ),
            dlq_topic=(
                os.environ.get("SIEM_DLQ_TOPIC", "dead-letter-events").strip()
                or "dead-letter-events"
            ),
        )


class KafkaEnvelope(BaseModel):
    """Queue message envelope connecting ingest gateway, normaliser, and DLQ topics."""

    topic: str
    key: str
    source_tag: str
    device: DeviceInfo
    device_type: DeviceType = DeviceType.SERVER
    is_crown_jewel: bool = False
    received_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    records: list[Any]


class TopicProducer(Protocol):
    def publish(self, topic: str, key: str, value: dict[str, Any]) -> None: ...


class TopicConsumer(Protocol):
    def poll(self, topic: str, max_messages: int = 100) -> list[dict[str, Any]]: ...


class InMemoryTopicBus:
    """Thread-safe in-memory Kafka/Redpanda topic bus for local/CI and worker tests."""

    def __init__(self) -> None:
        self._topics: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
        self._lock = threading.Lock()

    def publish(self, topic: str, key: str, value: dict[str, Any]) -> None:
        with self._lock:
            self._topics[topic].append({"key": key, "value": value})

    def poll(self, topic: str, max_messages: int = 100) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        with self._lock:
            dq = self._topics[topic]
            while dq and len(out) < max_messages:
                out.append(dq.popleft())
        return out

    def pending(self, topic: str) -> int:
        with self._lock:
            return len(self._topics[topic])


@dataclass
class PipelineResult:
    events: list[NormalizedEvent]
    alerts: list[Alert]
    dead_letters: list[DeadLetterRecord]
    indexed_count: int


class PipelineWorker:
    """Runs ingest -> normalise -> detect -> SQLite (+ optional OpenSearch & topic bus)."""

    def __init__(
        self,
        storage: Storage,
        engine: DetectionEngine | None = None,
        *,
        opensearch: OpenSearchAdapter | None = None,
        producer: TopicProducer | None = None,
        kafka_config: KafkaConfig | None = None,
    ) -> None:
        self.storage = storage
        self.engine = engine or DetectionEngine(rules=storage.list_rules())
        if engine is None:
            self.engine.load_state(
                alerts=storage.list_alerts(),
                seen_event_ids=storage.list_event_ids(),
            )
        self.opensearch = opensearch
        self.producer = producer
        self.kafka_config = kafka_config or KafkaConfig(brokers="in-memory")

    def process_batch(
        self,
        *,
        records: Sequence[Any],
        device: DeviceInfo,
        device_ctx: DeviceContext,
        source_tag: str,
        ingest_time: datetime | None = None,
    ) -> PipelineResult:
        ts = _normalize_utc(ingest_time) if ingest_time is not None else datetime.now(timezone.utc)
        events, dead_letters = normalize_batch(records, device, source_tag, ingest_time=ts)

        new_ids = [ev.event_id for ev in events if not self.engine.has_seen_event(ev.event_id)]
        results = self.engine.process_batch(events, device_contexts={device.id: device_ctx})
        alerts_by_id: dict[str, Alert] = {}
        for res in results:
            for alert in res.alerts:
                alerts_by_id[alert.alert_id] = alert
        alerts = list(alerts_by_id.values())

        try:
            self.storage.persist_ingest_batch(
                events=events,
                alerts=alerts,
                dead_letters=dead_letters,
                received_at=ts,
            )
        except Exception:
            self.engine.discard_seen_event_ids(new_ids)
            raise

        indexed_count = 0
        if self.opensearch is not None and events:
            indexed_count = self.opensearch.index_events(events)

        if self.producer is not None:
            for ev in events:
                self.producer.publish(
                    self.kafka_config.normalised_topic,
                    ev.device.id,
                    ev.model_dump(mode="json"),
                )
            for dl in dead_letters:
                self.producer.publish(
                    self.kafka_config.dlq_topic,
                    dl.device_id,
                    {
                        "device_id": dl.device_id,
                        "source_tag": dl.source_tag,
                        "reason": dl.reason,
                        "raw": dl.raw,
                    },
                )

        return PipelineResult(
            events=events,
            alerts=alerts,
            dead_letters=dead_letters,
            indexed_count=indexed_count,
        )

    def process_envelope(self, envelope: KafkaEnvelope) -> PipelineResult:
        ctx = DeviceContext(
            id=envelope.device.id,
            hostname=envelope.device.hostname,
            os=envelope.device.os,
            device_type=envelope.device_type,
            is_crown_jewel=envelope.is_crown_jewel,
            status="online",
        )
        return self.process_batch(
            records=envelope.records,
            device=envelope.device,
            device_ctx=ctx,
            source_tag=envelope.source_tag,
            ingest_time=envelope.received_at,
        )
