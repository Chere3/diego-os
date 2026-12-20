"""Adapter core: deterministic ids, idempotent upsert and a record per run.

Rules:
- Deterministic and no LLM: same source → same events.
- id = sha256(source|type|ts_natural|source_id), computed on first ingest.
- Idempotency comes from the natural key (source, type, source_id). If the content did not change
  (same data_hash), nothing is written. If it changed, it is updated and recorded in updated_at.
- Absent ≠ zero: the adapter does not emit an event if it has no value at all.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from .. import config


@dataclass(frozen=True)
class Event:
    source: str
    domain: str
    type: str
    source_id: str
    ts: datetime
    data: dict[str, Any]
    provenance: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.ts.tzinfo is None:
            raise ValueError("Event.ts must be timezone-aware")

    @property
    def local_date(self) -> date:
        return self.ts.astimezone(config.TZ).date()

    @property
    def id(self) -> str:
        return event_id(self.source, self.type, self.ts, self.source_id)

    @property
    def data_hash(self) -> str:
        return content_hash(self.data)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def content_hash(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def event_id(source: str, type_: str, ts: datetime, source_id: str) -> str:
    natural = ts.astimezone(UTC).isoformat(timespec="microseconds")
    return hashlib.sha256(f"{source}|{type_}|{natural}|{source_id}".encode()).hexdigest()


@dataclass
class RunStats:
    seen: int = 0
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    deleted: int = 0
    max_ts: datetime | None = None


UPSERT_SQL = """
INSERT INTO events (id, ts, local_date, source, domain, type, source_id, data, data_hash, provenance)
VALUES (%(id)s, %(ts)s, %(local_date)s, %(source)s, %(domain)s, %(type)s, %(source_id)s,
        %(data)s, %(data_hash)s, %(provenance)s)
ON CONFLICT ON CONSTRAINT events_natural_key DO UPDATE SET
    ts = EXCLUDED.ts,
    local_date = EXCLUDED.local_date,
    data = EXCLUDED.data,
    data_hash = EXCLUDED.data_hash,
    provenance = EXCLUDED.provenance,
    updated_at = now(),
    deleted_at = NULL
WHERE events.data_hash IS DISTINCT FROM EXCLUDED.data_hash
   OR events.deleted_at IS NOT NULL
   OR events.ts IS DISTINCT FROM EXCLUDED.ts
RETURNING (xmax = 0) AS inserted
"""


def upsert_events(conn: psycopg.Connection, events: Iterable[Event], stats: RunStats,
                  provenance_extra: dict[str, Any]) -> None:
    for event in events:
        stats.seen += 1
        params = {
            "id": event.id, "ts": event.ts, "local_date": event.local_date,
            "source": event.source, "domain": event.domain, "type": event.type,
            "source_id": event.source_id, "data": Jsonb(event.data), "data_hash": event.data_hash,
            "provenance": Jsonb({**event.provenance, **provenance_extra}),
        }
        row = conn.execute(UPSERT_SQL, params).fetchone()
        if row is None:
            stats.unchanged += 1
        elif row[0]:
            stats.inserted += 1
        else:
            stats.updated += 1
        if stats.max_ts is None or event.ts > stats.max_ts:
            stats.max_ts = event.ts


class Adapter:
    """Subclasses define source, version and events(window)."""

    source: str = ""
    version: str = "0.0.0"

    def events(self) -> Iterable[Event]:  # pragma: no cover - interface
        raise NotImplementedError

    def window(self) -> tuple[datetime | None, datetime | None]:
        return (None, None)

    def prepare(self, conn: psycopg.Connection) -> None:
        """Before events(), in the SAME transaction as the upsert: read from Postgres whatever the adapter
        needs to normalize (e.g. diego_money loads the cuadra rows for charged_at). Read only.
        Does nothing by default."""

    def reconcile(self, conn: psycopg.Connection, stats: RunStats) -> None:
        """After the upsert, in the same transaction: e.g. mark rows deleted at the source (soft delete)."""

    def run(self, conn: psycopg.Connection) -> RunStats:
        run_id = uuid.uuid4()
        self.run_id = run_id  # some adapters cite it in their provenance
        window_from, window_to = self.window()
        with conn.transaction():
            conn.execute(
                "INSERT INTO adapter_runs (run_id, source, window_from, window_to) VALUES (%s, %s, %s, %s)",
                (run_id, self.source, window_from, window_to),
            )
            conn.execute("UPDATE sources SET last_attempt_at = now() WHERE source = %s", (self.source,))
        stats = RunStats()
        try:
            with conn.transaction():
                self.prepare(conn)
                upsert_events(conn, self.events(), stats, {
                    "adapter": self.source, "adapter_version": self.version, "run_id": str(run_id),
                })
                self.reconcile(conn, stats)
                conn.execute(
                    "UPDATE adapter_runs SET finished_at = now(), status = 'ok', seen = %s, inserted = %s, "
                    "updated = %s, unchanged = %s, deleted = %s WHERE run_id = %s",
                    (stats.seen, stats.inserted, stats.updated, stats.unchanged, stats.deleted, run_id),
                )
                conn.execute(
                    "UPDATE sources SET last_success_at = now(), status = 'ok', last_error_class = NULL, "
                    "adapter_version = %s, last_event_ts = GREATEST(last_event_ts, %s) WHERE source = %s",
                    (self.version, stats.max_ts, self.source),
                )
        except Exception as exc:
            error_class = type(exc).__name__
            with conn.transaction():
                conn.execute(
                    "UPDATE adapter_runs SET finished_at = now(), status = 'failed', error_class = %s "
                    "WHERE run_id = %s", (error_class, run_id),
                )
                conn.execute(
                    "UPDATE sources SET status = 'failed', last_error_class = %s WHERE source = %s",
                    (error_class, self.source),
                )
            raise
        return stats
