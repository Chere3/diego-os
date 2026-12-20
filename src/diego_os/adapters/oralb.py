"""Oral-B adapter (salud domain): brushing from `oralb-kpis`.

Reads (read only, `mode=ro`) `~/.local/share/oralb-kpis/oralb-kpis.db`, written by `~/proyectos/oralb-kpis`
(sync with the Oral-B cloud, Hermes job). Only `normalized_sessions`: it does not read `raw_observations` (raw
cloud payload, with device ids) and writes nothing.

- `brushing_session`: one per session (`source_id` = `session_id`, `ts` = start).
- `brushing_day`: one per local day with at least one session (`source_id` = day, `ts` = local midnight).
- Guided = the session has coverage or time per zone (the `oralb_kpis.cloud` rule). The iO Series 6 without
  iO Sense only measures pressure and coverage in guided sessions: in unguided ones they stay out, even if the
  cloud sends something.
- Absent ≠ zero: what is missing is not filled in. A session with no value at all is not emitted.
- Statuses: `oralb-kpis` only writes `partial` (one source saw it) and `complete` (cloud + BLE reconciled).
  The status does not mark duplicates, and an unknown status makes the run fail.
- Duplicates: `oralb-kpis` does not merge cloud and BLE if the `device_id` differs, and splits a group with a
  repeated source into `partial`. So a session without cloud data that starts ≤ 90 s (its tolerance) from one
  with cloud data is the same brushing seen over BLE: it is not emitted and does not count for the day.
- Deletions: on each sync `oralb-kpis` deletes and rewrites the sessions in its window, and the id is the hash
  of the grouped observations. If a BLE observation is reconciled with a cloud one, the id changes and the old
  one disappears. So, inside the window read, whatever disappears is marked with `deleted_at`
  (brake max(5, 20 %)).
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
from collections.abc import Iterable
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import Any

import psycopg

from .. import config
from .base import Adapter, Event, RunStats

SOURCE = "oralb"
DOMAIN = "salud"
DEFAULT_DAYS = 14  # the oralb-kpis sync rewrites 7 days; 14 covers sessions the app uploads late
DEFAULT_DB = Path(os.environ.get(
    "DIEGO_OS_ORALB_DB", config.HOME / ".local" / "share" / "oralb-kpis" / "oralb-kpis.db"
))
VALID_STATUSES = frozenset({"partial", "complete"})
SESSION_TYPE = "brushing_session"
DAY_TYPE = "brushing_day"
MAX_DELETE_ABSOLUTE = 5
MAX_DELETE_FRACTION = 0.2
DUPLICATE_GAP = timedelta(seconds=90)  # the tolerance oralb-kpis uses to group cloud and BLE
_ENUM = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")
_METRIC_SOURCES = frozenset({"cloud", "ble_passive", "gatt_ff29"})


class UnknownSessionStatus(ValueError):
    pass


class SuspiciousDeletion(RuntimeError):
    pass


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=config.TZ)


def _number(value: Any) -> int | float | None:
    """Finite, non-negative number; None, bool, NaN/inf, text or negative count as absent."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value if value >= 0 else None


def _metric(summary: dict[str, Any], name: str) -> Any:
    item = summary.get(name)
    return item.get("value") if isinstance(item, dict) else None


def _zones(value: Any) -> dict[str, int | float] | None:
    """Seconds per zone (`topLeft`…): only enum-like keys and valid numbers."""
    if not isinstance(value, dict):
        return None
    out = {}
    for key, raw in value.items():
        number = _number(raw)
        if isinstance(key, str) and _ENUM.match(key) and number is not None:
            out[key] = number
    return out or None


def parse_start(start_at: Any) -> datetime:
    if not isinstance(start_at, str):
        raise TypeError("start_at is not text")
    start = datetime.fromisoformat(start_at)
    if start.tzinfo is None:
        raise ValueError("start_at without offset")
    return start


def normalize_session(session_id: Any, start: datetime, status: Any, summary_json: Any) -> Event | None:
    if status not in VALID_STATUSES:
        raise UnknownSessionStatus("normalized_sessions.status not in partial/complete")
    if not isinstance(session_id, str) or not _ENUM.match(session_id):
        raise ValueError("unexpected session_id format")
    summary = json.loads(summary_json)
    if not isinstance(summary, dict):
        raise TypeError("summary_json is not an object")
    guided = _metric(summary, "coverage") is not None or _metric(summary, "zones") is not None
    measured: dict[str, Any] = {}
    duration = _number(_metric(summary, "duration"))
    if duration:  # 0 s is not a measured session
        measured["duration_seconds"] = duration
    mode = _metric(summary, "mode")
    if isinstance(mode, str) and _ENUM.match(mode):
        measured["mode"] = mode
    if guided:
        coverage = _number(_metric(summary, "coverage"))
        if coverage is not None and coverage <= 100:
            measured["coverage_pct"] = coverage
        measured["zone_seconds"] = _zones(_metric(summary, "zones"))
        pressure = _metric(summary, "pressure")
        if isinstance(pressure, dict):
            # In a guided session pressure is measured live: 0 events is data, not a gap.
            measured["pressure_events"] = _number(pressure.get("event_count"))
            measured["pressure_seconds"] = _number(pressure.get("duration_s"))
            measured["pressure_zone_seconds"] = _zones(pressure.get("zones"))
    measured = {k: v for k, v in measured.items() if v is not None}
    if not measured:
        return None
    sources = sorted({m.get("source") for m in summary.values()
                      if isinstance(m, dict) and m.get("source") in _METRIC_SOURCES})
    data = {"start_local": start.astimezone(config.TZ).isoformat(), "guided": guided, **measured}
    return Event(source=SOURCE, domain=DOMAIN, type=SESSION_TYPE, source_id=session_id, ts=start, data=data,
                 provenance={"origin": "oralb-kpis", "table": "normalized_sessions",
                             "reconcile_status": status, "metric_sources": sources})


def _has_cloud(event: Event) -> bool:
    return "cloud" in event.provenance["metric_sources"]


def drop_ble_duplicates(sessions: list[Event]) -> list[Event]:
    """Drops sessions without cloud data that start ≤ 90 s from one with cloud data."""
    anchors = [e.ts for e in sessions if _has_cloud(e)]
    return [e for e in sessions
            if _has_cloud(e) or not any(abs(e.ts - ts) <= DUPLICATE_GAP for ts in anchors)]


def day_events(sessions: Iterable[Event]) -> list[Event]:
    """One `brushing_day` per local day with at least one emitted session."""
    by_day: dict[date, list[Event]] = {}
    for event in sessions:
        by_day.setdefault(event.local_date, []).append(event)
    events = []
    for day, items in sorted(by_day.items()):
        items.sort(key=lambda e: e.ts)
        durations = [e.data["duration_seconds"] for e in items if "duration_seconds" in e.data]
        data: dict[str, Any] = {
            "sessions": len(items),
            "guided_sessions": sum(1 for e in items if e.data["guided"]),
            "first_start_local": items[0].ts.astimezone(config.TZ).strftime("%H:%M"),
            "last_start_local": items[-1].ts.astimezone(config.TZ).strftime("%H:%M"),
        }
        if durations:
            data["avg_seconds"] = round(sum(durations) / len(durations))
            if len(durations) == len(items):  # with sessions lacking a duration, the sum would undercount the day
                data["total_seconds"] = sum(durations)
        events.append(Event(source=SOURCE, domain=DOMAIN, type=DAY_TYPE, source_id=day.isoformat(),
                            ts=day_start(day), data=data,
                            provenance={"origin": "oralb-kpis", "table": "normalized_sessions"}))
    return events


class OralBAdapter(Adapter):
    source = SOURCE
    version = "1.0.0"

    def __init__(self, days: int | None = DEFAULT_DAYS, today: date | None = None,
                 db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or DEFAULT_DB)
        self.days = days
        self.today = today or datetime.now(config.TZ).date()
        self._seen: dict[str, set[str]] = {}

    def start_day(self) -> date | None:
        return None if self.days is None else self.today - timedelta(days=self.days - 1)

    def window(self) -> tuple[datetime | None, datetime | None]:
        start = self.start_day()
        return (None if start is None else day_start(start), None)

    def _rows(self) -> list[tuple[Any, Any, Any, Any]]:
        # If the db is missing, fail: get_source_status shows it instead of hiding a gap.
        if not self.db_path.is_file():
            raise FileNotFoundError("oralb-kpis database not found")
        conn = sqlite3.connect(f"{self.db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=10)
        try:
            return conn.execute(
                "SELECT session_id, start_at, status, summary_json FROM normalized_sessions "
                "ORDER BY session_id").fetchall()
        finally:
            conn.close()

    def events(self) -> Iterable[Event]:
        start_day = self.start_day()
        # 90 s before the window as context: the BLE duplicate of a 23:59 session falls on another day.
        lower = None if start_day is None else day_start(start_day) - DUPLICATE_GAP
        candidates = []
        for session_id, start_at, status, summary_json in self._rows():
            start = parse_start(start_at)
            if lower is not None and start < lower:
                continue
            event = normalize_session(session_id, start, status, summary_json)
            if event is not None:
                candidates.append(event)
        sessions = {e.source_id: e for e in drop_ble_duplicates(candidates)
                    if start_day is None or e.local_date >= start_day}
        days = day_events(sessions.values())
        self._seen = {SESSION_TYPE: set(sessions), DAY_TYPE: {e.source_id for e in days}}
        return [*sessions.values(), *days]

    def reconcile(self, conn: psycopg.Connection, stats: RunStats) -> None:
        start_day = self.start_day()
        to_delete: dict[str, list[str]] = {}
        for type_, ids in self._seen.items():
            query = "SELECT source_id FROM events WHERE source = %s AND type = %s AND deleted_at IS NULL"
            params: list[Any] = [self.source, type_]
            if start_day is not None:
                query += " AND local_date >= %s"
                params.append(start_day)
            live = [row[0] for row in conn.execute(query, params).fetchall()]
            missing = [source_id for source_id in live if source_id not in ids]
            if not missing:
                continue
            if not ids or len(missing) > max(MAX_DELETE_ABSOLUTE, MAX_DELETE_FRACTION * len(live)):
                raise SuspiciousDeletion(f"{len(missing)} of {len(live)} {type_} vanished; refusing")
            to_delete[type_] = missing
        for type_, missing in to_delete.items():
            cur = conn.execute(
                "UPDATE events SET deleted_at = now(), updated_at = now() WHERE source = %s AND type = %s "
                "AND deleted_at IS NULL AND source_id = ANY(%s)", (self.source, type_, missing))
            stats.deleted += cur.rowcount
