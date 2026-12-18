"""Adaptador Oral-B (dominio salud): cepillado desde `oralb-kpis`.

Lee (solo lectura, `mode=ro`) `~/.local/share/oralb-kpis/oralb-kpis.db`, que escribe `~/proyectos/oralb-kpis`
(sync con la nube de Oral-B, job de Hermes). Solo `normalized_sessions`: no lee `raw_observations` (payload
crudo de la nube, con ids de dispositivo) ni escribe nada.

- `brushing_session`: una por sesión (`source_id` = `session_id`, `ts` = inicio).
- `brushing_day`: una por día local con al menos una sesión (`source_id` = día, `ts` = medianoche local).
- Guiada = la sesión trae cobertura o tiempo por zona (la regla de `oralb_kpis.cloud`). El iO Series 6 sin
  iO Sense solo mide presión y cobertura en sesiones guiadas: en las no guiadas no entran, aunque la nube
  mande algo.
- Ausente ≠ cero: lo que falta no se rellena. Una sesión sin ningún valor no se emite.
- Estados: `oralb-kpis` solo escribe `partial` (la vio una fuente) y `complete` (nube + BLE reconciliadas).
  El estado no marca duplicados y un estado desconocido hace fallar la corrida.
- Duplicados: `oralb-kpis` no junta nube y BLE si el `device_id` difiere, y separa en `partial` un grupo con
  una fuente repetida. Por eso una sesión sin datos de la nube que empieza a ≤ 90 s (su tolerancia) de una
  con datos de la nube es el mismo cepillado visto por BLE: no se emite ni cuenta para el día.
- Borrados: en cada sync `oralb-kpis` borra y reescribe las sesiones de su ventana, y el id es el hash de las
  observaciones agrupadas. Si una observación BLE se reconcilia con una de la nube, el id cambia y el viejo
  desaparece. Por eso, dentro de la ventana leída, lo que desaparece se marca con `deleted_at`
  (freno max(5, 20 %)).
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
DEFAULT_DAYS = 14  # el sync de oralb-kpis reescribe 7 días; 14 cubre sesiones que la app sube tarde
DEFAULT_DB = Path(os.environ.get(
    "DIEGO_OS_ORALB_DB", config.HOME / ".local" / "share" / "oralb-kpis" / "oralb-kpis.db"
))
VALID_STATUSES = frozenset({"partial", "complete"})
SESSION_TYPE = "brushing_session"
DAY_TYPE = "brushing_day"
MAX_DELETE_ABSOLUTE = 5
MAX_DELETE_FRACTION = 0.2
DUPLICATE_GAP = timedelta(seconds=90)  # la tolerancia con la que oralb-kpis agrupa nube y BLE
_ENUM = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")
_METRIC_SOURCES = frozenset({"cloud", "ble_passive", "gatt_ff29"})


class UnknownSessionStatus(ValueError):
    pass


class SuspiciousDeletion(RuntimeError):
    pass


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=config.TZ)


def _number(value: Any) -> int | float | None:
    """Número finito y no negativo; None, bool, NaN/inf, texto o negativo cuentan como ausente."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value if value >= 0 else None


def _metric(summary: dict[str, Any], name: str) -> Any:
    item = summary.get(name)
    return item.get("value") if isinstance(item, dict) else None


def _zones(value: Any) -> dict[str, int | float] | None:
    """Segundos por zona (`topLeft`…): solo llaves tipo enum y números válidos."""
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
    if duration:  # 0 s no es una sesión medida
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
            # En una guiada la presión se mide en vivo: 0 eventos es un dato, no un hueco.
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
    """Quita las sesiones sin datos de la nube que empiezan a ≤ 90 s de una con datos de la nube."""
    anchors = [e.ts for e in sessions if _has_cloud(e)]
    return [e for e in sessions
            if _has_cloud(e) or not any(abs(e.ts - ts) <= DUPLICATE_GAP for ts in anchors)]


def day_events(sessions: Iterable[Event]) -> list[Event]:
    """Un `brushing_day` por día local con al menos una sesión emitida."""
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
            if len(durations) == len(items):  # con sesiones sin duración, la suma subestimaría el día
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
        # Si falta la base, se falla: get_source_status lo muestra en vez de callar un hueco.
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
        # 90 s antes de la ventana como contexto: el duplicado BLE de una sesión de las 23:59 cae en otro día.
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
