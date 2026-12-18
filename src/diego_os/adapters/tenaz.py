"""Adaptador `tenaz` (dominio aprendizaje): lee el último `tenaz-export/1` del buzón cifrado.

Privacidad por construcción, aunque la Mac se equivoque:
- Solo entran campos de una allowlist por tipo de registro.
- Un texto solo entra si parece un enum o id (`^[A-Za-z0-9_.:-]{1,64}$`); cualquier otra cosa se descarta.
  Así nunca pasa `answerText`, texto de escritura, notas ni contenido de tarjetas.
- Números finitos y booleanos; ausente ≠ cero (lo que no viene no se rellena).

Eventos: tenaz_review, tenaz_intrusion, tenaz_exam, tenaz_band, tenaz_writing, tenaz_contract (uno por fila,
`source_id` = id de Tenaz) y tenaz_snapshot (uno por día local de exportación). Las filas que desaparecen del
export se marcan con `deleted_at`, solo dentro de la ventana exportada y con el freno de borrado sospechoso.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg

from .. import config
from ..tenaz_ingest import load_latest
from .base import Adapter, Event, RunStats

_ENUM = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")
MAX_DELETE_ABSOLUTE = 10
MAX_DELETE_FRACTION = 0.2

# tipo de evento: (llave en el export, campo de timestamp, campos permitidos)
RECORDS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "tenaz_review": ("reviews", "ts_ms", ("card_id", "rating", "state_before", "state_after", "duration_ms",
                                         "input_mode", "surface", "elapsed_days", "scheduled_days", "app_focus_ok")),
    "tenaz_intrusion": ("intrusions", "ts_ms", ("surface", "trigger", "decision", "outcome", "duration_ms", "reason")),
    "tenaz_exam": ("exam_attempts", "started_at_ms", ("kind", "finished_at_ms", "status", "band")),
    "tenaz_band": ("band_history", "ts_ms", ("skill", "band", "source")),
    "tenaz_writing": ("writing", "ts_ms", ("kind", "word_count", "duration_ms", "grade")),
    "tenaz_contract": ("contract_ledger", "ts_ms", ("kind", "vitality_delta", "scales_delta")),
}
SECTION_FIELDS = ("section", "score", "max", "band")
SNAPSHOT_NUMBERS = ("mastered_words", "vitality", "scales", "verified_band")
CARD_STATES = ("new", "learning", "review", "relearning")


def _value(value: Any) -> Any:
    """Escalar seguro o None (descartado)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value if math.isfinite(value) else None
    if isinstance(value, str) and _ENUM.match(value):
        return value
    return None


def _pick(row: dict[str, Any], fields: Iterable[str]) -> dict[str, Any]:
    out = {}
    for key in fields:
        value = _value(row.get(key))
        if value is not None:
            out[key] = value
    return out


def _instant(ms: Any) -> datetime | None:
    if isinstance(ms, bool) or not isinstance(ms, (int, float)) or not math.isfinite(ms) or ms <= 0:
        return None
    return datetime.fromtimestamp(ms / 1000, UTC)


def normalize(document: dict[str, Any]) -> tuple[list[Event], dict[str, set[str]]]:
    events: list[Event] = []
    seen: dict[str, set[str]] = {}
    provenance = {"export_id": _value(document.get("export_id")),
                  "app_version": _value((document.get("app") or {}).get("version"))}
    for type_, (key, ts_field, fields) in RECORDS.items():
        ids = seen.setdefault(type_, set())
        for row in document.get(key) or []:
            if not isinstance(row, dict):
                continue
            source_id = _value(row.get("id"))
            ts = _instant(row.get(ts_field))
            if source_id is None or ts is None:
                continue
            data = _pick(row, fields)
            if type_ == "tenaz_exam":
                sections = [s for s in (_pick(x, SECTION_FIELDS) for x in row.get("sections") or [] if isinstance(x, dict)) if s]
                if sections:
                    data["sections"] = sections
            ids.add(str(source_id))
            events.append(Event("tenaz", "aprendizaje", type_, str(source_id), ts, data, provenance))
    snapshot = document.get("snapshot")
    generated = _instant(document.get("generated_at_ms"))
    if isinstance(snapshot, dict) and generated is not None:
        data = _pick(snapshot, SNAPSHOT_NUMBERS)
        if isinstance(snapshot.get("recovery_mode"), bool):
            data["recovery_mode"] = snapshot["recovery_mode"]
        states = snapshot.get("cards_by_state")
        if isinstance(states, dict):
            data["cards_by_state"] = _pick(states, CARD_STATES)
        stage = snapshot.get("stage")
        if isinstance(stage, dict):
            data["stage"] = _pick(stage, ("index", "name"))
        if data:
            day = generated.astimezone(config.TZ).date().isoformat()
            events.append(Event("tenaz", "aprendizaje", "tenaz_snapshot", day, generated, data, provenance))
    return events, seen


class SuspiciousDeletion(RuntimeError):
    pass


class TenazAdapter(Adapter):
    source = "tenaz"
    version = "1.0.0"

    def __init__(self, inbox: Path | None = None, days: int | None = None) -> None:
        self.inbox = inbox
        self._seen: dict[str, set[str]] = {}
        self._window_from: datetime | None = None
        self._truncated = False

    def window(self) -> tuple[datetime | None, datetime | None]:
        return (self._window_from, None)

    def events(self) -> Iterable[Event]:
        document = load_latest(self.inbox)
        window = document.get("window") if isinstance(document.get("window"), dict) else {}
        self._truncated = window.get("truncated") is True
        self._window_from = _instant(window.get("from_ms")) if self._truncated else None
        events, self._seen = normalize(document)
        return events

    def reconcile(self, conn: psycopg.Connection, stats: RunStats) -> None:
        for type_, ids in self._seen.items():
            query = ("SELECT source_id FROM events WHERE source = 'tenaz' AND type = %s AND deleted_at IS NULL"
                     + (" AND ts >= %s" if self._window_from else ""))
            params: tuple = (type_, self._window_from) if self._window_from else (type_,)
            live = [row[0] for row in conn.execute(query, params).fetchall()]
            missing = [source_id for source_id in live if source_id not in ids]
            if not missing:
                continue
            if len(missing) > max(MAX_DELETE_ABSOLUTE, MAX_DELETE_FRACTION * len(live)):
                raise SuspiciousDeletion(f"{len(missing)} of {len(live)} {type_} vanished; refusing")
            cur = conn.execute(
                "UPDATE events SET deleted_at = now(), updated_at = now() WHERE source = 'tenaz' AND type = %s "
                "AND deleted_at IS NULL AND source_id = ANY(%s)", (type_, missing))
            stats.deleted += cur.rowcount
