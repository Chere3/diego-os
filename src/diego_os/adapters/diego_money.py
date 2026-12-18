"""Adaptador de Diego Money (Whisper Money) → eventos `finanzas/transaction`.

Lee por el MCP existente con el token de solo lectura. No escribe nada en Diego Money.

- `search_transactions` devuelve máx. 200 filas y no pagina: el rango se parte por la mitad hasta que
  cada tramo traiga menos de 200. Un solo día con 200 o más es un error (no se acepta un dato incompleto).
- `from`/`to` son inclusivos (verificado 2026-11-16). Montos en unidades menores (centavos), con signo.
- Las `notes` NO entran: son texto libre escrito por personas y agentes, y Hermes lee este registro.
- Límite compartido de 60 req/min por usuario: el cliente espera 3 s entre solicitudes y respeta 429.
- Borrados en origen → `deleted_at` (nunca DELETE), solo dentro de la ventana leída y con un freno contra
  borrados masivos por una respuesta rara.

Fechas:
- `ts`/`local_date` = medianoche local de `date`, que es el `transaction_date` de Whisper: la fecha que Diego
  TECLEA al capturar (casi siempre ya retrofechada). NO es la fecha de captura (`created_at`), que el MCP de
  Whisper no expone, ni la del banco. Nunca se cambia aquí.
- La fecha real de cargo sale de cuadra (charge_dates.py, regla v1) y va APARTE en cada evento:
  `charged_at` (date_op del renglón, "YYYY-MM-DD", o null), `posted_at` (date_post, o null) y
  `charge_match` {status, statement_line (solo si matched), rule}. null explícito: Diego pidió null, no ausente.
- `prepare(conn)` carga de Postgres los renglones vivos de cuadra (ventana ± 7 días) y las transacciones ya
  guardadas justo fuera de la ventana (para que la unicidad mutua no se rompa en las orillas). Por eso
  `cuadra` corre ANTES que `diego_money` en el job de Hermes.
- Si alguna transacción guardada como `matched` ya no cumple la regla v1 con los eventos en Postgres (rollback,
  reemplazo, cuarentena o un nuevo renglón/transacción competidor), `prepare` extiende la ventana hasta su fecha
  (y lo anota en adapter_runs) para volver a evaluarla en la misma corrida aunque esté fuera de los 120 días. La
  detección de borrados en Whisper se queda en la ventana base (para no disparar `SuspiciousDeletion` por borrados
  viejos), y `reconcile` re-evalúa en la misma transacción las transacciones de contexto en las orillas sin volver
  a consultar Whisper.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable
from datetime import date, datetime, time, timedelta
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from .. import charge_dates, config
from ..mcp_client import ReadOnlyMcpClient
from ..secrets import op_read
from .base import Adapter, Event, RunStats, content_hash

DOMAIN = "finanzas"
TOOL = "search_transactions"
CATEGORIES_TOOL = "list_categories"  # solo lectura: tipo de cada categoría (gasto, ingreso, transferencia…)
CATEGORY_TYPES = frozenset({"expense", "income", "transfer", "savings", "investment"})
PAGE_LIMIT = 200
ALL_HISTORY_FLOOR = date(2000, 1, 1)
MAX_DELETE_FRACTION = 0.2
MAX_DELETE_ABSOLUTE = 10
# Diego Money limita el MCP a 60 solicitudes/min POR USUARIO, compartidas con Hermes y con Diego.
# 1 cada 3 s = máx. 20/min: Diego OS nunca usa más de un tercio del presupuesto.
MIN_INTERVAL_SECONDS = 3.0


class WindowTooDense(RuntimeError):
    pass


class SuspiciousDeletion(RuntimeError):
    pass


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=config.TZ)


def normalize_transaction(txn: dict[str, Any], space_id: str | None,
                          category_types: dict[str, str] | None = None) -> Event:
    amount = txn["amount"]
    if not isinstance(amount, int) or isinstance(amount, bool):
        raise TypeError("amount must be integer minor units")
    data = {
        "amount_minor": amount,
        "currency": txn["currency"],
        "description": txn.get("description"),
        "category": txn.get("category"),
        "category_id": txn.get("category_id"),
        "category_type": (category_types or {}).get(txn.get("category_id") or ""),
        "account": txn.get("account"),
        "account_id": txn.get("account_id"),
        "origin": txn.get("source"),
        "creditor_name": txn.get("creditor_name"),
        "debtor_name": txn.get("debtor_name"),
        "split_parent_id": txn.get("split_parent_id"),
        "labels": sorted(label["name"] for label in txn.get("labels") or []),
    }
    data = {k: v for k, v in data.items() if v is not None and v != []}
    return Event(
        source="diego_money", domain=DOMAIN, type="transaction", source_id=str(txn["id"]),
        ts=day_start(date.fromisoformat(txn["date"])), data=data,
        provenance={"origin": "whisper-money", "tool": TOOL, "space_id": space_id},
    )


class ChargeInputsMissing(RuntimeError):
    """events() sin prepare(): sin los renglones de cuadra no se escribe ninguna transacción."""


class DiegoMoneyAdapter(Adapter):
    source = "diego_money"
    version = "0.3.0"

    def __init__(self, days: int | None = 120, today: date | None = None,
                 client: ReadOnlyMcpClient | None = None):
        self.days = days
        self.today = today or datetime.now(config.TZ).date()
        self._client = client
        self._seen: set[str] = set()
        self._seen_dates: dict[str, date] = {}
        self._lines: list[charge_dates.Line] | None = None
        self._context: list[charge_dates.Txn] = []
        self._range: tuple[date, date] | None = None  # la ventana extendida por prepare(), si hizo falta

    @property
    def client(self) -> ReadOnlyMcpClient:
        if self._client is None:
            self._client = ReadOnlyMcpClient(
                config.DIEGO_MONEY_MCP_URL, op_read(config.OP_REF_DIEGO_MONEY_TOKEN), frozenset({TOOL, CATEGORIES_TOOL}),
                min_interval=MIN_INTERVAL_SECONDS)
        return self._client

    def base_range(self) -> tuple[date, date]:
        start = ALL_HISTORY_FLOOR if self.days is None else self.today - timedelta(days=self.days - 1)
        return start, self.today

    def date_range(self) -> tuple[date, date]:
        """La ventana que se lee y se empata: la de `days`, extendida por prepare() si hace falta."""
        return self._range or self.base_range()

    def window(self) -> tuple[datetime | None, datetime | None]:
        start, end = self.date_range()
        return day_start(start), day_start(end + timedelta(days=1))

    def _fetch(self, start: date, end: date) -> Iterable[tuple[dict[str, Any], str | None]]:
        result = self.client.call(TOOL, {"from": start.isoformat(), "to": end.isoformat(), "limit": PAGE_LIMIT})
        rows = result.get("transactions")
        if not isinstance(rows, list):
            raise TypeError("search_transactions: missing transactions list")
        if len(rows) < PAGE_LIMIT:
            for row in rows:
                if not start.isoformat() <= row["date"] <= end.isoformat():
                    raise ValueError("search_transactions returned a row outside the requested range")
                yield row, result.get("space_id")
            return
        if start == end:
            raise WindowTooDense(f"{PAGE_LIMIT}+ transactions on a single day")
        middle = start + (end - start) // 2
        yield from self._fetch(start, middle)
        yield from self._fetch(middle + timedelta(days=1), end)

    def category_types(self) -> dict[str, str]:
        result = self.client.call(CATEGORIES_TOOL, {})
        rows = result.get("categories") if isinstance(result, dict) else result
        if not isinstance(rows, list):
            raise TypeError("list_categories: missing categories list")
        return {str(c["id"]): c["type"] for c in rows if c.get("type") in CATEGORY_TYPES}

    def prepare(self, conn: psycopg.Connection) -> None:
        # Un match guardado que ya no cumple la regla v1 con Postgres (rollback, reemplazo, cuarentena o nuevo
        # competidor en cuadra/Whisper) puede estar fuera de la ventana: se extiende la ventana hasta él para
        # re-evaluarlo en esta misma transacción (ediciones viejas en Whisper fuera de los 120 días siguen
        # requiriendo `--all`).
        self._range = None
        start, end = self.base_range()
        if (stale := charge_dates.stale_match_dates(conn)) is not None:
            start, end = min(start, stale[0]), max(end, stale[1])
            self._range = (start, end)
            if (run_id := getattr(self, "run_id", None)) is not None:  # adapter_runs dice lo que se leyó de verdad
                window_from, window_to = self.window()
                conn.execute("UPDATE adapter_runs SET window_from = %s, window_to = %s WHERE run_id = %s",
                             (window_from, window_to, run_id))
        self.use_charge_inputs(charge_dates.load_lines(conn, start, end),
                               charge_dates.context_transactions(conn, start, end))

    def use_charge_inputs(self, lines: Iterable[charge_dates.Line], context: Iterable[charge_dates.Txn]) -> None:
        """Renglones de cuadra y transacciones de contexto (fuera de la ventana) para la regla de charged_at."""
        self._lines = list(lines)
        self._context = list(context)

    def events(self) -> Iterable[Event]:
        if self._lines is None:
            raise ChargeInputsMissing("prepare() must run before events()")
        self._seen = set()
        self._seen_dates = {}
        start, end = self.date_range()
        types = self.category_types()
        events: list[Event] = []
        for row, space_id in self._fetch(start, end):
            event = normalize_transaction(row, space_id, types)
            if event.source_id in self._seen:
                continue
            self._seen.add(event.source_id)
            self._seen_dates[event.source_id] = event.local_date
            events.append(event)
        # La unicidad mutua necesita TODAS las de la ventana (más el contexto de las orillas) antes de escribir.
        txns = [charge_dates.txn_from_event(e.source_id, e.local_date, e.data) for e in events]
        context = [t for t in self._context if t.id not in self._seen]  # si cambió de fecha, gana la de Whisper
        results = charge_dates.match(txns + context, self._lines)
        for event in events:
            charge = charge_dates.charge_fields(results[event.source_id])
            yield dataclasses.replace(event, data={**event.data, **charge})

    def _rescore_stored(self, conn: psycopg.Connection, stats: RunStats) -> None:
        """Re-evalúa en la misma transacción (desde Postgres, sin consultar Whisper) las transacciones guardadas
        fuera de `self._seen` cuyo resultado de charge_dates pudo cambiar: contexto en las orillas de la ventana
        y cualquier `matched` que siga inconsistente (p. ej. si se borró en Whisper fuera de `base_range`)."""
        start, end = self.date_range()
        reach = timedelta(days=2 * charge_dates.WINDOW_DAYS)
        bands: list[tuple[date, date]] = [
            (start - reach, start - timedelta(days=1)),
            (end + timedelta(days=1), end + reach),
        ]
        if (stale := charge_dates.stale_match_dates(conn)) is not None:
            bands.append(stale)
        updated_ids: set[str] = set()
        for band_start, band_end in bands:
            if band_start > band_end:
                continue
            rows = conn.execute(
                "SELECT source_id, local_date, data FROM events WHERE source = %s AND type = 'transaction' "
                "AND deleted_at IS NULL AND local_date BETWEEN %s AND %s",
                (self.source, band_start, band_end)).fetchall()
            targets = [(sid, day, data) for sid, day, data in rows
                       if sid not in self._seen and sid not in updated_ids]
            if not targets:
                continue
            min_d = min(day for _, day, _ in targets)
            max_d = max(day for _, day, _ in targets)
            lines = charge_dates.load_lines(conn, min_d, max_d)
            txns = charge_dates.load_transactions(conn, min_d - reach, max_d + reach)
            results = charge_dates.match(txns, lines)
            for sid, _day, data in targets:
                new_charge = charge_dates.charge_fields(results[sid])
                if any(k not in data or data[k] != v for k, v in new_charge.items()):
                    new_data = {**data, **new_charge}
                    conn.execute(
                        "UPDATE events SET data = %s, data_hash = %s, updated_at = now() "
                        "WHERE source = %s AND type = 'transaction' AND source_id = %s AND deleted_at IS NULL",
                        (Jsonb(new_data), content_hash(new_data), self.source, sid))
                    stats.updated += 1
                    updated_ids.add(sid)

    def reconcile(self, conn: psycopg.Connection, stats: RunStats) -> None:
        # Los borrados en origen solo se concilian en la ventana base: extender la ventana por un match viejo no
        # debe convertir borrados antiguos en Whisper en un SuspiciousDeletion permanente.
        base_start, base_end = self.base_range()
        live = conn.execute(
            "SELECT source_id FROM events WHERE source = %s AND type = 'transaction' AND deleted_at IS NULL "
            "AND local_date BETWEEN %s AND %s", (self.source, base_start, base_end)).fetchall()
        missing = [row[0] for row in live if row[0] not in self._seen]
        if missing:
            base_seen = {sid for sid, day in self._seen_dates.items() if base_start <= day <= base_end}
            if not base_seen or len(missing) > max(MAX_DELETE_ABSOLUTE, MAX_DELETE_FRACTION * len(live)):
                raise SuspiciousDeletion(f"{len(missing)} of {len(live)} transactions vanished; refusing")
            cur = conn.execute(
                "UPDATE events SET deleted_at = now(), updated_at = now() WHERE source = %s AND type = 'transaction' "
                "AND deleted_at IS NULL AND source_id = ANY(%s)", (self.source, missing))
            stats.deleted += cur.rowcount
        self._rescore_stored(conn, stats)
