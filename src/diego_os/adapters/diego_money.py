"""Diego Money (Whisper Money) adapter → `finanzas/transaction` events.

Reads through the existing MCP with the read-only token. Writes nothing to Diego Money.

- `search_transactions` returns at most 200 rows and does not paginate: the range is split in half until
  each piece returns fewer than 200. A single day with 200 or more is an error (incomplete data is not accepted).
- `from`/`to` are inclusive (verified 2026-11-16). Amounts in minor units (cents), signed.
- `notes` do NOT get in: they are free text written by people and agents, and Hermes reads this record.
- Shared limit of 60 req/min per user: the client waits 3 s between requests and honors 429.
- Deletions at the source → `deleted_at` (never DELETE), only inside the window read and with a brake against
  mass deletions caused by an odd response.

Dates:
- `ts`/`local_date` = local midnight of `date`, which is Whisper's `transaction_date`: the date Diego TYPES
  when entering it (almost always backdated already). It is NOT the entry date (`created_at`), which Whisper's
  MCP does not expose, nor the bank's date. It is never changed here.
- The real charge date comes from cuadra (charge_dates.py, rule v1) and goes SEPARATELY in each event:
  `charged_at` (the line's date_op, "YYYY-MM-DD", or null), `posted_at` (date_post, or null) and
  `charge_match` {status, statement_line (only if matched), rule}. Explicit null: Diego asked for null, not absent.
- `prepare(conn)` loads from Postgres the live cuadra lines (window ± 7 days) and the transactions already
  stored just outside the window (so mutual uniqueness does not break at the edges). That is why
  `cuadra` runs BEFORE `diego_money` in the Hermes job.
- If any transaction stored as `matched` no longer meets rule v1 against the events in Postgres (rollback,
  supersede, quarantine or a new competing line/transaction), `prepare` extends the window to its date
  (and notes it in adapter_runs) to evaluate it again in the same run even if it is outside the 120 days.
  Deletion detection in Whisper stays in the base window (so old deletions do not trigger
  `SuspiciousDeletion`), and `reconcile` re-evaluates the context transactions at the edges in the same
  transaction without querying Whisper again.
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
CATEGORIES_TOOL = "list_categories"  # read only: type of each category (expense, income, transfer…)
CATEGORY_TYPES = frozenset({"expense", "income", "transfer", "savings", "investment"})
PAGE_LIMIT = 200
ALL_HISTORY_FLOOR = date(2000, 1, 1)
MAX_DELETE_FRACTION = 0.2
MAX_DELETE_ABSOLUTE = 10
# Diego Money limits the MCP to 60 requests/min PER USER, shared with Hermes and with Diego.
# 1 every 3 s = max 20/min: Diego OS never uses more than a third of the budget.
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
    """events() without prepare(): without the cuadra lines no transaction is written."""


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
        self._range: tuple[date, date] | None = None  # the window extended by prepare(), if needed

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
        """The window that is read and matched: the `days` one, extended by prepare() if needed."""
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
        # A stored match that no longer meets rule v1 against Postgres (rollback, supersede, quarantine or a new
        # competitor in cuadra/Whisper) may be outside the window: the window is extended up to it to
        # re-evaluate it in this same transaction (old edits in Whisper outside the 120 days still
        # need `--all`).
        self._range = None
        start, end = self.base_range()
        if (stale := charge_dates.stale_match_dates(conn)) is not None:
            start, end = min(start, stale[0]), max(end, stale[1])
            self._range = (start, end)
            if (run_id := getattr(self, "run_id", None)) is not None:  # adapter_runs states what was actually read
                window_from, window_to = self.window()
                conn.execute("UPDATE adapter_runs SET window_from = %s, window_to = %s WHERE run_id = %s",
                             (window_from, window_to, run_id))
        self.use_charge_inputs(charge_dates.load_lines(conn, start, end),
                               charge_dates.context_transactions(conn, start, end))

    def use_charge_inputs(self, lines: Iterable[charge_dates.Line], context: Iterable[charge_dates.Txn]) -> None:
        """cuadra lines and context transactions (outside the window) for the charged_at rule."""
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
        # Mutual uniqueness needs ALL of the window (plus the edge context) before writing.
        txns = [charge_dates.txn_from_event(e.source_id, e.local_date, e.data) for e in events]
        context = [t for t in self._context if t.id not in self._seen]  # if the date changed, Whisper's wins
        results = charge_dates.match(txns + context, self._lines)
        for event in events:
            charge = charge_dates.charge_fields(results[event.source_id])
            yield dataclasses.replace(event, data={**event.data, **charge})

    def _rescore_stored(self, conn: psycopg.Connection, stats: RunStats) -> None:
        """Re-evaluates in the same transaction (from Postgres, without querying Whisper) the stored transactions
        outside `self._seen` whose charge_dates result may have changed: context at the window edges
        and any `matched` that is still inconsistent (e.g. if it was deleted in Whisper outside `base_range`)."""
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
        # Source deletions are only reconciled in the base window: extending the window for an old match must
        # not turn old deletions in Whisper into a permanent SuspiciousDeletion.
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
