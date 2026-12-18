"""Fecha real de cargo (`charged_at`) de las transacciones de Diego Money, desde los renglones de cuadra.

La fecha que trae Diego Money es la que Diego TECLEA en Whisper (`transaction_date`), no la de captura ni la del
banco. Aquí se busca, para cada transacción, el renglón de un estado de cuenta conciliado (fuente `cuadra`) que
le corresponde, con una regla estricta, determinista y versionada. Nunca se adivina: si hay duda, null.

Regla "v1" (`match`, pura):
- Candidato = misma cuenta mapeada (`whisper_account_id` del renglón == `account_id` de la transacción), misma
  moneda, mismo monto AL CENTAVO y con signo, y |date_op − fecha tecleada| ≤ WINDOW_DAYS días.
- Signo: los dos lados van en flujo de caja (negativo = salida). En tarjetas de crédito la compra es negativa en
  Whisper y en cuadra (cuadra invierte el signo nativo del banco con `sign_convention = inverted`). Un renglón con
  el signo nativo del banco (`amount_sign = bank_native`, cuadra mal configurado) no se usa nunca: ni como
  candidato ni como cobertura. Una devolución nunca empata con una compra del mismo monto.
- Solo unicidad mutua: la transacción tiene exactamente 1 candidato y ese renglón exactamente 1 candidato. Sin
  desempate por cercanía, sin parecido de descripciones, sin tolerancias.
- Hijas de un split (`split_parent_id`) y transacciones sin cuenta o sin moneda no son aptas. Los borrados
  (en Diego Money o en cuadra) no llegan aquí: solo se cargan eventos vivos.

Estados por transacción:
- `matched`: un solo renglón, mutuamente único.
- `ambiguous`: 2 o más candidatos de cualquiera de los dos lados.
- `no_candidate`: algún estado de cuenta usable de esa cuenta cubre la fecha, pero nada empató.
- `not_covered`: ningún estado usable cubre la fecha, la cuenta no está mapeada, o la fila no es apta.

La regla nunca cambia la fecha tecleada: `ts`/`local_date` de la transacción se quedan como están.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any

import psycopg

from .queries import BadQuery

RULE = "v1"
WINDOW_DAYS = 7
STATUSES = ("matched", "ambiguous", "no_candidate", "not_covered")
# En la cobertura: evento sin charge_match válido (escrito antes de diego_money v0.3.0). Ausente ≠ not_covered.
NOT_EVALUATED = "not_evaluated"
MAX_COVERAGE_DAYS = 366
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
ACCOUNT_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
INVALID_ACCOUNT = "(invalid_id)"  # un id con forma rara nunca sale tal cual en la cobertura
# Signo de un renglón de cuadra: flujo de caja (el único que se compara) o el nativo del banco (nunca se usa).
CASH_FLOW = "cash_flow"
BANK_NATIVE = "bank_native"


@dataclass(frozen=True)
class Txn:
    """Transacción de Diego Money: `day` es la fecha tecleada en Whisper (= local_date del evento)."""

    id: str
    day: date
    amount_minor: int
    currency: str | None
    account_id: str | None
    split_child: bool = False

    @property
    def eligible(self) -> bool:
        return not self.split_child and self.account_id is not None and self.currency is not None


@dataclass(frozen=True)
class Line:
    """Renglón de un estado de cuenta conciliado (evento cuadra/statement_line)."""

    id: str
    account_id: str | None  # cuenta de Whisper mapeada; None si la cuenta de cuadra no está mapeada
    currency: str
    amount_minor: int
    date_op: date
    date_post: date | None = None
    period_start: date | None = None
    period_end: date | None = None
    amount_sign: str = CASH_FLOW

    @property
    def usable(self) -> bool:
        return self.account_id is not None and self.amount_sign == CASH_FLOW

    def covers(self, day: date) -> bool:
        return (self.period_start is not None and self.period_end is not None
                and self.period_start <= day <= self.period_end)


@dataclass(frozen=True)
class Match:
    status: str
    line: Line | None = None


def _unique_ids(items: Sequence[Txn] | Sequence[Line], what: str) -> None:
    counts = Counter(item.id for item in items)
    if any(n > 1 for n in counts.values()):
        raise ValueError(f"duplicate {what} ids")


def match(transactions: Iterable[Txn], lines: Iterable[Line], window_days: int = WINDOW_DAYS) -> dict[str, Match]:
    """Regla v1 para cada transacción (id → Match). Pura: no depende del orden de entrada ni cambia nada."""
    if window_days < 0:
        raise ValueError("window_days must be >= 0")
    txns = list(transactions)
    usable = [line for line in lines if line.usable]
    _unique_ids(txns, "transaction")
    _unique_ids(usable, "statement line")
    by_key: dict[tuple[str | None, str, int], list[Line]] = defaultdict(list)
    periods: dict[str | None, list[Line]] = defaultdict(list)
    for line in usable:
        by_key[(line.account_id, line.currency, line.amount_minor)].append(line)
        if line.period_start is not None and line.period_end is not None:
            periods[line.account_id].append(line)
    window = timedelta(days=window_days)
    candidates: dict[str, list[Line]] = {}
    per_line: Counter[str] = Counter()
    for txn in txns:
        if not txn.eligible or txn.currency is None:
            continue
        same = by_key.get((txn.account_id, txn.currency, txn.amount_minor), [])
        found = [line for line in same if abs(line.date_op - txn.day) <= window]
        candidates[txn.id] = found
        per_line.update(line.id for line in found)
    out: dict[str, Match] = {}
    for txn in txns:
        found = candidates.get(txn.id)
        if found is None:
            out[txn.id] = Match("not_covered")
        elif len(found) == 1 and per_line[found[0].id] == 1:
            out[txn.id] = Match("matched", found[0])
        elif found:
            out[txn.id] = Match("ambiguous")
        elif any(line.covers(txn.day) for line in periods.get(txn.account_id, [])):
            out[txn.id] = Match("no_candidate")
        else:
            out[txn.id] = Match("not_covered")
    return out


def charge_fields(result: Match) -> dict[str, Any]:
    """Campos que se agregan al evento finanzas/transaction. charged_at y posted_at van SIEMPRE, con null
    explícito si no hay fecha (excepción documentada a la regla de omitir lo ausente: Diego pidió null)."""
    line = result.line if result.status == "matched" else None
    info: dict[str, Any] = {"status": result.status, "rule": RULE}
    if line is not None:
        info["statement_line"] = line.id
    return {
        "charged_at": line.date_op.isoformat() if line else None,
        "posted_at": line.date_post.isoformat() if line and line.date_post else None,
        "charge_match": info,
    }


# --- conversión desde eventos (datos propios de Diego OS; estrictos: un tipo raro es un error) ---

def _opt_str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _opt_id(value: Any) -> str | None:
    """Id de cuenta: texto, o entero convertido a texto (nunca un bool)."""
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return _opt_str(value)


def _int(value: Any, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{what} must be integer minor units")
    return value


def _opt_date(value: Any) -> date | None:
    if not isinstance(value, str) or not DATE_RE.fullmatch(value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def txn_from_event(source_id: str, day: date, data: Mapping[str, Any]) -> Txn:
    return Txn(id=str(source_id), day=day, amount_minor=_int(data.get("amount_minor"), "amount_minor"),
               currency=_opt_str(data.get("currency")), account_id=_opt_id(data.get("account_id")),
               split_child=data.get("split_parent_id") is not None)


def line_from_event(source_id: str, data: Mapping[str, Any]) -> Line:
    date_op = _opt_date(data.get("date_op"))
    currency = _opt_str(data.get("currency"))
    if date_op is None or currency is None:
        raise ValueError("statement line without date_op or currency")
    return Line(id=str(source_id), account_id=_opt_str(data.get("whisper_account_id")), currency=currency,
                amount_minor=_int(data.get("amount_minor"), "amount_minor"), date_op=date_op,
                date_post=_opt_date(data.get("date_post")), period_start=_opt_date(data.get("period_start")),
                period_end=_opt_date(data.get("period_end")),
                amount_sign=data.get("amount_sign") if data.get("amount_sign") in (CASH_FLOW, BANK_NATIVE)
                else BANK_NATIVE)  # un signo desconocido nunca se compara


# --- lectura de Postgres (solo SELECT; la usan diego_money.prepare y el reporte en seco) ---

def load_lines(conn: psycopg.Connection, start: date, end: date, window_days: int = WINDOW_DAYS) -> list[Line]:
    """Renglones vivos de cuadra que pueden tocar transacciones fechadas en [start, end]: los de date_op en
    [start − ventana, end + ventana] y los de estados cuyo periodo toca [start, end] (cobertura)."""
    rows = conn.execute(
        "SELECT source_id, data FROM events WHERE source = 'cuadra' AND type = 'statement_line' "
        "AND deleted_at IS NULL AND (local_date BETWEEN %s AND %s "
        "OR (data->>'period_start' <= %s AND data->>'period_end' >= %s))",
        (start - timedelta(days=window_days), end + timedelta(days=window_days), end.isoformat(),
         start.isoformat())).fetchall()
    return [line_from_event(source_id, data) for source_id, data in rows]


def load_transactions(conn: psycopg.Connection, start: date, end: date) -> list[Txn]:
    """Transacciones vivas de Diego Money con fecha tecleada en [start, end], tal como están guardadas."""
    if start > end:
        return []
    rows = conn.execute(
        "SELECT source_id, local_date, data FROM events WHERE source = 'diego_money' AND type = 'transaction' "
        "AND deleted_at IS NULL AND local_date BETWEEN %s AND %s", (start, end)).fetchall()
    return [txn_from_event(source_id, day, data) for source_id, day, data in rows]


def stale_match_dates(conn: psycopg.Connection, window_days: int = WINDOW_DAYS) -> tuple[date, date] | None:
    """(primera, última) fecha tecleada de las transacciones vivas guardadas como `matched` cuyo match ya no cumple
    la regla v1 con los eventos actuales en Postgres:
    - dejó de ser apta, o su renglón ya no está vivo/usable o ya no coincide en cuenta, signo, monto, moneda,
      date_op (= charged_at), date_post (= posted_at) o ventana;
    - otro renglón vivo de cuadra ahora compite por esta misma transacción (perdió unicidad del lado del banco); o
    - otra transacción viva de diego_money ahora compite por el mismo renglón (perdió unicidad del lado de Whisper).
    None si no hay ninguna.

    diego_money extiende su ventana hasta ellas para volver a evaluarlas con la regla: ningún `matched` ya
    inconsistente con los eventos guardados en Postgres sobrevive la siguiente corrida normal (ediciones o borrados
    viejos en Whisper fuera de los 120 días siguen requiriendo `--all`). Converge: tras re-evaluarlas, cada una
    queda sin match o con un renglón vivo y mutuamente único, y ya no sale aquí. Solo SELECT."""
    row = conn.execute(
        "SELECT min(t.local_date), max(t.local_date) FROM events t WHERE t.source = 'diego_money' "
        "AND t.type = 'transaction' AND t.deleted_at IS NULL AND t.data->'charge_match'->>'status' = 'matched' "
        "AND ("
        "  t.data->>'split_parent_id' IS NOT NULL OR t.data->>'account_id' IS NULL OR t.data->>'currency' IS NULL "
        "  OR NOT EXISTS ("
        "    SELECT 1 FROM events l WHERE l.source = 'cuadra' AND l.type = 'statement_line' "
        "    AND l.deleted_at IS NULL AND l.source_id = t.data->'charge_match'->>'statement_line' "
        "    AND l.data->>'whisper_account_id' = t.data->>'account_id' AND l.data->>'amount_sign' = %s "
        "    AND l.data->'amount_minor' = t.data->'amount_minor' AND l.data->>'currency' = t.data->>'currency' "
        "    AND l.data->>'date_op' = t.data->>'charged_at' "
        "    AND l.data->>'date_post' IS NOT DISTINCT FROM t.data->>'posted_at' "
        "    AND abs(l.local_date - t.local_date) <= %s"
        "  ) "
        "  OR EXISTS ("
        "    SELECT 1 FROM events l2 WHERE l2.source = 'cuadra' AND l2.type = 'statement_line' "
        "    AND l2.deleted_at IS NULL AND l2.source_id <> t.data->'charge_match'->>'statement_line' "
        "    AND l2.data->>'whisper_account_id' = t.data->>'account_id' AND l2.data->>'amount_sign' = %s "
        "    AND l2.data->'amount_minor' = t.data->'amount_minor' AND l2.data->>'currency' = t.data->>'currency' "
        "    AND abs(l2.local_date - t.local_date) <= %s"
        "  ) "
        "  OR EXISTS ("
        "    SELECT 1 FROM events l, events t2 WHERE l.source = 'cuadra' AND l.type = 'statement_line' "
        "    AND l.deleted_at IS NULL AND l.source_id = t.data->'charge_match'->>'statement_line' "
        "    AND t2.source = 'diego_money' AND t2.type = 'transaction' AND t2.deleted_at IS NULL "
        "    AND t2.source_id <> t.source_id AND t2.data->>'split_parent_id' IS NULL "
        "    AND t2.data->>'account_id' = t.data->>'account_id' "
        "    AND t2.data->'amount_minor' = t.data->'amount_minor' AND t2.data->>'currency' = t.data->>'currency' "
        "    AND abs(t2.local_date - l.local_date) <= %s"
        "  )"
        ")",
        (CASH_FLOW, window_days, CASH_FLOW, window_days, window_days),
    ).fetchone()
    if row is None or row[0] is None:
        return None
    return row[0], row[1]


def context_transactions(conn: psycopg.Connection, start: date, end: date,
                         window_days: int = WINDOW_DAYS) -> list[Txn]:
    """Transacciones guardadas JUSTO fuera de [start, end] (hasta 2 ventanas): un renglón cerca de la orilla
    puede tener ahí un segundo candidato, y sin verlo la unicidad mutua sería falsa."""
    reach = timedelta(days=2 * window_days)
    return (load_transactions(conn, start - reach, start - timedelta(days=1))
            + load_transactions(conn, end + timedelta(days=1), end + reach))


def dry_run_report(conn: psycopg.Connection, since: date, until: date,
                   windows: Sequence[int] = (3, 7, 14)) -> dict[str, Any]:
    """Reporte en seco (no escribe nada): con los eventos guardados, cuántas transacciones de [since, until]
    quedarían en cada estado, por mes, para cada ventana. Solo conteos: ni montos ni descripciones."""
    if since > until:
        raise ValueError("since must be on or before until")
    if not windows or any(w < 0 for w in windows):
        raise ValueError("windows must be non-negative")
    widest = max(windows)
    inside = load_transactions(conn, since, until)
    ids = {t.id for t in inside}
    # Más contexto o más renglones de los necesarios no cambian el resultado de las de adentro (ver match).
    context = [t for t in context_transactions(conn, since, until, widest) if t.id not in ids]
    lines = load_lines(conn, since, until, widest)
    out: dict[str, Any] = {"since": since.isoformat(), "until": until.isoformat(), "rule": RULE, "windows": []}
    for window in windows:
        results = match(inside + context, lines, window)
        months: dict[str, Counter[str]] = defaultdict(Counter)
        for txn in inside:
            months[txn.day.strftime("%Y-%m")][results[txn.id].status] += 1
        out["windows"].append({
            "window_days": window,
            "months": [{"month": month, "total": sum(c.values()), **{s: c[s] for s in STATUSES}}
                       for month, c in sorted(months.items())],
        })
    return out


def coverage(conn: psycopg.Connection, since: date, until: date) -> dict[str, Any]:
    """Cobertura de charged_at GUARDADA en los eventos de diego_money: solo conteos por mes × estado y por
    cuenta (id de Whisper). Sin montos, descripciones ni ids de transacción."""
    if not isinstance(since, date) or not isinstance(until, date):
        raise BadQuery("since and until must be dates")
    if since > until:
        raise BadQuery("since must be on or before until")
    if (until - since).days + 1 > MAX_COVERAGE_DAYS:
        raise BadQuery(f"range is limited to {MAX_COVERAGE_DAYS} days (inclusive)")
    rows = conn.execute(
        "SELECT to_char(local_date, 'YYYY-MM'), data->>'account_id', data->'charge_match'->>'status', "
        "data->'charge_match'->>'rule', count(*) FROM events WHERE source = 'diego_money' AND type = 'transaction' "
        "AND deleted_at IS NULL AND local_date BETWEEN %s AND %s GROUP BY 1, 2, 3, 4",
        (since, until)).fetchall()
    statuses = (*STATUSES, NOT_EVALUATED)
    totals: Counter[str] = Counter()
    months: dict[str, Counter[str]] = defaultdict(Counter)
    accounts: dict[str | None, Counter[str]] = defaultdict(Counter)
    for month, account_id, status, rule, n in rows:
        bucket = status if status in STATUSES and rule == RULE else NOT_EVALUATED
        totals[bucket] += n
        months[month][bucket] += n
        if account_id is not None and not ACCOUNT_ID_RE.fullmatch(account_id):
            account_id = INVALID_ACCOUNT
        accounts[account_id][bucket] += n

    def counts(c: Counter[str]) -> dict[str, int]:
        return {"total": sum(c.values()), **{s: c[s] for s in statuses}}

    return {
        "since": since.isoformat(), "until": until.isoformat(), "rule": RULE, "window_days": WINDOW_DAYS,
        "statuses": list(statuses), "totals": counts(totals),
        "months": [{"month": m, **counts(c)} for m, c in sorted(months.items())],
        "accounts": [{"account_id": a, **counts(c)}
                     for a, c in sorted(accounts.items(), key=lambda kv: (kv[0] is None, kv[0] or ""))],
        "notes": ("Solo conteos. La fecha de cada transacción es la que Diego tecleó en Whisper; charged_at es la "
                  "fecha de operación del renglón de estado de cuenta (cuadra) que le corresponde sin duda. "
                  "not_evaluated = evento sin charge_match (anterior a diego_money v0.3.0), no es not_covered. "
                  "Meses sin transacciones no aparecen."),
    }
