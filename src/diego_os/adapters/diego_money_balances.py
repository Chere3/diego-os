"""Adaptador de saldos y deudas de Diego Money (Whisper Money) → `finanzas`, una foto por día local.

Lee por el MCP existente con el token de solo lectura (`mcp:read`). No escribe nada en Diego Money.
Tres llamadas por corrida (más initialize y tools/list), espaciadas 3 s por el límite compartido:

- `list_accounts`: nombre, tipo, banco y moneda de cada cuenta, más el módulo de tarjetas
  (`credit_card_usage`, `credit_card_statement`, `credit_card_detail`). No trae saldos.
- `get_net_worth` (diario, últimos 7 días): saldo de cada cuenta por id. Se toma la fila más reciente ≤ hoy
  y su fecha queda en `as_of`. Una cuenta con saldo null (antes de su primer saldo o archivada) no se emite.
- `list_budgets`: periodo actual de cada presupuesto.

Eventos (ts = medianoche local del día de la corrida; `source_id` = `<día>:<id>`):
`balance_snapshot` (por cuenta con saldo), `card_statement` (por tarjeta), `loan_balance` (por préstamo),
`budget_status` (por presupuesto) y `balance_coverage` (uno por día: cuántas cuentas se listaron, cuántas
traían saldo y cuáles no; así una deuda sin saldo se ve como desconocida y no desaparece en silencio).

Varias corridas el mismo día: cada una sobrescribe los objetos que vuelve a emitir (mismo `source_id`). Lo
que una corrida anterior de ese día emitió y la última ya no (p. ej. una cuenta cuyo saldo pasó a null) se
queda: la foto de un día es la unión de sus corridas; `balance_coverage` refleja solo la última. Nunca se
marca nada con `deleted_at`: los días pasados son la historia.

Las dos vistas de una tarjeta (saldo de la cuenta y `used` del módulo de tarjetas) a veces no cuadran.
Se guardan las dos tal cual, cada número con su origen; nunca se "corrigen".
Ausente ≠ cero: lo que no viene (o viene null, NaN o inf) se omite; sin valores no hay evento.
Nunca entran notas ni texto libre: solo montos, fechas, enums y nombres cortos limpios (cuenta, banco,
presupuesto). Diego Money no da tasa ni plazo de préstamos (verificado 2026-12-13), así que no se guardan.

`days` existe por el contrato del CLI, pero se ignora: cada corrida fotografía solo "hoy".
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections.abc import Iterable
from datetime import date, datetime, timedelta
from typing import Any

from .. import config
from ..mcp_client import ReadOnlyMcpClient
from ..secrets import op_read
from .base import Adapter, Event
from .diego_money import MIN_INTERVAL_SECONDS, day_start

SOURCE = "diego_money_balances"
DOMAIN = "finanzas"
ACCOUNTS_TOOL = "list_accounts"
NET_WORTH_TOOL = "get_net_worth"
BUDGETS_TOOL = "list_budgets"
TOOLS = frozenset({ACCOUNTS_TOOL, NET_WORTH_TOOL, BUDGETS_TOOL})
NET_WORTH_LOOKBACK_DAYS = 6  # si el día de hoy aún no tiene fila, se usa la más reciente (queda en as_of)
BALANCE_ORIGIN = "get_net_worth.evolution.data"
COVERAGE_ORIGIN = f"{ACCOUNTS_TOOL}.accounts + {NET_WORTH_TOOL}.evolution (accounts, data)"

_ID = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")
_ENUM = re.compile(r"^[A-Za-z0-9_.:\-]{1,32}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _minor(value: Any) -> int | None:
    """Monto en unidades menores (centavos) o None. Un decimal no entero es un cambio de contrato."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        if value.is_integer():
            return int(value)
    raise TypeError("amounts must be integer minor units")


def _number(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if math.isfinite(value) else None


def _day(value: Any) -> str | None:
    if not isinstance(value, str) or not _DATE.match(value):
        return None
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError:
        return None


def _enum(value: Any) -> str | None:
    return value if isinstance(value, str) and _ENUM.match(value) else None


def _ident(value: Any) -> str | None:
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    return value if isinstance(value, str) and _ID.match(value) else None


def _name(value: Any, limit: int = 60) -> str | None:
    """Nombre corto (cuenta, banco, presupuesto): dato no confiable. Quita los caracteres de control y de
    formato (categorías Unicode C*), colapsa espacios y acota; la puntuación y los símbolos se quedan."""
    if not isinstance(value, str):
        return None
    chars = []
    for ch in value:
        category = unicodedata.category(ch)
        if category == "Cc":                 # tab, saltos, escape…: separan palabras
            chars.append(" ")
        elif not category.startswith("C"):   # Cf, Co, Cs, Cn (formato, privados, inválidos) se quitan
            chars.append(ch)
    return " ".join("".join(chars).split())[:limit].rstrip() or None


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _compact(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None}


def _first(*candidates: tuple[Any, str]) -> tuple[Any, str | None]:
    """Primer valor presente y su origen (p. ej. límite del uso de tarjeta, si no, el del detalle)."""
    for value, origin in candidates:
        if value is not None:
            return value, origin
    return None, None


def _accounts(payload: Any) -> dict[str, dict[str, Any]]:
    rows = _dict(payload).get("accounts")
    if not isinstance(rows, list):
        raise TypeError("list_accounts: missing accounts list")
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        account_id = _ident(_dict(row).get("id"))
        if account_id and account_id not in out:
            out[account_id] = row
    return out


def _latest_balances(payload: Any, day: date) -> tuple[str | None, dict[str, Any], dict[str, dict[str, Any]]]:
    """(fecha de la fila usada, saldos por cuenta, metadatos por cuenta) de get_net_worth diario."""
    evolution = _dict(payload).get("evolution")
    if not isinstance(evolution, dict) or not isinstance(evolution.get("data"), list):
        raise TypeError("get_net_worth: missing evolution data")
    meta = {k: v for k, v in _dict(evolution.get("accounts")).items() if _ident(k) and isinstance(v, dict)}
    rows = [(_day(r.get("date")), r) for r in evolution["data"] if isinstance(r, dict)]
    rows = [(d, r) for d, r in rows if d is not None and d <= day.isoformat()]
    if not rows:
        return None, {}, meta
    as_of, row = max(rows, key=lambda pair: pair[0])
    return as_of, {k: v for k, v in row.items() if _ident(k) and k not in ("date", "timestamp")}, meta


def _account_fields(account_id: str, account: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
    return _compact({
        "account_id": account_id,
        "account": _name(account.get("name")) or _name(meta.get("name")),
        "type": _enum(account.get("type")) or _enum(meta.get("type")),
        "bank": _name(account.get("bank"), 30) or _name(_dict(meta.get("bank")).get("name"), 30),
        "currency": _enum(account.get("currency")) or _enum(meta.get("currency_code")),
    })


def _card_statement(account_id: str, account: dict[str, Any]) -> dict[str, Any] | None:
    usage = _dict(account.get("credit_card_usage"))
    detail = _dict(account.get("credit_card_detail"))
    statement = _dict(account.get("credit_card_statement"))
    nxt, cycle = _dict(statement.get("next_payment")), _dict(statement.get("current_cycle"))
    u, d = "list_accounts.credit_card_usage", "list_accounts.credit_card_detail"
    n, c = "list_accounts.credit_card_statement.next_payment", "list_accounts.credit_card_statement.current_cycle"
    values: dict[str, tuple[Any, str | None]] = {
        "limit_minor": _first((_minor(usage.get("limit")), f"{u}.limit"),
                              (_minor(detail.get("credit_limit")), f"{d}.credit_limit")),
        "used_minor": (_minor(usage.get("used")), f"{u}.used"),
        "available_minor": (_minor(usage.get("available")), f"{u}.available"),
        "usage_period_from": (_day(usage.get("period_from")), f"{u}.period_from"),
        "usage_period_to": (_day(usage.get("period_to")), f"{u}.period_to"),
        # Corte y vencimiento solo del estado de cuenta: las fechas de credit_card_detail son anclas viejas
        # (1 a 3 meses atrás, verificado 2026-12-13), no el estado vigente; usarlas daría un pago "vencido".
        "statement_closing_date": (_day(nxt.get("closing_date")), f"{n}.closing_date"),
        "payment_due_date": (_day(nxt.get("due_date")), f"{n}.due_date"),
        "statement_amount_minor": (_minor(nxt.get("amount")), f"{n}.amount"),
        "statement_paid_minor": (_minor(nxt.get("paid")), f"{n}.paid"),
        "statement_is_final": (nxt.get("is_final") if isinstance(nxt.get("is_final"), bool) else None,
                               f"{n}.is_final"),
        "next_closing_date": (_day(cycle.get("closing_date")), f"{c}.closing_date"),
        "current_cycle_amount_minor": (_minor(cycle.get("amount")), f"{c}.amount"),
        "statement_frequency": (_enum(detail.get("statement_frequency")), f"{d}.statement_frequency"),
    }
    amount, paid = values["statement_amount_minor"][0], values["statement_paid_minor"][0]
    if amount is not None and paid is not None:  # pagado desconocido ≠ pagado 0: sin él no hay pendiente
        values["pending_to_pay_minor"] = (amount - paid, f"computed: {n}.amount - {n}.paid")
    present = {k: v for k, v in values.items() if v[0] is not None}
    if not present:
        return None
    data = {k: v for k, (v, _) in present.items()}
    data["origins"] = {k: origin for k, (_, origin) in present.items()}
    return data


def _budget(row: dict[str, Any], currency: str | None) -> tuple[str, dict[str, Any]] | None:
    budget_id = _ident(row.get("id"))
    period = _dict(row.get("current_period"))
    if budget_id is None:
        return None
    amounts = _compact({
        "allocated_minor": _minor(period.get("allocated_amount")),
        "spent_minor": _minor(period.get("spent_amount")),
        "remaining_minor": _minor(period.get("remaining_amount")),
    })
    if not amounts:  # sin asignado, gastado ni restante no hay estado que guardar
        return None
    amounts["carried_over_minor"] = _minor(period.get("carried_over_amount"))
    flags = {k: row.get(k) if k in row else period.get(k) for k in ("is_catch_all", "processing_historical")}
    data = _compact({
        "budget_id": budget_id,
        "budget": _name(row.get("name")),
        "period_id": _ident(period.get("id")),
        "period_start": _day(period.get("start_date")),
        "period_end": _day(period.get("end_date")),
        "period_type": _enum(row.get("period_type")),
        "rollover_type": _enum(row.get("rollover_type")),
        "currency": currency,
        **{k: v for k, v in flags.items() if isinstance(v, bool)},
        **amounts,
        "origin": "list_budgets.current_period",
    })
    return budget_id, data


def normalize(day: date, accounts_payload: Any, net_worth_payload: Any, budgets_payload: Any) -> list[Event]:
    """Las tres respuestas del MCP → eventos del día. Determinista: mismas respuestas, mismos eventos."""
    ts = day_start(day)
    space_id = _ident(_dict(accounts_payload).get("space_id"))
    provenance = {"origin": "whisper-money", "tools": sorted(TOOLS), "space_id": space_id}
    accounts = _accounts(accounts_payload)
    as_of, balances, meta = _latest_balances(net_worth_payload, day)
    events: list[Event] = []

    def emit(type_: str, object_id: str, data: dict[str, Any]) -> None:
        events.append(Event(SOURCE, DOMAIN, type_, f"{day.isoformat()}:{object_id}", ts, data, provenance))

    listed = sorted(set(accounts) | set(balances) | set(meta))
    without_balance: list[dict[str, Any]] = []
    for account_id in listed:
        account = _dict(accounts.get(account_id))
        fields = _account_fields(account_id, account, _dict(meta.get(account_id)))
        balance = _minor(balances.get(account_id))
        if balance is None:  # saldo desconocido: no hay balance_snapshot, pero queda en balance_coverage
            without_balance.append({k: fields[k] for k in ("account_id", "account", "type") if k in fields})
        else:
            extra = _compact({"is_connected": account.get("is_connected")
                              if isinstance(account.get("is_connected"), bool) else None,
                              "ownership_percentage": _number(account.get("ownership_percentage"))})
            snapshot = {**fields, **extra, "balance_minor": balance, "as_of": as_of, "origin": BALANCE_ORIGIN}
            emit("balance_snapshot", account_id, snapshot)
            if fields.get("type") == "loan":
                emit("loan_balance", account_id, {**fields, "balance_minor": balance, "as_of": as_of,
                                                  "origin": BALANCE_ORIGIN})
        if fields.get("type") == "credit_card":
            card = _card_statement(account_id, account)
            if card is not None:
                emit("card_statement", account_id, {**fields, **card})
    if listed:
        emit("balance_coverage", "coverage", _compact({
            "accounts_listed": len(listed), "accounts_with_balance": len(listed) - len(without_balance),
            "without_balance": without_balance or None, "as_of": as_of, "origin": COVERAGE_ORIGIN}))

    budgets = _dict(budgets_payload).get("budgets")
    if not isinstance(budgets, list):
        raise TypeError("list_budgets: missing budgets list")
    currency = _enum(_dict(budgets_payload).get("currency"))
    seen: set[str] = set()
    for row in budgets:
        result = _budget(_dict(row), currency)
        if result is not None and result[0] not in seen:
            seen.add(result[0])
            emit("budget_status", *result)
    return events


class DiegoMoneyBalancesAdapter(Adapter):
    source = SOURCE
    version = "1.0.0"

    def __init__(self, days: int | None = 1, today: date | None = None,
                 client: ReadOnlyMcpClient | None = None):
        self.days = days  # contrato del CLI; se ignora: la foto siempre es de hoy
        self.today = today or datetime.now(config.TZ).date()
        self._client = client

    @property
    def client(self) -> ReadOnlyMcpClient:
        if self._client is None:
            self._client = ReadOnlyMcpClient(
                config.DIEGO_MONEY_MCP_URL, op_read(config.OP_REF_DIEGO_MONEY_TOKEN), TOOLS,
                min_interval=MIN_INTERVAL_SECONDS)
        return self._client

    def window(self) -> tuple[datetime | None, datetime | None]:
        return day_start(self.today), day_start(self.today + timedelta(days=1))

    def events(self) -> Iterable[Event]:
        accounts = self.client.call(ACCOUNTS_TOOL, {})
        net_worth = self.client.call(NET_WORTH_TOOL, {
            "from": (self.today - timedelta(days=NET_WORTH_LOOKBACK_DAYS)).isoformat(),
            "to": self.today.isoformat(), "granularity": "daily"})
        budgets = self.client.call(BUDGETS_TOOL, {})
        return normalize(self.today, accounts, net_worth, budgets)
