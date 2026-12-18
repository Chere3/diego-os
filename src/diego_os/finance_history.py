"""Deudas de Diego Money a lo largo del tiempo: historia, proyección de pago y cuadre entre vistas.

Solo lectura sobre los eventos de `diego_money_balances` (una foto por día). Lo usan el MCP y la API con el
rol dos_reader. Convenciones de Diego Money (verificadas 2026-12-13):
- Tarjeta, vista de cuentas (`balance_snapshot` tipo credit_card): saldo negativo = deuda; deuda = −saldo.
- Tarjeta, módulo de tarjetas (`card_statement.used_minor`): monto usado, en positivo. Va al lado: nunca se
  suma al total ni se usa para "corregir" la otra vista.
- Préstamo (`loan_balance`): saldo positivo = lo que se debe.
- Total = tarjetas (vista de cuentas, la misma del patrimonio de Diego Money) + préstamos. Solo MXN.
Ausente ≠ cero: un día sin foto queda en null. Una cuenta de deuda (tarjeta o préstamo) sin saldo ese día
(según `balance_coverage` o porque solo está en el módulo de tarjetas) es deuda desconocida: no entra en los
totales, se lista en `accounts_without_balance` y el día queda `complete: false`. Si alguna corrida del día
trajo su saldo, ese saldo vale (la foto de un día es la unión de sus corridas).
Montos en centavos (`*_minor`) y en pesos (`*_pesos`).
"""

from __future__ import annotations

import math
from datetime import date
from typing import Any

import psycopg
from psycopg.rows import dict_row

from .queries import BadQuery

SOURCE = "diego_money_balances"
CURRENCY = "MXN"
MAX_RANGE_DAYS = 366
CONSISTENCY_THRESHOLD_MINOR = 100  # 1 peso
AVG_DAYS_PER_MONTH = 365.2425 / 12
MAX_PROJECTION_MONTHS = 1200
DEBT_TYPES = ("credit_card", "loan")
ROW_TYPES = ["balance_snapshot", "card_statement", "loan_balance", "balance_coverage"]
CONVENTIONS = ("Tarjetas: saldo negativo de la cuenta = deuda. Préstamos: saldo positivo = deuda. "
               "Total = tarjetas (saldos de cuentas) + préstamos; el módulo de tarjetas (used) va aparte. "
               "Los totales solo suman cuentas con saldo conocido: si complete es false, las cuentas de "
               "accounts_without_balance tienen deuda desconocida (no cero) y el total real puede ser mayor. "
               "Días sin foto = null. Solo MXN.")


def _pesos(minor: int | None) -> float | None:
    return None if minor is None else round(minor / 100, 2)


def _money(name: str, minor: int | None) -> dict[str, Any]:
    return {f"{name}_minor": minor, f"{name}_pesos": _pesos(minor)}


def _rows(conn: psycopg.Connection, since: date | None, until: date | None) -> list[dict[str, Any]]:
    where, params = ["source = %s", "deleted_at IS NULL", "type = ANY(%s)"], [SOURCE, ROW_TYPES]
    if since is not None:
        where.append("local_date >= %s")
        params.append(since)
    if until is not None:
        where.append("local_date <= %s")
        params.append(until)
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(f"SELECT local_date, type, data FROM events WHERE {' AND '.join(where)} "
                           "ORDER BY local_date, type, source_id", params).fetchall()


def _debt_by_day(rows: list[dict[str, Any]]) -> dict[date, dict[str, Any]]:
    """Por día con foto (algún balance_snapshot): deuda conocida por tipo, cuentas de deuda sin saldo y detalle.

    Un tipo (tarjetas o préstamos) queda en None si ese día solo tiene cuentas de ese tipo sin saldo: no hay
    ninguna cifra conocida y 0 sería inventar. `complete` es None si el día no tiene `balance_coverage`.
    """
    days: dict[date, dict[str, Any]] = {}
    for r in rows:
        if r["type"] == "balance_snapshot":
            days.setdefault(r["local_date"], {"module": None, "accounts": {}, "unknown": {}, "excluded": set(),
                                              "coverage": False})
    for r in rows:
        day = days.get(r["local_date"])
        data = r["data"]
        if (day is None or r["type"] not in ROW_TYPES
                or (r["type"] == "balance_snapshot" and data.get("type") != "credit_card")):
            continue
        if r["type"] == "balance_coverage":
            day["coverage"] = True
            for a in data.get("without_balance") or []:
                if isinstance(a, dict) and a.get("type") in DEBT_TYPES:
                    day["unknown"][a.get("account_id")] = a
            continue
        account_id = data.get("account_id")
        if data.get("currency") != CURRENCY:
            day["excluded"].add(account_id)
            continue
        entry = day["accounts"].setdefault(account_id, {
            "account_id": account_id, "account": data.get("account"),
            "type": "loan" if r["type"] == "loan_balance" else "credit_card",
            "balance_minor": None, "debt_minor": None})
        if r["type"] == "card_statement":
            used = data.get("used_minor")
            entry["card_used_minor"] = used
            if used is not None:
                day["module"] = (day["module"] or 0) + used
            continue
        balance = data["balance_minor"]
        entry.update(balance_minor=balance,
                     debt_minor=max(-balance, 0) if r["type"] == "balance_snapshot" else max(balance, 0))
    for day in days.values():
        accounts, unknown = day["accounts"], day["unknown"]
        for account_id, a in accounts.items():
            if a["debt_minor"] is None:  # tarjeta solo en el módulo de tarjetas: su saldo no se conoce
                unknown.setdefault(account_id, {"account_id": account_id, "account": a["account"], "type": a["type"]})
        for account_id in [k for k in unknown if k in day["excluded"]
                           or (k in accounts and accounts[k]["debt_minor"] is not None)]:
            del unknown[account_id]  # alguna corrida del día sí trajo su saldo (o no es MXN)
        for account_id, a in unknown.items():
            accounts.setdefault(account_id, {"account_id": account_id, "account": a.get("account"),
                                             "type": a.get("type"), "balance_minor": None, "debt_minor": None})
        for kind in DEBT_TYPES:
            known = [a["debt_minor"] for a in accounts.values() if a["type"] == kind and a["debt_minor"] is not None]
            missing = any(a.get("type") == kind for a in unknown.values())
            day[kind] = None if missing and not known else sum(known)
        parts = [day[kind] for kind in DEBT_TYPES if day[kind] is not None]
        day["total"] = sum(parts) if parts else None
        day["complete"] = False if unknown else (True if day["coverage"] else None)
    return days


def _known_debts(d: dict[str, Any]) -> dict[Any, int]:
    return {k: a["debt_minor"] for k, a in d["accounts"].items() if a["debt_minor"] is not None}


def _without_balance(d: dict[str, Any]) -> list[dict[str, Any]]:
    return [{k: a.get(k) for k in ("account_id", "account", "type")}
            for a in sorted(d["unknown"].values(), key=lambda a: (str(a.get("type")), str(a.get("account_id"))))]


def _day_out(day: date, d: dict[str, Any] | None) -> dict[str, Any]:
    if d is None:
        return {"date": day.isoformat(), "has_snapshot": False, "complete": None,
                **_money("credit_card_debt", None), **_money("card_module_used", None),
                **_money("loan_debt", None), **_money("total_debt", None),
                "accounts_without_balance": None, "accounts": None}
    accounts = []
    for a in sorted(d["accounts"].values(),
                    key=lambda a: (str(a["type"]), a["account"] or "", str(a["account_id"] or ""))):
        out = {k: a[k] for k in ("account_id", "account", "type")}
        out.update(_money("balance", a["balance_minor"]), **_money("debt", a["debt_minor"]))
        if "card_used_minor" in a:
            out.update(_money("card_used", a["card_used_minor"]))
        accounts.append(out)
    out = {"date": day.isoformat(), "has_snapshot": True, "complete": d["complete"],
           **_money("credit_card_debt", d["credit_card"]), **_money("card_module_used", d["module"]),
           **_money("loan_debt", d["loan"]), **_money("total_debt", d["total"]),
           "accounts_without_balance": _without_balance(d), "accounts": accounts}
    if d["excluded"]:
        out["excluded_non_mxn_accounts"] = sorted(str(x) for x in d["excluded"])
    return out


def debt_history(conn: psycopg.Connection, since: date, until: date) -> dict[str, Any]:
    """Deuda por día, de since a until (días locales, ambos incluidos, máx. 366 días), desde las fotos diarias.

    Por día: deuda de tarjetas según los saldos de las cuentas (saldo negativo = deuda), uso según el módulo de
    tarjetas (`used`, aparte y sin mezclar), deuda de préstamos, total (tarjetas por saldo + préstamos) y el
    detalle por cuenta. Montos en centavos (*_minor) y pesos (*_pesos), MXN. Un día sin foto queda en null,
    no en cero. Los totales solo suman cuentas con saldo conocido: `complete: false` avisa que hay tarjetas o
    préstamos sin saldo ese día (`accounts_without_balance`, deuda desconocida, no cero).
    """
    if not isinstance(since, date) or not isinstance(until, date):
        raise BadQuery("since and until must be dates")
    if since > until:
        raise BadQuery("since must be on or before until")
    if (until - since).days + 1 > MAX_RANGE_DAYS:
        raise BadQuery(f"range is limited to {MAX_RANGE_DAYS} days (inclusive)")
    by_day = _debt_by_day(_rows(conn, since, until))
    days = [_day_out(date.fromordinal(n), by_day.get(date.fromordinal(n)))
            for n in range(since.toordinal(), until.toordinal() + 1)]
    return {"since": since.isoformat(), "until": until.isoformat(), "currency": CURRENCY,
            "days_with_snapshot": len(by_day), "conventions": CONVENTIONS, "days": days}


def _add_months(day: date, months: int) -> str:
    index = day.year * 12 + day.month - 1 + months
    return f"{index // 12:04d}-{index % 12 + 1:02d}"


def _payment_minor(monthly_payment_pesos: Any) -> int:
    if isinstance(monthly_payment_pesos, bool) or not isinstance(monthly_payment_pesos, (int, float)):
        raise BadQuery("monthly_payment must be a number of pesos")
    if not math.isfinite(monthly_payment_pesos) or monthly_payment_pesos <= 0:
        raise BadQuery("monthly_payment must be greater than 0")
    minor = round(monthly_payment_pesos * 100)
    if minor < 1:
        raise BadQuery("monthly_payment must be at least 0.01 pesos")
    return minor


def _rated_loans(rows: list[dict[str, Any]], day: date) -> dict[str, float]:
    """Tasa anual (%) por préstamo, solo si la fuente la dio (`annual_rate_pct`). Hoy Diego Money no la da."""
    out = {}
    for r in rows:
        rate = r["data"].get("annual_rate_pct")
        if (r["type"] == "loan_balance" and r["local_date"] == day and isinstance(rate, (int, float))
                and not isinstance(rate, bool) and math.isfinite(rate) and rate > 0):
            out[r["data"].get("account_id")] = float(rate)
    return out


def _months_with_interest(plain: int, loans: list[tuple[float, int]], payment: int) -> int | None:
    """Mes a mes: interés mensual (tasa anual / 12) sobre los préstamos con tasa; el pago va primero a la
    deuda de mayor tasa. None si no se liquida en MAX_PROJECTION_MONTHS (p. ej. el pago no cubre el interés)."""
    debts = sorted(([rate, float(balance)] for rate, balance in loans if balance > 0), reverse=True)
    debts.append([0.0, float(plain)])
    for month in range(1, MAX_PROJECTION_MONTHS + 1):
        left = float(payment)
        for debt in debts:
            debt[1] += debt[1] * debt[0] / 1200
            paid = min(left, debt[1])
            debt[1] -= paid
            left -= paid
        if all(debt[1] < 0.5 for debt in debts):
            return month
    return None


def debt_projection(conn: psycopg.Connection, monthly_payment_pesos: float) -> dict[str, Any]:
    """Cuánto tardaría en llegar a cero la deuda con un pago mensual fijo, en PESOS MXN (p. ej. 5000).

    Parte de la foto más reciente: deuda de tarjetas según los saldos de las cuentas + préstamos, solo de las
    cuentas con saldo conocido; si `complete` es false, `accounts_without_balance` dice qué deudas faltan
    (desconocidas, no cero) y los meses son un mínimo. Devuelve los meses hasta cero (redondeados hacia
    arriba), el mes estimado de liquidación y el supuesto explícito: sin intereses, porque Diego Money no da
    tasas (si algún préstamo trae tasa de la fuente, ese se amortiza y se dice). No supone compras nuevas.
    Incluye la tendencia observada (cambio promedio mensual entre la primera y la última foto, solo con las
    cuentas con saldo conocido ambos días) cuando hay al menos dos días con foto. El pago debe ser mayor que 0.
    """
    payment = _payment_minor(monthly_payment_pesos)
    base: dict[str, Any] = {"currency": CURRENCY, **_money("monthly_payment", payment), "conventions": CONVENTIONS}
    with conn.cursor(row_factory=dict_row) as cur:
        span = cur.execute(
            "SELECT min(local_date) AS first, max(local_date) AS last, count(DISTINCT local_date) AS n FROM events "
            "WHERE source = %s AND type = 'balance_snapshot' AND deleted_at IS NULL", (SOURCE,)).fetchone()
    if span["last"] is None:
        return {**base, "status": "no_data", "reason": "no hay fotos de saldos de diego_money_balances"}
    latest = span["last"]
    rows = _rows(conn, latest, latest)
    current = _debt_by_day(rows)[latest]
    total, known = current["total"], _known_debts(current)
    rated = {aid: rate for aid, rate in _rated_loans(rows, latest).items() if aid in known}
    months: int | None
    if total is None:
        months = None
    elif total == 0:
        months = 0
    elif rated:
        loans = [(rate, known[aid]) for aid, rate in rated.items()]
        months = _months_with_interest(total - sum(balance for _, balance in loans), loans, payment)
    else:
        months = math.ceil(total / payment)
    assumption = ("Sin intereses: Diego Money no da tasa de tarjetas ni de préstamos; meses = techo(deuda / pago). "
                  "No incluye compras ni cargos nuevos. Deuda de tarjetas según los saldos de las cuentas, no según "
                  "el módulo de tarjetas.")
    if rated:
        assumption = (f"{len(rated)} préstamo(s) con tasa anual dada por la fuente se amortizan con interés mensual "
                      "= tasa / 12 y el pago va primero a la deuda de mayor tasa; el resto, sin intereses. "
                      "No incluye compras ni cargos nuevos. Deuda de tarjetas según los saldos de las cuentas.")
    if current["complete"] is False:
        assumption += (f" Solo cuenta la deuda con saldo conocido: {len(current['unknown'])} cuenta(s) de deuda sin "
                       "saldo (accounts_without_balance) quedan fuera; su deuda es desconocida, no cero, así que "
                       "los meses reales pueden ser más.")
    out = {**base, "status": "ok", "as_of": latest.isoformat(), "complete": current["complete"],
           **_money("current_total_debt", total), **_money("credit_card_debt", current["credit_card"]),
           **_money("loan_debt", current["loan"]), **_money("card_module_used", current["module"]),
           "accounts_without_balance": _without_balance(current),
           "months_to_zero": months,
           "payoff_month": None if months is None else _add_months(latest, months),
           "assumption": assumption}
    if total is None:
        out["note"] = "ninguna tarjeta ni préstamo tiene saldo conocido en la foto más reciente"
    elif months is None:
        out["note"] = f"con ese pago no llega a cero en {MAX_PROJECTION_MONTHS} meses (no cubre el interés)"
    if span["n"] < 2:
        out["trend"] = {"status": "insufficient_history", "snapshot_days": span["n"]}
        return out
    first = span["first"]
    oldest = _debt_by_day(_rows(conn, first, first))[first]
    before = _known_debts(oldest)
    common = before.keys() & known.keys()
    names = {k: a["account"] for d in (oldest, current) for k, a in d["accounts"].items()}
    days = (latest - first).days
    trend: dict[str, Any] = {
        "status": "ok", "first_day": first.isoformat(), "last_day": latest.isoformat(), "span_days": days,
        "snapshot_days": span["n"], "comparable_accounts": len(common),
        "accounts_not_comparable": [{"account_id": k, "account": names.get(k)} for k in
                                    sorted((set(oldest["accounts"]) | set(current["accounts"])) - common, key=str)],
        "method": "(deuda del último día − deuda del primero) / meses transcurridos, solo con las tarjetas y "
                  "préstamos con saldo conocido en ambos días",
        "short_history": days < 28}
    if not common:
        trend["status"] = "not_comparable"
        out["trend"] = trend
        return out
    monthly = round((sum(known[k] for k in common) - sum(before[k] for k in common)) / days * AVG_DAYS_PER_MONTH)
    trend.update(_money("avg_monthly_change", monthly))
    if monthly < 0 and total:
        trend["months_to_zero_at_trend"] = math.ceil(total / -monthly)
    out["trend"] = trend
    return out


def finance_consistency(conn: psycopg.Connection, day: date | None = None) -> dict[str, Any]:
    """Cuadre de tarjetas entre las dos vistas de Diego Money, para la foto más reciente (o el día dado).

    Lista cada tarjeta donde la deuda según el saldo de la cuenta (−saldo, de get_net_worth) y el uso según el
    módulo de tarjetas (used, de list_accounts.credit_card_usage) difieren por más de 1 peso, con ambas cifras
    y su origen; y las tarjetas que solo aparecen en una de las dos vistas. Ambas cifras se guardan tal cual:
    esto solo las compara, no corrige ninguna.
    """
    if day is not None and not isinstance(day, date):
        raise BadQuery("day must be a date")
    with conn.cursor(row_factory=dict_row) as cur:
        if day is None:
            day = cur.execute(
                "SELECT max(local_date) AS d FROM events WHERE source = %s AND deleted_at IS NULL "
                "AND type IN ('balance_snapshot', 'card_statement')", (SOURCE,)).fetchone()["d"]
        if day is None:
            return {"day": None, "status": "no_data"}
        rows = cur.execute(
            "SELECT type, data FROM events WHERE source = %s AND deleted_at IS NULL AND local_date = %s AND "
            "(type = 'card_statement' OR (type = 'balance_snapshot' AND data->>'type' = 'credit_card')) "
            "ORDER BY type, source_id", (SOURCE, day)).fetchall()
    if not rows:
        return {"day": day.isoformat(), "status": "no_data"}
    accounts = {r["data"].get("account_id"): r["data"] for r in rows if r["type"] == "balance_snapshot"}
    cards = {r["data"].get("account_id"): r["data"] for r in rows if r["type"] == "card_statement"}

    def label(data: dict[str, Any]) -> dict[str, Any]:
        return {"account_id": data.get("account_id"), "account": data.get("account"), "bank": data.get("bank")}

    mismatches, without_used, consistent = [], [], 0
    for account_id in sorted(set(accounts) & set(cards), key=str):
        acc, card = accounts[account_id], cards[account_id]
        used = card.get("used_minor")
        if used is None:
            without_used.append(label(card))
            continue
        debt = -acc["balance_minor"]
        diff = debt - used
        if abs(diff) <= CONSISTENCY_THRESHOLD_MINOR:
            consistent += 1
            continue
        mismatches.append({
            **label(acc), **_money("balance", acc["balance_minor"]), "balance_origin": acc.get("origin"),
            "balance_as_of": acc.get("as_of"), **_money("debt_from_balance", debt),
            **_money("card_used", used), "card_used_origin": (card.get("origins") or {}).get("used_minor"),
            **_money("difference", diff)})
    return {
        "day": day.isoformat(), "status": "ok", "currency": CURRENCY,
        **_money("threshold", CONSISTENCY_THRESHOLD_MINOR),
        "rule": "diferencia = (−saldo de la cuenta) − used del módulo de tarjetas; se reporta si |diferencia| > 1 peso",
        "compared": consistent + len(mismatches), "consistent": consistent, "mismatches": mismatches,
        "only_in_accounts": [label(accounts[k]) for k in sorted(set(accounts) - set(cards), key=str)],
        "only_in_card_module": [label(cards[k]) for k in sorted(set(cards) - set(accounts), key=str)],
        "card_module_without_used": without_used,
        "note": "Ambas cifras vienen tal cual de Diego Money; esto no corrige ninguna.",
    }
