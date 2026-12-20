"""Diego Money debts over time: history, payoff projection and reconciliation between views.

Read only over the `diego_money_balances` events (one snapshot per day). Used by the MCP and the API with the
dos_reader role. Diego Money conventions (verified 2026-12-13):
- Card, accounts view (`balance_snapshot` of type credit_card): negative balance = debt; debt = −balance.
- Card, cards module (`card_statement.used_minor`): amount used, positive. Kept on the side: never added to the
  total nor used to "correct" the other view.
- Loan (`loan_balance`): positive balance = what is owed.
- Total = cards (accounts view, the same as Diego Money's net worth) + loans. MXN only.
Absent ≠ zero: a day without a snapshot stays null. A debt account (card or loan) without a balance that day
(per `balance_coverage` or because it only exists in the cards module) is unknown debt: it is left out of the
totals, listed in `accounts_without_balance`, and the day is `complete: false`. If any run that day brought
its balance, that balance counts (a day's snapshot is the union of its runs).
Amounts in cents (`*_minor`) and in pesos (`*_pesos`).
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
CONVENTIONS = ("Cards: negative account balance = debt. Loans: positive balance = debt. "
               "Total = cards (account balances) + loans; the cards module (used) is kept separate. "
               "Totals only add accounts with a known balance: if complete is false, the accounts in "
               "accounts_without_balance have unknown debt (not zero) and the real total may be higher. "
               "Days without a snapshot = null. MXN only.")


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
    """Per day with a snapshot (some balance_snapshot): known debt by type, debt accounts without a balance, and detail.

    A type (cards or loans) is None if that day only has accounts of that type without a balance: there is no
    known figure and 0 would be made up. `complete` is None if the day has no `balance_coverage`.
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
            if a["debt_minor"] is None:  # card only in the cards module: its balance is unknown
                unknown.setdefault(account_id, {"account_id": account_id, "account": a["account"], "type": a["type"]})
        for account_id in [k for k in unknown if k in day["excluded"]
                           or (k in accounts and accounts[k]["debt_minor"] is not None)]:
            del unknown[account_id]  # some run that day did bring its balance (or it is not MXN)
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
    """Debt per day, from since to until (local days, both included, max. 366 days), from the daily snapshots.

    Per day: card debt from the account balances (negative balance = debt), usage from the cards module
    (`used`, separate and never mixed in), loan debt, total (cards by balance + loans) and the per-account
    detail. Amounts in cents (*_minor) and pesos (*_pesos), MXN. A day without a snapshot stays null,
    not zero. Totals only add accounts with a known balance: `complete: false` flags cards or loans without a
    balance that day (`accounts_without_balance`, unknown debt, not zero).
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
    """Annual rate (%) per loan, only if the source gave it (`annual_rate_pct`). Diego Money does not give it today."""
    out = {}
    for r in rows:
        rate = r["data"].get("annual_rate_pct")
        if (r["type"] == "loan_balance" and r["local_date"] == day and isinstance(rate, (int, float))
                and not isinstance(rate, bool) and math.isfinite(rate) and rate > 0):
            out[r["data"].get("account_id")] = float(rate)
    return out


def _months_with_interest(plain: int, loans: list[tuple[float, int]], payment: int) -> int | None:
    """Month by month: monthly interest (annual rate / 12) on the loans with a rate; the payment goes first to the
    highest-rate debt. None if it is not paid off within MAX_PROJECTION_MONTHS (e.g. the payment does not cover
    the interest)."""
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
    """How long the debt would take to reach zero with a fixed monthly payment, in MXN PESOS (e.g. 5000).

    Starts from the most recent snapshot: card debt from the account balances + loans, only for the accounts
    with a known balance; if `complete` is false, `accounts_without_balance` says which debts are missing
    (unknown, not zero) and the months are a minimum. Returns the months to zero (rounded up), the estimated
    payoff month and the explicit assumption: no interest, because Diego Money does not give rates (if a loan
    carries a rate from the source, it is amortized and that is stated). Assumes no new purchases.
    Includes the observed trend (average monthly change between the first and the last snapshot, only with the
    accounts with a known balance on both days) when there are at least two days with a snapshot. The payment
    must be greater than 0.
    """
    payment = _payment_minor(monthly_payment_pesos)
    base: dict[str, Any] = {"currency": CURRENCY, **_money("monthly_payment", payment), "conventions": CONVENTIONS}
    with conn.cursor(row_factory=dict_row) as cur:
        span = cur.execute(
            "SELECT min(local_date) AS first, max(local_date) AS last, count(DISTINCT local_date) AS n FROM events "
            "WHERE source = %s AND type = 'balance_snapshot' AND deleted_at IS NULL", (SOURCE,)).fetchone()
    if span["last"] is None:
        return {**base, "status": "no_data", "reason": "no balance snapshots from diego_money_balances"}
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
    assumption = ("No interest: Diego Money gives no rate for cards or loans; months = ceil(debt / payment). "
                  "Does not include new purchases or charges. Card debt from the account balances, not from "
                  "the cards module.")
    if rated:
        assumption = (f"{len(rated)} loan(s) with an annual rate given by the source are amortized with monthly "
                      "interest = rate / 12 and the payment goes first to the highest-rate debt; the rest, no "
                      "interest. Does not include new purchases or charges. Card debt from the account balances.")
    if current["complete"] is False:
        assumption += (f" Only debt with a known balance counts: {len(current['unknown'])} debt account(s) without a "
                       "balance (accounts_without_balance) are left out; their debt is unknown, not zero, so "
                       "the real months may be more.")
    out = {**base, "status": "ok", "as_of": latest.isoformat(), "complete": current["complete"],
           **_money("current_total_debt", total), **_money("credit_card_debt", current["credit_card"]),
           **_money("loan_debt", current["loan"]), **_money("card_module_used", current["module"]),
           "accounts_without_balance": _without_balance(current),
           "months_to_zero": months,
           "payoff_month": None if months is None else _add_months(latest, months),
           "assumption": assumption}
    if total is None:
        out["note"] = "no card or loan has a known balance in the most recent snapshot"
    elif months is None:
        out["note"] = f"with that payment it does not reach zero in {MAX_PROJECTION_MONTHS} months (it does not cover the interest)"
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
        "method": "(last day's debt − first day's debt) / months elapsed, only with the cards and "
                  "loans with a known balance on both days",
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
    """Card reconciliation between Diego Money's two views, for the most recent snapshot (or the given day).

    Lists each card where the debt from the account balance (−balance, from get_net_worth) and the usage from the
    cards module (used, from list_accounts.credit_card_usage) differ by more than 1 peso, with both figures
    and their origin; and the cards that only appear in one of the two views. Both figures are stored as is:
    this only compares them, it corrects neither.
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
        "rule": "difference = (−account balance) − cards module used; reported if |difference| > 1 peso",
        "compared": consistent + len(mismatches), "consistent": consistent, "mismatches": mismatches,
        "only_in_accounts": [label(accounts[k]) for k in sorted(set(accounts) - set(cards), key=str)],
        "only_in_card_module": [label(cards[k]) for k in sorted(set(cards) - set(accounts), key=str)],
        "card_module_without_used": without_used,
        "note": "Both figures come as is from Diego Money; this corrects neither.",
    }
