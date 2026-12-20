"""Debt history, projection and card reconciliation over synthetic snapshots across several days (with a gap)."""

from __future__ import annotations

import math
from datetime import date, timedelta

import pytest

from diego_os import db
from diego_os import finance_history as fh
from diego_os.adapters.base import Event, RunStats, upsert_events
from diego_os.adapters.diego_money import day_start
from diego_os.adapters.diego_money_balances import DiegoMoneyBalancesAdapter
from diego_os.queries import BadQuery
from tests.test_diego_money_balances import FakeServer, account, budget, card

D1, D2, D4 = date(2026, 12, 1), date(2026, 12, 2), date(2026, 12, 4)


def state(nu=-250_000, uala=-431_905, loan=8_000_000, near=-100_050):
    return {
        "accounts": [
            account("acc-chk", "Nómina", "checking"),
            card("acc-nu", "Nu", used=250_000),
            card("acc-uala", "Ualá", used=0),
            card("acc-near", "Casi igual", used=100_000),
            account("acc-only-acc", "Sin módulo", "credit_card"),       # no module → no card_statement
            card("acc-only-mod", "Solo módulo", used=40_000),           # no balance → no balance_snapshot
            account("acc-loan", "Crédito auto", "loan"),
        ],
        "balances": {"acc-chk": 1_000_000, "acc-nu": nu, "acc-uala": uala, "acc-near": near,
                     "acc-only-acc": -10_000, "acc-only-mod": None, "acc-loan": loan},
        "meta": {}, "budgets": [budget("b1", "Comida", 1, 1, 0)], "lag_days": 0,
    }


def seed(conn, day, st=None, **kwargs):
    DiegoMoneyBalancesAdapter(today=day, client=FakeServer(st or state(**kwargs))).run(conn)


@pytest.fixture()
def seeded(dsns):
    with db.connect("dos_writer") as conn:
        seed(conn, D1)
        seed(conn, D2, nu=-300_000)
        seed(conn, D4, nu=-200_000, loan=7_900_000)                     # 12-03 without a snapshot
    return dsns


def test_debt_history_per_day_with_gap_as_null(seeded):
    with db.connect("dos_reader") as conn:
        out = fh.debt_history(conn, D1, date(2026, 12, 5))
    days = {d["date"]: d for d in out["days"]}
    assert len(days) == 5 and out["days_with_snapshot"] == 3
    for gap in ("2026-12-03", "2026-12-05"):
        assert days[gap]["has_snapshot"] is False and days[gap]["accounts"] is None
        assert days[gap]["total_debt_minor"] is None and days[gap]["credit_card_debt_pesos"] is None
        assert days[gap]["complete"] is None and days[gap]["accounts_without_balance"] is None
    d1 = days["2026-12-01"]
    cards = 250_000 + 431_905 + 100_050 + 10_000                     # acc-only-mod: unknown balance, left out
    assert d1["credit_card_debt_minor"] == cards and d1["complete"] is False
    assert d1["accounts_without_balance"] == [
        {"account_id": "acc-only-mod", "account": "Solo módulo", "type": "credit_card"}]
    assert d1["card_module_used_minor"] == 250_000 + 0 + 100_000 + 40_000
    assert d1["loan_debt_minor"] == 8_000_000
    assert d1["total_debt_minor"] == cards + 8_000_000 and d1["total_debt_pesos"] == (cards + 8_000_000) / 100
    accounts = {a["account_id"]: a for a in d1["accounts"]}
    assert "acc-chk" not in accounts                                  # a checking account is not debt
    assert accounts["acc-uala"]["balance_minor"] == -431_905 and accounts["acc-uala"]["card_used_minor"] == 0
    assert accounts["acc-uala"]["debt_pesos"] == 4319.05
    assert accounts["acc-only-mod"]["balance_minor"] is None and accounts["acc-only-mod"]["card_used_minor"] == 40_000
    assert "card_used_minor" not in accounts["acc-only-acc"] and "card_used_minor" not in accounts["acc-loan"]
    assert days["2026-12-04"]["loan_debt_minor"] == 7_900_000


def test_debt_history_rejects_bad_ranges(seeded):
    with db.connect("dos_reader") as conn:
        with pytest.raises(BadQuery):
            fh.debt_history(conn, D2, D1)
        with pytest.raises(BadQuery):
            fh.debt_history(conn, D1, D1 + timedelta(days=366))          # 367 days inclusive
        assert len(fh.debt_history(conn, D1, D1 + timedelta(days=365))["days"]) == 366


def test_projection_without_interest_and_trend(seeded):
    with db.connect("dos_reader") as conn:
        out = fh.debt_projection(conn, 10_000)
    total4 = 200_000 + 431_905 + 100_050 + 10_000 + 7_900_000
    total1 = 250_000 + 431_905 + 100_050 + 10_000 + 8_000_000
    assert out["status"] == "ok" and out["as_of"] == "2026-12-04"
    assert out["current_total_debt_minor"] == total4 and out["monthly_payment_minor"] == 1_000_000
    assert out["months_to_zero"] == math.ceil(total4 / 1_000_000) == 9
    assert out["payoff_month"] == "2027-09"
    assert out["assumption"].startswith("No interest") and "unknown, not zero" in out["assumption"]
    assert out["complete"] is False and [a["account_id"] for a in out["accounts_without_balance"]] == ["acc-only-mod"]
    trend = out["trend"]
    assert (trend["first_day"], trend["last_day"], trend["span_days"], trend["snapshot_days"]) == (
        "2026-12-01", "2026-12-04", 3, 3)
    assert trend["comparable_accounts"] == 5
    assert trend["accounts_not_comparable"] == [{"account_id": "acc-only-mod", "account": "Solo módulo"}]
    assert trend["avg_monthly_change_minor"] == round((total4 - total1) / 3 * 365.2425 / 12)
    assert trend["short_history"] is True and trend["months_to_zero_at_trend"] >= 1


@pytest.mark.parametrize("payment", [0, -5, float("nan"), float("inf"), True, "100", None, 0.001])
def test_projection_rejects_bad_payment(dsns, payment):
    with db.connect("dos_reader") as conn, pytest.raises(BadQuery):
        fh.debt_projection(conn, payment)


def test_projection_no_data_and_insufficient_history(dsns):
    with db.connect("dos_reader") as conn:
        assert fh.debt_projection(conn, 100)["status"] == "no_data"
    with db.connect("dos_writer") as conn:
        seed(conn, D1)
    with db.connect("dos_reader") as conn:
        out = fh.debt_projection(conn, 100)
    assert out["trend"] == {"status": "insufficient_history", "snapshot_days": 1}


def test_absent_balance_is_unknown_debt_not_zero(dsns):
    full = state()
    full["balances"]["acc-only-mod"] = -40_000                       # every account with a balance
    gap = state()
    gap["balances"].update({"acc-nu": None, "acc-only-mod": -40_000, "acc-loan-x": None})
    gap["accounts"].append(account("acc-loan-x", "Préstamo sin saldo", "loan"))  # always null, as in production
    no_loans = state()
    no_loans["balances"].update({"acc-only-mod": -40_000, "acc-loan": None, "acc-loan-x": None})
    no_loans["accounts"].append(account("acc-loan-x", "Préstamo sin saldo", "loan"))
    with db.connect("dos_writer") as conn:
        seed(conn, D1, full)
        seed(conn, D2, gap)
        seed(conn, D4, no_loans)
    with db.connect("dos_reader") as conn:
        days = {d["date"]: d for d in fh.debt_history(conn, D1, D4)["days"]}
        out = fh.debt_projection(conn, 10_000)
    cards = 250_000 + 431_905 + 100_050 + 10_000 + 40_000
    d1, d2, d4 = days["2026-12-01"], days["2026-12-02"], days["2026-12-04"]
    assert d1["complete"] is True and d1["accounts_without_balance"] == []
    assert d1["total_debt_minor"] == cards + 8_000_000
    # The card without a balance was not "paid off": its debt is unknown and the day says so.
    assert d2["complete"] is False and d2["credit_card_debt_minor"] == cards - 250_000
    assert d2["accounts_without_balance"] == [
        {"account_id": "acc-nu", "account": "Nu", "type": "credit_card"},
        {"account_id": "acc-loan-x", "account": "Préstamo sin saldo", "type": "loan"}]
    accounts = {a["account_id"]: a for a in d2["accounts"]}
    assert accounts["acc-loan-x"]["balance_minor"] is None and accounts["acc-loan-x"]["debt_minor"] is None
    assert accounts["acc-nu"]["debt_minor"] is None and accounts["acc-nu"]["card_used_minor"] == 250_000
    assert d2["loan_debt_minor"] == 8_000_000                         # the known loan does add up
    assert d4["loan_debt_minor"] is None and d4["loan_debt_pesos"] is None    # no loan with a balance: null
    assert d4["total_debt_minor"] == cards and d4["complete"] is False
    # Projection: partial total stated, and trend only with accounts known on both days (not a false payment).
    assert out["complete"] is False and out["current_total_debt_minor"] == cards
    assert {a["account_id"] for a in out["accounts_without_balance"]} == {"acc-loan", "acc-loan-x"}
    assert "2 debt account(s) without a balance" in out["assumption"]
    trend = out["trend"]
    assert trend["comparable_accounts"] == 5 and trend["avg_monthly_change_minor"] == 0
    assert {a["account_id"] for a in trend["accounts_not_comparable"]} == {"acc-loan", "acc-loan-x"}


def test_same_day_runs_are_a_union(dsns):
    later = state()
    later["balances"]["acc-nu"] = None                               # the second run no longer brings its balance
    with db.connect("dos_writer") as conn:
        seed(conn, D1)
        seed(conn, D1, later)
    with db.connect("dos_reader") as conn:
        d1 = fh.debt_history(conn, D1, D1)["days"][0]
    accounts = {a["account_id"]: a for a in d1["accounts"]}
    assert accounts["acc-nu"]["balance_minor"] == -250_000           # the earlier run's balance counts
    assert [a["account_id"] for a in d1["accounts_without_balance"]] == ["acc-only-mod"]


def test_all_debt_unknown_is_null_not_zero(dsns):
    st = state()
    st["balances"].update({k: None for k in ("acc-nu", "acc-uala", "acc-near", "acc-only-acc", "acc-loan")})
    with db.connect("dos_writer") as conn:
        seed(conn, D1, st)                                           # only the checking account brings a balance
    with db.connect("dos_reader") as conn:
        d1 = fh.debt_history(conn, D1, D1)["days"][0]
        out = fh.debt_projection(conn, 100)
    assert d1["has_snapshot"] is True and d1["complete"] is False
    assert (d1["credit_card_debt_minor"], d1["loan_debt_minor"], d1["total_debt_minor"]) == (None, None, None)
    assert out["current_total_debt_minor"] is None and out["months_to_zero"] is None and "note" in out


def _rated_loan(conn, day, balance, rate):
    ts, provenance = day_start(day), {"origin": "test"}
    base = {"account_id": "acc-l", "account": "Préstamo", "type": "loan", "currency": "MXN",
            "balance_minor": balance, "origin": "test"}
    upsert_events(conn, [
        Event("diego_money_balances", "finanzas", "balance_snapshot", f"{day}:acc-l", ts, base, provenance),
        Event("diego_money_balances", "finanzas", "loan_balance", f"{day}:acc-l", ts,
              {**base, "annual_rate_pct": rate}, provenance),
    ], RunStats(), {})


def test_projection_amortizes_only_a_loan_with_a_source_rate(dsns):
    with db.connect("dos_writer") as conn:
        _rated_loan(conn, D1, 1_200_000, 12)
        conn.commit()
    with db.connect("dos_reader") as conn:
        out = fh.debt_projection(conn, 1_000)                          # 1 %/month on 12,000 pesos
        stuck = fh.debt_projection(conn, 100)                          # does not cover the 120 of interest
    expected = math.ceil(-math.log(1 - 0.01 * 12_000 / 1_000) / math.log(1.01))
    assert out["months_to_zero"] == expected == 13 and out["payoff_month"] == "2028-01"
    assert "rate" in out["assumption"] and not out["assumption"].startswith("No interest")
    assert stuck["months_to_zero"] is None and stuck["payoff_month"] is None and "note" in stuck


def test_consistency_lists_disagreements_with_origins(seeded):
    with db.connect("dos_reader") as conn:
        out = fh.finance_consistency(conn)
    assert out["day"] == "2026-12-04" and out["status"] == "ok"
    assert out["compared"] == 3 and out["consistent"] == 1           # "Casi igual" differs by only 0.50
    mismatches = {m["account_id"]: m for m in out["mismatches"]}
    assert set(mismatches) == {"acc-nu", "acc-uala"}
    assert mismatches["acc-nu"]["difference_minor"] == 200_000 - 250_000
    uala = mismatches["acc-uala"]
    assert uala["account_id"] == "acc-uala" and uala["balance_minor"] == -431_905
    assert uala["debt_from_balance_minor"] == 431_905 and uala["card_used_minor"] == 0
    assert uala["difference_pesos"] == 4319.05
    assert uala["balance_origin"] == "get_net_worth.evolution.data"
    assert uala["card_used_origin"] == "list_accounts.credit_card_usage.used"
    assert [c["account_id"] for c in out["only_in_accounts"]] == ["acc-only-acc"]
    assert [c["account_id"] for c in out["only_in_card_module"]] == ["acc-only-mod"]


def test_consistency_for_a_given_day_and_without_data(seeded):
    with db.connect("dos_writer") as conn:
        seed(conn, date(2026, 12, 6), nu=-250_000 - 101)
    with db.connect("dos_reader") as conn:
        assert fh.finance_consistency(conn, date(2026, 12, 3)) == {"day": "2026-12-03", "status": "no_data"}
        d2 = fh.finance_consistency(conn, D2)
        latest = fh.finance_consistency(conn)
        with pytest.raises(BadQuery):
            fh.finance_consistency(conn, "2026-12-01")
    assert d2["day"] == "2026-12-02" and {m["account_id"] for m in d2["mismatches"]} == {"acc-uala", "acc-nu"}
    assert latest["day"] == "2026-12-06"
    assert {m["account_id"] for m in latest["mismatches"]} == {"acc-uala", "acc-nu"}  # 1.01 pesos > 1 peso


def test_consistency_empty_database(dsns):
    with db.connect("dos_reader") as conn:
        assert fh.finance_consistency(conn) == {"day": None, "status": "no_data"}


def test_debt_by_day_ignores_other_event_types():
    snap = {"account_id": "a", "type": "credit_card", "currency": "MXN", "balance_minor": -500}
    rows = [{"local_date": D1, "type": "balance_snapshot", "data": snap},
            {"local_date": D1, "type": "budget_status", "data": {"budget_id": "b", "currency": "MXN"}}]
    day = fh._debt_by_day(rows)[D1]
    assert set(day["accounts"]) == {"a"} and day["total"] == 500 and day["complete"] is None
