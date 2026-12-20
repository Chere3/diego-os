"""charged_at rule v1 (pure): strict candidates and mutual uniqueness. Fictional data."""

from __future__ import annotations

import random
from datetime import date, timedelta

import pytest

from diego_os import charge_dates as cd
from diego_os.charge_dates import BANK_NATIVE, Line, Match, Txn, charge_fields, match

D = date(2026, 10, 10)
OCT = (date(2026, 10, 1), date(2026, 10, 31))


def t(id_, day=D, amount=-12345, account="w-bbva", currency="MXN", split=False):
    return Txn(id=id_, day=day, amount_minor=amount, currency=currency, account_id=account, split_child=split)


def line(id_, day=D, amount=-12345, account="w-bbva", currency="MXN", post=None, period=OCT, sign=cd.CASH_FLOW):
    return Line(id=id_, account_id=account, currency=currency, amount_minor=amount, date_op=day, date_post=post,
                period_start=period[0] if period else None, period_end=period[1] if period else None,
                amount_sign=sign)


def status(results, id_):
    return results[id_].status


def test_exact_match_gives_the_line_and_its_dates():
    results = match([t("t1", day=date(2026, 10, 8))], [line("l1", post=date(2026, 10, 11))])
    assert results["t1"] == Match("matched", line("l1", post=date(2026, 10, 11)))
    fields = charge_fields(results["t1"])
    assert fields == {"charged_at": "2026-10-10", "posted_at": "2026-10-11",
                      "charge_match": {"status": "matched", "statement_line": "l1", "rule": "v1"}}


def test_one_centavo_off_is_no_candidate_when_a_statement_covers_the_date():
    results = match([t("t1", amount=-12346)], [line("l1")])
    assert status(results, "t1") == "no_candidate"
    assert charge_fields(results["t1"]) == {"charged_at": None, "posted_at": None,
                                            "charge_match": {"status": "no_candidate", "rule": "v1"}}


def test_window_is_inclusive_at_seven_days_and_excludes_eight():
    assert status(match([t("t1", day=D - timedelta(days=7))], [line("l1")]), "t1") == "matched"
    assert status(match([t("t1", day=D + timedelta(days=7))], [line("l1")]), "t1") == "matched"
    assert status(match([t("t1", day=D - timedelta(days=8))], [line("l1")]), "t1") == "no_candidate"
    assert status(match([t("t1", day=D - timedelta(days=3))], [line("l1")], window_days=3), "t1") == "matched"
    assert status(match([t("t1", day=D - timedelta(days=4))], [line("l1")], window_days=3), "t1") == "no_candidate"


def test_other_account_or_currency_never_matches():
    assert status(match([t("t1", account="w-nu")], [line("l1")]), "t1") == "not_covered"  # no statements for w-nu
    assert status(match([t("t1", currency="USD")], [line("l1")]), "t1") == "no_candidate"


def test_two_rows_for_one_line_are_both_ambiguous():
    results = match([t("t1"), t("t2", day=D + timedelta(days=2))], [line("l1")])
    assert status(results, "t1") == status(results, "t2") == "ambiguous"
    assert charge_fields(results["t1"])["charged_at"] is None
    assert "statement_line" not in charge_fields(results["t1"])["charge_match"]


def test_one_row_with_two_lines_is_ambiguous():
    results = match([t("t1")], [line("l1"), line("l2", day=D + timedelta(days=1))])
    assert status(results, "t1") == "ambiguous"


def test_no_nearest_date_tie_break():
    # One exact candidate on the same day and another 6 days away: still ambiguous (no tie-break by closeness).
    results = match([t("t1")], [line("l1"), line("l2", day=D + timedelta(days=6))])
    assert status(results, "t1") == "ambiguous"


def test_recurring_same_amount_thirty_days_apart_stays_unique():
    sep = (date(2026, 9, 1), date(2026, 9, 30))
    txns = [t("sep", day=date(2026, 9, 5)), t("oct", day=date(2026, 10, 5))]
    lines = [line("l-sep", day=date(2026, 9, 6), period=sep), line("l-oct", day=date(2026, 10, 6))]
    results = match(txns, lines)
    assert results["sep"].line.id == "l-sep" and results["oct"].line.id == "l-oct"


def test_split_child_is_excluded_and_does_not_make_the_parent_ambiguous():
    results = match([t("parent"), t("child", split=True)], [line("l1")])
    assert status(results, "parent") == "matched"
    assert status(results, "child") == "not_covered"


def test_not_covered_without_a_statement_period_for_the_date():
    results = match([t("t1", day=date(2026, 12, 1))], [line("l1")])
    assert status(results, "t1") == "not_covered"
    # A line without a period gives no coverage.
    assert status(match([t("t1", day=date(2026, 12, 1))], [line("l1", period=None)]), "t1") == "not_covered"
    # No account or no currency: not eligible.
    assert status(match([t("t1", account=None)], [line("l1")]), "t1") == "not_covered"
    assert status(match([t("t1", currency=None)], [line("l1")]), "t1") == "not_covered"


def test_unmapped_line_is_never_used():
    results = match([t("t1")], [line("l1", account=None)])
    assert status(results, "t1") == "not_covered"


def test_credit_card_sign_convention():
    # Card: the purchase is negative in Whisper and in cuadra (cash flow) → matches.
    assert status(match([t("buy", amount=-50000)], [line("l1", amount=-50000)]), "buy") == "matched"
    # A refund (+) never matches the purchase (−) of the same amount.
    assert status(match([t("buy", amount=-50000)], [line("refund", amount=50000)]), "buy") == "no_candidate"
    # The card payment (+) matches its credit (+).
    assert status(match([t("pay", amount=300000)], [line("l2", amount=300000)]), "pay") == "matched"
    # A line with the bank's native sign (cuadra without inverted) is not used: neither candidate nor coverage.
    native = [line("n1", amount=50000, sign=BANK_NATIVE), line("n2", amount=-50000, sign=BANK_NATIVE)]
    assert status(match([t("buy", amount=-50000)], native), "buy") == "not_covered"


def test_context_rows_count_for_line_uniqueness():
    # The line has two candidates: one inside and one from context (outside the window read).
    results = match([t("inside", day=D + timedelta(days=3)), t("context", day=D - timedelta(days=4))],
                    [line("l1")])
    assert status(results, "inside") == "ambiguous"


def test_output_is_identical_under_shuffled_input():
    rng = random.Random(7)
    amounts = [-100 * k for k in range(1, 6)]
    txns = [t(f"t{i}", day=D + timedelta(days=rng.randint(-60, 60)), amount=rng.choice(amounts),
              account=rng.choice(["a", "b"])) for i in range(80)]
    lines = [line(f"l{i}", day=D + timedelta(days=rng.randint(-60, 60)), amount=rng.choice(amounts),
                  account=rng.choice(["a", "b", None])) for i in range(60)]
    expected = match(txns, lines)
    assert {r.status for r in expected.values()} >= {"matched", "ambiguous"}
    for _ in range(10):
        rng.shuffle(txns)
        rng.shuffle(lines)
        assert match(txns, lines) == expected


def test_never_changes_the_typed_date_or_the_inputs():
    txns = [t("t1", day=date(2026, 10, 3))]
    lines = [line("l1")]
    before = (list(txns), list(lines))
    results = match(txns, lines)
    assert (txns, lines) == before and txns[0].day == date(2026, 10, 3)
    assert results["t1"].line.date_op == D                    # the bank's date goes separately
    assert set(charge_fields(results["t1"])) == {"charged_at", "posted_at", "charge_match"}


def test_duplicate_ids_are_refused():
    with pytest.raises(ValueError):
        match([t("t1"), t("t1")], [line("l1")])
    with pytest.raises(ValueError):
        match([t("t1")], [line("l1"), line("l1")])
    with pytest.raises(ValueError):
        match([t("t1")], [line("l1")], window_days=-1)


def test_event_converters_are_strict():
    txn = cd.txn_from_event("t1", D, {"amount_minor": -5, "currency": "MXN", "account_id": 17,
                                      "split_parent_id": "p"})
    assert txn.account_id == "17" and txn.split_child and not txn.eligible
    with pytest.raises(TypeError):
        cd.txn_from_event("t1", D, {"amount_minor": -5.5, "currency": "MXN"})
    with pytest.raises(TypeError):
        cd.txn_from_event("t1", D, {"amount_minor": True, "currency": "MXN"})
    ln = cd.line_from_event("l1", {"whisper_account_id": "a", "currency": "MXN", "amount_minor": -5,
                                   "date_op": "2026-10-10", "amount_sign": "something-else"})
    assert ln.amount_sign == BANK_NATIVE and not ln.usable            # unknown sign: never compared
    ln = cd.line_from_event("l1", {"whisper_account_id": "a", "currency": "MXN", "amount_minor": -5,
                                   "date_op": "2026-10-10", "amount_sign": "cash_flow", "date_post": "nope"})
    assert ln.usable and ln.date_post is None
    with pytest.raises(ValueError):
        cd.line_from_event("l1", {"currency": "MXN", "amount_minor": -5, "date_op": "10/10/2026"})
