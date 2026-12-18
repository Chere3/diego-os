"""Tarjeta mensual con datos sintéticos (no son de Diego)."""

from __future__ import annotations

import statistics
from datetime import UTC, date, datetime, timedelta

import pytest

from diego_os import card, cli, db
from diego_os.adapters.base import Event, RunStats, upsert_events
from diego_os.adapters.fitbit import day_start

OCT = card.Month.parse("2026-10")


def ev(type_, day, data, sid=None, ts=None):
    return Event("fitbit", "salud", type_, sid or day.isoformat(), ts or day_start(day), data)


def seed_month(month, *, steps=9000, azm=40, rhr=58.0, wake_minutes=None, strength=0, days=None):
    events = []
    days = days or month.days
    for i in range(days):
        d = month.first + timedelta(days=i)
        events.append(ev("steps_day", d, {"steps": steps}))
        events.append(ev("activity_day", d, {"active_zone_minutes": azm}))
        events.append(ev("resting_hr", d, {"bpm": rhr + i * 0.1}))
        wake = (wake_minutes or [390])[i % len(wake_minutes or [390])]
        end_local = datetime(d.year, d.month, d.day, wake // 60, wake % 60).isoformat() + "-06:00"
        events.append(ev("sleep_session", d, {"wake_date": d.isoformat(), "nap": False, "end_local": end_local},
                         sid=f"s-{d}", ts=datetime(d.year, d.month, d.day, 5, tzinfo=UTC)))
    events.append(ev("sleep_session", month.first, {"wake_date": month.first.isoformat(), "nap": True,
                                                    "end_local": f"{month.first}T16:00:00-06:00"},
                     sid=f"nap-{month.key}", ts=datetime(month.first.year, month.first.month, 1, 21, tzinfo=UTC)))
    for i in range(strength):
        d = month.first + timedelta(days=i * 3)
        events.append(ev("workout", d, {"exercise_type": "STRENGTH_TRAINING"}, sid=f"w-{d}",
                         ts=datetime(d.year, d.month, d.day, 18, tzinfo=UTC)))
    with db.connect("dos_writer") as conn, conn.transaction():
        upsert_events(conn, events, RunStats(), {})


def test_month_helpers():
    assert card.Month.previous(date(2026, 11, 1)).key == "2026-10"
    assert card.Month.previous(date(2026, 1, 15)).key == "2025-12"
    assert OCT.days == 31 and OCT.prior.key == "2026-09" and OCT.name_es == "octubre 2026"
    with pytest.raises(ValueError):
        card.Month.parse("octubre")


def test_metrics_goals_and_no_composite_score(dsns):
    seed_month(OCT.prior, steps=7000, azm=10)
    seed_month(OCT, steps=9000, azm=40, wake_minutes=[360, 420], strength=4)  # SD 30.4
    with db.connect("dos_reader") as conn:
        c = card.build(conn, OCT)
    m = c["metrics"]
    assert m["steps"]["value"] == 9000 and m["steps"]["status"] == "met" and m["steps"]["days_at_goal"] == 31
    assert m["steps"]["prev"] == 7000 and m["steps"]["delta"] == 2000
    assert m["cardio_azm"]["value"] == 280 and m["cardio_azm"]["status"] == "met"
    assert m["wake_sd"]["value"] == round(statistics.stdev([360, 420] * 15 + [360])) == 30
    assert m["wake_sd"]["status"] == "met"                      # se muestra 30 → en meta, sin contradicción
    assert m["wake_sd"]["median"] == "06:00"
    assert m["wake_sd"]["n_days"] == 31                          # la siesta no cuenta
    assert m["strength"]["value"] == round(4 / 31 * 7, 1) and m["strength"]["status"] == "below"
    assert m["resting_hr"]["status"] == "trend_only" and isinstance(m["resting_hr"]["trend_90d_per_30d"], float)
    assert m["blood_pressure"]["status"] == "no_source"
    assert "score" not in str(c).lower() and "puntaje" not in c["text"].lower()
    assert c["action"]["metric"] == "strength"                  # brecha mayor: 0.9 vs 2


def test_resting_hr_slope_per_30_days(dsns):
    seed_month(OCT.prior, rhr=58.0)                             # +0.1 lpm por día, continuo sep → oct
    seed_month(OCT, rhr=61.0)
    with db.connect("dos_reader") as conn:
        built = card.build(conn, OCT)
    r = built["metrics"]["resting_hr"]
    assert r["trend_90d_per_30d"] == 3.0 and r["n_days_90d"] == 61
    assert "+3.0 lpm por mes en 90 días" in built["text"]


def test_short_history_gives_no_90_day_trend(dsns):
    seed_month(OCT)                                             # solo 31 días de historia
    with db.connect("dos_reader") as conn:
        built = card.build(conn, OCT)
    assert built["metrics"]["resting_hr"]["trend_90d_per_30d"] is None
    assert "aún sin historia suficiente para la tendencia de 90 días" in built["text"]


def test_cardio_above_range_is_not_scolded(dsns):
    seed_month(OCT, azm=80, steps=12000, strength=9)
    with db.connect("dos_reader") as conn:
        c = card.build(conn, OCT)
    assert c["metrics"]["cardio_azm"]["status"] == "above_range"
    assert "arriba del rango; también suma" in c["text"]
    assert c["action"]["metric"] != "cardio_azm"


def test_all_met_suggests_keeping_course(dsns):
    seed_month(OCT, azm=30, steps=10000, strength=9, wake_minutes=[400, 410])
    with db.connect("dos_reader") as conn:
        c = card.build(conn, OCT)
    assert c["action"] == {"metric": None, "text": "Todo lo medible está en meta. Sigue igual este mes."}


def test_absent_days_are_not_zero_and_few_days_is_insufficient(dsns):
    seed_month(OCT, steps=9000, days=12)
    with db.connect("dos_reader") as conn:
        c = card.build(conn, OCT)
    assert c["metrics"]["steps"]["value"] == 9000 and c["metrics"]["steps"]["n_days"] == 12
    assert c["data_through"] == "2026-10-12"
    seed_month(card.Month.parse("2026-12"), days=5)
    with db.connect("dos_reader") as conn:
        dec = card.build(conn, card.Month.parse("2026-12"))
    assert dec["metrics"]["steps"]["status"] == "insufficient_data"
    assert "datos insuficientes" in dec["text"]


def test_text_is_calm_and_has_one_action(dsns):
    seed_month(OCT, steps=6000, azm=10)
    with db.connect("dos_reader") as conn:
        c = card.build(conn, OCT)
    text = c["text"]
    assert text.startswith("Tarjeta de salud · octubre 2026")
    assert text.count("Una acción para el mes:") == 1
    for word in ("alerta", "peligro", "riesgo", "urgente", "⚠", "❌", "🔴"):
        assert word not in text.lower()


def test_save_is_idempotent_and_delivery_happens_once(dsns, capsys):
    seed_month(OCT)
    with db.connect("dos_writer") as conn:
        c = card.build(conn, OCT)
        assert card.save(conn, c) is True
        assert card.save(conn, card.build(conn, OCT)) is False
        n = conn.execute("SELECT count(*) FROM metrics_monthly WHERE month = %s", (OCT.first,)).fetchone()[0]
        assert n == 6
    assert cli.main(["card", "--month", "2026-10", "--deliver"]) == 0
    first = capsys.readouterr().out
    assert first.startswith("Tarjeta de salud · octubre 2026")
    assert cli.main(["card", "--month", "2026-10", "--deliver"]) == 0
    assert capsys.readouterr().out == ""                       # no se manda dos veces


def test_reader_cannot_write_cards(dsns):
    import psycopg
    with db.connect("dos_reader") as conn, pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
        conn.execute("UPDATE monthly_cards SET delivered_at = now()")
