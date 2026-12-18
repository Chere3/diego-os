"""Contexto longitudinal para los briefs ejecutivos de Hermes (`diego-os brief-context`).

Solo lectura (rol dos_reader). Devuelve JSON con lo que ninguna otra fuente del brief tiene:
horarios reales de sueño (sesiones Fitbit), regularidad, entrenamientos, y patrones de gasto a 30 días
por categoría y comercio contra los 30 días anteriores, y la tendencia de la deuda desde las fotos diarias de
saldos. Montos en pesos (MXN, no centavos).
Ausente ≠ cero: un día sin dato queda en null y no entra en promedios.
"""

from __future__ import annotations

import re
import statistics
from datetime import date, datetime, timedelta
from typing import Any

import psycopg
from psycopg.rows import dict_row

from . import config, finance_history, queries

_MERCHANT_NOISE = re.compile(r"\s+")


def _pesos(minor: float | None) -> float | None:
    return None if minor is None else round(float(minor) / 100.0, 2)


def _clock_minutes(hhmm: str | None, *, evening_anchor: bool) -> int | None:
    """Minutos desde medianoche; para la hora de dormir, las horas de madrugada cuentan después de las 24:00."""
    if not hhmm:
        return None
    h, m = int(hhmm[:2]), int(hhmm[3:5])
    minutes = h * 60 + m
    if evening_anchor and h < 15:
        minutes += 24 * 60
    return minutes


def _fmt_clock(minutes: float | None) -> str | None:
    if minutes is None:
        return None
    minutes = round(minutes) % (24 * 60)
    return f"{minutes // 60:02d}:{minutes % 60:02d}"


def _mean(values: list[float]) -> float | None:
    return round(statistics.fmean(values), 1) if values else None


def sleep_and_activity(conn: psycopg.Connection, day: date) -> dict[str, Any]:
    since = day - timedelta(days=27)
    series = queries.health_daily(conn, since, day)["days"]
    if day >= datetime.now(config.TZ).date():
        # El día en curso trae actividad parcial: no entra a promedios de pasos/AZM.
        series[-1] = {**series[-1], "steps": None, "azm": None, "partial_day": True}
    last14 = series[-14:]
    prev14 = series[:-14]

    def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
        beds = [_clock_minutes(r["bed"], evening_anchor=True) for r in rows if r["bed"]]
        wakes = [_clock_minutes(r["wake"], evening_anchor=False) for r in rows if r["wake"]]
        sleep = [r["sleep_minutes"] for r in rows if r["sleep_minutes"]]
        steps = [r["steps"] for r in rows if r["steps"] is not None]
        azm = [r["azm"] for r in rows if r["azm"] is not None]
        rhr = [r["resting_hr"] for r in rows if r["resting_hr"] is not None]
        return {
            "nights_with_data": len(sleep),
            "avg_sleep_minutes": _mean(sleep),
            "nights_under_6h": sum(1 for s in sleep if s < 360),
            "nights_7h_plus": sum(1 for s in sleep if s >= 420),
            "avg_bedtime": _fmt_clock(statistics.fmean(beds)) if beds else None,
            "bedtime_spread_minutes": round(statistics.pstdev(beds)) if len(beds) > 1 else None,
            "avg_wake": _fmt_clock(statistics.fmean(wakes)) if wakes else None,
            "wake_spread_minutes": round(statistics.pstdev(wakes)) if len(wakes) > 1 else None,
            "avg_steps": _mean(steps),
            "avg_active_zone_minutes": _mean(azm),
            "avg_resting_hr": _mean(rhr),
            "workout_days": sum(1 for r in rows if r["workouts"]),
            "strength_sessions": sum(r["strength"] for r in rows),
        }

    nights = [
        {"wake_date": r["date"], "bed": r["bed"], "wake": r["wake"], "sleep_minutes": r["sleep_minutes"],
         "steps": r["steps"], "azm": r["azm"], "resting_hr": r["resting_hr"], "workouts": r["workouts"]}
        for r in series[-7:]
    ]
    with conn.cursor(row_factory=dict_row) as cur:
        last_strength = cur.execute(
            "SELECT max(local_date) AS d FROM events WHERE source = 'fitbit' AND type = 'workout' "
            "AND deleted_at IS NULL AND data->>'exercise_type' IN ('STRENGTH_TRAINING', 'WEIGHTLIFTING')"
        ).fetchone()["d"]
        last_cardio = cur.execute(
            "SELECT max(local_date) AS d FROM events WHERE source = 'fitbit' AND type = 'workout' "
            "AND deleted_at IS NULL AND data->>'exercise_type' NOT IN ('WALKING', 'STRENGTH_TRAINING', 'WEIGHTLIFTING')"
        ).fetchone()["d"]
        stages = cur.execute(
            "SELECT data->>'wake_date' AS d, data->'stages_minutes' AS st, (data->>'minutes_to_fall_asleep')::int AS fall "
            "FROM events WHERE source = 'fitbit' AND type = 'sleep_session' AND deleted_at IS NULL "
            "AND NOT (data->>'nap')::boolean AND data->>'wake_date' BETWEEN %s AND %s ORDER BY ts",
            ((day - timedelta(days=6)).isoformat(), day.isoformat())).fetchall()
        naps = cur.execute(
            "SELECT count(*) AS n, coalesce(sum((data->>'minutes_asleep')::int), 0) AS m FROM events "
            "WHERE source = 'fitbit' AND type = 'sleep_session' AND deleted_at IS NULL "
            "AND (data->>'nap')::boolean AND local_date BETWEEN %s AND %s",
            (day - timedelta(days=13), day)).fetchone()
    stage_by_day = {r["d"]: {**(r["st"] or {}), "minutes_to_fall_asleep": r["fall"]} for r in stages}
    for night in nights:
        night["stages_minutes"] = stage_by_day.get(night["wake_date"])
    return {
        "last_14_days": summarize(last14),
        "previous_14_days": summarize(prev14),
        "last_7_nights": nights,
        "naps_last_14_days": {"count": naps["n"], "minutes": naps["m"]},
        "days_since_strength": (day - last_strength).days if last_strength else None,
        "days_since_cardio_workout": (day - last_cardio).days if last_cardio else None,
        "note": "bed/wake = sueño principal de Fitbit que termina ese día (hora local). Spread = desviación estándar.",
    }


def _merchant(description: str | None) -> str:
    text = _MERCHANT_NOISE.sub(" ", (description or "").strip())
    return text[:48] or "Sin descripción"


def spending_patterns(conn: psycopg.Connection, day: date) -> dict[str, Any]:
    start = day - timedelta(days=29)
    prev_start = start - timedelta(days=30)
    with conn.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(
            "SELECT local_date, data->>'description' AS description, coalesce(data->>'category', 'Sin categoría') AS category, "
            "coalesce(data->>'category_type', CASE WHEN (data->>'amount_minor')::bigint < 0 THEN 'expense' ELSE 'income' END) AS kind, "
            "(data->>'amount_minor')::bigint AS amount, data->>'account' AS account FROM events "
            "WHERE source = 'diego_money' AND type = 'transaction' AND deleted_at IS NULL AND local_date BETWEEN %s AND %s",
            (prev_start, day)).fetchall()
        last = cur.execute("SELECT max(local_date) AS d FROM events WHERE source = 'diego_money' AND deleted_at IS NULL"
                           ).fetchone()["d"]
    cur_cat: dict[str, int] = {}
    prev_cat: dict[str, int] = {}
    merchants: dict[str, dict[str, Any]] = {}
    weekday: dict[int, int] = {}
    biggest: list[dict[str, Any]] = []
    income_30 = expense_30 = expense_prev = 0
    for r in rows:
        if r["kind"] == "income" and r["local_date"] >= start:
            income_30 += r["amount"]
        if r["kind"] != "expense":
            continue
        spent = -r["amount"]
        if r["local_date"] >= start:
            expense_30 += spent
            cur_cat[r["category"]] = cur_cat.get(r["category"], 0) + spent
            m = merchants.setdefault(_merchant(r["description"]), {"total": 0, "count": 0, "category": r["category"]})
            m["total"] += spent
            m["count"] += 1
            weekday[r["local_date"].weekday()] = weekday.get(r["local_date"].weekday(), 0) + spent
            biggest.append({"date": r["local_date"].isoformat(), "merchant": _merchant(r["description"]),
                            "category": r["category"], "account": r["account"], "mxn": _pesos(spent)})
        else:
            expense_prev += spent
            prev_cat[r["category"]] = prev_cat.get(r["category"], 0) + spent
    categories = []
    for name in sorted(set(cur_cat) | set(prev_cat), key=lambda k: -cur_cat.get(k, 0)):
        now_v, before = cur_cat.get(name, 0), prev_cat.get(name, 0)
        categories.append({
            "category": name, "last_30d_mxn": _pesos(now_v), "previous_30d_mxn": _pesos(before),
            "change_pct": round((now_v - before) / before * 100, 1) if before else None,
        })
    days_es = ["lunes", "martes", "miércoles", "jueves", "viernes", "sábado", "domingo"]
    return {
        "window": {"from": start.isoformat(), "to": day.isoformat(), "previous_from": prev_start.isoformat()},
        "last_transaction_date": last.isoformat() if last else None,
        "income_last_30d_mxn": _pesos(income_30),
        "expense_last_30d_mxn": _pesos(expense_30),
        "expense_previous_30d_mxn": _pesos(expense_prev),
        "expense_change_pct": round((expense_30 - expense_prev) / expense_prev * 100, 1) if expense_prev else None,
        "avg_daily_expense_last_30d_mxn": _pesos(expense_30 / 30),
        "categories": categories[:14],
        "top_merchants_last_30d": [
            {"merchant": k, "mxn": _pesos(v["total"]), "count": v["count"], "category": v["category"]}
            for k, v in sorted(merchants.items(), key=lambda kv: -kv[1]["total"])[:15]
        ],
        "most_frequent_merchants_last_30d": [
            {"merchant": k, "count": v["count"], "mxn": _pesos(v["total"])}
            for k, v in sorted(merchants.items(), key=lambda kv: (-kv[1]["count"], -kv[1]["total"]))[:8]
        ],
        "biggest_expenses_last_30d": sorted(biggest, key=lambda b: -(b["mxn"] or 0))[:10],
        "expense_by_weekday_last_30d_mxn": {days_es[k]: _pesos(v) for k, v in sorted(weekday.items())},
        "classification": "Gasto = categorías de tipo expense en Diego Money; transferencias, ahorro e inversión fuera.",
    }


def learning(conn: psycopg.Connection, day: date) -> dict[str, Any]:
    """Tenaz: estudio de 7 días contra los 7 anteriores, racha, estado actual, y cruce con el sueño."""
    with conn.cursor(row_factory=dict_row) as cur:
        connected = cur.execute("SELECT EXISTS (SELECT 1 FROM events WHERE source = 'tenaz')").fetchone()["exists"]
        if not connected:
            return {"status": "not_connected"}
        reviews = cur.execute(
            "SELECT local_date, ts, (data->>'rating')::int AS rating, (data->>'duration_ms')::bigint AS ms, "
            "data->>'surface' AS surface FROM events WHERE source = 'tenaz' AND type = 'tenaz_review' "
            "AND deleted_at IS NULL AND local_date BETWEEN %s AND %s", (day - timedelta(days=59), day)).fetchall()
        others = cur.execute(
            "SELECT type, local_date, data FROM events WHERE source = 'tenaz' AND deleted_at IS NULL "
            "AND type IN ('tenaz_exam', 'tenaz_band', 'tenaz_writing', 'tenaz_intrusion') AND local_date BETWEEN %s AND %s "
            "ORDER BY ts", (day - timedelta(days=29), day)).fetchall()
        snapshot = cur.execute(
            "SELECT local_date, data FROM events WHERE source = 'tenaz' AND type = 'tenaz_snapshot' AND deleted_at IS NULL "
            "AND local_date <= %s ORDER BY local_date DESC LIMIT 1", (day,)).fetchone()
        week_ago = cur.execute(
            "SELECT data FROM events WHERE source = 'tenaz' AND type = 'tenaz_snapshot' AND deleted_at IS NULL "
            "AND local_date <= %s ORDER BY local_date DESC LIMIT 1", (day - timedelta(days=7),)).fetchone()

    def window(lo: date, hi: date) -> dict[str, Any]:
        rows = [r for r in reviews if lo <= r["local_date"] <= hi]
        rated = [r["rating"] for r in rows if r["rating"] is not None]
        minutes = sum(r["ms"] or 0 for r in rows) / 60000
        return {
            "reviews": len(rows), "study_minutes": round(minutes, 1), "days_studied": len({r["local_date"] for r in rows}),
            "again_share_pct": round(sum(1 for x in rated if x == 1) / len(rated) * 100, 1) if rated else None,
            "avg_seconds_per_card": round(minutes * 60 / len(rows), 1) if rows else None,
            "rating_counts": {str(k): sum(1 for x in rated if x == k) for k in sorted(set(rated))},
        }

    by_day: dict[date, list[dict[str, Any]]] = {}
    for r in reviews:
        by_day.setdefault(r["local_date"], []).append(r)
    streak, d = 0, day if by_day.get(day) else day - timedelta(days=1)
    while by_day.get(d):
        streak += 1
        d -= timedelta(days=1)
    today_rows = sorted(by_day.get(day, []), key=lambda r: r["ts"])
    surfaces: dict[str, int] = {}
    for r in reviews:
        if r["local_date"] > day - timedelta(days=7):
            surfaces[r["surface"] or "sin_dato"] = surfaces.get(r["surface"] or "sin_dato", 0) + 1

    # Cruce con el sueño de la noche anterior (30 días): repasos en días tras ≥7 h vs <6 h. Coincidencia, no causa.
    sleep = {r["date"]: r["sleep_minutes"] for r in queries.health_daily(conn, day - timedelta(days=29), day)["days"]}
    good = [len(by_day.get(date.fromisoformat(k), [])) for k, v in sleep.items() if v and v >= 420]
    poor = [len(by_day.get(date.fromisoformat(k), [])) for k, v in sleep.items() if v and v < 360]

    def pick(kind: str) -> list[dict[str, Any]]:
        return [{"date": r["local_date"].isoformat(), **r["data"]} for r in others if r["type"] == kind]

    intrusions: dict[str, int] = {}
    for r in others:
        if r["type"] == "tenaz_intrusion" and r["local_date"] > day - timedelta(days=7):
            key = str(r["data"].get("outcome") or r["data"].get("decision") or "sin_dato")
            intrusions[key] = intrusions.get(key, 0) + 1
    snap = snapshot["data"] if snapshot else None
    before = week_ago["data"] if week_ago else None
    return {
        "status": "available",
        "report_day": {"reviews": len(today_rows), "study_minutes": round(sum(r["ms"] or 0 for r in today_rows) / 60000, 1),
                       "first": today_rows[0]["ts"].astimezone(config.TZ).strftime("%H:%M") if today_rows else None,
                       "last": today_rows[-1]["ts"].astimezone(config.TZ).strftime("%H:%M") if today_rows else None},
        "last_7_days": window(day - timedelta(days=6), day),
        "previous_7_days": window(day - timedelta(days=13), day - timedelta(days=7)),
        "last_30_days": window(day - timedelta(days=29), day),
        "streak_days": streak,
        "surfaces_last_7_days": surfaces,
        "interruptions_last_7_days": intrusions,
        "snapshot": snap, "snapshot_date": snapshot["local_date"].isoformat() if snapshot else None,
        "mastered_words_change_7d": (snap.get("mastered_words") - before.get("mastered_words"))
        if snap and before and isinstance(snap.get("mastered_words"), int) and isinstance(before.get("mastered_words"), int) else None,
        "exams_last_30_days": pick("tenaz_exam"), "band_changes_last_30_days": pick("tenaz_band"),
        "writing_last_30_days": pick("tenaz_writing"),
        "sleep_link_30d": {"avg_reviews_after_7h_plus": _mean(good), "nights_7h_plus": len(good),
                           "avg_reviews_after_under_6h": _mean(poor), "nights_under_6h": len(poor),
                           "note": "Coincidencia observada; no es causa. Requiere ≥3 noches en cada grupo para decirlo."},
    }


def debt_trend(conn: psycopg.Connection, day: date) -> dict[str, Any]:
    """Deuda total (tarjetas por saldo + préstamos) de la foto más reciente hasta `day`, contra 7 y 30 días antes.

    Sale de las fotos diarias de diego_money_balances. Sin foto ese día de comparación → null (ausente ≠ cero).
    También cuántas tarjetas no cuadran entre los saldos y el módulo de tarjetas (se dicen tal cual).
    """
    history = finance_history.debt_history(conn, day - timedelta(days=30), day)
    with_snapshot = [d for d in history["days"] if d["has_snapshot"]]
    if not with_snapshot:
        return {"status": "unavailable", "reason": "no_snapshots"}
    latest = with_snapshot[-1]
    by_date = {d["date"]: d for d in with_snapshot}

    def change(days_back: int) -> float | None:
        before = by_date.get((date.fromisoformat(latest["date"]) - timedelta(days=days_back)).isoformat())
        if before is None or latest["total_debt_pesos"] is None or before["total_debt_pesos"] is None:
            return None
        return round(latest["total_debt_pesos"] - before["total_debt_pesos"], 2)

    consistency = finance_history.finance_consistency(conn, date.fromisoformat(latest["date"]))
    return {
        "status": "available", "snapshot_date": latest["date"], "complete": latest["complete"],
        "total_debt_mxn": latest["total_debt_pesos"], "credit_card_debt_mxn": latest["credit_card_debt_pesos"],
        "loan_debt_mxn": latest["loan_debt_pesos"], "card_module_used_mxn": latest["card_module_used_pesos"],
        "change_7d_mxn": change(7), "change_30d_mxn": change(30), "days_with_snapshot_30d": len(with_snapshot),
        "cards_not_matching_card_module": len(consistency.get("mismatches") or []),
        "note": ("total = tarjetas según saldo de cuenta + préstamos. Un cambio negativo = la deuda bajó. "
                 "Si complete es false, falta el saldo de alguna deuda (desconocida, no cero)."),
    }


def brief_context(conn: psycopg.Connection, day: date | None = None) -> dict[str, Any]:
    day = day or datetime.now(config.TZ).date()
    out: dict[str, Any] = {"status": "available", "report_day": day.isoformat(), "source": "Diego OS (Postgres, solo lectura)"}
    for key, fn in (("sleep_and_activity", sleep_and_activity), ("spending_patterns", spending_patterns),
                    ("learning_tenaz", learning), ("debt_trend", debt_trend)):
        try:
            out[key] = fn(conn, day)
        except Exception as exc:  # noqa: BLE001 - una sección rota no tumba el brief
            conn.rollback()
            out[key] = {"status": "unavailable", "reason": type(exc).__name__}
    try:
        months = queries.finance_monthly(conn, months=6, today=day)
        out["finance_by_month"] = [
            {"month": m["month"], "income_mxn": _pesos(m["income_minor"]), "expense_mxn": _pesos(m["expenses_minor"]),
             "net_mxn": _pesos(m["income_minor"] - m["expenses_minor"]),
             "savings_investment_mxn": _pesos(m["savings_investment_minor"]),
             "top_categories_mxn": {k: _pesos(v) for k, v in list(m["by_category"].items())[:5]}}
            for m in months["months"]
        ]
    except Exception as exc:  # noqa: BLE001
        conn.rollback()
        out["finance_by_month"] = {"status": "unavailable", "reason": type(exc).__name__}
    try:
        out["sources"] = [
            {k: (v.isoformat() if isinstance(v, (date, datetime)) else v) for k, v in s.items()
             if k in ("source", "status", "last_success_at", "last_event_ts", "last_error_class")}
            for s in queries.source_status(conn)
        ]
    except Exception as exc:  # noqa: BLE001
        conn.rollback()
        out["sources"] = {"status": "unavailable", "reason": type(exc).__name__}
    return out
