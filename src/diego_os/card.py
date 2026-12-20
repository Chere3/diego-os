"""Monthly health card: goals, trend and ONE suggested action. No composite score.

Rules (decided by Diego):
- Steps: ≥8,000/day. Counts the average of the days with data and how many days reached the goal.
- Wake time: standard deviation ≤30 min. Main sleep only (`nap: false`), by `wake_date`.
- Cardio: 150–300 min/week measured with Fitbit **Active Zone Minutes** (decision 2026-11-16).
  Equivalent to the WHO: cardio and peak zone minutes count double.
  Going over 300 is not a problem: it shows as "above the range", without scolding.
- Strength: ≥2 sessions/week (strength-type `workout`).
- Resting HR: trend only (month average and 90-day slope), no goal.
- Blood pressure: no source yet.

Absent ≠ zero: averages use only days with data and each metric says how many days it had. With fewer than
MIN_DAYS days, the metric stays `insufficient_data` and does not compete for the suggested action.
"""

from __future__ import annotations

import calendar
import math
import statistics
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from . import config
from .adapters.base import content_hash

STEPS_GOAL = 8000
WAKE_SD_GOAL_MIN = 30
CARDIO_RANGE = (150, 300)
STRENGTH_GOAL_PER_WEEK = 2
STRENGTH_TYPES = frozenset({"STRENGTH_TRAINING", "WEIGHTLIFTING"})
MIN_DAYS = 10
# The 90-day trend needs at least half the window with data. With less (e.g. the first month with the
# watch, while Fitbit is still calibrating resting HR) a slope would be noise that scares.
MIN_TREND_DAYS = 45
MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September",
          "October", "November", "December")


@dataclass(frozen=True)
class Month:
    first: date

    @classmethod
    def parse(cls, value: str) -> Month:
        try:
            first = date.fromisoformat(f"{value}-01")
        except ValueError as exc:
            raise ValueError("month must be YYYY-MM") from exc
        return cls(first)

    @classmethod
    def previous(cls, today: date | None = None) -> Month:
        today = today or datetime.now(config.TZ).date()
        return cls((today.replace(day=1) - timedelta(days=1)).replace(day=1))

    @property
    def last(self) -> date:
        return self.first.replace(day=calendar.monthrange(self.first.year, self.first.month)[1])

    @property
    def days(self) -> int:
        return self.last.day

    @property
    def prior(self) -> Month:
        return Month((self.first - timedelta(days=1)).replace(day=1))

    @property
    def key(self) -> str:
        return self.first.strftime("%Y-%m")

    @property
    def name(self) -> str:
        return f"{MONTHS[self.first.month - 1]} {self.first.year}"


def _rows(conn: psycopg.Connection, sql: str, params: tuple) -> list[tuple]:
    return conn.execute(sql, params).fetchall()


def _daily(conn, type_: str, field: str, start: date, end: date) -> list[tuple[date, float, str]]:
    """(day, value, event_id+hash) of the days with that field. Days without data do not appear."""
    return [(d, float(v), h) for d, v, h in _rows(
        conn,
        "SELECT local_date, (data->>%s)::numeric, id || ':' || data_hash FROM events "
        "WHERE source = 'fitbit' AND type = %s AND deleted_at IS NULL AND data ? %s "
        "AND local_date BETWEEN %s AND %s ORDER BY local_date",
        (field, type_, field, start, end))]


def _wake_minutes(end_local: str) -> int:
    t = datetime.fromisoformat(end_local)
    return t.hour * 60 + t.minute


def _hhmm(minutes: float) -> str:
    m = round(minutes) % (24 * 60)
    return f"{m // 60:02d}:{m % 60:02d}"


def _slope_per_30_days(points: list[tuple[date, float]]) -> float | None:
    if len(points) < MIN_DAYS:
        return None
    x0 = points[0][0]
    xs = [(d - x0).days for d, _ in points]
    ys = [v for _, v in points]
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    den = sum((x - mx) ** 2 for x in xs)
    if den == 0:
        return None
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True)) / den * 30


def compute(conn: psycopg.Connection, month: Month) -> tuple[dict[str, dict[str, Any]], str]:
    """The month's metrics and the hash of the events used (so nothing is rewritten if nothing changed)."""
    start, end = month.first, month.last
    inputs: list[str] = []
    metrics: dict[str, dict[str, Any]] = {}

    steps = _daily(conn, "steps_day", "steps", start, end)
    inputs += [h for *_, h in steps]
    if len(steps) >= MIN_DAYS:
        avg = statistics.fmean(v for _, v, _ in steps)
        metrics["steps"] = {
            "value": round(avg), "unit": "steps/day", "n_days": len(steps),
            "days_at_goal": sum(v >= STEPS_GOAL for _, v, _ in steps),
            "goal": {"min": STEPS_GOAL}, "status": "met" if avg >= STEPS_GOAL else "below",
            "gap": max(0.0, (STEPS_GOAL - avg) / STEPS_GOAL)}
    else:
        metrics["steps"] = {"status": "insufficient_data", "n_days": len(steps), "unit": "steps/day",
                            "goal": {"min": STEPS_GOAL}}

    wakes = _rows(
        conn,
        "SELECT data->>'wake_date', data->>'end_local', id || ':' || data_hash FROM events "
        "WHERE source = 'fitbit' AND type = 'sleep_session' AND deleted_at IS NULL "
        "AND NOT (data->>'nap')::boolean AND data->>'wake_date' BETWEEN %s AND %s ORDER BY ts",
        (start.isoformat(), end.isoformat()))
    inputs += [h for *_, h in wakes]
    by_day: dict[str, int] = {}
    for wake_date, end_local, _ in wakes:  # if there are two main sleeps, the last wake counts
        by_day[wake_date] = _wake_minutes(end_local)
    minutes = list(by_day.values())
    if len(minutes) >= MIN_DAYS:
        sd = round(statistics.stdev(minutes))  # the goal is checked against the same number that is shown
        metrics["wake_sd"] = {
            "value": sd, "unit": "min", "n_days": len(minutes), "median": _hhmm(statistics.median(minutes)),
            "goal": {"max": WAKE_SD_GOAL_MIN}, "status": "met" if sd <= WAKE_SD_GOAL_MIN else "below",
            "gap": max(0.0, (sd - WAKE_SD_GOAL_MIN) / WAKE_SD_GOAL_MIN)}
    else:
        metrics["wake_sd"] = {"status": "insufficient_data", "n_days": len(minutes), "unit": "min",
                              "goal": {"max": WAKE_SD_GOAL_MIN}}

    azm = _daily(conn, "activity_day", "active_zone_minutes", start, end)
    inputs += [h for *_, h in azm]
    if len(azm) >= MIN_DAYS:
        weekly = statistics.fmean(v for _, v, _ in azm) * 7
        low, high = CARDIO_RANGE
        metrics["cardio_azm"] = {
            "value": round(weekly), "unit": "AZM/week", "n_days": len(azm),
            "goal": {"min": low, "max": high},
            "status": "below" if weekly < low else ("above_range" if weekly > high else "met"),
            "gap": max(0.0, (low - weekly) / low)}
    else:
        metrics["cardio_azm"] = {"status": "insufficient_data", "n_days": len(azm), "unit": "AZM/week",
                                 "goal": {"min": CARDIO_RANGE[0], "max": CARDIO_RANGE[1]}}

    strength = _rows(
        conn,
        "SELECT id || ':' || data_hash FROM events WHERE source = 'fitbit' AND type = 'workout' "
        "AND deleted_at IS NULL AND data->>'exercise_type' = ANY(%s) AND local_date BETWEEN %s AND %s",
        (sorted(STRENGTH_TYPES), start, end))
    inputs += [h for (h,) in strength]
    wear_days = len({d for d, *_ in steps})  # days with the watch on: without them we don't know if there were sessions
    if wear_days >= MIN_DAYS:
        per_week = len(strength) / month.days * 7
        metrics["strength"] = {
            "value": round(per_week, 1), "unit": "sessions/week", "n_sessions": len(strength),
            "n_days": wear_days, "goal": {"min": STRENGTH_GOAL_PER_WEEK},
            "status": "met" if per_week >= STRENGTH_GOAL_PER_WEEK else "below",
            "gap": max(0.0, (STRENGTH_GOAL_PER_WEEK - per_week) / STRENGTH_GOAL_PER_WEEK)}
    else:
        metrics["strength"] = {"status": "insufficient_data", "n_days": wear_days, "unit": "sessions/week",
                               "goal": {"min": STRENGTH_GOAL_PER_WEEK}}

    rhr_month = _daily(conn, "resting_hr", "bpm", start, end)
    rhr_90 = _daily(conn, "resting_hr", "bpm", end - timedelta(days=89), end)
    inputs += [h for *_, h in rhr_90]
    slope = _slope_per_30_days([(d, v) for d, v, _ in rhr_90]) if len(rhr_90) >= MIN_TREND_DAYS else None
    if len(rhr_month) >= MIN_DAYS:
        metrics["resting_hr"] = {
            "value": round(statistics.fmean(v for _, v, _ in rhr_month), 1), "unit": "bpm",
            "n_days": len(rhr_month), "trend_90d_per_30d": None if slope is None else round(slope, 1),
            "n_days_90d": len(rhr_90), "status": "trend_only"}
    else:
        metrics["resting_hr"] = {"status": "insufficient_data", "n_days": len(rhr_month), "unit": "bpm"}

    metrics["blood_pressure"] = {"status": "no_source"}
    return metrics, content_hash(sorted(inputs))


ACTION_ORDER = ("strength", "cardio_azm", "steps", "wake_sd")


def suggest_action(metrics: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """ONE action: the unmet goal with the largest relative gap. If everything is on goal, keep going."""
    candidates = [(metrics[k]["gap"], -ACTION_ORDER.index(k), k) for k in ACTION_ORDER
                  if metrics[k].get("status") == "below"]
    if not candidates:
        return {"metric": None, "text": "Everything measurable is on goal. Keep it up this month."}
    _, _, key = max(candidates)
    m = metrics[key]
    if key == "strength":
        text = "Schedule 2 strength sessions of 20–30 min per week on fixed days (for example, Tuesday and Friday)."
    elif key == "cardio_azm":
        missing = math.ceil(CARDIO_RANGE[0] - m["value"])
        text = (f"Add about {missing} zone minutes per week: 3 brisk walks or jogs of "
                f"{math.ceil(missing / 3)} min.")
    elif key == "steps":
        missing = math.ceil((STEPS_GOAL - m["value"]) / 100) * 100
        text = (f"Add about {missing:,} steps a day: a {math.ceil(missing / 100)}-min walk "
                "after eating.")
    else:
        text = f"Wake up at the same time ({m['median']}) all 7 days, weekends included."
    return {"metric": key, "text": text}


def _with_trend(current: dict[str, dict[str, Any]], prior: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out = {}
    for key, m in current.items():
        m = dict(m)
        p = prior.get(key, {})
        if "value" in m and "value" in p:
            m["prev"] = p["value"]
            m["delta"] = round(m["value"] - p["value"], 1)
        out[key] = m
    return out


def _fmt(n: float) -> str:
    return f"{n:,.0f}" if float(n).is_integer() or abs(n) >= 100 else f"{n:,.1f}"


def _prev(m: dict[str, Any], unit: str = "") -> str:
    return f" (previous month: {_fmt(m['prev'])}{unit})" if "prev" in m else ""


def render_text(month: Month, metrics: dict[str, dict[str, Any]], action: dict[str, Any],
                data_through: str | None) -> str:
    lines = [f"Health card · {month.name}"]
    s = metrics["steps"]
    if s["status"] == "insufficient_data":
        lines.append(f"• Steps: not enough data ({s['n_days']} days)")
    else:
        mark = " ✓" if s["status"] == "met" else ""
        lines.append(f"• Steps: {_fmt(s['value'])}/day on average; {s['days_at_goal']} of {s['n_days']} days "
                     f"≥8,000{mark}{_prev(s)}")
    w = metrics["wake_sd"]
    if w["status"] == "insufficient_data":
        lines.append(f"• Wake time: not enough data ({w['n_days']} nights)")
    else:
        mark = " ✓" if w["status"] == "met" else ""
        lines.append(f"• Wake time: varies ±{w['value']} min (goal ≤30){mark}; median {w['median']}, "
                     f"{w['n_days']} nights{_prev(w, ' min')}")
    c = metrics["cardio_azm"]
    if c["status"] == "insufficient_data":
        lines.append(f"• Cardio: not enough data ({c['n_days']} days)")
    else:
        note = {"met": " ✓", "above_range": " ✓ (above the range; it still counts)", "below": ""}[c["status"]]
        lines.append(f"• Cardio: {_fmt(c['value'])} zone min/week (goal 150–300){note}{_prev(c)}")
    f = metrics["strength"]
    if f["status"] == "insufficient_data":
        lines.append("• Strength: not enough data")
    else:
        mark = " ✓" if f["status"] == "met" else ""
        lines.append(f"• Strength: {_fmt(f['value'])} sessions/week ({f['n_sessions']} in the month; goal ≥2){mark}")
    r = metrics["resting_hr"]
    if r["status"] == "insufficient_data":
        lines.append("• Resting HR: not enough data")
    else:
        trend = r["trend_90d_per_30d"]
        trend_text = "not enough history yet for the 90-day trend" if trend is None else (
            "stable over 90 days" if abs(trend) < 0.5 else f"{trend:+.1f} bpm per month over 90 days")
        lines.append(f"• Resting HR: {_fmt(r['value'])} bpm on average; {trend_text}")
    lines.append("• Blood pressure: no source yet")
    lines.append("")
    lines.append(f"One action for the month: {action['text']}")
    if data_through:
        lines.append(f"(Fitbit data through {data_through}.)")
    return "\n".join(lines)


def build(conn: psycopg.Connection, month: Month) -> dict[str, Any]:
    current, inputs_hash = compute(conn, month)
    prior, _ = compute(conn, month.prior)
    metrics = _with_trend(current, prior)
    action = suggest_action(metrics)
    last = conn.execute("SELECT max(local_date) FROM events WHERE source = 'fitbit' AND deleted_at IS NULL "
                        "AND local_date <= %s", (month.last,)).fetchone()[0]
    data_through = last.isoformat() if last and last < month.last else None
    card = {"month": month.key, "metrics": metrics, "action": action, "data_through": data_through,
            "definitions": {"cardio": "Fitbit Active Zone Minutes (cardio and peak count double)",
                            "wake_sd": "standard deviation of wake time, main sleep only",
                            "min_days": MIN_DAYS},
            "inputs_hash": inputs_hash}
    card["text"] = render_text(month, metrics, action, data_through)
    return card


def save(conn: psycopg.Connection, card: dict[str, Any]) -> bool:
    """Save metrics and card (dos_writer role). Returns True if anything changed. Idempotent."""
    month = Month.parse(card["month"])
    changed = False
    with conn.transaction():
        for key, m in card["metrics"].items():
            row = conn.execute(
                "INSERT INTO metrics_monthly (month, metric, value, unit, n_days, goal, trend, inputs_hash) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (month, metric) DO UPDATE SET value = EXCLUDED.value, unit = EXCLUDED.unit, "
                "n_days = EXCLUDED.n_days, goal = EXCLUDED.goal, trend = EXCLUDED.trend, "
                "inputs_hash = EXCLUDED.inputs_hash, computed_at = now() "
                "WHERE metrics_monthly.inputs_hash IS DISTINCT FROM EXCLUDED.inputs_hash "
                "OR metrics_monthly.trend IS DISTINCT FROM EXCLUDED.trend RETURNING 1",
                (month.first, key, m.get("value"), m.get("unit", ""), m.get("n_days", 0),
                 Jsonb(m.get("goal", {})), Jsonb({k: v for k, v in m.items() if k not in ("value", "unit", "goal")}),
                 card["inputs_hash"])).fetchone()
            changed |= row is not None
        stored = {k: v for k, v in card.items() if k != "text"}
        row = conn.execute(
            "INSERT INTO monthly_cards (month, card, text) VALUES (%s, %s, %s) "
            "ON CONFLICT (month) DO UPDATE SET card = EXCLUDED.card, text = EXCLUDED.text, generated_at = now() "
            "WHERE monthly_cards.text IS DISTINCT FROM EXCLUDED.text "
            "OR monthly_cards.card IS DISTINCT FROM EXCLUDED.card RETURNING 1",
            (month.first, Jsonb(stored), card["text"])).fetchone()
        changed |= row is not None
    return changed


def deliver_once(conn: psycopg.Connection, month: Month) -> str | None:
    """Return the text if that month was not delivered yet and mark it delivered; if already delivered, None."""
    with conn.transaction():
        row = conn.execute(
            "UPDATE monthly_cards SET delivered_at = now() WHERE month = %s AND delivered_at IS NULL "
            "RETURNING text", (month.first,)).fetchone()
    return None if row is None else row[0]


