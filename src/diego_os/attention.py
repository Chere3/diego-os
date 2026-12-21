"""One day of Tivra (attention, Mac + Pixel) summarized for the dashboard's Attention view. Diego only.

`day_summary(call, day, now)` reads `tivra_blocks`, every page of `tivra_spans` and the minute ledger
(`tivra_minutes`, in windows that fit the gateway's cap) for the local day through the gateway (`call` is LiveHub's:
one audited, rate-spaced call at a time) and returns only aggregates:

- screen minutes (per device and in total, overlapping time counted once), minutes per hour, first and last activity;
- top apps, categories and domains (host only; never a title or a URL: the read token does not carry them and the
  gateway drops them);
- for each plan block: what was observed inside it (categories and top apps);
- from the minute ledger, with TIVRA'S OWN verdict per minute (cumple, fuera_de_plan, ausente, indeterminado,
  sin_datos, no_calificable, no_planeado, excluido; never one inferred here): minutes per verdict, the planned × observed matrix and
  a timeline of 10-minute buckets (screen seconds, dominant verdict and category) to draw next to the plan.

Rules (the same as the briefs, deploy/hermes/life_brief_context.py):
- Absent ≠ zero. A day Tivra has not mirrored raises the gap (LiveHub turns it into {"gap": "no_derived_data"}); a day
  whose pages do not fit in MAX_PAGES comes back with `spans_truncated: true` and its minutes are a minimum.
- Seed and hand-corrected (`locked`) spans, and kinds other than active/passive, are not counted.
- App names, categories and device ids are third-party text: cut short, no control characters, data and never
  instructions. A domain is kept only if it is a bare host.
- Hidden spans are counted (`hidden_spans`) and never described.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Awaitable, Callable
from datetime import date, datetime, time, timedelta
from typing import Any

from . import config

# The gateway cuts a result at 25,000 characters: a page of 100 spans (~290 characters each) does not fit.
PAGE_SIZE = 60
MAX_PAGES = 60            # 3,600 spans; well above a busy day
BUCKET_MINUTES = 10
TOP_APPS, TOP_DOMAINS, TOP_BLOCK_APPS = 15, 10, 3
# tivra_minutes: ~110-130 characters per row; 150 rows stay under the gateway's 25,000-character cap.
MINUTES_WINDOW = 150
# Ties between verdicts in a bucket: what was judged against the plan wins over "nothing planned".
VERDICT_ORDER = ("cumple", "fuera_de_plan", "ausente", "indeterminado", "sin_datos", "no_calificable", "excluido",
                 "no_planeado")
_APP = re.compile(r"[^\w .\-+&()]")
_WORD = re.compile(r"[^\w .\-]")
_HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")

Call = Callable[[str, dict[str, Any]], Awaitable[Any]]


class BadShape(Exception):
    """Tivra answered something this module cannot total reliably (a repeated cursor, no span list…)."""


def _number(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _rounded(value: Any) -> int | None:
    number = _number(value)
    return None if number is None else round(number)


def _word(value: Any, limit: int = 30) -> str | None:
    if not isinstance(value, str):
        return None
    return " ".join(_WORD.sub("", value).split())[:limit] or None


def _app(span: dict[str, Any]) -> str:
    raw = span.get("captured_app")
    name = " ".join(_APP.sub("", raw).split())[:40] if isinstance(raw, str) else ""
    if name:
        return name
    bundle = span.get("bundle_id")
    # No app name: the last part of the bundle id (com.apple.Safari → Safari).
    tail = _APP.sub("", bundle.rsplit(".", 1)[-1])[:40] if isinstance(bundle, str) else ""
    return tail or "unknown"


def _domain(span: dict[str, Any]) -> str | None:
    value = span.get("captured_domain")
    if not isinstance(value, str):
        return None
    host = value.strip().lower().removeprefix("www.")
    return host if _HOST.match(host) else None


def _device(row: dict[str, Any]) -> str:
    device = str(row.get("device_id") or "")
    if device == "mac-local" or row.get("source") == "live":
        return "mac"
    if device.startswith("pixel") or row.get("source") == "pixel":
        return "phone"
    return "other"


def _union(intervals: list[tuple[float, float]]) -> list[tuple[float, float]]:
    merged: list[tuple[float, float]] = []
    for a, b in sorted(intervals):
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged


def _minutes(seconds: float) -> int:
    return round(seconds / 60)


def _ranked(totals: dict[str, float], limit: int | None = None) -> list[tuple[str, float]]:
    rows = sorted(((k, s) for k, s in totals.items() if s >= 30), key=lambda kv: (-kv[1], kv[0]))
    return rows[:limit] if limit else rows


def day_bounds(day: date, now: datetime) -> tuple[int, int]:
    """[start, end) of the local day in epoch ms; today ends now."""
    start = datetime.combine(day, time.min, config.TZ)
    end = min(now, start + timedelta(days=1))
    return int(start.timestamp() * 1000), int(end.timestamp() * 1000)


def usable_spans(rows: list[Any], lo: int, hi: int) -> list[dict[str, Any]]:
    """The spans that count, clipped to [lo, hi): {a, b, app, category, domain, device}. Repeated rows count once."""
    out: list[dict[str, Any]] = []
    seen: set[Any] = set()
    for s in rows:
        if not isinstance(s, dict) or s.get("locked") or s.get("method") == "seed":
            continue
        if str(s.get("kind")) not in ("active", "passive"):
            continue
        a, b = _number(s.get("start_ts")), _number(s.get("end_ts"))
        if a is None or b is None:
            continue
        a, b = max(a, lo), min(b, hi)
        if b <= a:
            continue
        app, device = _app(s), _device(s)
        key = s.get("id") if isinstance(s.get("id"), (str, int)) and not isinstance(s.get("id"), bool) else (
            device, a, b, app, s.get("kind"))
        if key in seen:
            continue
        seen.add(key)
        out.append({"a": a, "b": b, "app": app, "category": _word(s.get("category")) or "sin_clasificar",
                    "domain": _domain(s), "device": device})
    return out


def _overlap(a: float, b: float, lo: float, hi: float) -> float:
    return max(0.0, min(b, hi) - max(a, lo)) / 1000


def summarize(spans: list[dict[str, Any]], blocks: list[Any], lo: int, hi: int) -> dict[str, Any]:
    """Aggregates of one day from usable_spans() and the raw rows of tivra_blocks. Pure: no clock, no I/O."""
    # "Dia" (the app's name) and "dia" (the tail of its bundle id) are one app: totals by casefold, shown with the
    # spelling that has the most time.
    spelling: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    for s in spans:
        spelling[s["app"].casefold()][s["app"]] += s["b"] - s["a"]
    shown = {key: max(names.items(), key=lambda kv: (kv[1], kv[0]))[0] for key, names in spelling.items()}
    spans = [{**s, "app": shown[s["app"].casefold()]} for s in spans]
    by_app: dict[str, float] = defaultdict(float)
    app_category: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    app_devices: dict[str, set[str]] = defaultdict(set)
    by_category: dict[str, float] = defaultdict(float)
    by_domain: dict[str, float] = defaultdict(float)
    per_device: dict[str, list[tuple[float, float]]] = defaultdict(list)
    for s in spans:
        secs = (s["b"] - s["a"]) / 1000
        by_app[s["app"]] += secs
        app_category[s["app"]][s["category"]] += secs
        app_devices[s["app"]].add(s["device"])
        by_category[s["category"]] += secs
        if s["domain"]:
            by_domain[s["domain"]] += secs
        per_device[s["device"]].append((s["a"], s["b"]))

    by_device = {d: sum(b - a for a, b in _union(iv)) / 1000 for d, iv in per_device.items()}
    merged = _union([iv for ivs in per_device.values() for iv in ivs])        # any device, overlap counted once
    by_hour = [0.0] * 24
    for a, b in merged:
        t = a
        while t < b:
            moment = datetime.fromtimestamp(t / 1000, config.TZ)
            stop = min(b, (moment.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)).timestamp() * 1000)
            by_hour[moment.hour] += (stop - t) / 1000
            t = stop

    plan: list[dict[str, Any]] = []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        start, end = _number(block.get("start_ts")), _number(block.get("end_ts"))
        category = _word(block.get("category"))
        if start is None or end is None or end <= start or category is None:
            continue
        if block.get("evidence") == "none" and category == "rutina":
            continue                                             # routine blocks with nothing observed: not a plan to judge
        observed: dict[str, float] = defaultdict(float)
        apps: dict[str, float] = defaultdict(float)
        for s in spans:
            secs = _overlap(s["a"], s["b"], start, end)
            if secs > 0:
                observed[s["category"]] += secs
                apps[s["app"]] += secs
        on_plan = [v for v in (_number(block.get("on_plan_min")), _number(block.get("away_on_plan_min"))) if v is not None]
        plan.append({
            "category": category, "start_ts": int(start), "end_ts": int(end), "state": _word(block.get("state"), 20),
            "evidence": _word(block.get("evidence"), 20),
            "on_plan_min": round(sum(on_plan)) if on_plan else None,
            "off_plan_min": _rounded(block.get("off_plan_min")),
            "no_data_min": _rounded(block.get("no_data_min")),
            "top_off_plan_category": _word(block.get("top_off_plan_category")),
            "observed": [{"category": c, "minutes": _minutes(s)} for c, s in _ranked(observed, 4)],
            "top_apps": [{"app": a, "minutes": _minutes(s)} for a, s in _ranked(apps, TOP_BLOCK_APPS)],
        })
    app_total = sum(by_app.values())
    total = sum(b - a for a, b in merged) / 1000
    return {
        "screen_minutes_total": _minutes(total),
        "by_device": {d: _minutes(s) for d, s in sorted(by_device.items())},
        "first_activity_ts": int(merged[0][0]) if merged else None,
        "last_activity_ts": int(merged[-1][1]) if merged else None,
        "minutes_by_hour": [_minutes(s) for s in by_hour],
        "apps": [{"app": a, "minutes": _minutes(s),
                  "share_pct": round(100 * s / app_total, 1) if app_total else None,
                  "category": max(app_category[a].items(), key=lambda kv: (kv[1], kv[0]))[0],
                  "devices": sorted(app_devices[a])} for a, s in _ranked(by_app, TOP_APPS)],
        "apps_counted": sum(1 for s in by_app.values() if s >= 30),
        "categories": [{"category": c, "minutes": _minutes(s)} for c, s in _ranked(by_category)],
        "domains": [{"domain": d, "minutes": _minutes(s)} for d, s in _ranked(by_domain, TOP_DOMAINS)],
        "blocks": sorted(plan, key=lambda b: (b["start_ts"], b["end_ts"]))[:40],
    }


def ledger(rows: list[dict[str, Any]], lo: int, hi: int) -> dict[str, Any]:
    """Aggregates of the minute ledger (tivra_minutes rows as dicts). The verdict of each minute is Tivra's."""
    bucket_ms = BUCKET_MINUTES * 60_000
    verdicts: dict[str, int] = defaultdict(int)
    matrix: dict[tuple[str, str], int] = defaultdict(int)
    buckets: dict[int, dict[str, Any]] = {}
    seen: set[int] = set()
    hidden = 0
    for row in rows:
        minute = _number(row.get("minute_ts"))
        if minute is None or not lo <= minute < hi or int(minute) in seen:
            continue
        seen.add(int(minute))
        verdict = _word(row.get("verdict"), 20) or "sin_datos"
        verdicts[verdict] += 1
        hidden += row.get("hidden") is True
        screen = min(60.0, sum(v for v in (_number(row.get("active_s")), _number(row.get("passive_s"))) if v is not None and v > 0))
        watched = _word(row.get("observed_category"))
        if watched is not None:
            matrix[(_word(row.get("planned_category")) or "unplanned", watched)] += 1
        bucket = buckets.setdefault(int((minute - lo) // bucket_ms),
                                    {"seconds": 0.0, "verdicts": defaultdict(int), "categories": defaultdict(float)})
        bucket["seconds"] += screen
        bucket["verdicts"][verdict] += 1
        if watched is not None:
            bucket["categories"][watched] += screen

    def rank(verdict: str) -> int:
        return VERDICT_ORDER.index(verdict) if verdict in VERDICT_ORDER else len(VERDICT_ORDER)

    timeline = []
    for index in sorted(buckets):
        bucket = buckets[index]
        # Nothing on screen and nothing planned in those minutes: no bar to draw.
        if bucket["seconds"] < 30 and set(bucket["verdicts"]) <= {"no_planeado"}:
            continue
        top = max(bucket["verdicts"].items(), key=lambda kv: (kv[1], -rank(kv[0])))[0]
        category = max(bucket["categories"].items(), key=lambda kv: (kv[1], kv[0]))[0] if bucket["categories"] else None
        timeline.append({"start_ts": lo + index * bucket_ms, "seconds": round(bucket["seconds"]), "verdict": top,
                         "category": category})
    return {
        "verdict_minutes": [{"verdict": v, "minutes": n} for v, n in sorted(verdicts.items(), key=lambda kv: (rank(kv[0]), kv[0]))],
        "plan_vs_observed": [{"planned": p, "observed": o, "minutes": n}
                             for (p, o), n in sorted(matrix.items(), key=lambda kv: (-kv[1], kv[0]))][:60],
        "timeline": timeline, "bucket_minutes": BUCKET_MINUTES, "minutes_read": len(seen), "hidden_minutes": hidden,
    }


def _table(payload: Any) -> list[dict[str, Any]]:
    """tivra_minutes answers {"columns": [...], "rows": [[...]]}: each row as a dict."""
    columns, rows = (payload.get("columns"), payload.get("rows")) if isinstance(payload, dict) else (None, None)
    if not isinstance(columns, list) or not isinstance(rows, list) or not all(isinstance(c, str) for c in columns):
        raise BadShape("no minute table")
    return [dict(zip(columns, row, strict=False)) for row in rows if isinstance(row, list)]


async def day_summary(call: Call, day: date, now: datetime) -> dict[str, Any]:
    """`call(tool, arguments)` returns Tivra's `data` object and raises on a gap or an error (LiveHub's)."""
    lo, hi = day_bounds(day, now)
    plan = await call("tivra_blocks", {"date": day.isoformat()})
    blocks = plan.get("blocks") if isinstance(plan, dict) else None
    rows: list[Any] = []
    hidden = 0
    cursor: str | None = None
    cursors: set[str] = set()
    truncated = False
    coverage: Any = None
    for page_no in range(MAX_PAGES):
        arguments: dict[str, Any] = {"from": lo, "to": hi, "limit": PAGE_SIZE}
        if cursor:
            arguments["cursor"] = cursor
        page = await call("tivra_spans", arguments)
        if not isinstance(page, dict) or not isinstance(page.get("spans"), list):
            raise BadShape("no span list")
        rows += page["spans"]
        if isinstance(page.get("hidden"), int) and not isinstance(page.get("hidden"), bool):
            hidden += page["hidden"]
        coverage = page.get("coverage") if isinstance(page.get("coverage"), dict) else coverage
        cursor = page.get("next_cursor")
        if not cursor:
            break
        if not isinstance(cursor, str) or cursor in cursors:
            raise BadShape("repeated cursor")                    # it would loop: no reliable total
        cursors.add(cursor)
        truncated = page_no == MAX_PAGES - 1
    minutes: list[dict[str, Any]] = []
    for start in range(lo, hi, MINUTES_WINDOW * 60_000):
        minutes += _table(await call("tivra_minutes", {"from": start, "to": min(hi, start + MINUTES_WINDOW * 60_000)}))
    out = summarize(usable_spans(rows, lo, hi), blocks if isinstance(blocks, list) else [], lo, hi)
    out.update(ledger(minutes, lo, hi))
    through = _number(coverage.get("through_ts")) if isinstance(coverage, dict) else None
    out.update({
        "date": day.isoformat(), "from_ts": lo, "to_ts": hi, "spans_read": len(rows), "spans_truncated": truncated,
        "hidden_spans": hidden,
        "coverage": {"through_ts": int(through) if through is not None else None,
                     "complete": coverage.get("complete") if isinstance(coverage, dict)
                     and isinstance(coverage.get("complete"), bool) else None},
        "plan_found": isinstance(blocks, list),
    })
    return out
