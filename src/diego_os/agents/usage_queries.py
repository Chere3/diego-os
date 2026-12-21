"""Questions asked of the usage snapshot. Pure functions (the MCP, the dashboard and the history adapter share them).

All costs are API-equivalent (what the tokens cost at list prices), never a bill.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from . import settings
from .snapshot import freshness

GROUPS = ("day", "provider", "model", "project", "surface", "pool")
TOKEN_FIELDS = ("in", "cw5", "cw1", "cr", "out")


def pool_of(model: str, provider: str) -> str:
    """Which subscription pool a model draws from. Hermes and Claude Code share the Claude pool."""
    m = model.lower()
    if m.startswith("claude"):
        return "claude"
    if m.startswith(("gpt", "o1", "o3", "o4", "codex")):
        return "codex"
    if m.startswith("gemini"):
        return "gemini"
    return provider


def _today(doc: dict[str, Any]) -> str:
    tz = ZoneInfo(doc.get("tz") or "UTC")
    return datetime.now(tz).date().isoformat()


def _since(doc: dict[str, Any], days: int) -> str:
    tz = ZoneInfo(doc.get("tz") or "UTC")
    return (datetime.now(tz).date() - timedelta(days=days - 1)).isoformat()


def _tokens(row: dict[str, Any]) -> int:
    return sum(row[f] for f in TOKEN_FIELDS)


class _Sum:
    __slots__ = ("cache_read", "cache_write", "cost", "inp", "messages", "out", "saved", "sessions", "tokens", "unpriced")

    def __init__(self) -> None:
        self.tokens = self.inp = self.cache_write = self.cache_read = self.out = self.messages = self.sessions = 0
        self.unpriced = 0
        self.cost = self.saved = 0.0

    def add(self, r: dict[str, Any]) -> None:
        self.tokens += _tokens(r)
        self.inp += r["in"]
        self.cache_write += r["cw5"] + r["cw1"]
        self.cache_read += r["cr"]
        self.out += r["out"]
        self.cost += r["cost"]
        self.saved += r.get("saved", 0.0)
        self.messages += r["messages"]
        self.sessions += r.get("sessions", 0)
        self.unpriced += r.get("unpriced", 0)

    def dump(self) -> dict[str, Any]:
        ctx = self.inp + self.cache_write + self.cache_read
        return {"tokens": self.tokens, "input": self.inp, "cache_write": self.cache_write, "cache_read": self.cache_read,
                "output": self.out, "cost": round(self.cost, 2), "cache_saved": round(self.saved, 2),
                "cache_hit": round(self.cache_read / ctx, 3) if ctx else None, "messages": self.messages,
                "sessions": self.sessions, **({"unpriced_messages": self.unpriced} if self.unpriced else {})}


def summary(doc: dict[str, Any], *, days: int = 7, group_by: str = "day", provider: str | None = None,
            project: str | None = None, model: str | None = None, limit: int = 40) -> dict[str, Any]:
    days = max(1, min(days, settings.RETENTION_DAYS))
    if group_by not in GROUPS:
        raise ValueError(f"group_by must be one of {GROUPS}")
    since = _since(doc, days)
    groups: dict[str, _Sum] = defaultdict(_Sum)
    total = _Sum()
    for r in doc["daily"]:
        if r["day"] < since or (provider and r["provider"] != provider) or (project and r["project"] != project) \
                or (model and r["model"] != model):
            continue
        key = r["day"] if group_by == "day" else pool_of(r["model"], r["provider"]) if group_by == "pool" else r[group_by]
        groups[key].add(r)
        total.add(r)
    rows = [{"key": k, **v.dump()} for k, v in groups.items()]
    rows.sort(key=(lambda x: x["key"]) if group_by == "day" else (lambda x: -x["cost"]))
    return {"since": since, "days": days, "group_by": group_by, "totals": total.dump(), "rows": rows[:limit],
            "truncated": max(len(rows) - limit, 0), "pricing": doc["pricing"]["note"], "freshness": freshness(doc)}


def daily(doc: dict[str, Any], *, days: int = 30, split: str = "provider") -> dict[str, Any]:
    """One row per local day (zero-filled), cost and tokens split by provider | model | project | surface | pool."""
    if split not in GROUPS or split == "day":
        raise ValueError("bad split")
    days = max(1, min(days, settings.RETENTION_DAYS))
    tz = ZoneInfo(doc.get("tz") or "UTC")
    today = datetime.now(tz).date()
    index = {(today - timedelta(days=i)).isoformat(): {"cost": defaultdict(float), "tokens": defaultdict(int)}
             for i in range(days)}
    totals: dict[str, float] = defaultdict(float)
    for r in doc["daily"]:
        slot = index.get(r["day"])
        if slot is None:
            continue
        key = pool_of(r["model"], r["provider"]) if split == "pool" else r[split]
        slot["cost"][key] += r["cost"]
        slot["tokens"][key] += _tokens(r)
        totals[key] += r["cost"]
    keys = [k for k, _ in sorted(totals.items(), key=lambda kv: -kv[1])][:8]
    out = []
    for day in sorted(index):
        cost, tokens = index[day]["cost"], index[day]["tokens"]
        other = sum(v for k, v in cost.items() if k not in keys)
        out.append({"day": day, "cost": round(sum(cost.values()), 2), "tokens": sum(tokens.values()),
                    "tokens_by": {k: tokens.get(k, 0) for k in keys},
                    "by": {**{k: round(cost.get(k, 0.0), 2) for k in keys}, **({"other": round(other, 2)} if other else {})}})
    return {"split": split, "keys": keys, "days": out, "pricing": doc["pricing"]["note"], "freshness": freshness(doc)}


def status(doc: dict[str, Any]) -> dict[str, Any]:
    """Limits per provider, who is using each quota, and the collector's health."""
    lims = doc.get("limits", {})
    today = _today(doc)
    week_start = _since(doc, 7)
    pools: dict[str, dict[str, _Sum]] = defaultdict(lambda: defaultdict(_Sum))
    today_cost: dict[str, float] = defaultdict(float)
    for r in doc["daily"]:
        pool = pool_of(r["model"], r["provider"])
        if r["day"] >= week_start:
            pools[pool][f"{r['provider']}/{r['surface']}"].add(r)
        if r["day"] == today:
            today_cost[r["provider"]] += r["cost"]
    attribution = {}
    for pool, who in pools.items():
        tot = sum(s.cost for s in who.values()) or 1.0
        attribution[pool] = [{"source": k, "cost": round(v.cost, 2), "share": round(v.cost / tot, 3),
                              "tokens": v.tokens} for k, v in sorted(who.items(), key=lambda kv: -kv[1].cost)[:8]]
    providers = {}
    for name, lim in lims.items():
        providers[name] = {k: v for k, v in lim.items() if k != "provider"}
    return {"freshness": freshness(doc), "limits": providers, "last_7_days_by_source": attribution,
            "attribution_note": "Shares split only the usage these logs can see (Claude Code, Codex, Hermes). Chats on "
                                "claude.ai and the desktop apps draw from the same pool and are not visible here.",
            "today_cost": {k: round(v, 2) for k, v in sorted(today_cost.items())},
            "collector": doc["collector"]["stages"], "pricing": doc["pricing"]["note"]}


def sessions(doc: dict[str, Any], *, days: int = 7, limit: int = 10) -> dict[str, Any]:
    cutoff = (datetime.now(UTC) - timedelta(days=days)).timestamp()
    rows = [s for s in doc["sessions"] if s["end"] >= cutoff][:max(1, min(limit, 40))]
    return {"days": days, "sessions": rows, "note": "Top sessions by API-equivalent cost; ids are short hashes.",
            "freshness": freshness(doc)}


def heatmap(doc: dict[str, Any], *, days: int = 30, metric: str = "cost") -> dict[str, Any]:
    tz = ZoneInfo(doc.get("tz") or "UTC")
    cutoff = (datetime.now(UTC) - timedelta(days=min(days, settings.HOURLY_DAYS))).timestamp()
    grid = [[0.0] * 24 for _ in range(7)]
    by_hour = [0.0] * 24
    for h in doc["hourly"]:
        if h["t"] < cutoff:
            continue
        local = datetime.fromtimestamp(h["t"], tz)
        value = h["cost"] if metric == "cost" else sum(h[f] for f in TOKEN_FIELDS)
        grid[local.weekday()][local.hour] += value
        by_hour[local.hour] += value
    r = (lambda v: round(v, 2)) if metric == "cost" else int
    return {"metric": metric, "days": min(days, settings.HOURLY_DAYS), "rows": "Monday..Sunday", "cols": "hour 0..23 local",
            "grid": [[r(v) for v in row] for row in grid], "by_hour": [r(v) for v in by_hour], "freshness": freshness(doc)}


def hourly(doc: dict[str, Any], *, hours: int = 48) -> dict[str, Any]:
    cutoff = (datetime.now(UTC) - timedelta(hours=hours)).timestamp()
    series: dict[int, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    for h in doc["hourly"]:
        if h["t"] >= cutoff:
            series[h["t"]][h["provider"]] += h["cost"]
    return {"hours": hours, "series": [{"t": t, **{k: round(v, 3) for k, v in sorted(p.items())}}
                                       for t, p in sorted(series.items())], "freshness": freshness(doc)}


def models(doc: dict[str, Any], *, days: int = 30) -> dict[str, Any]:
    since = _since(doc, days)
    acc: dict[tuple[str, str], _Sum] = defaultdict(_Sum)
    for r in doc["daily"]:
        if r["day"] >= since:
            acc[(r["provider"], r["model"])].add(r)
    rows = sorted(({"provider": p, "model": m, **v.dump()} for (p, m), v in acc.items()), key=lambda x: -x["cost"])
    return {"since": since, "models": rows[:30], "freshness": freshness(doc)}


def forecast(doc: dict[str, Any]) -> dict[str, Any]:
    """Month-to-date API-equivalent value per pool, the run rate to month end, and the value against the plan's price."""
    tz = ZoneInfo(doc.get("tz") or "UTC")
    now = datetime.now(tz)
    first = now.date().replace(day=1)
    days_in = ((first.replace(day=28) + timedelta(days=4)).replace(day=1) - first).days
    elapsed = max((now - datetime.combine(first, datetime.min.time(), tz)).total_seconds() / 86400, 0.25)
    mtd: dict[str, float] = defaultdict(float)
    for r in doc["daily"]:
        if r["day"] >= first.isoformat():
            mtd[pool_of(r["model"], r["provider"])] += r["cost"]
    plans = doc.get("plans", {})
    out = {}
    for pool, cost in sorted(mtd.items()):
        lim = (doc.get("limits") or {}).get(pool) or {}
        plan = (lim.get("plan") or "").lower()
        price = (plans.get(pool) or {}).get(plan)
        out[pool] = {"month_to_date": round(cost, 2), "projected_month": round(cost / elapsed * days_in, 2),
                     "plan": plan or None, "plan_price": price,
                     "value_vs_plan": round(cost / price, 1) if price else None}
    return {"month": first.isoformat()[:7], "pools": out, "note": doc["pricing"]["note"], "freshness": freshness(doc)}
