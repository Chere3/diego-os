"""Scan records -> the usage snapshot's tables (daily rows, hourly rows, top sessions). Pure functions."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from . import settings
from .pricing import PriceBook, Tokens
from .projects_map import ProjectResolver
from .scan import I

TOKEN_KEYS = ("inp", "cw5", "cw1", "cr", "out")


def _tokens(rec: list[Any]) -> Tokens:
    return Tokens(rec[I["inp"]], rec[I["cw5"]], rec[I["cw1"]], rec[I["cr"]], rec[I["out"]])


class _Acc:
    __slots__ = ("cost", "cr", "cw1", "cw5", "inp", "messages", "out", "reason", "saved", "sessions", "sidechain", "unpriced")

    def __init__(self) -> None:
        self.inp = self.cw5 = self.cw1 = self.cr = self.out = self.reason = self.messages = self.unpriced = 0
        self.sidechain = 0
        self.cost = 0.0
        self.saved = 0.0
        self.sessions: set[str] = set()

    def add(self, rec: list[Any], cost: float | None, saved: float | None) -> None:
        self.inp += rec[I["inp"]]
        self.cw5 += rec[I["cw5"]]
        self.cw1 += rec[I["cw1"]]
        self.cr += rec[I["cr"]]
        self.out += rec[I["out"]]
        self.reason += rec[I["reason"]]
        self.messages += 1
        self.sidechain += rec[I["side"]]
        if cost is None:
            self.unpriced += 1
        else:
            self.cost += cost
        if saved:
            self.saved += saved
        if rec[I["session"]]:
            self.sessions.add(rec[I["session"]])

    def row(self) -> dict[str, Any]:
        return {"in": self.inp, "cw5": self.cw5, "cw1": self.cw1, "cr": self.cr, "out": self.out,
                "reason": self.reason, "cost": round(self.cost, 4), "saved": round(self.saved, 4),
                "messages": self.messages, "sessions": len(self.sessions), "sidechain": self.sidechain,
                "unpriced": self.unpriced}


def aggregate(records: list[list[Any]], prices: PriceBook, resolver: ProjectResolver, tz: ZoneInfo,
              *, now_ms: int) -> dict[str, Any]:
    daily: dict[tuple[str, str, str, str, str], _Acc] = defaultdict(_Acc)
    hourly: dict[tuple[int, str], _Acc] = defaultdict(_Acc)
    sessions: dict[tuple[str, str], dict[str, Any]] = {}
    unpriced_models: set[str] = set()
    hourly_cutoff = now_ms - settings.HOURLY_DAYS * 86400_000
    session_cutoff = now_ms - settings.SESSION_DAYS * 86400_000
    for rec in records:
        ts, provider, model = rec[I["ts"]], rec[I["provider"]], rec[I["model"]]
        tok = _tokens(rec)
        cost = prices.cost(model, tok)
        saved = prices.cache_savings(model, tok)
        if cost is None:
            unpriced_models.add(model)
        local = datetime.fromtimestamp(ts / 1000, tz)
        project = resolver.resolve(rec[I["cwd"]])
        daily[(local.date().isoformat(), provider, model, project, rec[I["surface"]])].add(rec, cost, saved)
        if ts >= hourly_cutoff:
            hour = local.replace(minute=0, second=0, microsecond=0)
            hourly[(int(hour.timestamp()), provider)].add(rec, cost, saved)
        if ts >= session_cutoff and rec[I["session"]]:
            s = sessions.setdefault((provider, rec[I["session"]]), {
                "id": rec[I["session"]][:8], "provider": provider, "project": project, "surface": rec[I["surface"]],
                "start": ts, "end": ts, "messages": 0, "tokens": 0, "cost": 0.0, "models": defaultdict(float)})
            s["start"], s["end"] = min(s["start"], ts), max(s["end"], ts)
            s["messages"] += 1
            s["tokens"] += tok.context + tok.output
            if cost is not None:
                s["cost"] += cost
                s["models"][model] += cost
    return {
        "daily": [{"day": k[0], "provider": k[1], "model": k[2], "project": k[3], "surface": k[4], **v.row()}
                  for k, v in sorted(daily.items())],
        "hourly": [{"t": k[0], "provider": k[1], **{f: v.row()[f] for f in ("in", "cw5", "cw1", "cr", "out", "cost", "messages")}}
                   for k, v in sorted(hourly.items())],
        "sessions": top_sessions(sessions),
        "unpriced_models": sorted(unpriced_models),
    }


def top_sessions(sessions: dict[tuple[str, str], dict[str, Any]]) -> list[dict[str, Any]]:
    ranked = sorted(sessions.values(), key=lambda s: (-s["cost"], -s["tokens"]))[:settings.TOP_SESSIONS]
    out = []
    for s in ranked:
        models = s.pop("models")
        s["model"] = max(models, key=models.get) if models else None
        s["cost"] = round(s["cost"], 4)
        s["start"] = int(s["start"] / 1000)
        s["end"] = int(s["end"] / 1000)
        out.append(s)
    return out
