"""Agents adapter (domain `desarrollo`): daily aggregates of agentic usage and project activity.

Reads ONLY the collector's sanitized snapshots (usage.json, projects.json): no credentials, no raw logs, no network.

Events (one per local day and type; `ts` = local midnight, `source_id` = the day):
- `agent_usage_day`   tokens, API-equivalent cost, messages and sessions, split by provider, pool, model, project and surface.
- `agent_limits_day`  the highest used % each limit window reached that day (from the collector's own samples).
- `dev_day`           commits across repos (total and per project) and T3 Code runs.
NEVER stored: prompts, thread/PR titles, commit subjects, branch names, author logins, tokens, paths.

A stale or missing snapshot makes the run FAIL (the collector stopped): a gap must be visible, never papered over.
Window: the last `days` local days (default 3, the usage snapshot holds 92: `--all`).
"""

from __future__ import annotations

import time
from collections import defaultdict
from collections.abc import Iterable
from datetime import date, datetime, timedelta
from datetime import time as dtime
from typing import Any

from .. import config
from ..agents import settings, snapshot
from ..agents.usage_queries import pool_of
from .base import Adapter, Event

SOURCE = "agents"
DOMAIN = "desarrollo"
MAX_AGE_SECONDS = 3 * 3600
MAX_DAYS = settings.RETENTION_DAYS


class AgentsSnapshotError(RuntimeError):
    pass


def _midnight(day: str) -> datetime:
    return datetime.combine(date.fromisoformat(day), dtime(0), tzinfo=config.TZ)


def usage_events(doc: dict[str, Any], days: set[str]) -> Iterable[Event]:
    by_day: dict[str, dict[str, Any]] = {}
    for r in doc["daily"]:
        if r["day"] not in days:
            continue
        d = by_day.setdefault(r["day"], {"totals": defaultdict(float), "provider": defaultdict(lambda: defaultdict(float)),
                                         "pool": defaultdict(float), "model": defaultdict(float),
                                         "project": defaultdict(float), "surface": defaultdict(float)})
        tokens = r["in"] + r["cw5"] + r["cw1"] + r["cr"] + r["out"]
        t = d["totals"]
        t["tokens"] += tokens
        t["cost"] += r["cost"]
        t["messages"] += r["messages"]
        t["sessions"] += r.get("sessions", 0)
        t["cache_read"] += r["cr"]
        t["context"] += r["in"] + r["cw5"] + r["cw1"] + r["cr"]
        p = d["provider"][r["provider"]]
        p["tokens"] += tokens
        p["cost"] += r["cost"]
        p["messages"] += r["messages"]
        d["pool"][pool_of(r["model"], r["provider"])] += r["cost"]
        d["model"][r["model"]] += r["cost"]
        d["project"][r["project"]] += r["cost"]
        d["surface"][r["surface"]] += r["cost"]
    for day, d in sorted(by_day.items()):
        t = d["totals"]
        data = {
            "day": day,
            "tokens": int(t["tokens"]), "cost_usd": round(t["cost"], 2), "messages": int(t["messages"]),
            "sessions": int(t["sessions"]),
            "cache_hit": round(t["cache_read"] / t["context"], 3) if t["context"] else None,
            "by_provider": {k: {"tokens": int(v["tokens"]), "cost_usd": round(v["cost"], 2), "messages": int(v["messages"])}
                            for k, v in sorted(d["provider"].items())},
            "by_pool_usd": {k: round(v, 2) for k, v in sorted(d["pool"].items())},
            "by_model_usd": {k: round(v, 2) for k, v in sorted(d["model"].items(), key=lambda kv: -kv[1])[:12]},
            "by_project_usd": {k: round(v, 2) for k, v in sorted(d["project"].items(), key=lambda kv: -kv[1])[:20]},
            "by_surface_usd": {k: round(v, 2) for k, v in sorted(d["surface"].items(), key=lambda kv: -kv[1])[:12]},
            "pricing": "api_equivalent",
        }
        yield Event(SOURCE, DOMAIN, "agent_usage_day", day, _midnight(day), data,
                    {"snapshot_generated_at": doc["generated_at"]})


def limits_events(doc: dict[str, Any], days: set[str]) -> Iterable[Event]:
    for day, windows in sorted((doc.get("limits_daily") or {}).items()):
        if day not in days:
            continue
        clean = {k: v for k, v in windows.items() if isinstance(v, (int, float)) and 0 <= v <= 1000}
        if clean:
            yield Event(SOURCE, DOMAIN, "agent_limits_day", day, _midnight(day),
                        {"day": day, "max_used_percent": dict(sorted(clean.items()))},
                        {"snapshot_generated_at": doc["generated_at"]})


def dev_events(doc: dict[str, Any], days: set[str]) -> Iterable[Event]:
    commits: dict[str, dict[str, int]] = defaultdict(dict)
    for p in doc["projects"]:
        git = p.get("git") or {}
        if git.get("linked_worktree"):
            continue                              # a linked worktree's commits already show on its main repo
        for day, n in (git.get("commits_by_day") or {}).items():
            if day in days:
                commits[day][p["name"]] = commits[day].get(p["name"], 0) + n
    runs = (doc.get("t3") or {}).get("runs_by_day") or {}
    for day in sorted((set(commits) | set(runs)) & days):
        per = commits.get(day, {})
        yield Event(SOURCE, DOMAIN, "dev_day", day, _midnight(day),
                    {"day": day, "commits": sum(per.values()), "projects_with_commits": len(per),
                     "commits_by_project": dict(sorted(per.items(), key=lambda kv: -kv[1])[:20]),
                     "t3_runs": int(runs.get(day, 0))},
                    {"snapshot_generated_at": doc["generated_at"]})


class AgentsAdapter(Adapter):
    source = SOURCE
    version = "1.0.0"

    def __init__(self, days: int | None = None, *, today: date | None = None, now: float | None = None) -> None:
        if days is not None and days < 1:
            raise ValueError("days must be at least 1")
        self.days = min(days or MAX_DAYS, MAX_DAYS)
        self._today = today
        self._now = now

    def _load(self, loader: Any, name: str) -> dict[str, Any]:
        try:
            doc = loader()
        except snapshot.SnapshotUnavailable as exc:
            raise AgentsSnapshotError(f"{name}: {exc.word}") from None
        age = snapshot.freshness(doc, now=self._now or time.time())["age_seconds"]
        if age is None or age > MAX_AGE_SECONDS:
            raise AgentsSnapshotError(f"{name}: stale")
        return doc

    def events(self) -> Iterable[Event]:
        today = self._today or datetime.now(config.TZ).date()
        days = {(today - timedelta(days=i)).isoformat() for i in range(self.days)}
        usage = self._load(snapshot.usage, "usage")
        projects = self._load(snapshot.projects, "projects")
        yield from usage_events(usage, days)
        yield from limits_events(usage, days)
        yield from dev_events(projects, days)
