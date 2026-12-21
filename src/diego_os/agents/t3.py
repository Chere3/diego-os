"""T3 Code integration (read only): its local state database and its usage summary cache.

Reads ONLY named columns of a few tables. Never the auth tables, never the scheduled tasks' prompt or webhook columns,
never message or turn-item text. A thread title is kept (it is Diego's own label, shown to Diego and Hermes; the claude.ai
remote withholds it, gateway.toml `remote_keys`). Free text from a conversation never enters the snapshot.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .. import config
from . import settings
from .labels import safe_word

_DAY = re.compile(r"\d{4}-\d{2}-\d{2}")
ACTIVE_RUN = ("running", "queued", "starting")
PROVIDER_ALIASES = {"claudeAgent": "claude"}


def _open(path: Path) -> tuple[sqlite3.Connection, str]:
    """Read-only. WAL files are read when present; if SQLite cannot open that way (no -shm), the main file alone
    (`immutable`: it may lag the live state by what is still in the WAL, and the snapshot says so)."""
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=3.0)
        con.execute("PRAGMA query_only=1")
        con.execute("SELECT 1 FROM sqlite_master LIMIT 1")
        return con, "ok"
    except sqlite3.OperationalError:
        con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True, timeout=3.0)
        con.execute("PRAGMA query_only=1")
        return con, "immutable"


def _json(text: Any) -> dict[str, Any]:
    try:
        value = json.loads(text) if isinstance(text, str) else {}
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _ts(value: Any) -> int | None:
    if not isinstance(value, str):
        return None
    try:
        return int(datetime.fromisoformat(value).timestamp())
    except ValueError:
        return None


def read_projects(path: Path | None = None) -> list[tuple[str, str]]:
    """(workspace_root, title) of the live T3 projects: the resolver's first-choice names."""
    try:
        con, _ = _open(path or settings.T3_DB)
        rows = con.execute("SELECT workspace_root, title FROM projection_projects "
                           "WHERE deleted_at IS NULL AND archived_at IS NULL").fetchall()
        con.close()
    except (sqlite3.Error, OSError):
        return []
    return [(r, t) for r, t in rows if isinstance(r, str) and isinstance(t, str)]


def read_state(resolver_name: Any, *, now: datetime | None = None, path: Path | None = None,
               days: int = 30) -> dict[str, Any]:
    """The orchestration picture. `resolver_name(workspace_root) -> project name`."""
    now = now or datetime.now(UTC)
    since = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")
    try:
        con, mode = _open(path or settings.T3_DB)
    except (sqlite3.Error, OSError) as exc:
        return {"status": "unavailable", "error_class": type(exc).__name__}
    try:
        projects = {
            pid: {"name": resolver_name(root), "title": title}
            for pid, title, root in con.execute(
                "SELECT project_id, title, workspace_root FROM projection_projects "
                "WHERE deleted_at IS NULL AND archived_at IS NULL")
        }
        threads: dict[str, dict[str, Any]] = {}
        for tid, pid, title, provider, created, updated, archived, payload in con.execute(
                "SELECT thread_id, project_id, title, default_provider, created_at, updated_at, archived_at, payload_json "
                "FROM orchestration_v2_projection_threads WHERE deleted_at IS NULL AND updated_at >= ?", (since,)):
            p = _json(payload)
            model = p.get("modelSelection") if isinstance(p.get("modelSelection"), dict) else {}
            prs = p.get("pullRequests") if isinstance(p.get("pullRequests"), list) else []
            threads[tid] = {
                "id": tid[:8], "project": projects.get(pid, {}).get("name", "unknown"), "title": str(title or "")[:120],
                "provider": safe_word(PROVIDER_ALIASES.get(provider, provider), 24), "model": safe_word(model.get("model"), 64, "unknown"),
                "branch": p.get("branch"),
                "worktree": bool(p.get("worktreePath")), "runtime_mode": p.get("runtimeMode"),
                "created": _ts(created), "updated": _ts(updated), "archived": archived is not None,
                "prs": [{"number": x.get("number"), "state": x.get("state")} for x in prs if isinstance(x, dict)][:5],
                "runs_30d": 0, "runs_failed_30d": 0, "status": "idle", "last_run_at": None,
                "parent": (p.get("lineage") or {}).get("parentThreadId") is not None
                if isinstance(p.get("lineage"), dict) else False,
            }
        latest: dict[str, tuple[str, str]] = {}
        run_days: Counter[str] = Counter()
        for tid, status, requested, completed in con.execute(
                "SELECT thread_id, status, requested_at, completed_at FROM orchestration_v2_projection_runs "
                "WHERE requested_at >= ? ORDER BY requested_at", (since,)):
            t = threads.get(tid)
            if t is None:
                continue
            t["runs_30d"] += 1
            if status == "failed":
                t["runs_failed_30d"] += 1
            latest[tid] = (status, requested)
            t["last_run_at"] = _ts(completed or requested)
            stamp = _ts(requested)
            if stamp is not None:
                run_days[datetime.fromtimestamp(stamp, config.TZ).date().isoformat()] += 1
        for tid, (status, _) in latest.items():
            threads[tid]["status"] = status
        # Pending approvals / questions: the agent is waiting for Diego.
        waiting = []
        for tid, kind, status, created in con.execute(
                "SELECT thread_id, kind, status, created_at FROM orchestration_v2_projection_runtime_requests "
                "WHERE status NOT IN ('resolved', 'cancelled', 'expired')"):
            t = threads.get(tid)
            if t is not None:
                waiting.append({"thread": t["id"], "project": t["project"], "kind": str(kind)[:20], "since": _ts(created)})
        # Context pressure of the turns running now (tokens only).
        running_ctx: dict[str, dict[str, int]] = {}
        for tid, payload in con.execute("SELECT thread_id, payload_json FROM orchestration_v2_projection_provider_turns "
                                        "WHERE status = 'running'"):
            tu = _json(payload).get("tokenUsage")
            if tid in threads and isinstance(tu, dict) and isinstance(tu.get("usedTokens"), int):
                running_ctx[tid] = {"used": tu["usedTokens"], "max": int(tu.get("maxTokens") or 0)}
        subagents = Counter(s for (s,) in con.execute(
            "SELECT status FROM orchestration_v2_projection_subagents WHERE started_at >= ?", (since,)))
        scheduled = [
            {"title": str(title)[:100], "enabled": bool(enabled), "kind": _json(sched).get("type"),
             "next_run": _ts(nxt), "last_run": _ts(last), "last_status": status, "runs": runs,
             "project": projects.get(pid, {}).get("name") if pid else None}
            for title, enabled, sched, nxt, last, status, runs, pid in con.execute(
                "SELECT title, enabled, schedule_json, next_run_at, last_run_at, last_run_status, run_count, project_id "
                "FROM scheduled_tasks")]
    except sqlite3.Error as exc:
        return {"status": "error", "error_class": type(exc).__name__}
    finally:
        con.close()
    for tid, ctx in running_ctx.items():
        threads[tid]["context"] = ctx
    per_project: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "threads": 0, "threads_7d": 0, "running": 0, "runs_30d": 0, "failed_30d": 0, "last_activity": None,
        "providers": Counter()})
    cutoff7 = int((now - timedelta(days=7)).timestamp())
    for t in threads.values():
        a = per_project[t["project"]]
        a["threads"] += 1
        a["threads_7d"] += 1 if (t["updated"] or 0) >= cutoff7 else 0
        a["running"] += 1 if t["status"] in ACTIVE_RUN else 0
        a["runs_30d"] += t["runs_30d"]
        a["failed_30d"] += t["runs_failed_30d"]
        a["last_activity"] = max(filter(None, [a["last_activity"], t["updated"]]), default=None)
        a["providers"][t["provider"]] += 1
    for a in per_project.values():
        a["providers"] = dict(a["providers"])
    ordered = sorted(threads.values(), key=lambda t: -(t["updated"] or 0))[:80]
    return {
        "status": "ok", "database": mode, "projects": sorted({p["name"] for p in projects.values()}),
        "threads": ordered, "threads_total": len(threads),
        "running": sum(1 for t in threads.values() if t["status"] in ACTIVE_RUN),
        "waiting": waiting[:20], "per_project": dict(per_project), "runs_by_day": dict(sorted(run_days.items())),
        "subagents_30d": dict(subagents), "scheduled": scheduled[:30],
    }


def read_usage_buckets(path: Path | None = None) -> list[dict[str, Any]]:
    """T3's own daily usage buckets (day, provider, model): used to backfill days whose session files were deleted and to
    cover Antigravity, which has no JSONL. The widest cached range wins."""
    try:
        doc = json.loads((path or settings.T3_USAGE_SUMMARY).read_text())
    except (OSError, ValueError):
        return []
    best: list[dict[str, Any]] = []
    for entry in doc.get("entries", []) if isinstance(doc, dict) else []:
        buckets = (entry.get("summary") or {}).get("buckets") if isinstance(entry, dict) else None
        if isinstance(buckets, list) and len(buckets) > len(best):
            best = buckets
    out = []
    for b in best:
        t = b.get("totals") if isinstance(b, dict) else None
        if not isinstance(t, dict) or not isinstance(b.get("day"), str) or not _DAY.fullmatch(b["day"]):
            continue
        out.append({"day": b["day"], "provider": safe_word({"claudeAgent": "claude"}.get(b.get("provider"), b.get("provider")), 24),
                    "model": safe_word(b.get("model"), 64), "in": int(t.get("uncachedInputTokens") or 0),
                    "cr": int(t.get("cachedInputTokens") or 0), "cw5": int(t.get("cacheCreationTokens") or 0),
                    "out": int(t.get("outputTokens") or 0), "reason": int(t.get("reasoningTokens") or 0),
                    "cost": b.get("costUsd") if isinstance(b.get("costUsd"), (int, float)) else None,
                    "messages": int(b.get("records") or 0), "sessions": int(b.get("sessions") or 0)})
    return out


def backfill(daily: list[dict[str, Any]], buckets: list[dict[str, Any]], *, since_day: str) -> list[dict[str, Any]]:
    """T3 rows for (day, provider, model) the scan has nothing for. Project 'unattributed': T3's buckets carry no cwd."""
    have = {(r["day"], r["provider"], r["model"]) for r in daily}
    extra = []
    for b in buckets:
        if b["day"] < since_day or (b["day"], b["provider"], b["model"]) in have or not b["model"]:
            continue
        extra.append({"day": b["day"], "provider": b["provider"], "model": b["model"], "project": "unattributed",
                      "surface": "t3-history", "in": b["in"], "cw5": b["cw5"], "cw1": 0, "cr": b["cr"], "out": b["out"],
                      "reason": b["reason"], "cost": round(b["cost"] or 0.0, 4), "saved": 0.0,
                      "messages": b["messages"], "sessions": b["sessions"], "sidechain": 0,
                      "unpriced": 0 if b["cost"] is not None else b["messages"]})
    return sorted([*daily, *extra], key=lambda r: (r["day"], r["provider"], r["model"], r["project"], r["surface"]))
