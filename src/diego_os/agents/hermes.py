"""Hermes' own model usage (its agent runs, cron jobs and chats), from `session_model_usage` in Hermes' state.db.

Reads only that table's counters (and `sessions.source`, a label such as cron/cli/whatsapp). Never `messages`, never any
text. Hermes calls Claude and Codex through the same subscriptions as Diego's own sessions, so this is the missing slice of
"who used the quota".

A Hermes session can run for weeks (a daily cron keeps one session), so a row's cumulative total cannot be put on one day.
Each run therefore records the DELTA since the previous run into a per-day ledger (collector cache): usage is attributed to
the day it was observed, 5 minutes after it happened. A session first seen already holding tokens is attributed to the day
it was last active (exact when it started and ended the same local day, otherwise marked `approx`).
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from . import settings
from .labels import safe_word
from .pricing import PriceBook, Tokens

LEDGER_VERSION = 3
BASELINE = "baseline"


def _open(path: Path) -> sqlite3.Connection:
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=3.0)
        con.execute("SELECT 1 FROM sqlite_master LIMIT 1")
    except sqlite3.OperationalError:
        con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True, timeout=3.0)
    con.execute("PRAGMA query_only=1")
    return con


def load_ledger(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text())
        if doc.get("v") == LEDGER_VERSION:
            return doc
    except (OSError, ValueError, AttributeError):
        pass
    return {"v": LEDGER_VERSION, "seen": {}, "days": {}}


def save_ledger(path: Path, ledger: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(ledger, separators=(",", ":")), encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)


def observe(ledger: dict[str, Any], tz: ZoneInfo, prices: PriceBook, *, now: datetime, db: Path | None = None) -> str:
    """Fold the current cumulative counters into the ledger. Returns a status word."""
    try:
        con = _open(db or settings.HERMES_STATE_DB)
    except (sqlite3.Error, OSError):
        return "unavailable"
    try:
        sources = dict(con.execute("SELECT id, source FROM sessions"))
        rows = con.execute(
            "SELECT session_id, model, billing_provider, input_tokens, output_tokens, cache_read_tokens, "
            "cache_write_tokens, reasoning_tokens, estimated_cost_usd, api_call_count, first_seen, last_seen, "
            "billing_mode, task, billing_base_url "
            "FROM session_model_usage").fetchall()
    except sqlite3.Error:
        return "error"
    finally:
        con.close()
    seen: dict[str, list[float]] = ledger["seen"]
    days: dict[str, dict[str, list[float]]] = ledger["days"]
    today = now.astimezone(tz).date().isoformat()
    for sid, model, bprov, inp, out, cr, cw, reason, est, calls, first, last, bmode, task, burl in rows:
        if not isinstance(model, str) or not model:
            continue
        model = safe_word(model, 64)
        cur = [float(x or 0) for x in (inp, out, cr, cw, reason, est, calls)]
        key = f"{sid}|{model}|{bprov}|{bmode}|{task}|{burl}"      # the table holds several rows per (session, model)
        prev = seen.get(key)
        if prev is None:
            delta = cur
            try:
                f_day = datetime.fromtimestamp(first, tz).date().isoformat()
                l_day = datetime.fromtimestamp(last, tz).date().isoformat()
            except (TypeError, ValueError, OSError):
                f_day = l_day = today
            # A session already spanning days when first seen cannot be dated: it goes to the undated baseline.
            day = l_day if f_day == l_day else BASELINE
        else:
            delta = [c - p for c, p in zip(cur, prev, strict=True)]
            if any(d < 0 for d in delta):
                # A counter went DOWN (a stale read, or the row was reset): that is not usage. Keep the HIGHER value per
                # field so the next normal read is not counted twice, and attribute nothing now.
                seen[key] = [max(c, p) for c, p in zip(cur, prev, strict=True)]
                continue
            day = today
        seen[key] = cur
        if not any(delta[:5]):
            continue
        tokens = Tokens(int(delta[0]), int(delta[3]), 0, int(delta[2]), int(delta[1]))
        cost = prices.cost(model, tokens)
        label = f"{model}|{safe_word(sources.get(sid), 24)}|{safe_word(bprov, 24, '')}"
        slot = days.setdefault(day, {}).setdefault(label, [0.0] * 11)
        for i, v in enumerate((tokens.input, tokens.cache_write_5m, 0, tokens.cache_read, tokens.output, delta[4])):
            slot[i] += v
        slot[6] += cost if cost is not None else delta[5]   # fall back to Hermes' own estimate for an unknown model
        slot[7] += delta[6]
        slot[8] += 1 if cost is None else 0
        slot[10] += prices.cache_savings(model, tokens) or 0.0
    return "ok"


def rows(ledger: dict[str, Any], *, since_day: str) -> list[dict[str, Any]]:
    out = []
    for day, labels in sorted(ledger["days"].items()):
        if day < since_day or day == BASELINE:
            continue
        for label, v in labels.items():
            model, source, _bprov = label.split("|", 2)
            out.append({"day": day, "provider": "hermes", "model": model, "project": "hermes-runtime", "surface": source,
                        "in": int(v[0]), "cw5": int(v[1]), "cw1": 0, "cr": int(v[3]), "out": int(v[4]),
                        "reason": int(v[5]), "cost": round(v[6], 4), "saved": round(v[10], 4), "messages": int(v[7]),
                        "sessions": 0, "sidechain": 0, "unpriced": int(v[8])})
    return out


def baseline(ledger: dict[str, Any]) -> dict[str, Any]:
    """Lifetime usage of sessions that were already running when tracking began (no day to put it on)."""
    total = [0.0] * 11
    for v in ledger["days"].get(BASELINE, {}).values():
        total = [a + b for a, b in zip(total, v, strict=True)]
    return {"tokens": int(total[0] + total[1] + total[3] + total[4]), "cost": round(total[6], 2),
            "messages": int(total[7])}


def prune(ledger: dict[str, Any], *, since_day: str) -> None:
    for day in [d for d in ledger["days"] if d < since_day and d != BASELINE]:
        del ledger["days"][day]
