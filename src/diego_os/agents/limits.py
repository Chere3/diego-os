"""Live limit windows straight from the providers (what CodexBar shows), normalized to one shape.

Claude: GET api.anthropic.com/api/oauth/usage with the Claude Code OAuth access token (`anthropic-beta: oauth-2025-04-20`).
Codex:  GET chatgpt.com/backend-api/wham/usage with the Codex (ChatGPT) access token.
Fallback for Claude: the `rate_limit_event` lines T3 Code's provider log keeps (the Agent SDK emits them as it runs).

Rules: the access token is only READ and only ever sent to its own provider host. It is NEVER refreshed here (a refresh
would rotate the refresh token the CLI also holds): an expired token is reported as `credential_expired` and the CLI
renews it the next time it runs. No token, e-mail, user id or account id ever leaves this module: only percentages, window
lengths, reset times and the plan word. A provider that cannot be read says why (a status word); it never reports 0%.
"""

from __future__ import annotations

import json
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import settings
from .http import HttpError, get_json

WINDOW_NAMES = {18000: ("session", "5 hours"), 604800: ("weekly", "Weekly"), 2592000: ("monthly", "Monthly")}
EXPIRY_MARGIN_SECONDS = 60


def _iso(value: Any) -> str | None:
    if isinstance(value, (int, float)) and value > 0:
        return datetime.fromtimestamp(value, UTC).isoformat(timespec="seconds")
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value).astimezone(UTC).isoformat(timespec="seconds")
        except ValueError:
            return None
    return None


def _pct(value: Any) -> float | None:
    return round(float(value), 1) if isinstance(value, (int, float)) and not isinstance(value, bool) \
        and 0 <= value <= 1000 else None


def severity(percent: float | None) -> str:
    if percent is None:
        return "unknown"
    return "critical" if percent >= 90 else "warning" if percent >= 75 else "normal"


def _window(wid: str, label: str, percent: Any, resets: Any, seconds: int | None, **extra: Any) -> dict[str, Any] | None:
    p = _pct(percent)
    if p is None:
        return None
    return {"id": wid, "label": label, "used_percent": p, "resets_at": _iso(resets), "window_seconds": seconds,
            "severity": severity(p), **extra}


# --- credentials --------------------------------------------------------------------------------------------------

def read_credentials(minimized: Path | None = None) -> dict[str, dict[str, Any]]:
    """{"claude": {...}, "codex": {...}} with only the fields used here. From the minimized runtime file when it exists,
    else straight from the agents' own files (a manual run)."""
    path = minimized or settings.MINIMIZED_CREDENTIALS
    try:
        doc = json.loads(path.read_text())
        if isinstance(doc, dict):
            return {k: v for k, v in doc.items() if isinstance(v, dict)}
    except (OSError, ValueError):
        pass
    return extract_credentials()


def extract_credentials(claude_path: Path | None = None, codex_path: Path | None = None) -> dict[str, dict[str, Any]]:
    """Pick the three/four fields needed out of the agents' credential files. The Claude file also holds OAuth tokens of
    every MCP server Diego connected: those are never copied."""
    out: dict[str, dict[str, Any]] = {}
    try:
        oauth = json.loads((claude_path or settings.CLAUDE_CREDENTIALS).read_text()).get("claudeAiOauth")
        if isinstance(oauth, dict) and isinstance(oauth.get("accessToken"), str):
            out["claude"] = {"access_token": oauth["accessToken"], "expires_at": oauth.get("expiresAt"),
                             "scopes": [s for s in oauth.get("scopes", []) if isinstance(s, str)],
                             "plan": oauth.get("subscriptionType"), "tier": oauth.get("rateLimitTier")}
    except (OSError, ValueError, AttributeError):
        pass
    try:
        tokens = json.loads((codex_path or settings.CODEX_AUTH).read_text()).get("tokens")
        if isinstance(tokens, dict) and isinstance(tokens.get("access_token"), str):
            out["codex"] = {"access_token": tokens["access_token"], "account_id": tokens.get("account_id"),
                            "expires_at": _jwt_exp_ms(tokens["access_token"])}
    except (OSError, ValueError, AttributeError):
        pass
    return out


def _jwt_exp_ms(token: str) -> int | None:
    import base64
    try:
        body = token.split(".")[1]
        exp = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))).get("exp")
        return int(exp * 1000) if isinstance(exp, (int, float)) else None
    except (IndexError, ValueError):
        return None


def _expired(cred: dict[str, Any], now: float) -> bool:
    exp = cred.get("expires_at")
    return isinstance(exp, (int, float)) and exp / 1000 - now < EXPIRY_MARGIN_SECONDS


def _expired_for(cred: dict[str, Any], now: float) -> dict[str, Any]:
    exp = cred.get("expires_at")
    return {"expired_for_seconds": max(int(now - exp / 1000), 0)} if isinstance(exp, (int, float)) else {}


# --- Claude -------------------------------------------------------------------------------------------------------

def claude_limits(cred: dict[str, Any] | None, *, now: float | None = None) -> dict[str, Any]:
    now = now or time.time()
    base: dict[str, Any] = {"provider": "claude", "source": "oauth", "fetched_at": _iso(now), "windows": []}
    if not cred:
        return {**base, "status": "no_credential"}
    plan = _plan(cred)
    if plan:
        base["plan"] = plan
    if _expired(cred, now):
        return {**base, "status": "credential_expired", **_expired_for(cred, now)}
    if "user:profile" not in cred.get("scopes", ["user:profile"]):
        return {**base, "status": "scope_missing"}
    try:
        doc = get_json(settings.CLAUDE_USAGE_URL, {"Authorization": f"Bearer {cred['access_token']}",
                                                   "anthropic-beta": "oauth-2025-04-20",
                                                   "User-Agent": "diego-os-agents"},
                       hosts=("api.anthropic.com",))
    except HttpError as exc:
        return {**base, "status": exc.word if exc.word in ("unauthorized", "rate_limited", "network") else "error"}
    return {**base, "status": "ok", **parse_claude(doc)}


def _plan(cred: dict[str, Any]) -> str | None:
    tier = str(cred.get("tier") or "")
    m = re.search(r"max_(\d+)x", tier)
    if m:
        return f"max {m.group(1)}x"
    plan = cred.get("plan")
    return str(plan)[:20] if isinstance(plan, str) else None


def parse_claude(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        return {"windows": [], "status": "error"}
    windows: list[dict[str, Any]] = []
    for key, wid, label, seconds in (("five_hour", "session", "5 hours", 18000), ("seven_day", "weekly", "Weekly", 604800)):
        w = doc.get(key)
        if isinstance(w, dict):
            built = _window(wid, label, w.get("utilization_precise", w.get("utilization")), w.get("resets_at"), seconds)
            if built:
                windows.append(built)
    for item in doc.get("limits", []) if isinstance(doc.get("limits"), list) else []:
        if not isinstance(item, dict) or item.get("kind") != "weekly_scoped":
            continue
        scope = ((item.get("scope") or {}).get("model") or {}).get("display_name")
        if isinstance(scope, str) and scope:
            built = _window(f"weekly:{re.sub(r'[^a-z0-9]+', '-', scope.lower()).strip('-')}", f"Weekly · {scope[:24]}",
                            item.get("percent_precise", item.get("percent")), item.get("resets_at"), 604800, scope=scope[:24])
            if built:
                windows.append(built)
    out: dict[str, Any] = {"windows": windows}
    extra = doc.get("extra_usage")
    if isinstance(extra, dict):
        out["extra"] = {"enabled": bool(extra.get("is_enabled")), "currency": str(extra.get("currency") or "USD")[:3],
                        "used": extra.get("used_credits") if isinstance(extra.get("used_credits"), (int, float)) else None,
                        "limit": extra.get("monthly_limit") if isinstance(extra.get("monthly_limit"), (int, float)) else None,
                        "limit_reached": bool(extra.get("spend_limit_reached"))}
    return out


# --- Codex --------------------------------------------------------------------------------------------------------

def codex_limits(cred: dict[str, Any] | None, *, now: float | None = None) -> dict[str, Any]:
    now = now or time.time()
    base: dict[str, Any] = {"provider": "codex", "source": "oauth", "fetched_at": _iso(now), "windows": []}
    if not cred:
        return {**base, "status": "no_credential"}
    if _expired(cred, now):
        return {**base, "status": "credential_expired", **_expired_for(cred, now)}
    headers = {"Authorization": f"Bearer {cred['access_token']}", "User-Agent": "diego-os-agents"}
    if isinstance(cred.get("account_id"), str):
        headers["chatgpt-account-id"] = cred["account_id"]
    try:
        doc = get_json(settings.CODEX_USAGE_URL, headers, hosts=("chatgpt.com",))
    except HttpError as exc:
        return {**base, "status": exc.word if exc.word in ("unauthorized", "rate_limited", "network") else "error"}
    return {**base, "status": "ok", **parse_codex(doc)}


def parse_codex(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        return {"windows": [], "status": "error"}
    out: dict[str, Any] = {"windows": []}
    plan = doc.get("plan_type")
    if isinstance(plan, str):
        out["plan"] = plan[:20]
    rate = doc.get("rate_limit") if isinstance(doc.get("rate_limit"), dict) else {}
    for key in ("primary_window", "secondary_window"):
        w = rate.get(key)
        if not isinstance(w, dict):
            continue
        seconds = w.get("limit_window_seconds") if isinstance(w.get("limit_window_seconds"), int) else None
        wid, label = WINDOW_NAMES.get(seconds, (key.split("_")[0], f"{seconds // 3600} h" if seconds else key))
        built = _window(wid, label, w.get("used_percent"), w.get("reset_at"), seconds)
        if built:
            out["windows"].append(built)
    for item in doc.get("additional_rate_limits") or []:
        if isinstance(item, dict) and isinstance(item.get("rate_limit"), dict):
            name = str(item.get("limit_name") or item.get("metered_feature") or "extra")[:24]
            for key in ("primary_window", "secondary_window"):
                w = item["rate_limit"].get(key)
                if isinstance(w, dict):
                    seconds = w.get("limit_window_seconds") if isinstance(w.get("limit_window_seconds"), int) else None
                    built = _window(f"extra:{re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')}:{key[:3]}", name,
                                    w.get("used_percent"), w.get("reset_at"), seconds, scope=name)
                    if built:
                        out["windows"].append(built)
    credits = doc.get("credits")
    if isinstance(credits, dict):
        out["credits"] = {"has_credits": bool(credits.get("has_credits")), "unlimited": bool(credits.get("unlimited"))}
    out["limit_reached"] = bool(rate.get("limit_reached"))
    return out


# --- T3 Code fallback (Claude) ------------------------------------------------------------------------------------

_RATE_EVENT = re.compile(rb'"type":"rate_limit_event","rate_limit_info":(\{[^\n]{1,4000}?\}\}),"uuid"')


def claude_limits_from_t3(log_dir: Path | None = None, *, now: float | None = None, max_age_seconds: float = 6 * 3600,
                          tail_bytes: int = 600_000) -> dict[str, Any] | None:
    """The newest `rate_limit_event` in T3 Code's provider logs: the Agent SDK's own view of the same windows."""
    now = now or time.time()
    directory = log_dir or settings.T3_PROVIDER_LOGS
    try:
        files = sorted((p for p in directory.glob("events.*.log*") if p.is_file()), key=lambda p: -p.stat().st_mtime)[:8]
    except OSError:
        return None
    best: tuple[float, dict[str, Any]] | None = None
    for path in files:
        try:
            if now - path.stat().st_mtime > max_age_seconds and best is not None:
                break
            with open(path, "rb") as fh:
                fh.seek(0, 2)
                fh.seek(max(0, fh.tell() - tail_bytes))
                chunk = fh.read()
        except OSError:
            continue
        for line in chunk.split(b"\n"):
            if b'"rate_limit_event"' not in line or len(line) > 20_000:
                continue
            m = _RATE_EVENT.search(line)
            if m is None:
                continue
            try:
                info = json.loads(m.group(1))
            except ValueError:
                continue
            stamp = _log_time(line, m.start())
            if isinstance(info, dict) and stamp and (best is None or stamp > best[0]):
                best = (stamp, info)
    if best is None or now - best[0] > max_age_seconds:
        return None
    windows = []
    unified = best[1].get("unifiedWindows") if isinstance(best[1].get("unifiedWindows"), dict) else {}
    for key, wid, label, seconds in (("five_hour", "session", "5 hours", 18000), ("seven_day", "weekly", "Weekly", 604800)):
        w = unified.get(key)
        if isinstance(w, dict) and isinstance(w.get("utilization"), (int, float)):
            built = _window(wid, label, w["utilization"] * 100, w.get("resetsAt"), seconds)
            reset = _epoch(built["resets_at"]) if built else None
            if built and (reset is None or reset > now):       # a window that already reset says nothing about now
                windows.append(built)
    if not windows:
        return None
    return {"provider": "claude", "source": "t3_event", "status": "ok", "fetched_at": _iso(best[0]), "windows": windows}


def _log_time(line: bytes, pos: int) -> float | None:
    head = line[:26]
    m = re.match(rb"\[(\d{4}-\d{2}-\d{2}T[\d:.]+Z)\]", head)
    if not m:
        return None
    try:
        return datetime.fromisoformat(m.group(1).decode()).timestamp()
    except ValueError:
        return None


# --- pace and forecast --------------------------------------------------------------------------------------------

def annotate(limit: dict[str, Any], samples: list[list[float]] | None, *, now: float) -> None:
    """Add pace (use vs an even burn over the window) and, from recent samples, a projection to each window in place."""
    for w in limit.get("windows", []):
        reset = _epoch(w.get("resets_at"))
        seconds = w.get("window_seconds")
        used = w["used_percent"]
        if reset and seconds and reset > now:
            elapsed = min(max(1 - (reset - now) / seconds, 0.0), 1.0)
            w["elapsed_percent"] = round(elapsed * 100, 1)
            w["pace_delta"] = round(used - elapsed * 100, 1)          # + means burning faster than an even pace
            w["reset_in_seconds"] = int(reset - now)
        rate = _rate_per_hour(samples or [], now, reset, seconds)
        if rate is not None and reset and reset > now:
            w["rate_per_hour"] = round(rate, 2)
            w["projected_at_reset"] = round(min(used + rate * (reset - now) / 3600, 999), 1)
            if rate > 0.05 and used < 100 and used + rate * (reset - now) / 3600 >= 100:
                w["exhausts_at"] = _iso(now + (100 - used) / rate * 3600)


def _epoch(value: Any) -> float | None:
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value).timestamp()
        except ValueError:
            return None
    return None


def _rate_per_hour(samples: list[list[float]], now: float, reset: float | None, seconds: int | None,
                   lookback: float = 3 * 3600) -> float | None:
    """Percent per hour over the last `lookback`, inside the current window only. None without 2 usable samples."""
    start = (reset - seconds) if reset and seconds else now - lookback
    pts = [s for s in samples if s[0] >= max(start, now - lookback)]
    if len(pts) < 2 or pts[-1][0] - pts[0][0] < 600:
        return None
    dt = (pts[-1][0] - pts[0][0]) / 3600
    return max((pts[-1][1] - pts[0][1]) / dt, 0.0)
