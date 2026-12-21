"""Watchdog: alerts ONLY when something stops arriving. Never about health values.

Checks:
- Data from each source: the latest data point is older than `stale_after`.
  Diego Money is not checked here: its freshness is already watched by the existing task `whisper_money_stale_alert`
  (not duplicated). Only that the adapter keeps running is checked.
- Adapter: no successful run in 2 × `expected_every` (+1 h of margin). `never_run` sources
  (e.g. Tenaz before it is connected) do not alert.
- Backup: the last backup failed or is older than 36 h.
- 1Password (secret_problems, only from `diego-os watchdog`): a configured Connect that stopped answering or reading
  (`secrets:connect`), and the ACCOUNT's daily bucket above 80 % (`secrets:quota`; rolling 24 h window,
  shared with the Hermes crons). No new cron: it runs with the watchdog.
- Teams (UAG) (teams_session.relogin_problem, only from `diego-os watchdog`): ONE alert with the exact steps when
  teams-session-refresh concluded that Microsoft no longer renews the session without signing in again
  (`teams:relogin`). A passing network failure does not alert.

Alerts once when a problem appears and once when it is resolved. The state lives in
~/.local/state/diego-os/watchdog.json (no data or secrets). The output is the WhatsApp message.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg

from . import config, secrets, teams_session

STATE = config.BACKUP_STATUS.with_name("watchdog.json")
BACKUP_MAX_AGE = timedelta(hours=36)
DATA_FRESHNESS_HANDLED_ELSEWHERE = frozenset({"diego_money"})
LABELS = {"fitbit": "Fitbit", "diego_money": "Diego Money", "tenaz": "Tenaz",
          "diego_money_balances": "Diego Money balances", "oralb": "Oral-B",
          "kasa_energy": "Kasa (desk energy)", "smart_wake": "the wake-up alarm",
          "bedroom_ops": "the bedroom routine", "hidro": "the water pump (hidro)", "career_ops": "career-ops",
          "linkedin": "LinkedIn (Director KPIs)", "whatsapp_bot": "WhatsApp (reply bot)",
          "cuadra": "cuadra (reconciled statements)",
          "uag_canvas": "UAG Canvas (assignments and grades)",
          "tivra": "Tivra (attention history)", "agents": "the agents module (usage and projects)"}
UAG_TOKEN_WARN_DAYS = 10


def _fmt(ts: datetime | None) -> str:
    return "never" if ts is None else ts.astimezone(config.TZ).strftime("%d/%m %H:%M")


def problems(conn: psycopg.Connection, *, now: datetime | None = None,
             backup_status: Path = config.BACKUP_STATUS) -> dict[str, str]:
    now = now or datetime.now(UTC)
    found: dict[str, str] = {}
    rows = conn.execute(
        "SELECT source, enabled, status, expected_every, stale_after, last_success_at, last_event_ts "
        "FROM sources ORDER BY source").fetchall()
    active_sources: set[str] = set()
    for source, enabled, status, every, stale_after, last_ok, last_event in rows:
        if not enabled or status == "never_run":
            continue
        active_sources.add(source)
        label = LABELS.get(source, source)
        if last_ok is None or now - last_ok > 2 * every + timedelta(hours=1):
            found[f"adapter:{source}"] = f"The {label} adapter has not run successfully since {_fmt(last_ok)}."
        if source not in DATA_FRESHNESS_HANDLED_ELSEWHERE and (last_event is None or now - last_event > stale_after):
            found[f"data:{source}"] = f"No new data from {label} since {_fmt(last_event)}."
    if "uag_canvas" in active_sources:
        row = conn.execute(
            "SELECT data FROM events WHERE source = 'uag_canvas' AND type = 'uag_sync_day' "
            "AND deleted_at IS NULL ORDER BY ts DESC, id DESC LIMIT 1"
        ).fetchone()
        if row and isinstance(row[0], dict):
            days_left = row[0].get("token_expires_in_days")
            if isinstance(days_left, int) and not isinstance(days_left, bool) and days_left <= UAG_TOKEN_WARN_DAYS:
                if days_left <= 0:
                    found["token:uag_canvas"] = (
                        "The UAG Canvas token has expired (or expires today). Rotate it in Canvas and 1Password."
                    )
                else:
                    found["token:uag_canvas"] = (
                        f"The UAG Canvas token expires in {days_left} days. Rotate it in Canvas and 1Password."
                    )
    try:
        status = json.loads(backup_status.read_text())
        finished = datetime.fromisoformat(status["finished_at"])
        if not status.get("ok"):
            found["backup"] = f"The last Diego OS backup failed ({status.get('error', 'error')})."
        elif now - finished > BACKUP_MAX_AGE:
            found["backup"] = f"No Diego OS backup since {_fmt(finished)}."
    except (OSError, ValueError, KeyError):
        found["backup"] = "Cannot find the Diego OS backup status."
    return found


def secret_problems() -> dict[str, str]:
    """1Password: Connect (if configured) and the account's daily quota. Never values or references."""
    found: dict[str, str] = {}
    if secrets.connect_configured():
        probe = secrets.probe_connect()
        if probe != "ok":
            found["secrets:connect"] = (
                f"1Password Connect stopped working ({probe}). Diego OS continues with the service account and the cache, "
                "which do spend the account's daily limit.")
    limits = secrets.service_account_ratelimit()
    account = (limits or {}).get("account_read_write")
    used, limit = (account.get("used"), account.get("limit")) if isinstance(account, dict) else (None, None)
    if type(used) is int and type(limit) is int and 0 < limit and used >= secrets.QUOTA_WARN_FRACTION * limit:
        try:
            when = f"; it frees up around {datetime.fromisoformat(account['reset_at']).strftime('%H:%M')}"
        except (TypeError, ValueError, KeyError):
            when = ""
        found["secrets:quota"] = (
            f"1Password: the account has used {used} of {limit} reads of its daily limit "
            f"({round(100 * used / limit)} %){when}. Check what is reading without the cache.")
    return found


AGENTS_CREDENTIAL_EXPIRED_HOURS = 36        # the CLIs renew their token whenever they run: a day and a half means unused
AGENTS_EXHAUST_PERCENT = 85


def agents_problems(*, now: float | None = None) -> dict[str, str]:
    """Agents module (docs/diego-os/17-agents.md): a provider credential that has stayed expired, and a limit window that
    will run out before it resets. Reads the collector's snapshot only. A missing or stale snapshot says nothing here: the
    `agents` adapter already fails on it (adapter:agents)."""
    from .agents import snapshot

    found: dict[str, str] = {}
    try:
        doc = snapshot.usage()
    except snapshot.SnapshotUnavailable:
        return found
    if snapshot.freshness(doc, now=now)["stale"]:
        return found
    for provider, lim in (doc.get("limits") or {}).items():
        label = {"claude": "Claude", "codex": "Codex"}.get(provider, provider)
        expired = lim.get("expired_for_seconds")
        if lim.get("status") == "credential_expired" and isinstance(expired, int) \
                and expired >= AGENTS_CREDENTIAL_EXPIRED_HOURS * 3600:
            found[f"agents:credential-{provider}"] = (
                f"The {label} login has been expired for {expired // 3600} h, so its usage limits are not being read. "
                f"Run the {provider} CLI once to renew it.")
        for w in lim.get("windows", []):
            if w.get("exhausts_at") and w.get("used_percent", 0) >= AGENTS_EXHAUST_PERCENT:
                found[f"agents:exhaust-{provider}-{w['id']}"] = (
                    f"{label} {w.get('label', w['id'])}: {w['used_percent']:.0f} % used and at this pace it runs out "
                    f"before it resets.")
    return found


def extra_problems() -> dict[str, str]:
    """What the CLI adds to problems(): Teams (never raises) and 1Password. If the 1Password check raises, it becomes
    secrets:check without losing the Teams alert from this same run."""
    found = teams_session.relogin_problem()
    try:
        found.update(agents_problems())
    except Exception as exc:  # noqa: BLE001 - class only
        found["agents:check"] = f"Could not check the agents module ({type(exc).__name__})."
    try:
        found.update(secret_problems())
    except Exception as exc:  # noqa: BLE001 - class only
        found["secrets:check"] = f"Could not check 1Password ({type(exc).__name__})."
    return found


def _load(path: Path) -> dict[str, str]:
    try:
        return json.loads(path.read_text()).get("active", {})
    except (OSError, ValueError):
        return {}


def _save(path: Path, active: dict[str, str]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as f:
        json.dump({"active": active, "checked_at": datetime.now(UTC).isoformat()}, f, indent=1, sort_keys=True)
    os.chmod(f.name, 0o600)
    os.replace(f.name, path)


def check(conn: psycopg.Connection, *, state: Path = STATE,
          extra: Callable[[], dict[str, str]] | None = None, **kwargs: Any) -> str:
    """Text to send (empty if nothing changed). Updates the state. extra: more checks (the CLI passes
    secret_problems)."""
    current = problems(conn, **kwargs)
    if extra is not None:
        try:
            current.update(extra())
        except Exception as exc:  # noqa: BLE001 - a broken extra check does not silence the usual alerts
            current["secrets:check"] = f"Could not check 1Password ({type(exc).__name__})."
    previous = _load(state)
    new = [msg for key, msg in sorted(current.items()) if key not in previous]
    resolved = [key for key in sorted(previous) if key not in current]
    _save(state, current)
    lines = []
    if new:
        lines += ["Diego OS: something stopped arriving"] + [f"• {m}" for m in new]
    if resolved:
        lines += ["Diego OS: resolved"] + [f"• {_resolved_text(k)}" for k in resolved]
    return "\n".join(lines)


def _resolved_text(key: str) -> str:
    kind, _, source = key.partition(":")
    if kind == "teams":
        return "The Teams (UAG) session is renewing on its own again."
    if kind == "agents":
        return {"check": "The agents module check is working again."}.get(
            source, "An agents module alert cleared (the login is valid again, or the limit window reset).")
    if kind == "secrets":
        return {"connect": "1Password Connect is working again.",
                "quota": "The 1Password account is back below 80 % of its daily limit.",
                "check": "The 1Password check is working again."}.get(source, key)
    label = LABELS.get(source, source)
    return {"adapter": f"The {label} adapter is running again.",
            "data": f"Data from {label} is arriving again.",
            "token": f"The {label} token was renewed.",
            "backup": "The backup is working again."}.get(kind, key)
