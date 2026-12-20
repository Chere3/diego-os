#!/usr/bin/env python3
"""Hermes cron (no_agent): syncs Oral-B brushing (cloud → local SQLite) before the briefs.

On success it prints nothing. It alerts only after 2 failures in a row (once per outage) and sends a
single note when it recovers. The Oral-B cloud fills up when the phone app syncs, so a run with no new
sessions is normal and does not alert.
Source: ~/proyectos/diego-os/deploy/hermes/oralb_sync.py (copied to ~/.hermes/scripts/).
"""

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

BIN = "/home/user/proyectos/oralb-kpis/backend/.venv/bin/oralb-kpis"
STATE = Path.home() / ".hermes" / "state" / "oralb-sync.json"
TIMEOUT_SECONDS = 180
ALERT_AFTER = 2


def _state() -> dict:
    try:
        value = json.loads(STATE.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save(state: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(STATE)


def _run() -> str | None:
    """None on success; otherwise a sanitized error code."""
    try:
        result = subprocess.run([BIN, "sync"], capture_output=True, text=True, timeout=TIMEOUT_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        return "Timeout"
    except OSError as exc:
        return type(exc).__name__
    if result.returncode == 0:
        return None
    try:
        return str(json.loads(result.stderr.strip().splitlines()[-1]).get("error_code") or "unknown")[:60]
    except (json.JSONDecodeError, IndexError, AttributeError):
        return f"exit {result.returncode}"


def main() -> int:
    state = _state()
    error = _run()
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    if error is None:
        was_alerted = state.get("alerted")
        _save({"failures": 0, "alerted": False, "last_ok": now})
        if was_alerted:
            print("✅ Oral-B is syncing again.")
        return 0
    failures = int(state.get("failures") or 0) + 1
    alerted = bool(state.get("alerted"))
    _save({**state, "failures": failures, "alerted": alerted or failures >= ALERT_AFTER, "last_error": error,
           "last_error_at": now})
    if failures >= ALERT_AFTER and not alerted:
        hint = ("the Oral-B session probably expired: repeat the login over ssh -t on zephyr"
                if error in ("CloudResponseError", "cloud_session_missing") else "check oralb-kpis on zephyr")
        print(f"Oral-B sync failed {failures} times in a row: {error} ({hint})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
