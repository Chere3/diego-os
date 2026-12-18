#!/usr/bin/env python3
"""Hermes cron (no_agent): sincroniza el cepillado Oral-B (nube → SQLite local) antes de los briefs.

En éxito no imprime nada. Avisa solo cuando falla 2 veces seguidas (una vez por caída) y manda una
sola nota cuando se recupera. La nube de Oral-B se llena cuando la app del teléfono sincroniza, así que
una corrida sin sesiones nuevas es normal y no avisa.
Fuente: ~/proyectos/diego-os/deploy/hermes/oralb_sync.py (copiado a ~/.hermes/scripts/).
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
    """None si salió bien; si no, un código de error sanitizado."""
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
            print("✅ Oral-B volvió a sincronizar.")
        return 0
    failures = int(state.get("failures") or 0) + 1
    alerted = bool(state.get("alerted"))
    _save({**state, "failures": failures, "alerted": alerted or failures >= ALERT_AFTER, "last_error": error,
           "last_error_at": now})
    if failures >= ALERT_AFTER and not alerted:
        hint = ("la sesión de Oral-B probablemente expiró: repite el login por ssh -t en zephyr"
                if error in ("CloudResponseError", "cloud_session_missing") else "revisa oralb-kpis en zephyr")
        print(f"Oral-B sync failed {failures} times in a row: {error} ({hint})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
