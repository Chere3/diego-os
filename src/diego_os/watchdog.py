"""Vigilante: avisa SOLO cuando algo deja de llegar. Nunca por valores de salud.

Revisa:
- Datos de cada fuente: el último dato es más viejo que `stale_after`.
  Diego Money no se revisa aquí: su frescura ya la vigila la tarea existente `whisper_money_stale_alert`
  (no se duplica). Solo se revisa que el adaptador siga corriendo.
- Adaptador: sin una corrida exitosa en 2 × `expected_every` (+1 h de margen). Las fuentes `never_run`
  (p. ej. Tenaz antes de conectarse) no avisan.
- Respaldo: el último respaldo fallido o con más de 36 h.

Avisa una vez cuando aparece un problema y una vez cuando se resuelve. El estado vive en
~/.local/state/diego-os/watchdog.json (sin datos ni secretos). La salida es el mensaje de WhatsApp.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg

from . import config

STATE = config.BACKUP_STATUS.with_name("watchdog.json")
BACKUP_MAX_AGE = timedelta(hours=36)
DATA_FRESHNESS_HANDLED_ELSEWHERE = frozenset({"diego_money"})
LABELS = {"fitbit": "Fitbit", "diego_money": "Diego Money", "tenaz": "Tenaz",
          "diego_money_balances": "saldos de Diego Money", "oralb": "Oral-B",
          "kasa_energy": "Kasa (energía del escritorio)", "smart_wake": "la alarma de despertar",
          "bedroom_ops": "la rutina del cuarto", "hidro": "la bomba de agua (hidro)", "career_ops": "career-ops",
          "linkedin": "LinkedIn (KPIs del Director)", "whatsapp_bot": "WhatsApp (bot de respuestas)",
          "cuadra": "cuadra (estados de cuenta conciliados)",
          "uag_canvas": "UAG Canvas (actividades y evaluaciones)"}
UAG_TOKEN_WARN_DAYS = 10


def _fmt(ts: datetime | None) -> str:
    return "nunca" if ts is None else ts.astimezone(config.TZ).strftime("%d/%m %H:%M")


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
            found[f"adapter:{source}"] = f"El adaptador de {label} no ha corrido bien desde {_fmt(last_ok)}."
        if source not in DATA_FRESHNESS_HANDLED_ELSEWHERE and (last_event is None or now - last_event > stale_after):
            found[f"data:{source}"] = f"No llegan datos nuevos de {label} desde {_fmt(last_event)}."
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
                        "El token de UAG Canvas ya venció (o vence hoy). Rótalo en Canvas y 1Password."
                    )
                else:
                    found["token:uag_canvas"] = (
                        f"El token de UAG Canvas vence en {days_left} días. Rótalo en Canvas y 1Password."
                    )
    try:
        status = json.loads(backup_status.read_text())
        finished = datetime.fromisoformat(status["finished_at"])
        if not status.get("ok"):
            found["backup"] = f"El último respaldo de Diego OS falló ({status.get('error', 'error')})."
        elif now - finished > BACKUP_MAX_AGE:
            found["backup"] = f"No hay respaldo de Diego OS desde {_fmt(finished)}."
    except (OSError, ValueError, KeyError):
        found["backup"] = "No encuentro el estado del respaldo de Diego OS."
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


def check(conn: psycopg.Connection, *, state: Path = STATE, **kwargs: Any) -> str:
    """Texto a enviar (vacío si no cambió nada). Actualiza el estado."""
    current = problems(conn, **kwargs)
    previous = _load(state)
    new = [msg for key, msg in sorted(current.items()) if key not in previous]
    resolved = [key for key in sorted(previous) if key not in current]
    _save(state, current)
    lines = []
    if new:
        lines += ["Diego OS: algo dejó de llegar"] + [f"• {m}" for m in new]
    if resolved:
        lines += ["Diego OS: ya se resolvió"] + [f"• {_resolved_text(k)}" for k in resolved]
    return "\n".join(lines)


def _resolved_text(key: str) -> str:
    kind, _, source = key.partition(":")
    label = LABELS.get(source, source)
    return {"adapter": f"El adaptador de {label} volvió a correr.",
            "data": f"Volvieron a llegar datos de {label}.",
            "token": f"El token de {label} fue renovado.",
            "backup": "El respaldo volvió a funcionar."}.get(kind, key)
