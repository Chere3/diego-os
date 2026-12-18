"""Herramientas propias del gateway (sin MCP detrás), de solo lectura.

- kasa.*: ~/.local/share/kasa-energy/energy.sqlite3 abierto con `mode=ro` (lo escribe kasa-energy cada
  15 min; presence cada 5). Ausente ≠ cero: un día sin filas dice no_data, nunca ceros; y en un día
  parcial las horas en uso van con las horas observadas (lo no observado es desconocido, no "apagado"). Una
  lectura sin voltaje (el emeter no respondió: collect.py escribe 0 W y 0 V) no es una observación.
  Si toda la presencia del día es `unknown` y ninguna fila trae minutos de la Mac (Tivra no responde),
  `presence_derivable: false` con `presence_reason: mac_activity_unavailable`: no se sabe, no es "ausente".
- smartlife.device_states: `devices.py list` del proyecto smartlife (nunca `export-local`). Solo nombre,
  categoría, producto, en línea y códigos de estado enum/numéricos; jamás ids, llaves locales ni IPs.
  devices.py puede reescribir su token renovado (~/.config/hermes/smartlife.json): el gateway nunca corre
  dos a la vez (flock en un archivo propio), para no pisarse a sí mismo.
"""

from __future__ import annotations

import fcntl
import json
import math
import os
import re
import sqlite3
import subprocess
import time
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta
from datetime import time as dt_time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .. import config
from ..kasa_shared import ECHO_OUTLETS, PRESENCE_UNAVAILABLE
from .store import private_dir


class LocalSourceUnavailable(RuntimeError):
    pass


class BadArguments(ValueError):
    pass


# Umbral de "en uso" por enchufe (W). Cada lectura de 15 min por encima cuenta 0.25 h.
ON_THRESHOLDS_W = {"Monitor": 10.0, "Bocinas": 9.5, "Mac": 15.0}
READING_HOURS = 0.25
READINGS_PER_DAY = round(24 / READING_HOURS)  # CDMX no tiene horario de verano: 96 siempre
PRESENCE_ROW_HOURS = 5 / 60
PRESENCE_STATES = ("desk", "room", "none", "unknown")
DECISION_ACTIONS = frozenset({"turn_on", "turn_off", "turn_off_failed", "would_turn_on", "would_turn_off",
                              "manual_override_snooze"})
OUTLET_NOTES = {name: "enchufe del Echo (bocina Alexa)" for name in ECHO_OUTLETS}
MAX_DECISIONS = 200

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_OUTLET = re.compile(r"^[\w .:'-]{1,32}$")
_ENUM = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")
_STATUS_CODE = re.compile(r"^[a-z0-9_]{1,40}$")


def parse_day(value: Any) -> date:
    if not isinstance(value, str):
        raise BadArguments("day must be YYYY-MM-DD")
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise BadArguments("day must be YYYY-MM-DD") from None


def _finite(value: Any, digits: int = 2) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return round(float(value), digits)


def _name(value: Any, limit: int = 64) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = _CONTROL.sub("", value).strip()[:limit]
    return cleaned or None


def _outlet(value: Any) -> str | None:
    name = _name(value, 32)
    return name if name and _OUTLET.fullmatch(name) else None


def _local_ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        ts = datetime.fromisoformat(value)
    except ValueError:
        return None
    return ts.astimezone(config.TZ) if ts.tzinfo else ts.replace(tzinfo=config.TZ)


def _connect_ro(path: Path) -> sqlite3.Connection:
    if not path.is_file():
        raise LocalSourceUnavailable("database missing")
    try:
        return sqlite3.connect(f"file:{quote(str(path))}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        raise LocalSourceUnavailable("database unavailable") from None


def kasa_realtime(path: Path) -> dict[str, Any]:
    """Última lectura de cada enchufe."""
    conn = _connect_ro(path)
    try:
        # SQLite: con max() las columnas sueltas vienen de la fila del máximo.
        rows = conn.execute(
            "SELECT outlet, ts, on_state, power_w, voltage_v, current_a, total_wh, max(julianday(ts)) "
            "FROM readings GROUP BY outlet").fetchall()
    except sqlite3.Error:
        raise LocalSourceUnavailable("query failed") from None
    finally:
        conn.close()
    outlets = []
    for outlet, ts, on_state, power_w, voltage_v, current_a, total_wh, _ in rows:
        name, local = _outlet(outlet), _local_ts(ts)
        if name is None or local is None:
            continue
        item: dict[str, Any] = {"outlet": name, "ts": local.isoformat()}
        if isinstance(on_state, int) and not isinstance(on_state, bool) and on_state in (0, 1):
            item["on"] = bool(on_state)
        volts = _finite(voltage_v, 3)
        # collect.py escribe 0 W y 0 V cuando el emeter no respondió; nunca exponer 0.0 como consumo real.
        if volts is None or volts <= 0:
            item["power_w"] = None
            item["voltage_v"] = None
            item["current_a"] = None
            item["status"] = "read_failed"
            item["reason"] = "emeter_read_failed"
        else:
            for key, value, digits in (("power_w", power_w, 2), ("voltage_v", voltage_v, 1),
                                       ("current_a", current_a, 3), ("total_wh", total_wh, 1)):
                if (number := _finite(value, digits)) is not None:
                    item[key] = number
        outlets.append(item)
    if not outlets:
        return {"status": "no_data"}
    outlets.sort(key=lambda o: o["outlet"])
    result: dict[str, Any] = {"outlets": outlets}
    notes = {o["outlet"]: OUTLET_NOTES[o["outlet"]] for o in outlets if o["outlet"] in OUTLET_NOTES}
    if notes:
        result["outlet_notes"] = notes
    return result


def _decisions(raw: Any) -> list[tuple[str, str]]:
    try:
        items = json.loads(raw) if isinstance(raw, str) else []
    except ValueError:
        return []
    out = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, list) or len(item) != 2:
            continue
        outlet, action = _outlet(item[0]), item[1]
        if not isinstance(action, str):
            continue
        action = "turn_off_failed" if action.startswith("turn_off_failed") else action  # sin el texto del error
        if outlet and action in DECISION_ACTIONS:
            out.append((outlet, action))
    return out


def kasa_day(path: Path, day: date) -> dict[str, Any]:
    """Wh por enchufe, horas en uso, horas de presencia en el escritorio y decisiones automáticas de un día."""
    window = ((day - timedelta(days=1)).isoformat(), (day + timedelta(days=2)).isoformat())
    conn = _connect_ro(path)
    try:
        daily = conn.execute("SELECT outlet, energy_wh, updated_at FROM daily WHERE day = ?",
                             (day.isoformat(),)).fetchall()
        readings = conn.execute("SELECT ts, outlet, power_w, voltage_v FROM readings WHERE ts >= ? AND ts < ?",
                                window).fetchall()
        presence = conn.execute(
            "SELECT ts, presence, mode, decisions, mac_idle_min FROM presence WHERE ts >= ? AND ts < ?",
            window).fetchall()
    except sqlite3.Error:
        raise LocalSourceUnavailable("query failed") from None
    finally:
        conn.close()

    result: dict[str, Any] = {"day": day.isoformat()}
    energy = {}
    updated = []
    for outlet, wh, updated_at in daily:
        name, value = _outlet(outlet), _finite(wh, 1)
        if name is not None and value is not None:
            energy[name] = value
            if (ts := _local_ts(updated_at)) is not None:
                updated.append(ts)
    if energy:
        result["energy_wh"] = dict(sorted(energy.items()))
        if updated:
            result["energy_updated_at"] = max(updated).isoformat()

    above: dict[str, set[int]] = defaultdict(set)
    seen: dict[str, set[int]] = defaultdict(set)
    attempted: set[str] = set()  # enchufes con alguna fila ese día, aunque ninguna lectura sea válida
    day_start = datetime.combine(day, dt_time.min, tzinfo=config.TZ)
    slot_seconds = int(READING_HOURS * 3600)
    for ts, outlet, power, voltage in readings:
        local = _local_ts(ts)
        if local is None or local.date() != day or outlet not in ON_THRESHOLDS_W:
            continue
        attempted.add(outlet)
        watts, volts = _finite(power, 3), _finite(voltage, 3)
        # collect.py escribe 0 W y 0 V cuando el emeter no respondió; un contacto apagado sigue midiendo ~127 V.
        # Sin voltaje no hay lectura: no cuenta como vista ni como "apagado" (y el día queda partial_day).
        if watts is None or volts is None or volts <= 0:
            continue
        # Deduplicar por bloque de 15 min: una corrida extra no tapa otro bloque que falló.
        slot = int((local - day_start).total_seconds()) // slot_seconds
        if not 0 <= slot < READINGS_PER_DAY:
            continue
        seen[outlet].add(slot)
        if watts > ON_THRESHOLDS_W[outlet]:
            above[outlet].add(slot)
    if seen:
        result["on_hours"] = {o: round(len(above[o]) * READING_HOURS, 2) for o in sorted(seen)}
        # Horas con lectura: lo que falta para 24 no se observó (no es "apagado").
        result["observed_hours"] = {o: round(len(seen[o]) * READING_HOURS, 2) for o in sorted(seen)}
        result["on_thresholds_w"] = {o: ON_THRESHOLDS_W[o] for o in sorted(seen)}
        if any(len(seen[o]) < READINGS_PER_DAY for o in attempted):
            result["partial_day"] = True

    states: Counter[str] = Counter()
    modes = set()
    decisions = []
    mac_activity = False
    for ts, state, mode, raw, idle in presence:
        local = _local_ts(ts)
        if local is None or local.date() != day:
            continue
        if state in PRESENCE_STATES:
            states[state] += 1
            mac_activity = mac_activity or _finite(idle) is not None
        if isinstance(mode, str) and _ENUM.fullmatch(mode):
            modes.add(mode)
        for outlet, action in _decisions(raw):
            decisions.append({"ts": local.isoformat(timespec="seconds"), "outlet": outlet, "action": action})
    if states:
        result["desk_presence_hours"] = {s: round(n * PRESENCE_ROW_HOURS, 2) for s, n in sorted(states.items())}
        result["presence_observed_hours"] = round(sum(states.values()) * PRESENCE_ROW_HOURS, 2)
        result["presence_modes"] = sorted(modes)
        if set(states) == {"unknown"} and not mac_activity:
            result["presence_derivable"] = False
            result["presence_reason"] = PRESENCE_UNAVAILABLE
        decisions.sort(key=lambda d: d["ts"])
        result["auto_decisions"] = decisions[:MAX_DECISIONS]
        result["auto_decision_counts"] = dict(sorted(Counter(d["action"] for d in decisions).items()))

    if len(result) == 1:
        return {"day": day.isoformat(), "status": "no_data"}
    outlets = set(result.get("energy_wh", {})) | set(result.get("on_hours", {}))
    notes = {o: OUTLET_NOTES[o] for o in sorted(outlets) if o in OUTLET_NOTES}
    if notes:
        result["outlet_notes"] = notes
    return result


def _status_value(value: Any) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value if math.isfinite(value) else None
    if isinstance(value, str) and _ENUM.fullmatch(value):
        return value
    return None  # textos largos, base64 de horarios, JSON de áreas de cámara…: fuera


def _wait_flock(fd: int, deadline: float) -> None:
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise LocalSourceUnavailable("devices.py busy") from None
            time.sleep(0.1)


def smartlife_devices(python: str, script: str, timeout: float, lock_path: Path | None = None) -> dict[str, Any]:
    """timeout cubre la espera del candado y la corrida. lock_path: archivo propio del gateway (nunca uno de
    smartlife) que serializa las corridas entre hilos y procesos de diego-os-mcp."""
    deadline = time.monotonic() + timeout
    env = {k: os.environ[k] for k in ("HOME", "PATH", "LANG") if k in os.environ}
    fd: int | None = None
    try:
        if lock_path is not None:
            private_dir(lock_path.parent)
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            _wait_flock(fd, deadline)
        proc = subprocess.run([python, script, "list"], stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=max(0.1, deadline - time.monotonic()), env=env,
                              cwd=os.path.dirname(script), check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise LocalSourceUnavailable("devices.py failed") from None
    finally:
        if fd is not None:
            os.close(fd)  # suelta el flock
    if proc.returncode != 0:
        raise LocalSourceUnavailable("devices.py failed")
    devices = []
    for line in proc.stdout.decode("utf-8", "replace").splitlines()[:500]:
        try:
            raw = json.loads(line)
        except ValueError:
            continue
        if not isinstance(raw, dict):
            continue
        device: dict[str, Any] = {}
        if (name := _name(raw.get("name"))) is not None:
            device["name"] = name
        if isinstance(raw.get("category"), str) and _ENUM.fullmatch(raw["category"]):
            device["category"] = raw["category"]
        if (product := _name(raw.get("product"))) is not None:
            device["product"] = product
        if isinstance(raw.get("online"), bool):
            device["online"] = raw["online"]
        status = raw.get("status")
        if isinstance(status, dict):
            clean = {}
            for code, value in list(status.items())[:60]:
                if isinstance(code, str) and _STATUS_CODE.fullmatch(code) and (v := _status_value(value)) is not None:
                    clean[code] = v
            if clean:
                device["status"] = dict(sorted(clean.items()))
        if "name" in device:
            devices.append(device)
    if not devices:
        raise LocalSourceUnavailable("no devices")
    devices.sort(key=lambda d: d["name"])
    return {"devices": devices, "count": len(devices)}


def today() -> date:
    return datetime.now(config.TZ).date()
