"""The gateway's own read-only tools (no MCP behind them).

- kasa.*: ~/.local/share/kasa-energy/energy.sqlite3 opened with `mode=ro` (kasa-energy writes it every
  15 min; presence every 5). Absent ≠ zero: a day without rows says no_data, never zeros; and on a
  partial day the in-use hours come with the observed hours (what was not observed is unknown, not "off"). A
  reading without voltage (the emeter did not answer: collect.py writes 0 W and 0 V) is not an observation.
  If all of the day's presence is `unknown` and no row has Mac minutes (Tivra not answering),
  `presence_derivable: false` with `presence_reason: mac_activity_unavailable`: unknown, not "absent".
- smartlife.*: live in gateway/smartlife.py (they read the snapshot; the gateway never runs devices.py). They use
  the value cleaning from here (_name, _ENUM, _STATUS_CODE, _status_value).
"""

from __future__ import annotations

import json
import math
import re
import sqlite3
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta
from datetime import time as dt_time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .. import config
from ..kasa_shared import ECHO_OUTLETS, PRESENCE_UNAVAILABLE


class LocalSourceUnavailable(RuntimeError):
    pass


class BadArguments(ValueError):
    pass


# Per-outlet "in use" threshold (W). Each 15-min reading above it counts 0.25 h.
ON_THRESHOLDS_W = {"Monitor": 10.0, "Bocinas": 9.5, "Mac": 15.0}
READING_HOURS = 0.25
READINGS_PER_DAY = round(24 / READING_HOURS)  # CDMX has no daylight saving time: always 96
PRESENCE_ROW_HOURS = 5 / 60
PRESENCE_STATES = ("desk", "room", "none", "unknown")
DECISION_ACTIONS = frozenset({"turn_on", "turn_off", "turn_off_failed", "would_turn_on", "would_turn_off",
                              "manual_override_snooze"})
OUTLET_NOTES = {name: "Echo outlet (Alexa speaker)" for name in ECHO_OUTLETS}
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
    """Latest reading of each outlet."""
    conn = _connect_ro(path)
    try:
        # SQLite: with max() the bare columns come from the row of the maximum.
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
        # collect.py writes 0 W and 0 V when the emeter did not answer; never expose 0.0 as real consumption.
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
        action = "turn_off_failed" if action.startswith("turn_off_failed") else action  # without the error text
        if outlet and action in DECISION_ACTIONS:
            out.append((outlet, action))
    return out


def kasa_day(path: Path, day: date) -> dict[str, Any]:
    """Wh per outlet, in-use hours, desk presence hours and automatic decisions for one day."""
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
    attempted: set[str] = set()  # outlets with any row that day, even if no reading is valid
    day_start = datetime.combine(day, dt_time.min, tzinfo=config.TZ)
    slot_seconds = int(READING_HOURS * 3600)
    for ts, outlet, power, voltage in readings:
        local = _local_ts(ts)
        if local is None or local.date() != day or outlet not in ON_THRESHOLDS_W:
            continue
        attempted.add(outlet)
        watts, volts = _finite(power, 3), _finite(voltage, 3)
        # collect.py writes 0 W and 0 V when the emeter did not answer; a switched-off socket still measures ~127 V.
        # No voltage means no reading: it counts neither as seen nor as "off" (and the day becomes partial_day).
        if watts is None or volts is None or volts <= 0:
            continue
        # Deduplicate per 15-min block: an extra run does not cover another block that failed.
        slot = int((local - day_start).total_seconds()) // slot_seconds
        if not 0 <= slot < READINGS_PER_DAY:
            continue
        seen[outlet].add(slot)
        if watts > ON_THRESHOLDS_W[outlet]:
            above[outlet].add(slot)
    if seen:
        result["on_hours"] = {o: round(len(above[o]) * READING_HOURS, 2) for o in sorted(seen)}
        # Hours with a reading: what is missing up to 24 was not observed (it is not "off").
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
    return None  # long texts, base64 schedules, camera area JSON…: dropped


def today() -> date:
    return datetime.now(config.TZ).date()
