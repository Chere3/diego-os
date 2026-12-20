"""House routines (`rutina` domain) from the Hermes JSON ledgers. Read only.

Three sources, so each one has its own status:
- `smart_wake`: `~/.hermes/state/smart-wake/days/<date>.json` → `wake` (weekday alarm and bathroom QR).
- `bedroom_ops`: `~/.hermes/state/bedroom-ops/nights/<night>.json` → `bedroom_night` (AC, humidifier, desk).
- `hidro`: `~/.hermes/state/hidro/<date>.json` → `hidro_morning` (water pump on office mornings).

Rules:
- Only `YYYY-MM-DD.json` files are read: never `config.json` (device_id), `confirm.token`, the QR, `temporary-mode`
  or `days-off.json` (it has a free-text note). Nothing is written, touched or renamed.
- Per-field allowlist. Text only gets in if it looks like an enum (`^[A-Za-z0-9_.:-]{1,64}$`); errors are reduced
  to their code (`NOT_CONFIRMED:{...}` → `NOT_CONFIRMED`). `log[]`, calendar titles and `snoozes[].by` never get in.
- Absent ≠ zero: whatever is missing, `None` or `[]` is not written; a file with no value produces no event.
- `source_id` = the file's date. Deterministic `ts` (planned time or local midnight). Hermes prunes the
  ledgers by retention: a file disappearing is NOT a deletion (there is no soft delete).
- An unreadable JSON (or one that parses but cannot be normalized) is skipped and counted (`skipped_files`). If
  every file in the window is, it fails.
- Errors are only stored if the outcome failed: the producer does not clear the one from an earlier attempt.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Iterable
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import Any

from .. import config
from .base import Adapter, Event

DOMAIN = "rutina"
DEFAULT_DAYS = 30
HERMES_STATE = config.HOME / ".hermes" / "state"
SMART_WAKE_DAYS = HERMES_STATE / "smart-wake" / "days"
BEDROOM_NIGHTS = HERMES_STATE / "bedroom-ops" / "nights"
HIDRO_DIR = HERMES_STATE / "hidro"

_FILE = re.compile(r"^\d{4}-\d{2}-\d{2}\.json$")
_ENUM = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")
_CODE_PART = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
MAX_FILE_BYTES = 2 * 1024 * 1024  # a real ledger is a few KB
# Confirmations that require being up (smart_wake_alarm.py). Cancelling or skipping the day does not count.
WAKE_CONFIRMATIONS = frozenset({"bathroom_qr", "temporary_wake_challenge"})
# A file that parses but has impossible values (absurd nesting, huge integers) is skipped.
_BAD_DOC = (ValueError, TypeError, OverflowError, RecursionError)


class LedgerUnreadable(RuntimeError):
    """Every file in the window is unreadable: the gap is not hidden."""


# --------------------------------------------------------------------------- safe values


def _enum(value: Any) -> str | None:
    return value if isinstance(value, str) and _ENUM.fullmatch(value) else None


def _code(value: Any) -> str | None:
    """Error code: the leading enum-shaped `A:B:C` segments; the rest (JSON, sentences) is dropped."""
    if not isinstance(value, str):
        return None
    parts: list[str] = []
    for part in value.split(":"):
        if not _CODE_PART.fullmatch(part):
            break
        parts.append(part)
    while parts and len(":".join(parts)) > 64:
        parts.pop()
    return ":".join(parts) or None


def _bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _num(value: Any) -> int | float | None:
    """Finite number; NaN, ±inf and integers that do not fit in a float count as absent."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        return value if math.isfinite(value) else None
    except OverflowError:
        return None


def _instant(value: Any) -> datetime | None:
    """ISO with offset; no offset, invalid or out of range (year 1/9999) counts as absent."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(config.TZ) if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _iso(value: Any) -> str | None:
    instant = _instant(value)
    return instant.isoformat() if instant else None


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _clean(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None and v != {} and v != []}


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=config.TZ)


# --------------------------------------------------------------------------- normalizers


def normalize_wake(day: date, doc: dict[str, Any]) -> Event | None:
    snoozes = [s for s in _list(doc.get("snoozes")) if isinstance(s, dict)]
    final_wake = _instant(doc.get("wake_at"))
    # The planned time does not change with a snooze: the first one's "from" is the original.
    planned = (_instant(snoozes[0].get("from")) if snoozes else None) or final_wake
    confirmed = _instant(doc.get("confirmed_at"))
    method = _enum(doc.get("confirmation_method"))
    attempts = [a for a in _list(doc.get("attempts")) if isinstance(a, dict)]
    by_status = Counter(s for s in (_enum(a.get("status")) for a in attempts) if s)
    native = _dict(doc.get("native_alarm"))
    repeats = [r for r in _list(doc.get("native_repeats")) if isinstance(r, dict)]
    volume = _dict(doc.get("volume_restore"))
    data = _clean({
        "enabled": _bool(doc.get("enabled")),
        "day_off": _bool(doc.get("day_off")),
        "wake_at": planned.isoformat() if planned else None,
        "wake_at_final": final_wake.isoformat() if final_wake and planned and final_wake != planned else None,
        "snoozes": len(snoozes) or None,
        "reason_type": _enum(_dict(doc.get("reason")).get("type")),
        "calendar_status": _enum(doc.get("calendar_status")),
        "planned_at": _iso(doc.get("planned_at")),
        "confirmed_at": confirmed.isoformat() if confirmed else None,
        # Only if he really got up (QR or challenge): from the current alarm (the one after the snooze) to
        # confirming; negative = before it rang. A cancellation or a skip via WhatsApp also fill
        # confirmed_at, but they measure nothing about getting up.
        "minutes_to_confirm": (round((confirmed - final_wake).total_seconds() / 60, 1)
                               if confirmed and final_wake and method in WAKE_CONFIRMATIONS else None),
        "confirmation_method": method if confirmed else None,
        "attempts": len(attempts) or None,
        "attempts_by_status": dict(sorted(by_status.items())),
        "native_alarm_result": _enum(native.get("result")),
        "native_alarm_verified": _bool(native.get("verified")),
        "native_alarm_error": _code(native.get("error_type")),
        "native_repeats": len(repeats) or None,
        "native_repeats_verified": sum(r.get("verified") is True for r in repeats) if repeats else None,
        # The tick only writes the key when it sends the alert: no key, nothing is asserted.
        "missing_alert_sent": doc.get("missing_alert_sent_at") is not None if "missing_alert_sent_at" in doc else None,
        "missing_alert_sent_at": _iso(doc.get("missing_alert_sent_at")),
        "volume_restore_ok": _bool(volume.get("success")),
        "volume_restored_at": _iso(doc.get("volume_restored_at")),
    })
    if not data:
        return None
    data["date"] = day.isoformat()
    return Event("smart_wake", DOMAIN, "wake", day.isoformat(), planned or day_start(day), data,
                 {"origin": "hermes", "ledger": "smart-wake/days"})


def _device_state(state: Any) -> dict[str, Any]:
    state = _dict(state)
    return _clean({"power": _enum(state.get("power")), "mode": _enum(state.get("mode")),
                   "setpoint": _num(state.get("setpoint")), "connectivity": _enum(state.get("connectivity"))})


def _off_stage(night: dict[str, Any], key: str) -> dict[str, Any]:
    off = _dict(night.get(f"{key}_off"))
    result = _enum(off.get("result"))
    return _clean({
        "off_at": _iso(night.get(f"{key}_off_at")),  # scheduled power-off; the tick runs it within ≤5 min
        "off_result": result,
        "off_attempts": _num(off.get("attempts")),
        # bedroom_ops.py does not clear an earlier attempt's error: with a final result, that error no longer applies.
        "off_error": _code(off.get("error")) if result is None else None,
        "off_post_power": _enum(_dict(off.get("post")).get("power")),
    })


def _error_unless_ok(ok: bool | None, error: Any) -> str | None:
    """The start error survives a retry that did work: it only counts if `ok` is not true."""
    return None if ok is True else _code(error)


def _desk(entry: Any) -> dict[str, Any]:
    entry = _dict(entry)
    return _clean({"at": _iso(entry.get("at")), "ok": _bool(entry.get("ok")), "changed": _bool(entry.get("changed")),
                   "pre": _enum(entry.get("pre")), "post": _enum(entry.get("post")),
                   "error": _code(entry.get("error")), "skipped": _enum(entry.get("skipped"))})


def normalize_night(evening: date, doc: dict[str, Any]) -> Event | None:
    plan = _dict(doc.get("plan"))
    start = _dict(doc.get("start"))
    expected = _dict(doc.get("ac_expected"))
    bedtime = _instant(plan.get("bedtime"))
    wake = _instant(plan.get("wake"))
    ac_post = _device_state(start.get("ac_post"))
    hum_pre = _dict(start.get("hum_pre"))
    ac_ok, hum_ok = _bool(start.get("ac_ok")), _bool(start.get("hum_ok"))
    ac = _clean({
        "pre": _device_state(start.get("ac_pre")),
        "ok": ac_ok,
        "power": ac_post.get("power"), "mode": ac_post.get("mode"), "setpoint": ac_post.get("setpoint"),
        "target_mode": _enum(expected.get("mode")), "target_setpoint": _num(expected.get("setpoint")),
        "error": _error_unless_ok(ac_ok, start.get("ac_error")),
        "conditioned_at": _iso(start.get("conditioned_at")),
        **_off_stage(doc, "ac"),
    })
    humidifier = _clean({
        "pre": _device_state(hum_pre),
        "via": _enum(hum_pre.get("via")),
        "ok": hum_ok,
        "error": _error_unless_ok(hum_ok, start.get("hum_error")),
        **_off_stage(doc, "hum"),
    })
    desk = _dict(doc.get("desk"))
    data = _clean({
        "bedtime": bedtime.isoformat() if bedtime else None,
        "bedtime_source": _enum(plan.get("bedtime_source")),
        "routine_start": _iso(plan.get("routine_start")),
        "wake": wake.isoformat() if wake else None,
        "wake_source": _enum(plan.get("wake_source")),
        "calendar_status": _enum(plan.get("calendar_status")),
        "start_attempts": _num(start.get("attempts")),
        "start_at": _iso(start.get("at")),  # last start attempt (max 3)
        "start_skipped": _enum(doc.get("start_skipped")),
        "ac": ac, "humidifier": humidifier,
        "monitor": _desk(desk.get("desk_monitor")), "speakers": _desk(desk.get("desk_speakers")),
    })
    if not data:
        return None
    data["evening"] = evening.isoformat()
    if wake:
        data["wake_date"] = wake.date().isoformat()  # key to join with fitbit sleep_session.wake_date
    return Event("bedroom_ops", DOMAIN, "bedroom_night", evening.isoformat(), bedtime or day_start(evening), data,
                 {"origin": "hermes", "ledger": "bedroom-ops/nights"})


def normalize_hidro(day: date, doc: dict[str, Any]) -> Event | None:
    turned_on = [t for t in _list(doc.get("turned_on")) if isinstance(t, dict)]
    on_times = sorted(t for t in (_instant(x.get("at")) for x in turned_on) if t)
    off = _dict(doc.get("off"))
    off_ok = _bool(off.get("ok"))
    off_result = ("off_confirmed" if off_ok else "off_not_confirmed") if off_ok is not None else _enum(off.get("skipped"))
    errors = sorted({c for c in (_code(t.get("error")) for t in turned_on) if c})
    data = _clean({
        "office": _bool(doc.get("office")),
        "office_source": _enum(doc.get("source")),
        "pump_pre_on": _bool(doc.get("pre_on")),
        "pump_on_requests": len(turned_on) or None,
        "pump_on_ok": sum(t.get("ok") is True for t in turned_on) if turned_on else None,
        "pump_on_errors": errors,
        "first_on_at": on_times[0].isoformat() if on_times else None,
        "last_on_at": on_times[-1].isoformat() if on_times else None,
        # `fails` in hidro_office.py resets to 0 on each good reading: it is the streak at the last check,
        # not the morning's total (0 = the last plug reading worked).
        "state_read_fail_streak": _num(doc.get("fails")),
        "pump_off_at": _iso(off.get("at")),
        "pump_off_result": off_result,
        "pump_off_error": _code(off.get("error")),
    })
    if not data:
        return None
    data["date"] = day.isoformat()
    return Event("hidro", DOMAIN, "hidro_morning", day.isoformat(), on_times[0] if on_times else day_start(day),
                 data, {"origin": "hermes", "ledger": "hidro"})


# --------------------------------------------------------------------------- adapters


class _LedgerAdapter(Adapter):
    """One `YYYY-MM-DD.json` file per day → at most one event. No reconcile: retention is not deletion."""

    version = "1.0.0"

    def __init__(self, days: int | None = DEFAULT_DAYS, directory: Path | None = None,
                 today: date | None = None) -> None:
        self.directory = Path(directory or self.default_directory())
        self.days = days
        self.today = today or datetime.now(config.TZ).date()
        self.skipped_files: list[str] = []

    def default_directory(self) -> Path:  # pragma: no cover - interface
        raise NotImplementedError

    def normalize(self, day: date, doc: dict[str, Any]) -> Event | None:  # pragma: no cover - interface
        raise NotImplementedError

    def start_day(self) -> date | None:
        return None if self.days is None else self.today - timedelta(days=self.days - 1)

    def window(self) -> tuple[datetime | None, datetime | None]:
        start = self.start_day()
        return (day_start(start) if start else None, None)

    def _files(self) -> list[tuple[str, Path]]:
        if not self.directory.is_dir():
            raise FileNotFoundError(f"ledger directory not found: {self.directory.name}")
        start = self.start_day()
        names = sorted(p.name for p in self.directory.iterdir() if _FILE.fullmatch(p.name))
        return [(n, self.directory / n) for n in names if start is None or n[:10] >= start.isoformat()]

    @staticmethod
    def _read(name: str, path: Path) -> tuple[date, dict[str, Any]] | None:
        """(day, document) or None if the file is unreadable. Read only: the file is not touched."""
        try:
            day = date.fromisoformat(name[:10])
            if path.stat().st_size > MAX_FILE_BYTES:
                return None
            doc = json.loads(path.read_bytes())
        except (OSError, ValueError, RecursionError):  # JSONDecodeError and UnicodeDecodeError are ValueError
            return None
        return (day, doc) if isinstance(doc, dict) else None

    def _event(self, name: str, path: Path) -> tuple[bool, Event | None]:
        """(readable, event). The hash is computed here so an impossible value skips the file, not the run."""
        parsed = self._read(name, path)
        if parsed is None:
            return False, None
        try:
            event = self.normalize(*parsed)
            if event is not None:
                event.data_hash  # noqa: B018 - checks the data is canonical JSON
        except _BAD_DOC:
            return False, None
        return True, event

    def events(self) -> Iterable[Event]:
        self.skipped_files = []
        files = self._files()
        events: list[Event] = []
        for name, path in files:
            readable, event = self._event(name, path)
            if not readable:
                self.skipped_files.append(name)
            elif event is not None:
                events.append(event)
        if files and len(self.skipped_files) == len(files):
            raise LedgerUnreadable(f"{len(files)} of {len(files)} ledger files unreadable")
        return events


class SmartWakeAdapter(_LedgerAdapter):
    source = "smart_wake"

    def default_directory(self) -> Path:
        return SMART_WAKE_DAYS

    def normalize(self, day: date, doc: dict[str, Any]) -> Event | None:
        return normalize_wake(day, doc)


class BedroomOpsAdapter(_LedgerAdapter):
    source = "bedroom_ops"

    def default_directory(self) -> Path:
        return BEDROOM_NIGHTS

    def normalize(self, day: date, doc: dict[str, Any]) -> Event | None:
        return normalize_night(day, doc)


class HidroAdapter(_LedgerAdapter):
    source = "hidro"

    def default_directory(self) -> Path:
        return HIDRO_DIR

    def normalize(self, day: date, doc: dict[str, Any]) -> Event | None:
        return normalize_hidro(day, doc)
