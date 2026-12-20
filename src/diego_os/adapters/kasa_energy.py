"""`kasa_energy` adapter (hogar domain): the Kasa HS300 power strip on the desk.

Reads (read only, `mode=ro`) what the collectors in `~/proyectos/kasa-energy` write:
- `collect.py`, every 15 min: `readings` (watts and the cumulative `total_wh` counter per outlet) and `daily` (Wh
  from the strip's own daily counter; each run rewrites every day of the current month with a new
  `updated_at`).
- `presence.py`, every 5 min: `presence` (desk/room/none/unknown, Mac idle minutes, mode shadow|live and
  power-off decisions).

Events per local day (`ts` = local midnight, `source_id` = the day):
- `energy_day`: Wh per outlet and total; `complete` (the day is over) and `final` (the counter of EVERY outlet
  is final: it was read after the day ended, or it is 0 and THAT outlet has a valid reading in the same month
  after the day ended; when a day ends the HS300 stops listing zero days in get_daystat and, for some outlets,
  old days too). `updated_at` only if the collector has not yet read the finished day; otherwise it would
  change on every collector run without any value changing.
  collect.py stores `daily` by (day, ALIAS): after renaming, swapping or reusing an alias, the old row stops
  being rewritten while the new alias rewrites the month. A row of a retired alias, or a non-zero row whose
  `updated_at` fell behind the day's last run by more than one collector cycle (except the normal FIFO aging
  of the HS300 buffer when crossing midnight), goes in `stale_outlets` and the day loses `total_wh` and
  `final`. If two outlets share the same alias in `readings`, that alias goes in `ambiguous_outlets` and also
  drops `total_wh` and `final`. A row whose alias fails `_name` counts in `invalid_outlets` (never its name)
  and also drops `total_wh`: never a partial sum as a total.
- `device_on_hours`: hours in use of Monitor, Bocinas and Mac (one 15 min slot over the threshold = 0.25 h)
  with samples, expected and coverage: a collector gap is not read as "off".
- `desk_presence_day`: hours per state (one 5 min slot per sample), modes seen and samples. If every
  sample of the day is `unknown` and none has Mac minutes, `derivable: false` with
  `reason: mac_activity_unavailable` (Tivra does not answer: presence cannot be known, it is not "absent").
And `auto_off`: one per decision in `presence.decisions` (`ts` = the row, `source_id` = ts|outlet|action).

Per local hour (`desk_power_hour`, `ts` = start of the hour, `source_id` = that start in ISO with offset):
exact Wh per outlet = difference of the cumulative `total_wh` counter (1 Wh resolution) between two boundary
runs. Boundary of an instant B = the first run with at least one valid reading in [B, B + 450 s); an outlet
whose reading failed in that run has no value at that boundary. Never interpolated: without both boundaries
the hour has no event (gap); if the counter goes down between them, the outlet is omitted and listed in
`counter_reset`; if two outlets swapped aliases (or a counter makes a physically impossible jump), they are
listed in `alias_swap` and omitted (never `ok` garbage); the current hour is not emitted until its closing
boundary exists.
The Echo (`ECHO_OUTLETS`) goes separately in `echo_wh` and never enters `desk_total_wh`, which is only written
if every desk outlet in both boundary runs has a value (never a partial sum). An outlet whose alias fails
`_name` is not dropped: it counts as an outlet without a value (`invalid_outlets`).
It also has `quarter_wh` (15 min differences with the same rule; null = gap), `samples` out of
`expected_samples`, measured `max_w` and the real boundary runs (`from`, `to`).
And `desk_power_gap` (`source_id` = from|to): the exact Wh between the two good boundaries around a
collector gap longer than one hour. They are exact, but CANNOT be split among the hours of the gap.

Absent ≠ zero: no readings, no event, and an outlet without a value is omitted; a measured 0 Wh does get in.
A reading without voltage (the emeter did not answer and the collector wrote 0 W) is absent, not "off".
No deletions: the collector may prune old readings and that is not a deletion at the source.
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import unicodedata
from bisect import bisect_left, bisect_right
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any

from .. import config
from ..kasa_shared import (
    BOUNDARY_TOLERANCE,
    BOUNDARY_TOLERANCE_S,
    ECHO_OUTLETS,
    PRESENCE_UNAVAILABLE,
    QUARTERS_PER_HOUR,
)
from .base import Adapter, Event

SOURCE = "kasa_energy"
DOMAIN = "hogar"
DEFAULT_DAYS = 7
ORIGIN = "kasa-energy"
READING_MINUTES = 15
PRESENCE_MINUTES = 5
# Same as deploy/hermes/life_brief_context.py (_energy_section): in use = strictly over the threshold.
IN_USE_W = {"Monitor": 10.0, "Bocinas": 9.5, "Mac": 15.0}
NAME_MAX = 32
# ECHO_OUTLETS, BOUNDARY_TOLERANCE(_S), QUARTERS_PER_HOUR and PRESENCE_UNAVAILABLE: see kasa_shared.py (leaf module).
HOUR = timedelta(hours=1)
QUARTER = timedelta(minutes=READING_MINUTES)
# A daily row > 0 lagging more than 1 collector cycle + margin (20 min) behind the day's last run was not
# rewritten by that run (alias swap/reuse), except for the normal FIFO aging of the HS300.
STALE_CYCLE_MARGIN = timedelta(minutes=READING_MINUTES + 5)
# Minimum number of recent days with consumption on the same outlet that kept updating after an old day aged
# out of the HS300's rotating buffer (in the real db an outlet evicts on the 6th day, leaving ≥ 5).
MIN_AGING_NEWER_DAYS = 5
# Physical max power of an HS300 outlet (15 A × 120 V = 1800 W; margin to 2000 W + 5 Wh for rounding).
MAX_OUTLET_W = 2000.0
MAX_OUTLET_WH_MARGIN = 5.0
RESOLUTION_WH = 1  # the HS300 reports total_wh in whole Wh
POWER_PROVENANCE = {"origin": ORIGIN, "table": "readings", "method": "total_wh counter delta",
                    "boundary_tolerance_s": BOUNDARY_TOLERANCE_S}
_NAME = re.compile(r"^[\w .()#'+-]{1,32}$")
_ENUM = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")
# Internal sentinel for an alias that fails `_name` ('TV & Luz', emoji…): the outlet exists and draws power, but
# cannot be named. It never has a value and never appears in an event (a control character never passes `_name`).
INVALID_NAME = "\x00invalid"


def default_db() -> Path:
    return Path(os.environ.get(
        "DIEGO_OS_KASA_DB", config.HOME / ".local" / "share" / "kasa-energy" / "energy.sqlite3"))


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=config.TZ)


def slots_in_day(day: date, minutes: int) -> int:
    span = day_start(day + timedelta(days=1)).astimezone(UTC) - day_start(day).astimezone(UTC)
    return int(span.total_seconds() // (minutes * 60))


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return float(value)


def _name(value: Any) -> str | None:
    """Short outlet alias (set by Diego in the Kasa app): no control characters, max 32."""
    if not isinstance(value, str):
        return None
    text = " ".join("".join(ch for ch in value if unicodedata.category(ch)[0] != "C").split())[:NAME_MAX]
    text = text.strip()
    return text if _NAME.match(text) else None


def _enum(value: Any) -> str | None:
    return value if isinstance(value, str) and _ENUM.match(value) else None


def _instant(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=config.TZ)


def _slot(instant: datetime, minutes: int) -> tuple[date, int]:
    """(local day, slot since local midnight): groups extra or late collector runs."""
    day = instant.astimezone(config.TZ).date()
    return day, int((instant - day_start(day)).total_seconds() // (minutes * 60))


def _hour_floor(instant: datetime) -> datetime:
    """Start of the local hour containing `instant`, in UTC (all hour arithmetic is in UTC)."""
    return instant.astimezone(config.TZ).replace(minute=0, second=0, microsecond=0).astimezone(UTC)


def _wh(value: float) -> int | float:
    """Wh from a counter: integer if it is one (always on the HS300); otherwise with 3 decimals."""
    return int(value) if float(value).is_integer() else round(value, 3)


def _local_text(instant: datetime, timespec: str) -> str:
    return instant.astimezone(config.TZ).isoformat(timespec=timespec)


@dataclass(frozen=True)
class _Sample:
    instant: datetime  # UTC
    total: float
    watts: float | None


class _Counters:
    """Valid readings of the cumulative counter (`total_wh`) per outlet, grouped by collector run.

    Valid = voltage > 0 and total_wh finite and non-negative (collect.py writes 0 V and total_wh NULL when the
    emeter did not answer). One run = one instant (collect.py writes the same ts for every outlet).
    An invalid alias enters as `INVALID_NAME` with no value: so no total silently leaves it out."""

    def __init__(self, rows: list[tuple]) -> None:
        raw: dict[datetime, dict[str, list[tuple[float, float | None] | None]]] = {}
        self.invalid: dict[datetime, set[str]] = {}  # distinct invalid aliases per run (only to count them)
        for ts_text, outlet, power_w, voltage_v, total_wh in rows:
            instant, name = _instant(ts_text), _name(outlet)
            if instant is None:
                continue
            if name is None:
                moment = instant.astimezone(UTC)
                raw.setdefault(moment, {}).setdefault(INVALID_NAME, []).append(None)
                self.invalid.setdefault(moment, set()).add(repr(outlet))
                continue
            volts, total = _number(voltage_v), _number(total_wh)
            valid = volts is not None and volts > 0 and total is not None and total >= 0
            entry = (total, _number(power_w)) if valid and total is not None else None
            raw.setdefault(instant.astimezone(UTC), {}).setdefault(name, []).append(entry)
        self.runs: dict[datetime, dict[str, _Sample | None]] = {}
        self.series: dict[str, list[_Sample]] = {}
        for instant in sorted(raw):
            run: dict[str, _Sample | None] = {}
            for name, values in sorted(raw[instant].items()):
                # More than one row with the same alias in a run = two outlets share a name: ambiguous.
                if len(values) != 1 or values[0] is None:
                    run[name] = None
                    continue
                total, watts = values[0]
                sample = _Sample(instant, total, watts)
                run[name] = sample
                self.series.setdefault(name, []).append(sample)
            self.runs[instant] = run
        self.valid_runs = [i for i, run in self.runs.items() if any(s is not None for s in run.values())]
        self._instants = {name: [s.instant for s in samples] for name, samples in self.series.items()}
        self._swaps: dict[str, list[tuple[datetime, datetime]]] = {}
        # 1) Alias swap between two outlets in consecutive runs: one drops to the other's counter and the
        # other rises to the first one's counter (never to be confused with the whole strip resetting to 0).
        for r1, r2 in pairwise(self.valid_runs):
            dt_h = (r2 - r1).total_seconds() / 3600
            if dt_h <= 0:
                continue
            max_wh = MAX_OUTLET_W * dt_h + MAX_OUTLET_WH_MARGIN
            m1, m2 = self.runs[r1], self.runs[r2]
            common = [n for n in m1 if n in m2 and m1[n] is not None and m2[n] is not None]
            for x in common:
                s1x, s2x = m1[x], m2[x]
                assert s1x is not None and s2x is not None
                if s2x.total >= s1x.total:
                    continue
                for y in common:
                    if y == x:
                        continue
                    s1y, s2y = m1[y], m2[y]
                    assert s1y is not None and s2y is not None
                    if s2y.total < s1y.total:
                        continue
                    if (0 <= s2y.total - s1x.total <= max_wh
                            and 0 <= s2x.total - s1y.total <= max_wh
                            and (s1y.total > 0 or s2x.total > 0 or s2y.total - s1y.total > max_wh)):
                        self._swaps.setdefault(x, []).append((r1, r2))
                        self._swaps.setdefault(y, []).append((r1, r2))
        # 2) Physically impossible jump on one outlet (> 2000 W sustained): swap with an absent/failed partner.
        for name, samples in self.series.items():
            for s1, s2 in pairwise(samples):
                dt_h = (s2.instant - s1.instant).total_seconds() / 3600
                if dt_h > 0 and s2.total - s1.total > MAX_OUTLET_W * dt_h + MAX_OUTLET_WH_MARGIN:
                    self._swaps.setdefault(name, []).append((s1.instant, s2.instant))

    def swapped_in(self, first: datetime, last: datetime) -> set[str]:
        """Outlets whose alias→outlet mapping changed (or jumped impossibly) in a span touching [first, last]."""
        return {name for name, spans in self._swaps.items() if any(a < last and b > first for a, b in spans)}

    def boundary(self, moment: datetime) -> datetime | None:
        """The first run with at least one valid reading in [moment, moment + tolerance)."""
        i = bisect_left(self.valid_runs, moment)
        if i < len(self.valid_runs) and self.valid_runs[i] < moment + BOUNDARY_TOLERANCE:
            return self.valid_runs[i]
        return None

    def runs_between(self, start: datetime, end: datetime) -> list[datetime]:
        """Valid runs in [start, end)."""
        return self.valid_runs[bisect_left(self.valid_runs, start):bisect_left(self.valid_runs, end)]

    def samples(self, name: str, start: datetime, end: datetime) -> list[_Sample]:
        """Valid readings of an outlet in [start, end] (both edges included)."""
        instants = self._instants.get(name, [])
        return self.series.get(name, [])[bisect_left(instants, start):bisect_right(instants, end)]

    def delta(self, name: str, first: datetime, last: datetime) -> tuple[float | None, bool]:
        """(Wh, reset) of an outlet between two boundary runs. With no valid reading in either one, or with an
        alias swap in the span: (None, False). If the counter goes down between them: (None, True). Never interpolates."""
        if name in self.swapped_in(first, last):
            return None, False
        if self.runs[first].get(name) is None or self.runs[last].get(name) is None:
            return None, False
        samples = self.samples(name, first, last)
        if any(later.total < earlier.total for earlier, later in pairwise(samples)):
            return None, True
        return samples[-1].total - samples[0].total, False

    def span(self, first: datetime, last: datetime) -> dict[str, Any] | None:
        """Exact Wh between two boundary runs: desk per outlet, Echo separately. None if nobody has a value."""
        names = set(self.runs[first]) | set(self.runs[last])
        swapped = self.swapped_in(first, last) & names
        desk: dict[str, float] = {}
        echo: dict[str, float] = {}
        resets = []
        for name in sorted(names):
            if name in swapped:
                continue
            value, reset = self.delta(name, first, last)
            if reset:
                resets.append(name)
            if value is not None:
                (echo if name in ECHO_OUTLETS else desk)[name] = value
        data: dict[str, Any] = {}
        if desk:
            data["desk_wh"] = {name: _wh(value) for name, value in desk.items()}
            # Total only if EVERY desk outlet seen in the boundary runs (valid or with a failed
            # reading/swap) has a value: a partial sum is never presented as a total.
            if {name for name in names if name not in ECHO_OUTLETS} <= set(desk):
                data["desk_total_wh"] = _wh(sum(desk.values()))
        if echo and names & set(ECHO_OUTLETS) <= set(echo):
            data["echo_wh"] = _wh(sum(echo.values()))
        if not data and not swapped:
            return None
        data["from"] = _local_text(first, "seconds")
        data["to"] = _local_text(last, "seconds")
        if resets:
            data["counter_reset"] = resets
        if swapped:
            data["alias_swap"] = sorted(swapped)
        if INVALID_NAME in names:  # no desk_total_wh (above): an outlet without a valid name has no value
            data["invalid_outlets"] = max(len(self.invalid.get(first, ())), len(self.invalid.get(last, ())))
        data["resolution_wh"] = RESOLUTION_WH
        return data


def retired_aliases(written: Iterable[tuple[Any, Any]], current: set[Any]) -> dict[Any, datetime]:
    """Raw alias → its last write in `daily`, for aliases that no longer exist on the strip.

    collect.py stores `daily` by (day, ALIAS) and rewrites with the current alias every day the HS300 still
    lists: after renaming an outlet, the old alias stops being written. `current` = the aliases of the last
    `readings` run; with no readings, those written by the last `daily` run (fail closed: never "all")."""
    last: dict[Any, datetime] = {}
    for outlet, updated_at in written:
        stamp = _instant(updated_at)
        if stamp is not None and (outlet not in last or stamp > last[outlet]):
            last[outlet] = stamp
    if not current and last:
        newest = max(last.values())
        current = {outlet for outlet, stamp in last.items() if stamp == newest}
    return {outlet: stamp for outlet, stamp in last.items() if outlet not in current}


def _outlet_daily_history(rows: Iterable[tuple]) -> dict[Any, list[tuple[date, float, datetime]]]:
    """Raw alias → list of valid (day, energy_wh, updated_at) to tell FIFO aging apart from a swap."""
    history: dict[Any, list[tuple[date, float, datetime]]] = {}
    for day_text, outlet, energy_wh, updated_at in rows:
        try:
            day = date.fromisoformat(day_text)
        except (TypeError, ValueError):
            continue
        val, stamp = _number(energy_wh), _instant(updated_at)
        if val is not None and val >= 0 and stamp is not None:
            history.setdefault(outlet, []).append((day, val, stamp))
    return history


def _is_aged_out(day: date, raw: Any, stamp: datetime, retired: dict[Any, datetime],
                 history: dict[Any, list[tuple[date, float, datetime]]]) -> bool:
    """True only if (day, raw) stopped being rewritten because of legitimate FIFO aging of the HS300's rotating buffer.

    In the real db an outlet evicts its oldest day when crossing midnight if it has ≥ 5 more recent days
    with consumption that keep updating; it never evicts mid-day or in the middle of the range."""
    if raw in retired:
        return False
    stamp_day = stamp.astimezone(config.TZ).date()
    if stamp_day <= day:
        return False
    rows = history.get(raw, [])
    # The HS300 buffer only rotates when the day changes, never in the middle of stamp_day.
    if any(st.astimezone(config.TZ).date() == stamp_day and st > stamp + STALE_CYCLE_MARGIN for _, _, st in rows):
        return False
    same_month_nz = [(d, st) for d, val, st in rows if val > 0 and (d.year, d.month) == (day.year, day.month)]
    # Strict FIFO: no older day kept updating after `stamp`.
    if any(d < day and st > stamp + STALE_CYCLE_MARGIN for d, st in same_month_nz):
        return False
    # Every later day with consumption up to stamp_day kept updating, and there are at least MIN_AGING_NEWER_DAYS.
    newer = [(d, st) for d, st in same_month_nz if day < d <= stamp_day]
    return len(newer) >= MIN_AGING_NEWER_DAYS and all(st > stamp + STALE_CYCLE_MARGIN for _, st in newer)


def _readings_daily_signals(
    readings: Iterable[tuple], extra_dups: Iterable[tuple[Any, Any]] = (),
) -> tuple[dict[tuple[Any, int, int], date], dict[tuple[Any, int, int], date], dict[tuple[str, int, int], date]]:
    """Extracts from `readings`:
    - valid_max_day[(raw_outlet, year, month)] = last local day with a valid (not ambiguous) reading of that outlet;
    - dup_raw_max_day[(raw_outlet, year, month)] = last local day with ≥ 2 rows with that raw alias in one run;
    - dup_name_max_day[(name, year, month)] = same by normalized alias (_name), in case they collide on spaces."""
    per_run_raw: dict[tuple[datetime, Any], int] = {}
    per_run_name: dict[tuple[datetime, str], int] = {}
    parsed: list[tuple[datetime, date, Any, str | None, float | None, float | None]] = []
    for ts_text, outlet, _power_w, voltage_v, total_wh in readings:
        instant = _instant(ts_text)
        if instant is None:
            continue
        utc = instant.astimezone(UTC)
        local_day = instant.astimezone(config.TZ).date()
        name = _name(outlet)
        per_run_raw[(utc, outlet)] = per_run_raw.get((utc, outlet), 0) + 1
        if name is not None:
            per_run_name[(utc, name)] = per_run_name.get((utc, name), 0) + 1
        parsed.append((utc, local_day, outlet, name, _number(voltage_v), _number(total_wh)))

    dup_raw: dict[tuple[Any, int, int], date] = {}
    dup_name: dict[tuple[str, int, int], date] = {}
    for (utc, outlet), count in per_run_raw.items():
        if count > 1:
            d = utc.astimezone(config.TZ).date()
            key = (outlet, d.year, d.month)
            if key not in dup_raw or d > dup_raw[key]:
                dup_raw[key] = d
    for (utc, name), count in per_run_name.items():
        if count > 1:
            d = utc.astimezone(config.TZ).date()
            key = (name, d.year, d.month)
            if key not in dup_name or d > dup_name[key]:
                dup_name[key] = d
    for ts_text, outlet in extra_dups:
        instant = _instant(ts_text)
        if instant is None:
            continue
        d = instant.astimezone(config.TZ).date()
        key = (outlet, d.year, d.month)
        if key not in dup_raw or d > dup_raw[key]:
            dup_raw[key] = d
        if (name := _name(outlet)) is not None:
            nkey = (name, d.year, d.month)
            if nkey not in dup_name or d > dup_name[nkey]:
                dup_name[nkey] = d

    valid_max: dict[tuple[Any, int, int], date] = {}
    for utc, local_day, outlet, name, volts, total in parsed:
        if per_run_raw.get((utc, outlet), 0) != 1:
            continue
        if name is not None and per_run_name.get((utc, name), 0) != 1:
            continue
        if volts is None or volts <= 0 or total is None or total < 0:
            continue
        key = (outlet, local_day.year, local_day.month)
        if key not in valid_max or local_day > valid_max[key]:
            valid_max[key] = local_day
    return valid_max, dup_raw, dup_name


class KasaEnergyAdapter(Adapter):
    source = SOURCE
    version = "1.1.0"

    def __init__(self, db_path: Path | None = None, days: int | None = DEFAULT_DAYS,
                 today: date | None = None) -> None:
        self.db_path = Path(db_path or default_db())
        self.days = days
        self.today = today or datetime.now(config.TZ).date()
        self.start = None if days is None else self.today - timedelta(days=days - 1)

    def window(self) -> tuple[datetime | None, datetime | None]:
        if self.start is None:
            return (None, None)
        return (day_start(self.start), day_start(self.today + timedelta(days=1)))

    def _in_window(self, day: date) -> bool:
        return day <= self.today and (self.start is None or day >= self.start)

    def _lower_bound(self) -> str:
        # Loose text bound (ISO ts with offset); the exact filter is by local day, already parsed.
        return "" if self.start is None else (self.start - timedelta(days=1)).isoformat()

    def _read(self) -> tuple[list[tuple], list[tuple], list[tuple], list[tuple], list[tuple] | None, set[str],
                             dict[Any, datetime]]:
        if not self.db_path.is_file():
            raise FileNotFoundError("kasa-energy db not found")
        uri = f"{self.db_path.absolute().as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=10)) as conn:
            bound = self._lower_bound()
            daily = conn.execute("SELECT day, outlet, energy_wh, updated_at FROM daily WHERE day >= ?",
                                 (bound,)).fetchall()
            all_daily = conn.execute("SELECT day, outlet, energy_wh, updated_at FROM daily").fetchall()
            written = [(outlet, updated_at) for _, outlet, _, updated_at in all_daily]
            known = {name for outlet, _ in written if (name := _name(outlet))}
            # The outlets that exist TODAY: collect.py writes one readings row per outlet on every run
            # (even if its emeter fails), with its current alias.
            current = {outlet for (outlet,) in conn.execute(
                "SELECT outlet FROM readings WHERE ts = (SELECT max(ts) FROM readings)")}
            readings = conn.execute("SELECT ts, outlet, power_w, voltage_v, total_wh FROM readings WHERE ts >= ?",
                                    (bound,)).fetchall()
            # Alias collisions in any past readings run (two outlets with the same name).
            dup_runs = conn.execute(
                "SELECT ts, outlet FROM readings GROUP BY ts, outlet HAVING count(*) > 1").fetchall()
            has_presence = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'presence'").fetchone()
            presence = None
            if has_presence:
                presence = conn.execute(
                    "SELECT ts, presence, mode, decisions, mac_idle_min FROM presence WHERE ts >= ?",
                    (bound,)).fetchall()
        return daily, all_daily, readings, dup_runs, presence, known, retired_aliases(written, current)

    def events(self) -> Iterable[Event]:
        daily, all_daily, readings, dup_runs, presence, known, retired = self._read()
        valid_max, dup_raw, dup_name = _readings_daily_signals(readings, dup_runs)
        events = (self.energy_events(daily, retired, all_daily=all_daily, valid_max=valid_max,
                                     dup_raw=dup_raw, dup_name=dup_name)
                  + self.on_hours_events(readings) + self.power_events(readings))
        if presence is not None:
            events += self.presence_events(presence) + self.auto_off_events(presence, known)
        return events

    def energy_events(
        self, rows: list[tuple], retired: dict[Any, datetime] | None = None,
        all_daily: list[tuple] | None = None,
        valid_max: dict[tuple[Any, int, int], date] | None = None,
        dup_raw: dict[tuple[Any, int, int], date] | None = None,
        dup_name: dict[tuple[str, int, int], date] | None = None,
    ) -> list[Event]:
        """`energy_day` per day. `retired`: raw alias → its last write in `daily`, for aliases that no longer
        exist on the strip (see retired_aliases)."""
        retired = retired or {}
        history = _outlet_daily_history(all_daily if all_daily is not None else rows)
        valid_max = valid_max or {}
        dup_raw = dup_raw or {}
        dup_name = dup_name or {}
        days: dict[date, list[tuple[Any, str | None, float | None, datetime | None]]] = {}
        for day_text, outlet, energy_wh, updated_at in rows:
            try:
                day = date.fromisoformat(day_text)
            except (TypeError, ValueError):
                continue
            if not self._in_window(day):
                continue
            days.setdefault(day, []).append((outlet, _name(outlet), _number(energy_wh), _instant(updated_at)))
        events = []
        for day, items in sorted(days.items()):
            stamps = [stamp for *_, stamp in items if stamp is not None]
            updated = max(stamps) if stamps else None  # the last collector run that touched this day
            read_after_day = updated is not None and updated.astimezone(config.TZ).date() > day
            wh: dict[str, float] = {}
            stale: set[str] = set()
            ambiguous: set[str] = set()
            invalid = 0
            final = updated is not None
            ym = (day.year, day.month)
            for raw, name, value, stamp in items:
                if value is None or value < 0:  # no value: omitted (absent ≠ zero)
                    continue
                # Two outlets with the same alias collide on PK(day, alias): last writer wins, not a total.
                raw_dup = dup_raw.get((raw, *ym))
                name_dup = dup_name.get((name, *ym)) if name is not None else None
                if (raw_dup is not None and raw_dup >= day) or (name_dup is not None and name_dup >= day):
                    if name is None:
                        invalid += 1
                    else:
                        ambiguous.add(name)
                    continue
                # Retired (renamed) alias, or a row > 0 lagging more than 1 cycle behind the day's last run
                # (alias swap or reuse), except normal HS300 FIFO aging. Never enters the total.
                retired_at = retired.get(raw)
                is_retired_stale = retired_at is not None and updated is not None and updated > retired_at
                is_lagging_stale = (
                    value > 0 and stamp is not None and updated is not None
                    and (updated - stamp) > STALE_CYCLE_MARGIN
                    and not _is_aged_out(day, raw, stamp, retired, history)
                )
                if is_retired_stale or is_lagging_stale:
                    if name is None:
                        invalid += 1
                    else:
                        stale.add(name)
                    continue
                # Final per outlet: read after the day ended, or 0 Wh with a valid reading from THAT same
                # outlet in the same month after the day ended (if its emeter failed or the month ended
                # before it recovered, the 0 cannot be confirmed).
                outlet_after_day = stamp is not None and stamp.astimezone(config.TZ).date() > day
                zero_verified = (
                    value == 0 and stamp is not None
                    and (mv := valid_max.get((raw, *ym))) is not None and mv > day
                )
                if not (outlet_after_day or zero_verified):
                    final = False
                if name is None:
                    invalid += 1
                    continue
                wh[name] = round(wh.get(name, 0.0) + value, 1)
            if not wh and not stale and not ambiguous and not invalid:
                continue
            data: dict[str, Any] = {"outlets_wh": dict(sorted(wh.items())), "complete": day < self.today}
            if not stale and not ambiguous and not invalid:  # never a partial or duplicated sum as a total
                data["total_wh"] = round(sum(wh.values()), 1)
            if stale:
                data["stale_outlets"] = sorted(stale)
            if ambiguous:
                data["ambiguous_outlets"] = sorted(ambiguous)
            if invalid:
                data["invalid_outlets"] = invalid
            if updated is not None:
                data["final"] = final and not stale and not ambiguous
                if not read_after_day:
                    data["updated_at"] = updated.astimezone(config.TZ).isoformat(timespec="seconds")
            events.append(Event(SOURCE, DOMAIN, "energy_day", day.isoformat(), day_start(day), data, {
                "origin": ORIGIN, "table": "daily",
                "row_updated_at": updated.isoformat(timespec="seconds") if updated else None,
            }))
        return events

    def on_hours_events(self, rows: list[tuple]) -> list[Event]:
        # Group by (run, alias) to detect duplicate aliases in the same run (ambiguous: absent).
        per_run: dict[tuple[datetime, str], list[tuple[float | None, float | None]]] = {}
        run_days: dict[datetime, tuple[date, int]] = {}
        for ts_text, outlet, power_w, voltage_v, _ in rows:
            instant = _instant(ts_text)
            if instant is None:
                continue
            day, slot = _slot(instant, READING_MINUTES)
            if not self._in_window(day):
                continue
            utc = instant.astimezone(UTC)
            run_days[utc] = (day, slot)
            name = _name(outlet)
            if name is None:
                continue
            per_run.setdefault((utc, name), []).append((_number(power_w), _number(voltage_v)))
        days: dict[date, dict[str, Any]] = {}
        for (utc, name), entries in per_run.items():
            if len(entries) != 1:  # two outlets share an alias in the same run: ambiguous
                continue
            watts, volts = entries[0]
            # collect.py writes 0 W and 0 V when the emeter did not answer (`or 0`); a switched-off outlet still
            # measures ~127 V. No voltage means no reading: it counts neither as 0 W nor as a sample.
            if watts is None or volts is None or volts <= 0:
                continue
            day, slot = run_days[utc]
            entry = days.setdefault(day, {"slots": set(), "seen": {}, "in_use": {}})
            entry["slots"].add(slot)
            threshold = IN_USE_W.get(name)
            if threshold is None:
                continue
            entry["seen"].setdefault(name, set()).add(slot)
            if watts > threshold:
                entry["in_use"].setdefault(name, set()).add(slot)
        events = []
        for day, entry in sorted(days.items()):
            if not entry["seen"]:
                continue
            hours = {name: len(entry["in_use"].get(name, ())) * READING_MINUTES / 60
                     for name in sorted(entry["seen"])}
            expected = slots_in_day(day, READING_MINUTES)
            data = {"hours_in_use": hours, "samples": len(entry["slots"]), "expected_samples": expected,
                    "coverage": round(len(entry["slots"]) / expected, 3), "complete": day < self.today}
            events.append(Event(SOURCE, DOMAIN, "device_on_hours", day.isoformat(), day_start(day), data, {
                "origin": ORIGIN, "table": "readings", "slot_minutes": READING_MINUTES, "thresholds_w": IN_USE_W,
            }))
        return events

    def power_events(self, rows: list[tuple]) -> list[Event]:
        """`desk_power_hour` for each hour with both its boundaries and `desk_power_gap` for each gap longer than
        one hour between two good boundaries. Together the two types cover the whole measured span without overlap."""
        counters = _Counters(rows)
        if not counters.valid_runs:
            return []
        good: list[tuple[datetime, datetime]] = []  # (boundary, boundary run), both in UTC
        moment, last = _hour_floor(counters.valid_runs[0]), counters.valid_runs[-1]
        while moment <= last:
            if (run := counters.boundary(moment)) is not None:
                good.append((moment, run))
            moment += HOUR
        events = []
        for (start, first), (end, final) in pairwise(good):
            if not self._in_window(start.astimezone(config.TZ).date()):
                continue
            if end - start == HOUR:
                event = self._hour_event(counters, start, first, final)
            else:
                event = self._gap_event(counters, start, end, first, final)
            if event is not None:
                events.append(event)
        return events

    def _hour_event(self, counters: _Counters, start: datetime, first: datetime, final: datetime) -> Event | None:
        data = counters.span(first, final)
        if data is None:
            return None
        end = start + HOUR
        runs = counters.runs_between(start, end)
        data["samples"] = len({(run - start) // QUARTER for run in runs})
        data["expected_samples"] = QUARTERS_PER_HOUR
        swapped = set(data.get("alias_swap", ()))
        peaks: dict[str, float] = {}
        for name in counters.series:
            if name in swapped:
                continue
            watts = [s.watts for s in counters.samples(name, start, end) if s.instant < end and s.watts is not None]
            if watts:
                peaks[name] = round(max(watts), 1)
        desk_peaks = {name: w for name, w in sorted(peaks.items()) if name not in ECHO_OUTLETS}
        echo_peaks = [w for name, w in peaks.items() if name in ECHO_OUTLETS]
        if desk_peaks:
            data["max_w"] = desk_peaks
        if echo_peaks:
            data["echo_max_w"] = max(echo_peaks)
        # Quarter hours with the same boundary rule (the edges are the same runs as the hour's).
        edges = [counters.boundary(start + QUARTER * i) for i in range(QUARTERS_PER_HOUR + 1)]

        def quarters(name: str) -> list[int | float | None]:
            out: list[int | float | None] = []
            for a, b in pairwise(edges):
                value = None if a is None or b is None else counters.delta(name, a, b)[0]
                out.append(None if value is None else _wh(value))
            return out

        if "desk_wh" in data:
            data["quarter_wh"] = {name: quarters(name) for name in data["desk_wh"]}
        if "echo_wh" in data:
            echo = [quarters(name) for name in ECHO_OUTLETS if name in counters.runs[first]]
            data["echo_quarter_wh"] = [None if any(q[i] is None for q in echo) else _wh(sum(q[i] for q in echo))
                                       for i in range(QUARTERS_PER_HOUR)]
        local = start.astimezone(config.TZ)
        return Event(SOURCE, DOMAIN, "desk_power_hour", local.isoformat(timespec="minutes"), local, data,
                     dict(POWER_PROVENANCE))

    def _gap_event(self, counters: _Counters, start: datetime, end: datetime, first: datetime,
                   final: datetime) -> Event | None:
        data = counters.span(first, final)
        if data is None:
            return None
        data.update({"start": _local_text(start, "minutes"), "end": _local_text(end, "minutes"),
                     "hours": int((end - start) // HOUR), "attributable_to_hours": False})
        return Event(SOURCE, DOMAIN, "desk_power_gap", f"{data['from']}|{data['to']}", start.astimezone(config.TZ),
                     data, dict(POWER_PROVENANCE))

    def _presence_rows(self, rows: list[tuple]) -> list[tuple[datetime, Any, Any, Any, Any]]:
        parsed = [(instant, state, mode, decisions, idle) for ts_text, state, mode, decisions, idle in rows
                  if (instant := _instant(ts_text)) is not None]
        return sorted(parsed, key=lambda row: row[0])

    def presence_events(self, rows: list[tuple]) -> list[Event]:
        days: dict[date, dict[str, Any]] = {}
        for instant, state, mode, _, idle in self._presence_rows(rows):
            day, slot = _slot(instant, PRESENCE_MINUTES)
            state = _enum(state)
            if state is None or not self._in_window(day):
                continue
            entry = days.setdefault(day, {"slots": {}, "modes": set(), "states": set(), "mac_activity": False})
            entry["slots"][slot] = state  # rows are sorted: if a slot repeats, the last one wins
            entry["states"].add(state)
            if _number(idle) is not None:
                entry["mac_activity"] = True
            if mode := _enum(mode):
                entry["modes"].add(mode)
        events = []
        for day, entry in sorted(days.items()):
            counts: dict[str, int] = {}
            for state in entry["slots"].values():
                counts[state] = counts.get(state, 0) + 1
            data: dict[str, Any] = {
                "hours_by_state": {s: round(n * PRESENCE_MINUTES / 60, 2) for s, n in sorted(counts.items())},
                "samples": len(entry["slots"]), "complete": day < self.today,
            }
            if entry["modes"]:
                data["modes"] = sorted(entry["modes"])
            # All `unknown` and not one Mac minute: presence.py could not read Tivra. Unknown; not "absent".
            if entry["states"] == {"unknown"} and not entry["mac_activity"]:
                data["derivable"] = False
                data["reason"] = PRESENCE_UNAVAILABLE
            events.append(Event(SOURCE, DOMAIN, "desk_presence_day", day.isoformat(), day_start(day), data, {
                "origin": ORIGIN, "table": "presence", "slot_minutes": PRESENCE_MINUTES,
            }))
        return events

    def auto_off_events(self, rows: list[tuple], known: set[str]) -> list[Event]:
        events: dict[str, Event] = {}
        for instant, _, mode, decisions_text, _ in self._presence_rows(rows):
            if not self._in_window(instant.astimezone(config.TZ).date()):
                continue
            try:
                decisions = json.loads(decisions_text) if isinstance(decisions_text, str) else None
            except ValueError:
                continue
            if not isinstance(decisions, list):
                continue
            local, mode = instant.astimezone(config.TZ), _enum(mode)
            for item in decisions:
                if not isinstance(item, list) or len(item) != 2:
                    continue
                outlet, action = _name(item[0]), _enum(item[1])
                # Only outlets that exist on the strip: free text never passes as an "outlet".
                if outlet is None or outlet not in known or action is None:
                    continue
                base, _, error = action.partition(":")
                data = {"outlet": outlet, "action": base}
                # presence.py writes `turn_off_failed:None` if the relay did not confirm without an exception: no class.
                if error and error != "None":
                    data["error"] = error
                if mode:
                    data["mode"] = mode
                source_id = f"{local.isoformat(timespec='seconds')}|{outlet}|{action}"
                events.setdefault(source_id, Event(SOURCE, DOMAIN, "auto_off", source_id, local, data, {
                    "origin": ORIGIN, "table": "presence",
                }))
        return list(events.values())
