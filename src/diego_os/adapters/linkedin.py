"""`linkedin` adapter (social domain): daily KPIs computed by the LinkedIn Director. Read only.

Reads `~/linkedin/metrics/days/<YYYY-MM-DD>/kpi.json`, written by `scripts/kpi_daily.py`. The Director
regenerates it three times per day D: when opening D (07:30, partial), when closing D (23:15, partial) and when
opening D+1 (full day). Each regeneration updates the same event by `data_hash`; the `ts` does not move.

Event `linkedin_day` (`source_id` = the date, `ts` = local midnight):
- `interactions` and `impressions`: growth attributed to the day by interpolating between each artifact's
  snapshots (anchored at 0 on publish; flat after the last snapshot: no growth is invented). So a 0 is only data
  if the day is closed and some artifact under 7 days old had a snapshot in the 24 h up to the cutoff; otherwise
  it is omitted.
- `messages_inbound` (inbound DMs handled) and `messages_inbound_people` (how many people, never who).
- Profile, only if the last reading was taken that same day (`profile_measured_today`): `followers`,
  `search_appearances_card_level` and `profile_viewers_card_level`, with `profile_measured_at`. Viewers are the
  LEVEL of a LinkedIn rolling card, not a daily count; `profile_viewers_card_change_1d/_7d` is its change
  (what kpi_daily.py calls `profile_viewers` for the day and for 7 days). A reading from another day is not
  carried forward.
- `output`: what was done that day (comments, thread replies, posts, DMs, invites, catch-up).
- `targets` from the day's plan (numbers only) and `target_ratios` when they exist and their KPI got in.
- `coverage`: artifacts under 7 days old, `unmeasured` (no snapshot at all) and `stale_24h` (no snapshot in 24 h:
  their growth went flat). Both are blind spots that undercount, never zero.
- `generated_at` and `partial_day` (the file was generated before the day ended).

Never included: `unmeasured_slugs` (they name people and posts), `alerts`, `method`, or the card's window label
(unless it is shaped like a window, e.g. `90d`). `plan.*`, `notes.md`, `ticks.jsonl`, `operator_reports.jsonl`
and the Director's logs are not read: they are free text. `metrics/daily/HISTORY.jsonl` is ignored: it only has
rolling windows.

Absent ≠ zero: `None`, NaN, ±inf or odd types are omitted; a file with no value produces no event. A missing or
unreadable `kpi.json` is skipped and counted; if none in the window can be read, it fails. No deletions: a
folder disappearing is not a deletion at the source.
"""

from __future__ import annotations

import json
import math
import re
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import Any

from .. import config
from .base import Adapter, Event

SOURCE = "linkedin"
DOMAIN = "social"
EVENT_TYPE = "linkedin_day"
DEFAULT_DAYS = 14
DAYS_DIR = config.HOME / "linkedin" / "metrics" / "days"
KPI_FILE = "kpi.json"
MAX_FILE_BYTES = 1024 * 1024  # a real kpi.json is ~3 KB

_DAY_DIR = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# The window label is written by agents: it only gets in when shaped like a window (`90d`), never any slug.
_WINDOW = re.compile(r"^\d{1,3}d$")
# A file that parses but has impossible values is skipped (counts as unreadable), it does not bring down the run.
_BAD_DOC = (ValueError, TypeError, OverflowError, RecursionError)

# kpi_daily.py KPI → name in Diego OS (for `targets`). `profile_viewers` is the card's change.
TARGET_NAMES = {"interactions": "interactions", "impressions": "impressions", "messages": "messages_inbound",
                "profile_viewers": "profile_viewers_card_change_1d"}
OUTPUT_KEYS = ("comments_sent", "thread_replies", "posts_published", "dms_sent", "invites_sent", "catchup_actions")
COVERAGE_KEYS = ("artifacts_7d", "unmeasured", "stale_24h")
# Keys that describe the profile reading but are not a measurement: on their own they do not justify an event.
_NOT_VALUES = frozenset({"profile_measured_at", "profile_measured_today", "profile_viewers_card_window"})


class LinkedinUnreadable(RuntimeError):
    """No kpi.json in the window could be read: the gap is not hidden."""


# --------------------------------------------------------------------------- safe values


def _num(value: Any) -> int | float | None:
    """Finite number; NaN, ±inf, bool and integers that do not fit in a float count as absent."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        return value if math.isfinite(value) else None
    except OverflowError:
        return None


def _int(value: Any) -> int | None:
    """Signed integer (3.0 → 3); with decimals it is not a count and counts as absent."""
    number = _num(value)
    if number is None or (isinstance(number, float) and not number.is_integer()):
        return None
    return int(number)


def _count(value: Any) -> int | None:
    number = _int(value)
    return number if number is not None and number >= 0 else None


def _window(value: Any) -> str | None:
    return value if isinstance(value, str) and _WINDOW.fullmatch(value) else None


def _instant(value: Any) -> datetime | None:
    """ISO with offset, in local time; no offset, invalid or out of range counts as absent."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(config.TZ) if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _clean(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None and v != {}}


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=config.TZ)


# --------------------------------------------------------------------------- normalizer


def _targets(vs_target: dict[str, Any]) -> tuple[dict[str, int | float], dict[str, int | float]]:
    """Numeric target per known KPI (a 0 target is a target) and its ratio only if it is a number."""
    targets: dict[str, int | float] = {}
    ratios: dict[str, int | float] = {}
    for kpi, name in TARGET_NAMES.items():
        entry = _dict(vs_target.get(kpi))
        target = _num(entry.get("target"))
        if target is None:
            continue
        targets[name] = target
        ratio = _num(entry.get("ratio"))
        if ratio is not None:
            ratios[name] = ratio
    return targets, ratios


def _zero_growth_is_data(partial: bool | None, coverage: dict[str, int]) -> bool:
    """Is a 0 in `interactions`/`impressions` a measurement?

    kpi_daily.py keeps each series flat after its last snapshot: if nobody measured that day, it shows 0 and that
    0 means "not measured". It is only data if the day is closed and some artifact under 7 days old had a snapshot
    in the 24 h up to the cutoff (it is not in `unmeasured` or `stale_24h`). The Director does not regenerate D
    after the morning of D+1.
    """
    if partial is not False or any(key not in coverage for key in COVERAGE_KEYS):
        return False
    return coverage["artifacts_7d"] - coverage["unmeasured"] - coverage["stale_24h"] > 0


def _growth(value: Any, zero_is_data: bool) -> int | None:
    number = _count(value)
    return None if number == 0 and not zero_is_data else number


def _profile(day: date, profile: dict[str, Any], kpis: dict[str, Any]) -> dict[str, Any]:
    """Values from the profile reading, only if it was taken that same day (local time).

    kpi_daily.py carries the last available reading forward; a level read on another day is not D's (and it is
    already in its own day's event), so it is not carried forward.
    """
    measured_at = _instant(profile.get("measured_at"))
    if measured_at is None:
        # No readable reading time: "not measured" is only stated if kpi_daily.py says so.
        return {"profile_measured_today": False if profile.get("measured_today") is False else None}
    if measured_at.date() != day:
        return {"profile_measured_today": False}
    change_1d = _int(profile.get("change_1d"))
    return {
        "followers": _count(profile.get("followers")),
        "search_appearances_card_level": _count(profile.get("search_appearances")),
        "profile_viewers_card_level": _count(profile.get("level")),
        "profile_viewers_card_window": _window(profile.get("window")),
        # kpi_daily.py copies change_1d into day.profile_viewers: it is the same value.
        "profile_viewers_card_change_1d": change_1d if change_1d is not None else _int(kpis.get("profile_viewers")),
        "profile_viewers_card_change_7d": _int(profile.get("change_7d")),
        "profile_measured_at": measured_at.isoformat(),
        "profile_measured_today": True,
    }


def normalize_day(day: date, doc: dict[str, Any]) -> Event | None:
    kpis, output = _dict(doc.get("day")), _dict(doc.get("output_day"))
    coverage = _clean({key: _count(_dict(doc.get("coverage")).get(key)) for key in COVERAGE_KEYS})
    generated = _instant(doc.get("generated_at"))
    partial = None if generated is None else generated < day_start(day + timedelta(days=1))
    zero_is_data = _zero_growth_is_data(partial, coverage)
    targets, ratios = _targets(_dict(doc.get("vs_target")))
    data = _clean({
        "interactions": _growth(kpis.get("interactions"), zero_is_data),
        "impressions": _growth(kpis.get("impressions"), zero_is_data),
        "messages_inbound": _count(kpis.get("messages")),
        "messages_inbound_people": _count(_dict(doc.get("messages_detail")).get("people")),
        **_profile(day, _dict(doc.get("profile")), kpis),
        "output": _clean({key: _count(output.get(key)) for key in OUTPUT_KEYS}),
        "targets": targets,
        "coverage": coverage,
    })
    # A ratio only goes with a KPI that got in: the ratio of an unmeasured 0 would be another false 0.
    ratios = {name: ratio for name, ratio in ratios.items() if name in data}
    if ratios:
        data["target_ratios"] = ratios
    if not set(data) - _NOT_VALUES:
        return None
    data["date"] = day.isoformat()
    if generated is not None:
        data["generated_at"] = generated.isoformat()
        data["partial_day"] = partial
    return Event(SOURCE, DOMAIN, EVENT_TYPE, day.isoformat(), day_start(day), data, {
        "origin": "linkedin-director", "file": f"metrics/days/{day.isoformat()}/{KPI_FILE}",
        "producer": "scripts/kpi_daily.py",
    })


# --------------------------------------------------------------------------- adapter


class LinkedinAdapter(Adapter):
    """One day folder → at most one event. No reconcile: a missing folder is not a deletion."""

    source = SOURCE
    version = "1.0.0"

    def __init__(self, days: int | None = DEFAULT_DAYS, directory: Path | None = None,
                 today: date | None = None) -> None:
        self.directory = Path(directory or DAYS_DIR)
        self.days = days
        self.today = today or datetime.now(config.TZ).date()
        self.start = None if days is None else self.today - timedelta(days=days - 1)
        self.missing_days: list[str] = []
        self.malformed_days: list[str] = []

    @property
    def skipped_days(self) -> list[str]:
        return sorted(self.missing_days + self.malformed_days)

    def window(self) -> tuple[datetime | None, datetime | None]:
        if self.start is None:
            return (None, None)
        return (day_start(self.start), day_start(self.today + timedelta(days=1)))

    def _days(self) -> list[date]:
        if not self.directory.is_dir():
            raise FileNotFoundError(f"linkedin days directory not found: {self.directory.name}")
        days = []
        for entry in self.directory.iterdir():
            if not _DAY_DIR.fullmatch(entry.name) or not entry.is_dir():
                continue
            try:
                day = date.fromisoformat(entry.name)
            except ValueError:
                continue
            if day <= self.today and (self.start is None or day >= self.start):
                days.append(day)
        return sorted(days)

    @staticmethod
    def _load(path: Path) -> dict[str, Any] | None:
        """Document, or None if unreadable. Read only: nothing is written, locked or renamed."""
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return None
            doc = json.loads(path.read_bytes())
        except (OSError, ValueError, RecursionError):  # JSONDecodeError and UnicodeDecodeError are ValueError
            return None
        return doc if isinstance(doc, dict) else None

    def _event(self, day: date, path: Path) -> tuple[bool, Event | None]:
        """(readable, event). The hash is computed here so an impossible value skips the day, not the run."""
        doc = self._load(path)
        # The folder wins: a kpi.json that claims to be from another day is not attributed to this date.
        if doc is None or doc.get("date", day.isoformat()) != day.isoformat():
            return False, None
        try:
            event = normalize_day(day, doc)
            if event is not None:
                event.data_hash  # noqa: B018 - checks the data is canonical JSON
        except _BAD_DOC:
            return False, None
        return True, event

    def events(self) -> list[Event]:
        self.missing_days, self.malformed_days = [], []
        days = self._days()
        events: list[Event] = []
        for day in days:
            path = self.directory / day.isoformat() / KPI_FILE
            if not path.is_file():
                self.missing_days.append(day.isoformat())
                continue
            readable, event = self._event(day, path)
            if not readable:
                self.malformed_days.append(day.isoformat())
            elif event is not None:
                events.append(event)
        if len(days) == len(self.missing_days) + len(self.malformed_days):
            raise LinkedinUnreadable(f"no readable {KPI_FILE} in window: {len(days)} day folders, "
                                     f"{len(self.missing_days)} missing, {len(self.malformed_days)} malformed")
        return events
