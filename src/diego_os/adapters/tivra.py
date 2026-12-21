"""Tivra adapter (atencion domain): one `attention_day` event per local day, AGGREGATES ONLY.

Where the data comes from: the Diego OS dashboard API (`diego-os-api`, loopback), owner key, the same composed read the
Attention page uses (`/live/tivra_day`, `/live/tivra_adherence_day`). The API already owns everything that makes reading
Tivra safe (the gateway with its `drop_keys`, the sealed audit log, quotas, the Landlock layer); this adapter adds no
second Tivra client and holds no Tivra token. It only needs the API's own token (1Password `api_token`).

What is stored per day (`data`), and what is NOT:
- Stored: screen minutes (any device, overlap counted once, and per device), minutes per hour, minutes per category
  (Tivra's words), minutes per Tivra verdict, adherence and coverage, the plan blocks as category + minutes, first/last
  activity, how far the mirror had reached (`through_ts`) and whether the day was complete.
- NEVER stored: app names, domains, titles, URLs, spans or minute rows. Those stay in Tivra and are read live. The
  Postgres copy is read by Hermes and by the claude.ai remote (`query_events`), and a leak there cannot be unsent.
- The family door never sees these rows (`family.py` drops domain `atencion` and source `tivra`).

Gaps are not zeros: a day Tivra answers with `locked`, `no_derived_data` or `paused` emits NOTHING (a later run fills it
in when the Mac has mirrored it). If Tivra is only locked/unmirrored, the run succeeds with 0 events and the watchdog
raises the alarm by staleness (36 h) if it lasts; if the API itself cannot be reached for EVERY day, the run fails.

Window: the last `days` local days (default 3: today's partial day is rewritten each run, and yesterday catches a late
mirror). `--days 40` backfills (the API refuses older days). A day costs ~30 s the first time (the API pages the spans).
Events are never deleted: a day Tivra no longer reports is simply not rewritten.
"""

from __future__ import annotations

import http.client
import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from datetime import date, datetime, timedelta
from datetime import time as dtime
from typing import Any

from .. import config
from ..secrets import loopback_listener_owned, op_read
from .base import Adapter, Event

SOURCE = "tivra"
DOMAIN = "atencion"
DAY_TYPE = "attention_day"
DEFAULT_URL = "http://127.0.0.1:18794"
MAX_DAYS = 40                      # the API refuses older days (api_live.MAX_DAY_BACK)
READ_TIMEOUT_SECONDS = 130.0       # the composed day read is ~30 s and the API gives up at 120 s (3 days x 2 reads < the 900 s job)
PAUSE_BETWEEN_DAYS = 2.0
MAX_BODY_BYTES = 2_000_000
GAP_WORDS = frozenset({"locked", "no_derived_data", "paused"})
_WORD = re.compile(r"[a-z0-9_]{1,30}")
DEVICES = frozenset({"mac", "phone", "other"})
MAX_BLOCKS = 40


class TivraReadError(RuntimeError):
    """The API did not give a usable answer (not a gap: a failure)."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None                # the bearer never follows a redirect


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return float(value)


def _minutes(value: Any) -> int | None:
    n = _number(value)
    return round(n) if n is not None and n >= 0 else None


def _pct(value: Any) -> float | None:
    n = _number(value)
    return round(n, 1) if n is not None and 0 <= n <= 100 else None


def _ms(value: Any) -> int | None:
    n = _number(value)
    return int(n) if n is not None and 0 < n < 8.64e15 else None


def _word(value: Any, limit: int = 30) -> str | None:
    """One of Tivra's own words (a category or a verdict: lowercase letters, digits and underscore, short). Anything
    else (a host, a title, a path, a sentence) is dropped, not cleaned: free text never becomes a key."""
    if not isinstance(value, str) or len(value) > limit:
        return None
    text = value.strip()
    return text if _WORD.fullmatch(text) else None


def _pairs(rows: Any, key: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for row in rows if isinstance(rows, list) else []:
        name, minutes = (_word(row.get(key)), _minutes(row.get("minutes"))) if isinstance(row, dict) else (None, None)
        if name is not None and minutes is not None:
            out[name] = out.get(name, 0) + minutes
    return out


def _unwrap(payload: Any) -> dict[str, Any] | None:
    """Tivra wraps its answers {"aviso", "data"}; the day summary is already flat."""
    if not isinstance(payload, dict):
        return None
    inner = payload.get("data")
    return inner if isinstance(inner, dict) else payload


def normalize(day: date, summary: dict[str, Any], adherence: dict[str, Any] | None) -> Event | None:
    """One day's event from the day summary (and Tivra's adherence read), or None if it holds nothing to say.
    Pure. Only numbers and Tivra's own category/verdict words get through; no app, domain or title."""
    total = _minutes(summary.get("screen_minutes_total"))
    hours = summary.get("minutes_by_hour")
    by_hour = [_minutes(v) for v in hours] if isinstance(hours, list) and len(hours) == 24 else None
    if by_hour is not None and None in by_hour:
        by_hour = None
    verdicts = _pairs(summary.get("verdict_minutes"), "verdict")
    if total is None and not verdicts:
        return None
    coverage = summary.get("coverage") if isinstance(summary.get("coverage"), dict) else {}
    through = _ms(coverage.get("through_ts"))
    day_start = datetime.combine(day, dtime.min, tzinfo=config.TZ)
    # The Mac had not mirrored this day yet (or Tivra reports no reach): that is a gap, not a day of 0 minutes.
    if through is None or through <= day_start.timestamp() * 1000:
        return None
    if by_hour is not None:
        # Hours the mirror has not reached are "not known yet" (null), never 0 minutes.
        by_hour = [m if (day_start + timedelta(hours=h)).timestamp() * 1000 < through else None
                   for h, m in enumerate(by_hour)]
    device = summary.get("by_device")
    by_device: dict[str, int] = {}
    for name, value in device.items() if isinstance(device, dict) else []:
        minutes = _minutes(value)
        if name in DEVICES and minutes is not None:
            by_device[name] = minutes
    blocks = []
    for block in summary.get("blocks") if isinstance(summary.get("blocks"), list) else []:
        if not isinstance(block, dict) or (category := _word(block.get("category"))) is None:
            continue
        item = {"category": category, "start_ts": _ms(block.get("start_ts")), "end_ts": _ms(block.get("end_ts")),
                "on_plan_min": _minutes(block.get("on_plan_min")), "off_plan_min": _minutes(block.get("off_plan_min")),
                "no_data_min": _minutes(block.get("no_data_min"))}
        blocks.append({k: v for k, v in item.items() if v is not None})
    data: dict[str, Any] = {
        "screen_minutes": total,
        "minutes_by_device": by_device or None,
        "minutes_by_hour": by_hour,
        "minutes_by_category": _pairs(summary.get("categories"), "category") or None,
        "verdict_minutes": verdicts or None,
        "plan_blocks": blocks[:MAX_BLOCKS] or None,
        "first_activity_ts": _ms(summary.get("first_activity_ts")),
        "last_activity_ts": _ms(summary.get("last_activity_ts")),
        "mirror_through_ts": _ms(coverage.get("through_ts")),
        "complete": coverage.get("complete") if isinstance(coverage.get("complete"), bool) else None,
        "spans_truncated": summary.get("spans_truncated") is True or None,
    }
    if adherence is not None:
        covered = _pct(adherence.get("coverage_pct"))
        # With no coverage Tivra's 0 % means "not measured": absent, never 0.
        if adherence.get("found") is not False and covered:
            data["coverage_pct"] = covered
            data["adherence_pct"] = _pct(adherence.get("adherence_pct"))
    data = {k: v for k, v in data.items() if v is not None}
    ts = datetime.combine(day, dtime.min, tzinfo=config.TZ)
    return Event(SOURCE, DOMAIN, DAY_TYPE, day.isoformat(), ts, data, {"origin": "diego_os_api_live"})


class TivraAdapter(Adapter):
    source = SOURCE
    version = "1.0.0"

    def __init__(self, days: int | None = None, *, base_url: str | None = None, token: str | None = None,
                 today: date | None = None, sleep: Any = time.sleep) -> None:
        if days is not None and days < 1:
            raise ValueError("days must be at least 1")
        self.days = min(days or MAX_DAYS, MAX_DAYS)
        self.base_url = (base_url or os.environ.get("DIEGO_OS_API_URL") or DEFAULT_URL).rstrip("/")
        parts = urllib.parse.urlsplit(self.base_url)
        if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1") or parts.path not in ("", "/"):
            raise ValueError("the Diego OS API is a loopback http URL")
        self._token = token
        self._today = today
        self._sleep = sleep
        self.counts: dict[str, int] = {}
        self._opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))

    def prefetch_secrets(self) -> None:
        self.token()

    def token(self) -> str:
        if self._token is None:
            self._token = op_read(config.OP_REF_API_TOKEN)
        return self._token

    def _get(self, key: str, day: date) -> dict[str, Any]:
        # The bearer goes only to a listener that is ours: anyone who grabs the port while the API restarts (another
        # local user, e.g. the tivra service account) must not be handed the owner token. Fail closed.
        if not loopback_listener_owned(urllib.parse.urlsplit(self.base_url).port or 80):
            raise TivraReadError(f"{key}: the API port is not held by this user")
        url = f"{self.base_url}/os/api/live/{key}?{urllib.parse.urlencode({'day': day.isoformat()})}"
        request = urllib.request.Request(url, headers={"Authorization": f"Bearer {self.token()}"}, method="GET")
        try:
            with self._opener.open(request, timeout=READ_TIMEOUT_SECONDS) as response:
                body = response.read(MAX_BODY_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise TivraReadError(f"{key}: HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, TimeoutError, http.client.HTTPException) as exc:
            raise TivraReadError(f"{key}: {type(exc).__name__}") from None
        if len(body) > MAX_BODY_BYTES:
            raise TivraReadError(f"{key}: response too large")
        try:
            payload = json.loads(body)
        except ValueError:
            raise TivraReadError(f"{key}: not JSON") from None
        inner = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(inner, dict):
            raise TivraReadError(f"{key}: unexpected shape")
        return inner

    def events(self) -> Iterable[Event]:
        today = self._today or datetime.now(config.TZ).date()
        self.counts = {"days": 0, "events": 0, "gaps": 0, "failed": 0}
        out: list[Event] = []
        first = True
        for back in range(self.days - 1, -1, -1):          # oldest first
            day = today - timedelta(days=back)
            self.counts["days"] += 1
            if not first:
                self._sleep(PAUSE_BETWEEN_DAYS)
            first = False
            try:
                summary = self._get("tivra_day", day)
                gap = summary.get("gap")
                if isinstance(gap, str):
                    if gap not in GAP_WORDS:
                        raise TivraReadError("unknown gap word")
                    self.counts["gaps"] += 1
                    continue
            except TivraReadError:
                self.counts["failed"] += 1
                continue
            try:                                     # adherence is a bonus: without it the day is still worth storing
                adherence_raw = self._get("tivra_adherence_day", day)
                adherence = None if isinstance(adherence_raw.get("gap"), str) else _unwrap(adherence_raw)
            except TivraReadError:
                adherence = None
            event = normalize(day, summary, adherence)
            if event is not None:
                out.append(event)
                self.counts["events"] += 1
        if self.counts["failed"] == self.counts["days"]:
            raise TivraReadError("the Diego OS API gave no usable answer for any day")
        return out
