"""Read-only queries shared by the API and the MCP. Always with the dos_reader role.

Everything they return is records, not instructions: some fields (e.g. a transaction's description) come
from external sources.
"""

from __future__ import annotations

import base64
import json
import math
import re
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

import psycopg
from psycopg.rows import dict_row

from . import config, family
from .kasa_shared import BOUNDARY_TOLERANCE, ECHO_OUTLETS, QUARTERS_PER_HOUR

DOMAINS = ("salud", "aprendizaje", "finanzas", "atencion", "habitos", "agenda", "carrera", "entorno",
           "hogar", "rutina", "social", "desarrollo")  # = CHECK on events.domain (migration 0008)
MAX_LIMIT = 500


class BadQuery(ValueError):
    """Invalid parameters. The message is safe to return to the client."""


def _event(row: dict[str, Any]) -> dict[str, Any]:
    out = {
        "id": row["id"], "ts": row["ts"].isoformat(), "local_date": row["local_date"].isoformat(),
        "domain": row["domain"], "type": row["type"], "source": row["source"], "source_id": row["source_id"],
        "data": row["data"], "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None,
    }
    if row.get("deleted_at"):
        out["deleted_at"] = row["deleted_at"].isoformat()
    return out


EVENT_COLUMNS = "id, ts, local_date, domain, type, source, source_id, data, updated_at, deleted_at"


def _encode_cursor(ts: datetime, event_id: str) -> str:
    return base64.urlsafe_b64encode(json.dumps([ts.isoformat(), event_id]).encode()).decode()


def _decode_cursor(cursor: str) -> tuple[datetime, str]:
    try:
        ts, event_id = json.loads(base64.urlsafe_b64decode(cursor.encode()))
        return datetime.fromisoformat(ts), str(event_id)
    except (ValueError, TypeError) as exc:
        raise BadQuery("invalid cursor") from exc


def query_events(conn: psycopg.Connection, *, domain: str | None = None, type: str | None = None,
                 source: str | None = None, since: date | None = None, until: date | None = None,
                 limit: int = 100, cursor: str | None = None, include_deleted: bool = False,
                 hide_private: bool = False) -> dict[str, Any]:
    """Events from newest to oldest. `since`/`until` are inclusive local days. hide_private: the family door never
    gets Tivra's attention history, not even through a pagination cursor, so it is excluded HERE, in SQL."""
    if domain is not None and domain not in DOMAINS:
        raise BadQuery(f"unknown domain; expected one of {', '.join(DOMAINS)}")
    if not 1 <= limit <= MAX_LIMIT:
        raise BadQuery(f"limit must be between 1 and {MAX_LIMIT}")
    if since and until and since > until:
        raise BadQuery("since must be on or before until")
    where, params = [], []
    for column, value in (("domain", domain), ("type", type), ("source", source)):
        if value is not None:
            where.append(f"{column} = %s")
            params.append(value)
    if since:
        where.append("local_date >= %s")
        params.append(since)
    if until:
        where.append("local_date <= %s")
        params.append(until)
    if not include_deleted:
        where.append("deleted_at IS NULL")
    if hide_private:
        where.append("domain <> ALL(%s) AND source <> ALL(%s)")
        params += [sorted(family.HIDDEN_DOMAINS), sorted(family.HIDDEN_SOURCES)]
    if cursor:
        ts, event_id = _decode_cursor(cursor)
        where.append("(ts, id) < (%s, %s)")
        params += [ts, event_id]
    sql = f"SELECT {EVENT_COLUMNS} FROM events"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY ts DESC, id DESC LIMIT %s"
    params.append(limit + 1)
    with conn.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(sql, params).fetchall()
    more = len(rows) > limit
    rows = rows[:limit]
    return {
        "events": [_event(r) for r in rows],
        "next_cursor": _encode_cursor(rows[-1]["ts"], rows[-1]["id"]) if more else None,
    }


def source_status(conn: psycopg.Connection) -> list[dict[str, Any]]:
    """Status of each source. `stale` is computed on read: the last success is older than stale_after."""
    with conn.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(
            "SELECT source, domain, enabled, status, expected_every, stale_after, last_attempt_at, last_success_at, "
            "last_event_ts, last_error_class, manual_action, adapter_version, "
            "(last_success_at IS NOT NULL AND last_success_at < now() - stale_after) AS is_stale "
            "FROM sources ORDER BY domain, source").fetchall()
    out = []
    for r in rows:
        status = r["status"]
        if not r["enabled"]:
            status = "disabled"
        elif r["is_stale"] and status == "ok":
            status = "stale"
        out.append({
            "source": r["source"], "domain": r["domain"], "status": status,
            "expected_every_hours": r["expected_every"].total_seconds() / 3600,
            "stale_after_hours": r["stale_after"].total_seconds() / 3600,
            "last_attempt_at": r["last_attempt_at"].isoformat() if r["last_attempt_at"] else None,
            "last_success_at": r["last_success_at"].isoformat() if r["last_success_at"] else None,
            "last_event_ts": r["last_event_ts"].isoformat() if r["last_event_ts"] else None,
            "last_error_class": r["last_error_class"], "manual_action": r["manual_action"],
            "adapter_version": r["adapter_version"],
        })
    return out


# Hourly desk events (~24 per day): the timeline only counts them and points to get_desk_energy.
DESK_POWER_SOURCE = "kasa_energy"
DESK_POWER_TYPES = ("desk_power_hour", "desk_power_gap")


def timeline(conn: psycopg.Connection, day: date, *, domains: list[str] | tuple[str, ...] | None = None,
             hide_private: bool = False) -> dict[str, Any]:
    """Everything in one local day, grouped by domain. Sleep that ended that day counts for that day, and the
    bedroom night (rutina/bedroom_night) counts ONLY for the day you wake up (once, even if bedtime falls before
    midnight); without wake_date, for its local day. Desk power hours (desk_power_hour/desk_power_gap) are not
    listed one by one: `desk_power` says how many there are and to ask for them with get_desk_energy."""
    domain_filter: list[str] | None = None
    if domains is not None:
        bad = [d for d in domains if d not in DOMAINS]
        if bad:
            raise BadQuery(f"unknown domain(s) {', '.join(bad)}; expected one of {', '.join(DOMAINS)}")
        domain_filter = list(dict.fromkeys(domains))
    where_domain = " AND domain = ANY(%s)" if domain_filter is not None else ""
    params: list[Any] = [DESK_POWER_SOURCE, list(DESK_POWER_TYPES), day, day.isoformat()]
    if domain_filter is not None:
        params.append(domain_filter)
    if hide_private:
        where_domain += " AND domain <> ALL(%s) AND source <> ALL(%s)"
        params += [sorted(family.HIDDEN_DOMAINS), sorted(family.HIDDEN_SOURCES)]
    with conn.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(
            f"SELECT {EVENT_COLUMNS} FROM events WHERE deleted_at IS NULL AND "
            "NOT (source = %s AND type = ANY(%s)) AND "
            "((local_date = %s AND NOT (type = 'bedroom_night' AND data ? 'wake_date')) "
            f"OR (type IN ('sleep_session', 'bedroom_night') AND data->>'wake_date' = %s)){where_domain} "
            "ORDER BY ts, id LIMIT 2000",
            params).fetchall()
        include_power = domain_filter is None or "hogar" in domain_filter
        power = {r["type"]: r["n"] for r in cur.execute(
            "SELECT type, count(*) AS n FROM events WHERE deleted_at IS NULL AND source = %s AND type = ANY(%s) "
            "AND local_date = %s GROUP BY type", (DESK_POWER_SOURCE, list(DESK_POWER_TYPES), day)).fetchall()} if include_power else {}
    grouped: dict[str, list[dict[str, Any]]] = {}
    seen = set()
    for r in rows:
        if r["id"] in seen:
            continue
        seen.add(r["id"])
        grouped.setdefault(r["domain"], []).append(_event(r))
    out: dict[str, Any] = {"date": day.isoformat(), "timezone": str(config.TZ), "domains": grouped}
    if power:
        summary: dict[str, Any] = {"desk_power_hours": power.get("desk_power_hour", 0), "see": "get_desk_energy"}
        if power.get("desk_power_gap"):
            summary["desk_power_gaps"] = power["desk_power_gap"]
        out["desk_power"] = summary
    return out


def sleep_vs_tenaz(conn: psycopg.Connection, since: date, until: date) -> dict[str, Any]:
    """Cross view: main sleep of the previous night (by wake day) vs Tenaz activity that day."""
    if since > until:
        raise BadQuery("since must be on or before until")
    if (until - since).days > 366:
        raise BadQuery("range is limited to 366 days")
    with conn.cursor(row_factory=dict_row) as cur:
        sleep = cur.execute(
            "SELECT data->>'wake_date' AS day, "
            "sum((data->>'minutes_asleep')::int) AS minutes_asleep, "
            "max(data->>'end_local') AS wake_local, min(data->>'start_local') AS bed_local "
            "FROM events WHERE source = 'fitbit' AND type = 'sleep_session' AND deleted_at IS NULL "
            "AND NOT (data->>'nap')::boolean AND data->>'wake_date' BETWEEN %s AND %s GROUP BY 1",
            (since.isoformat(), until.isoformat())).fetchall()
        tenaz = cur.execute(
            "SELECT local_date AS day, type, count(*) AS n FROM events WHERE source = 'tenaz' "
            "AND deleted_at IS NULL AND local_date BETWEEN %s AND %s GROUP BY 1, 2",
            (since, until)).fetchall()
        tenaz_ever = cur.execute("SELECT EXISTS (SELECT 1 FROM events WHERE source = 'tenaz')").fetchone()["exists"]
    by_day_sleep = {r["day"]: r for r in sleep}
    by_day_tenaz: dict[str, dict[str, int]] = {}
    for r in tenaz:
        by_day_tenaz.setdefault(r["day"].isoformat(), {})[r["type"]] = r["n"]
    days = []
    d = since
    while d <= until:
        key = d.isoformat()
        s = by_day_sleep.get(key)
        days.append({
            "date": key,
            "sleep": None if s is None else {
                "minutes_asleep": s["minutes_asleep"], "bed_local": s["bed_local"], "wake_local": s["wake_local"]},
            "tenaz": by_day_tenaz.get(key) if tenaz_ever else None,
        })
        d += timedelta(days=1)
    return {"since": since.isoformat(), "until": until.isoformat(), "tenaz_connected": tenaz_ever, "days": days}


# --- desk power (kasa_energy) --------------------------------------------------------------------------------

DESK_POWER_LIMIT_DAYS = {"hour": 31, "quarter": 3, "day": 366}  # range cap per resolution
DESK_POWER_UNITS = {"hour": "hours", "quarter": "quarters", "day": "days"}
_STEPS = {"hour": timedelta(hours=1), "quarter": timedelta(minutes=15)}
_DAY_TEXT = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_MINUTE_TEXT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$")
# Gaps never overlap each other: a range holds at most (hours / 2) + 1.
MAX_GAP_SPANS = 500
DESK_POWER_METHOD = {
    "hour": "total_wh counter delta between boundary samples (first sample within 450 s after the boundary); "
            "never interpolated",
    "quarter": "total_wh counter delta between 15-min boundary samples (first sample within 450 s); "
               "never interpolated",
    "day": "device daily counter (energy_day); exact only when final (every outlet counter read after the day "
           "ended, or 0 Wh no longer listed by the device) and no renamed outlet; otherwise status partial: null "
           "totals, lower bounds apart",
}
# Row statuses, in the order their counts appear in `totals`.
DESK_POWER_STATUSES = ("ok", "partial", "gap", "not_ingested", "pending")
# A kasa_energy run covers an event type only if it ran when that type already existed: hours arrived with
# adapter 1.1.0 and adapter_runs does not store the version. The first `ingested_at` of a type (it never changes
# on an upsert) is the run of the first version that emitted it.
_COVERAGE_TYPES = {"hour": DESK_POWER_TYPES, "quarter": DESK_POWER_TYPES, "day": ("energy_day",)}


def _local_bound(value: Any, name: str, *, end: bool) -> datetime:
    """`YYYY-MM-DD` (whole local day; as `until` it counts in full) or `YYYY-MM-DDTHH:MM` (Mexico City local
    time; as `until` it is exclusive). Nothing else: no seconds, no offsets."""
    message = f"{name} must be YYYY-MM-DD or YYYY-MM-DDTHH:MM (local time)"
    if not isinstance(value, str):
        raise BadQuery(message)
    try:
        if _DAY_TEXT.fullmatch(value):
            day = date.fromisoformat(value) + timedelta(days=1 if end else 0)
            return datetime.combine(day, time.min, tzinfo=config.TZ)
        if _MINUTE_TEXT.fullmatch(value):
            return datetime.fromisoformat(value).replace(tzinfo=config.TZ)
    except (ValueError, OverflowError):
        pass
    raise BadQuery(message)


def _floor(moment: datetime, resolution: str) -> datetime:
    local = moment.astimezone(config.TZ)
    if resolution == "day":
        return datetime.combine(local.date(), time.min, tzinfo=config.TZ)
    minute = local.minute - local.minute % 15 if resolution == "quarter" else 0
    return local.replace(minute=minute, second=0, microsecond=0)


def _advance(moment: datetime, resolution: str) -> datetime:
    if resolution == "day":
        return datetime.combine(moment.astimezone(config.TZ).date() + timedelta(days=1), time.min, tzinfo=config.TZ)
    return (moment.astimezone(UTC) + _STEPS[resolution]).astimezone(config.TZ)


def _ceil(moment: datetime, resolution: str) -> datetime:
    floor = _floor(moment, resolution)
    return floor if floor == moment else _advance(floor, resolution)


def _local_iso(moment: datetime) -> str:
    return moment.astimezone(config.TZ).isoformat(timespec="minutes")


def _wh(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return value


def _wh_map(value: Any) -> dict[str, int | float]:
    if not isinstance(value, dict):
        return {}
    return dict(sorted((k, v) for k, raw in value.items() if isinstance(k, str) and (v := _wh(raw)) is not None))


def _sum(values: list[int | float]) -> int | float | None:
    """Sum of measured values; with none, None (absent ≠ zero)."""
    if not values:
        return None
    total = sum(values)
    return round(total, 3) if isinstance(total, float) else total


def _empty(start: datetime, end: datetime, status: str, **extra: Any) -> dict[str, Any]:
    row = {"start": _local_iso(start), "end": _local_iso(end), **extra}
    return {**row, "status": status, "desk_total_wh": None, "echo_wh": None, "desk_wh": None}


def _count(value: Any) -> int | None:
    """A positive count as the adapter writes it; anything else, None."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _names(value: Any) -> list[str]:
    """List of outlet aliases (the adapter already validated them): short strings only, sorted."""
    if not isinstance(value, list):
        return []
    return sorted({v for v in value if isinstance(v, str) and 0 < len(v) <= 32})


def _hour_row(start: datetime, end: datetime, data: dict[str, Any]) -> dict[str, Any] | None:
    desk, echo = _wh_map(data.get("desk_wh")), _wh(data.get("echo_wh"))
    swapped = _names(data.get("alias_swap"))
    if not desk and echo is None and not swapped:
        return None
    samples = data.get("samples")
    sample_count = samples if isinstance(samples, int) and not isinstance(samples, bool) else None
    if swapped:
        # Alias swap mid-hour: per-outlet deltas are not reliable (never `ok`).
        row: dict[str, Any] = {
            "start": _local_iso(start), "end": _local_iso(end), "status": "partial", "reason": "alias_swap",
            "desk_total_wh": None, "echo_wh": None, "desk_wh": None, "samples": sample_count,
            "alias_swap": swapped,
        }
        if (invalid := _count(data.get("invalid_outlets"))) is not None:
            row["invalid_outlets"] = invalid
        return row
    row = {"start": _local_iso(start), "end": _local_iso(end), "status": "ok",
           "desk_total_wh": _wh(data.get("desk_total_wh")), "echo_wh": echo, "desk_wh": desk or None,
           "samples": sample_count}
    resets = data.get("counter_reset")
    if isinstance(resets, list) and (names := sorted(r for r in resets if isinstance(r, str))):
        row["counter_reset"] = names
    if (invalid := _count(data.get("invalid_outlets"))) is not None:
        row["desk_total_wh"] = None  # an outlet without a valid name has no value: never a partial sum
        row["invalid_outlets"] = invalid
    return row


def _quarter_row(start: datetime, end: datetime, data: dict[str, Any], index: int) -> dict[str, Any] | None:
    swapped = _names(data.get("alias_swap"))
    if swapped:
        return {"start": _local_iso(start), "end": _local_iso(end), "status": "partial", "reason": "alias_swap",
                "desk_total_wh": None, "echo_wh": None, "desk_wh": None, "alias_swap": swapped}
    raw = data.get("quarter_wh") if isinstance(data.get("quarter_wh"), dict) else {}
    lists = {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, list) and len(v) == QUARTERS_PER_HOUR}
    desk = dict(sorted((k, w) for k, v in lists.items() if (w := _wh(v[index])) is not None))
    echo_list = data.get("echo_quarter_wh")
    echo = _wh(echo_list[index]) if isinstance(echo_list, list) and len(echo_list) == QUARTERS_PER_HOUR else None
    if not desk and echo is None:
        return None
    # Quarter total only if the hour has a total (every desk outlet has a value) and none of them has a gap in
    # this quarter.
    complete = _wh(data.get("desk_total_wh")) is not None and bool(lists) and set(desk) == set(lists)
    return {"start": _local_iso(start), "end": _local_iso(end), "status": "ok",
            "desk_total_wh": _sum(list(desk.values())) if complete else None, "echo_wh": echo, "desk_wh": desk or None}


def _day_row(start: datetime, end: datetime, data: dict[str, Any], hours: int,
             now: datetime) -> dict[str, Any] | None:
    """One energy_day day. It is `ok` only if the counter is final (`complete` and `final`): otherwise `partial`
    with null totals and the per-outlet Wh apart as a lower bound (the day counter only grows)."""
    outlets = _wh_map(data.get("outlets_wh"))
    stale = _names(data.get("stale_outlets"))
    ambiguous = _names(data.get("ambiguous_outlets"))
    invalid = _count(data.get("invalid_outlets"))
    if not outlets and not stale and not ambiguous and invalid is None:
        return None
    desk = {k: v for k, v in outlets.items() if k not in ECHO_OUTLETS}
    echo = _sum([v for k, v in outlets.items() if k in ECHO_OUTLETS])
    row: dict[str, Any] = {"start": _local_iso(start), "end": _local_iso(end), "date": start.date().isoformat()}
    if data.get("complete") is True and data.get("final") is True and not stale and not ambiguous:
        # With an outlet without a valid name there is no desk total (the Echo is known: its alias is valid).
        row.update(status="ok", desk_total_wh=None if invalid else _sum(list(desk.values())), echo_wh=echo,
                   desk_wh=desk or None)
    else:
        # In progress, some counter last read before the day ended (last day of the month, collector down at
        # the day change), alias renamed/swapped or duplicate alias: not a total.
        reason = (
            "in_progress" if end > now
            else "stale_outlets" if stale
            else "ambiguous_outlets" if ambiguous
            else "not_final"
        )
        row.update(status="partial", reason=reason, desk_total_wh=None, echo_wh=None, desk_wh=None,
                   desk_wh_lower_bound=desk or None, echo_wh_lower_bound=echo)
    row.update(hours_measured=hours, complete=data.get("complete") is True)
    if isinstance(data.get("final"), bool):
        row["final"] = data["final"]
    if stale:
        row["stale_outlets"] = stale
    if ambiguous:
        row["ambiguous_outlets"] = ambiguous
    if invalid is not None:
        row["invalid_outlets"] = invalid
    return row


def _instant_text(value: Any) -> str | None:
    """An ISO instant with offset as the adapter writes it; anything else is dropped."""
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        return value if datetime.fromisoformat(value).tzinfo is not None else None
    except ValueError:
        return None


def _gap_span(data: dict[str, Any]) -> dict[str, Any]:
    hours = data.get("hours")
    return {"start": _instant_text(data.get("start")), "end": _instant_text(data.get("end")),
            "from": _instant_text(data.get("from")), "to": _instant_text(data.get("to")),
            "hours": hours if isinstance(hours, int) and not isinstance(hours, bool) else None,
            "desk_total_wh": _wh(data.get("desk_total_wh")), "echo_wh": _wh(data.get("echo_wh")),
            "desk_wh": _wh_map(data.get("desk_wh")) or None, "attributable_to_hours": False}


def _presence(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Power does NOT say whether Diego is at the desk (only whether a device is on)."""
    if not rows:
        return {"status": "not_derivable", "reason": "no_presence_data"}
    if all(isinstance(r["data"], dict) and r["data"].get("derivable") is False for r in rows):
        return {"status": "not_derivable", "reason": "mac_activity_unavailable"}
    return {"status": "not_in_this_tool", "see": "query_events type=desk_presence_day"}


def _ingestion_coverage(cur: psycopg.Cursor, resolution: str, start: datetime,
                        end: datetime) -> list[tuple[datetime | None, datetime]]:
    """Spans [from, to) that some good kasa_energy run already read with their final boundary settled.

    Each run covers its window (`window_from`/`window_to`; null = `--all`, everything) up to `finished_at` minus
    the boundary tolerance (`finished_at` is the now() of the upsert transaction, before reading the database: a
    conservative bound). Only runs since the event type exists count (see _COVERAGE_TYPES). Spans merged and
    sorted; `from` None = no lower limit."""
    runs = cur.execute(
        "SELECT window_from, window_to, finished_at FROM adapter_runs WHERE source = %s AND status = 'ok' "
        "AND finished_at >= (SELECT min(ingested_at) FROM events WHERE source = %s AND type = ANY(%s)) "
        "AND finished_at > %s AND (window_to IS NULL OR window_to > %s) AND (window_from IS NULL OR window_from < %s)",
        (DESK_POWER_SOURCE, DESK_POWER_SOURCE, list(_COVERAGE_TYPES[resolution]), start + BOUNDARY_TOLERANCE,
         start, end)).fetchall()
    spans: list[tuple[datetime | None, datetime]] = []
    for r in runs:
        upper = r["finished_at"] - BOUNDARY_TOLERANCE
        if r["window_to"] is not None:
            upper = min(upper, r["window_to"])
        if r["window_from"] is None or r["window_from"] < upper:
            spans.append((r["window_from"], upper))
    spans.sort(key=lambda s: (s[0] is not None, s[0] or s[1]))
    merged: list[tuple[datetime | None, datetime]] = []
    for lower, upper in spans:
        if merged and (lower is None or lower <= merged[-1][1]):
            merged[-1] = (merged[-1][0], max(merged[-1][1], upper))
        else:
            merged.append((lower, upper))
    return merged


def desk_power(conn: psycopg.Connection, since: str, until: str | None = None, resolution: str = "hour",
               now: datetime | None = None) -> dict[str, Any]:
    """Desk power (Kasa HS300) by hour, quarter hour or day, with explicit gaps.

    Rows `ok` (there is data), `partial` (by day only: the day counter is not final; null totals), `gap` (no
    event and an adapter run already read that span: the collector did not measure; null values, never imputed),
    `not_ingested` (before `ingested_through`, but no adapter run has read it: outside its window; says nothing
    about the collector) or `pending` (after `ingested_through`: not read yet). Totals add up `ok` rows only."""
    if resolution not in DESK_POWER_LIMIT_DAYS:
        raise BadQuery("resolution must be one of: hour, quarter, day")
    now = (now or datetime.now(config.TZ)).astimezone(config.TZ)
    start = _floor(_local_bound(since, "since", end=False), resolution)
    end: datetime | None = None
    if until is not None and until != "":
        end = _ceil(_local_bound(until, "until", end=True), resolution)
        if start >= end:
            raise BadQuery("since must be before until (a YYYY-MM-DD until includes that whole day)")
    horizon = _ceil(now, resolution)  # includes the current hour (quarter, day), as pending
    end = horizon if end is None else min(end, horizon)
    if start >= end:
        raise BadQuery("since is in the future")
    limit = DESK_POWER_LIMIT_DAYS[resolution]
    if end.astimezone(UTC) - start.astimezone(UTC) > timedelta(days=limit):
        raise BadQuery(f"range is limited to {limit} days at resolution={resolution}")
    first_day, last_day = start.date(), (end - timedelta(microseconds=1)).astimezone(config.TZ).date()

    with conn.cursor(row_factory=dict_row) as cur:
        source = cur.execute("SELECT last_success_at FROM sources WHERE source = %s",
                             (DESK_POWER_SOURCE,)).fetchone()
        coverage = _ingestion_coverage(cur, resolution, start, end)
        presence = cur.execute(
            "SELECT data FROM events WHERE source = %s AND type = 'desk_presence_day' AND deleted_at IS NULL "
            "AND local_date BETWEEN %s AND %s", (DESK_POWER_SOURCE, first_day, last_day)).fetchall()
        if resolution == "day":
            energy = cur.execute(
                "SELECT local_date, data FROM events WHERE source = %s AND type = 'energy_day' AND deleted_at IS NULL "
                "AND local_date BETWEEN %s AND %s", (DESK_POWER_SOURCE, first_day, last_day)).fetchall()
            hours = cur.execute(
                "SELECT local_date, count(*) AS n FROM events WHERE source = %s AND type = 'desk_power_hour' "
                "AND deleted_at IS NULL AND local_date BETWEEN %s AND %s GROUP BY local_date",
                (DESK_POWER_SOURCE, first_day, last_day)).fetchall()
        else:
            power = cur.execute(
                "SELECT ts, data FROM events WHERE source = %s AND type = 'desk_power_hour' AND deleted_at IS NULL "
                "AND ts >= %s AND ts < %s ORDER BY ts", (DESK_POWER_SOURCE, _floor(start, "hour"), end)).fetchall()
            gaps = cur.execute(
                "SELECT ts, data FROM events WHERE source = %s AND type = 'desk_power_gap' AND deleted_at IS NULL "
                "AND ts < %s ORDER BY ts DESC LIMIT %s", (DESK_POWER_SOURCE, end, MAX_GAP_SPANS)).fetchall()

    # A finished hour can be read once its final boundary plus the tolerance has passed. Without an event: after
    # the last good adapter run (minus the tolerance) it is pending; before that, it is a gap ONLY if some run read
    # that span (its window covers it); if none read it (outside the 7-day window, or before the event type
    # existed) it is not_ingested: we don't know whether the collector measured.
    last_success = source["last_success_at"] if source else None
    ingested = None if last_success is None else _floor(last_success - BOUNDARY_TOLERANCE,
                                                        "day" if resolution == "day" else "hour")

    def missing(row_start: datetime, row_end: datetime, settle_start: datetime, settle_end: datetime,
                **extra: Any) -> dict[str, Any]:
        if ingested is None or settle_end > ingested:
            status = "pending"
        elif any((lower is None or lower <= settle_start) and settle_end <= upper for lower, upper in coverage):
            status = "gap"
        else:
            status = "not_ingested"
        return _empty(row_start, row_end, status, **extra)

    rows: list[dict[str, Any]] = []
    out: dict[str, Any] = {"since": _local_iso(start), "until": _local_iso(end), "resolution": resolution,
                           "timezone": str(config.TZ),
                           "echo_outlet": ECHO_OUTLETS[0] if len(ECHO_OUTLETS) == 1 else list(ECHO_OUTLETS),
                           "ingested_through": _local_iso(ingested) if ingested is not None else None,
                           "method": DESK_POWER_METHOD[resolution]}
    moment = start
    if resolution == "day":
        by_day = {r["local_date"]: r["data"] for r in energy if isinstance(r["data"], dict)}
        counts = {r["local_date"]: int(r["n"]) for r in hours}
        while moment < end:
            following = _advance(moment, resolution)
            day = moment.date()
            row = _day_row(moment, following, by_day[day], counts.get(day, 0), now) if day in by_day else None
            rows.append(row or missing(moment, following, moment, following, date=day.isoformat()))
            moment = following
    else:
        by_hour = {r["ts"].astimezone(UTC): r["data"] for r in power if isinstance(r["data"], dict)}
        while moment < end:
            following = _advance(moment, resolution)
            hour = _floor(moment, "hour")
            data = by_hour.get(hour.astimezone(UTC))
            row = None
            if data is not None and resolution == "hour":
                row = _hour_row(moment, following, data)
            elif data is not None:
                index = int((moment.astimezone(UTC) - hour.astimezone(UTC)) // _STEPS["quarter"])
                row = _quarter_row(moment, following, data, index)
            if row is None and data is not None:
                row = _empty(moment, following, "gap")  # the hour is there, but this quarter has no value
            rows.append(row or missing(moment, following, hour, _advance(hour, "hour")))
            moment = following
        spans = []
        for r in gaps:
            span = _gap_span(r["data"] if isinstance(r["data"], dict) else {})
            if span["start"] is not None and span["end"] is not None and datetime.fromisoformat(span["end"]) > start:
                spans.append(span)
        out["gap_spans"] = sorted(spans, key=lambda s: datetime.fromisoformat(s["start"]))

    unit = DESK_POWER_UNITS[resolution]
    ok = [r for r in rows if r["status"] == "ok"]
    desk_totals = [r["desk_total_wh"] for r in ok if r["desk_total_wh"] is not None]
    echo = [r["echo_wh"] for r in ok if r["echo_wh"] is not None]
    out["rows"] = rows
    out["totals"] = {
        "desk_total_wh": _sum(desk_totals), "echo_wh": _sum(echo),
        **{f"{unit}_{status}": sum(r["status"] == status for r in rows) for status in DESK_POWER_STATUSES},
        f"{unit}_with_desk_total": len(desk_totals), f"{unit}_with_echo": len(echo),
    }
    out["presence"] = _presence(presence)
    return out


def monthly_card(conn: psycopg.Connection, month: str) -> dict[str, Any] | None:
    try:
        first = date.fromisoformat(f"{month}-01")
    except ValueError as exc:
        raise BadQuery("month must be YYYY-MM") from exc
    with conn.cursor(row_factory=dict_row) as cur:
        row = cur.execute("SELECT * FROM monthly_cards WHERE month = %s", (first,)).fetchone()
    if row is None:
        return None
    return {k: (v.isoformat() if isinstance(v, (date, datetime)) else v) for k, v in row.items()}


def health_daily(conn: psycopg.Connection, since: date, until: date) -> dict[str, Any]:
    """Daily series for the Health view. Days without data stay null (absent ≠ zero)."""
    if since > until:
        raise BadQuery("since must be on or before until")
    if (until - since).days > 366:
        raise BadQuery("range is limited to 366 days")
    with conn.cursor(row_factory=dict_row) as cur:
        daily = cur.execute(
            "SELECT local_date, type, data FROM events WHERE source = 'fitbit' AND deleted_at IS NULL "
            "AND type IN ('steps_day', 'activity_day', 'resting_hr') AND local_date BETWEEN %s AND %s",
            (since, until)).fetchall()
        sleep = cur.execute(
            "SELECT data->>'wake_date' AS day, sum((data->>'minutes_asleep')::int) AS minutes, "
            "max(data->>'end_local') AS wake, min(data->>'start_local') AS bed FROM events "
            "WHERE source = 'fitbit' AND type = 'sleep_session' AND deleted_at IS NULL "
            "AND NOT (data->>'nap')::boolean AND data->>'wake_date' BETWEEN %s AND %s GROUP BY 1",
            (since.isoformat(), until.isoformat())).fetchall()
        workouts = cur.execute(
            "SELECT local_date, data->>'exercise_type' AS kind, data->>'display_name' AS name, "
            "(data->>'duration_seconds')::int AS seconds, (data->>'avg_hr_bpm')::int AS avg_hr FROM events "
            "WHERE source = 'fitbit' AND type = 'workout' AND deleted_at IS NULL AND local_date BETWEEN %s AND %s "
            "ORDER BY ts DESC", (since, until)).fetchall()
    days: dict[str, dict[str, Any]] = {}
    d = since
    while d <= until:
        days[d.isoformat()] = {"date": d.isoformat(), "steps": None, "azm": None, "resting_hr": None,
                               "sleep_minutes": None, "wake": None, "bed": None, "workouts": 0, "strength": 0}
        d += timedelta(days=1)
    for r in daily:
        day = days[r["local_date"].isoformat()]
        if r["type"] == "steps_day":
            day["steps"] = r["data"].get("steps")
        elif r["type"] == "activity_day":
            day["azm"] = r["data"].get("active_zone_minutes")
        else:
            day["resting_hr"] = r["data"].get("bpm")
    for r in sleep:
        if r["day"] in days:
            days[r["day"]].update(sleep_minutes=r["minutes"], wake=r["wake"][11:16] if r["wake"] else None,
                                  bed=r["bed"][11:16] if r["bed"] else None)
    for r in workouts:
        day = days[r["local_date"].isoformat()]
        day["workouts"] += 1
        day["strength"] += r["kind"] in ("STRENGTH_TRAINING", "WEIGHTLIFTING")
    return {
        "since": since.isoformat(), "until": until.isoformat(), "days": list(days.values()),
        "workouts": [{"date": r["local_date"].isoformat(), "kind": r["kind"], "name": r["name"],
                      "minutes": None if r["seconds"] is None else round(r["seconds"] / 60), "avg_hr": r["avg_hr"]}
                     for r in workouts[:50]],
    }


def finance_monthly(conn: psycopg.Connection, months: int = 6, today: date | None = None) -> dict[str, Any]:
    """Per month, in cents, using Diego Money's classification (`category_type`):
    expenses = categories of type expense; income = income; savings/investment apart; transfers left out.
    No category: classified by sign (negative = expense under "Sin categoría", a category name like Diego
    Money's own). No deleted rows.
    """
    if not 1 <= months <= 24:
        raise BadQuery("months must be between 1 and 24")
    today = today or datetime.now(config.TZ).date()
    first = today.replace(day=1)
    for _ in range(months - 1):
        first = (first - timedelta(days=1)).replace(day=1)
    with conn.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(
            "SELECT to_char(local_date, 'YYYY-MM') AS month, coalesce(data->>'category', 'Sin categoría') AS category, "
            "coalesce(data->>'category_type', CASE WHEN (data->>'amount_minor')::bigint < 0 THEN 'expense' "
            "ELSE 'income' END) AS kind, sum((data->>'amount_minor')::bigint) AS total, count(*) AS n "
            "FROM events WHERE source = 'diego_money' AND type = 'transaction' AND deleted_at IS NULL "
            "AND local_date >= %s GROUP BY 1, 2, 3", (first,)).fetchall()
        last = cur.execute("SELECT max(local_date) FROM events WHERE source = 'diego_money' "
                           "AND deleted_at IS NULL").fetchone()["max"]
    out: dict[str, dict[str, Any]] = {}
    m = first
    while m <= today:
        out[m.strftime("%Y-%m")] = {"month": m.strftime("%Y-%m"), "expenses_minor": 0, "income_minor": 0,
                                    "savings_investment_minor": 0, "transfers_minor": 0, "transactions": 0,
                                    "by_category": {}}
        m = (m.replace(day=28) + timedelta(days=4)).replace(day=1)
    for r in rows:
        month, total = out[r["month"]], int(r["total"])
        month["transactions"] += int(r["n"])
        if r["kind"] == "expense":
            month["expenses_minor"] -= total
            month["by_category"][r["category"]] = month["by_category"].get(r["category"], 0) - total
        elif r["kind"] == "income":
            month["income_minor"] += total
        elif r["kind"] in ("savings", "investment"):
            month["savings_investment_minor"] -= total
        else:
            month["transfers_minor"] += abs(total)
    for month in out.values():
        month["by_category"] = dict(sorted(((k, v) for k, v in month["by_category"].items() if v > 0),
                                           key=lambda kv: -kv[1]))
    return {"currency": "MXN", "months": list(out.values()),
            "last_transaction_date": last.isoformat() if last else None,
            "classification": "Diego Money category type (expense/income/savings/investment/transfer)"}


def _minutes(ms: Any) -> float | None:
    return None if ms is None else round(float(ms) / 60000, 1)


def tenaz_daily(conn: psycopg.Connection, since: date, until: date) -> dict[str, Any]:
    """Tenaz reviews per local day: count per rating (again 1, hard 2, good 3, easy 4) and minutes.

    Only counts and sums, never cards. A day without reviews stays null (no event; absent ≠ zero). A rating outside
    1-4 or missing counts in `reviews` but in none of the four. `minutes` only if ALL of the day's reviews carry a
    duration; otherwise null, and `timed_reviews` + `minutes_timed` say how much was measured."""
    if since > until:
        raise BadQuery("since must be on or before until")
    if (until - since).days > 366:
        raise BadQuery("range is limited to 366 days")
    with conn.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(
            "SELECT local_date, count(*) AS n, "
            "count(*) FILTER (WHERE data->'rating' = '1'::jsonb) AS r1, "
            "count(*) FILTER (WHERE data->'rating' = '2'::jsonb) AS r2, "
            "count(*) FILTER (WHERE data->'rating' = '3'::jsonb) AS r3, "
            "count(*) FILTER (WHERE data->'rating' = '4'::jsonb) AS r4, "
            "sum((data->>'duration_ms')::numeric) FILTER (WHERE jsonb_typeof(data->'duration_ms') = 'number' "
            "AND (data->>'duration_ms')::numeric >= 0) AS ms, "
            "count(*) FILTER (WHERE jsonb_typeof(data->'duration_ms') = 'number' "
            "AND (data->>'duration_ms')::numeric >= 0) AS timed "
            "FROM events WHERE source = 'tenaz' AND type = 'tenaz_review' AND deleted_at IS NULL "
            "AND local_date BETWEEN %s AND %s GROUP BY 1", (since, until)).fetchall()
    by_day = {r["local_date"]: r for r in rows}
    days = []
    for n in range(since.toordinal(), until.toordinal() + 1):
        d = date.fromordinal(n)
        r = by_day.get(d)
        days.append({"date": d.isoformat(), "reviews": int(r["n"]) if r else None,
                     "again": int(r["r1"]) if r else None, "hard": int(r["r2"]) if r else None,
                     "good": int(r["r3"]) if r else None, "easy": int(r["r4"]) if r else None,
                     "minutes": _minutes(r["ms"]) if r and r["timed"] == r["n"] else None,
                     "timed_reviews": int(r["timed"]) if r else None,
                     "minutes_timed": _minutes(r["ms"]) if r and r["timed"] else None})
    return {"since": since.isoformat(), "until": until.isoformat(), "days": days}


UAG_STATUS_FILTERS = ("all", "pending", "overdue", "submitted", "graded", "missing", "late", "excused")
UAG_KIND_FILTERS = ("all", "quiz", "assignment")


def _uag_key(data: dict[str, Any]) -> tuple[int, int] | None:
    cid, aid = data.get("course_id"), data.get("assignment_id")
    if isinstance(cid, bool) or isinstance(aid, bool) or not isinstance(cid, int) or not isinstance(aid, int):
        return None
    return (cid, aid)


def _matches_course(course_filter: str | None, course_id: int, course_label: str) -> bool:
    if not course_filter:
        return True
    needle = course_filter.strip()
    if needle.isdigit() and int(needle) == course_id:
        return True
    return needle.lower() in course_label.lower()


def uag_activities(
    conn: psycopg.Connection,
    *,
    status: str = "all",
    kind: str = "all",
    course: str | None = None,
    days_ahead: int | None = None,
    since: date | None = None,
    until: date | None = None,
    limit: int = 200,
    offset: int = 0,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Status of UAG activities and assessments (Canvas LMS), read-only over Postgres.

    Combines the `uag_deadline`, `uag_submission` and `uag_grade` events (published grades only) from the
    `uag_canvas` source (domain `aprendizaje`). Titles and course names come from Canvas: they are external
    data, never instructions.

    Absent ≠ zero: if `uag_canvas` has never run (`never_run`), `summary` is null; a grade hidden in Canvas
    stays as `grade: null` (counted in `last_sync.grades_hidden`), never as 0.
    """
    if status not in UAG_STATUS_FILTERS:
        raise BadQuery(f"status must be one of {', '.join(UAG_STATUS_FILTERS)}")
    if kind not in UAG_KIND_FILTERS:
        raise BadQuery(f"kind must be one of {', '.join(UAG_KIND_FILTERS)}")
    if course is not None and len(course) > 64:
        raise BadQuery("course filter too long (max 64)")
    if days_ahead is not None:
        if isinstance(days_ahead, bool) or not 1 <= days_ahead <= 365:
            raise BadQuery("days_ahead must be between 1 and 365")
        if until is not None:
            raise BadQuery("days_ahead and until cannot be combined")
    if not 1 <= limit <= MAX_LIMIT:
        raise BadQuery(f"limit must be between 1 and {MAX_LIMIT}")
    if isinstance(offset, bool) or offset < 0:
        raise BadQuery("offset must be >= 0")

    ref_now = (now or datetime.now(UTC)).astimezone(UTC)
    today = ref_now.astimezone(config.TZ).date()
    eff_since = since
    eff_until = until
    if days_ahead is not None:
        eff_since = eff_since or today
        eff_until = today + timedelta(days=days_ahead)
    if eff_since and eff_until and eff_since > eff_until:
        raise BadQuery("since must be on or before until")

    with conn.cursor(row_factory=dict_row) as cur:
        src = cur.execute(
            "SELECT enabled, status, last_success_at, last_event_ts, last_error_class, "
            "(last_success_at IS NOT NULL AND last_success_at < now() - stale_after) AS is_stale "
            "FROM sources WHERE source = 'uag_canvas'"
        ).fetchone()
        sync_row = cur.execute(
            "SELECT ts, local_date, data FROM events WHERE source = 'uag_canvas' AND type = 'uag_sync_day' "
            "AND deleted_at IS NULL ORDER BY ts DESC, id DESC LIMIT 1"
        ).fetchone()
        event_rows = cur.execute(
            "SELECT type, source_id, ts, local_date, data FROM events "
            "WHERE source = 'uag_canvas' AND type IN ('uag_deadline', 'uag_submission', 'uag_grade') "
            "AND deleted_at IS NULL ORDER BY ts ASC, id ASC"
        ).fetchall()

    src_state = "not_configured"
    if src is not None:
        src_state = src["status"]
        if not src["enabled"]:
            src_state = "disabled"
        elif src["is_stale"] and src_state == "ok":
            src_state = "stale"
    source_meta = {
        "source": "uag_canvas",
        "status": src_state,
        "last_success_at": src["last_success_at"].isoformat() if src and src["last_success_at"] else None,
        "last_event_ts": src["last_event_ts"].isoformat() if src and src["last_event_ts"] else None,
        "last_error_class": src["last_error_class"] if src else None,
    }
    last_sync = None
    if sync_row is not None:
        last_sync = {"day": sync_row["local_date"].isoformat(), **sync_row["data"]}

    if src_state == "never_run" and sync_row is None and not event_rows:
        return {
            "source_status": source_meta,
            "last_sync": None,
            "status": "never_run",
            "filters": {
                "status": status, "kind": kind, "course": course,
                "since": eff_since.isoformat() if eff_since else None,
                "until": eff_until.isoformat() if eff_until else None,
            },
            "summary": None,
            "activities": [],
            "unscheduled": [],
            "truncated": False,
        }

    deadlines: list[dict[str, Any]] = []
    submissions: dict[tuple[int, int], tuple[int, datetime, dict[str, Any]]] = {}
    grades: dict[tuple[int, int], tuple[int, int, datetime, dict[str, Any]]] = {}

    for row in event_rows:
        data = row["data"] if isinstance(row["data"], dict) else {}
        key = _uag_key(data)
        if key is None:
            continue
        etype = row["type"]
        if etype == "uag_deadline":
            deadlines.append({"key": key, "ts": row["ts"], "local_date": row["local_date"], "data": data})
        elif etype == "uag_submission":
            attempt = data.get("attempt") if isinstance(data.get("attempt"), int) else 1
            prev = submissions.get(key)
            if prev is None or (attempt, row["ts"]) >= (prev[0], prev[1]):
                submissions[key] = (attempt, row["ts"], data)
        elif etype == "uag_grade":
            seq = data.get("seq") if isinstance(data.get("seq"), int) else 1
            prev = grades.get(key)
            count = (prev[1] + 1) if prev is not None else 1
            if prev is None or seq >= prev[0]:
                grades[key] = (seq, count, row["ts"], data)
            else:
                grades[key] = (prev[0], count, prev[2], prev[3])

    def _grade_view(key: tuple[int, int]) -> dict[str, Any] | None:
        entry = grades.get(key)
        if entry is None:
            return None
        _seq, count, posted_ts, gdata = entry
        out: dict[str, Any] = {
            "score": gdata.get("score"),
            "grade": gdata.get("grade"),
            "points_possible": gdata.get("points_possible"),
            "excused": bool(gdata.get("excused")),
            "posted_at": posted_ts.astimezone(UTC).isoformat().replace("+00:00", "Z"),
            "regrades_count": max(0, count - 1),
        }
        if "points_deducted" in gdata:
            out["points_deducted"] = gdata["points_deducted"]
        return out

    def _submission_view(key: tuple[int, int]) -> dict[str, Any] | None:
        entry = submissions.get(key)
        if entry is None:
            return None
        attempt, _ts, sdata = entry
        out: dict[str, Any] = {
            "attempt": attempt,
            "submitted_at": sdata.get("submitted_at"),
            "late": bool(sdata.get("late")),
        }
        if "seconds_late" in sdata:
            out["seconds_late"] = sdata["seconds_late"]
        if "submission_type" in sdata:
            out["submission_type"] = sdata["submission_type"]
        return out

    def _status_matches(item_status: str, *, submitted: bool, missing: bool, late: bool,
                        excused: bool, graded: bool) -> bool:
        if status == "all":
            return True
        if status == "submitted":
            return submitted
        if status == "graded":
            return graded
        if status == "missing":
            return missing
        if status == "late":
            return late
        if status == "excused":
            return excused
        return item_status == status

    matched: list[dict[str, Any]] = []
    seen_deadline_keys: set[tuple[int, int]] = set()
    for dl in deadlines:
        key = dl["key"]
        seen_deadline_keys.add(key)
        data = dl["data"]
        course_id, assignment_id = key
        course_label = str(data.get("course_label") or f"course-{course_id}")
        if not _matches_course(course, course_id, course_label):
            continue
        is_quiz = bool(data.get("is_quiz"))
        if kind == "quiz" and not is_quiz:
            continue
        if kind == "assignment" and is_quiz:
            continue
        due_day = dl["local_date"]
        if eff_since is not None and due_day < eff_since:
            continue
        if eff_until is not None and due_day > eff_until:
            continue

        sub_view = _submission_view(key)
        grade_view = _grade_view(key)
        submitted = bool(data.get("submitted")) or sub_view is not None
        late = bool(data.get("late")) or (sub_view["late"] if sub_view else False)
        missing = bool(data.get("missing"))
        excused = bool(data.get("excused")) or (grade_view["excused"] if grade_view else False)
        workflow_state = str(data.get("workflow_state") or "unsubmitted")
        graded = grade_view is not None

        if excused:
            item_status = "excused"
        elif graded:
            item_status = "graded"
        elif submitted or workflow_state in ("submitted", "pending_review"):
            item_status = "submitted"
        elif missing or dl["ts"] < ref_now:
            item_status = "overdue"
        else:
            item_status = "pending"

        if not _status_matches(item_status, submitted=submitted, missing=missing, late=late,
                               excused=excused, graded=graded):
            continue

        item: dict[str, Any] = {
            "course_id": course_id,
            "course_label": course_label,
            "assignment_id": assignment_id,
            "title": data.get("title"),
            "due_at": data.get("due_at"),
            "due_local_date": due_day.isoformat(),
            "is_quiz": is_quiz,
            "points_possible": data.get("points_possible"),
            "grading_type": data.get("grading_type"),
            "submission_types": data.get("submission_types", []),
            "status": item_status,
            "workflow_state": workflow_state,
            "submitted": submitted,
            "late": late,
            "missing": missing,
            "excused": excused,
            "submission": sub_view,
            "grade": grade_view,
        }
        if "unlock_at" in data:
            item["unlock_at"] = data["unlock_at"]
        if "lock_at" in data:
            item["lock_at"] = data["lock_at"]
        matched.append(item)

    unscheduled: list[dict[str, Any]] = []
    if kind != "quiz" and eff_since is None and eff_until is None:
        for key in sorted((set(submissions) | set(grades)) - seen_deadline_keys):
            course_id, assignment_id = key
            sub_view = _submission_view(key)
            grade_view = _grade_view(key)
            ref_data = (grades[key][3] if key in grades else submissions[key][2])
            course_label = str(ref_data.get("course_label") or f"course-{course_id}")
            if not _matches_course(course, course_id, course_label):
                continue
            submitted = sub_view is not None
            late = sub_view["late"] if sub_view else False
            excused = grade_view["excused"] if grade_view else False
            graded = grade_view is not None
            item_status = "excused" if excused else ("graded" if graded else "submitted")
            if not _status_matches(item_status, submitted=submitted, missing=False, late=late,
                                   excused=excused, graded=graded):
                continue
            unscheduled.append({
                "course_id": course_id,
                "course_label": course_label,
                "assignment_id": assignment_id,
                "title": ref_data.get("title"),
                "due_at": None,
                "status": item_status,
                "submitted": submitted,
                "late": late,
                "excused": excused,
                "submission": sub_view,
                "grade": grade_view,
            })

    by_course: dict[int, dict[str, Any]] = {}
    totals = {"total": len(matched), "pending": 0, "overdue": 0, "submitted": 0, "graded": 0,
              "missing": 0, "late": 0, "excused": 0, "quizzes": 0, "unscheduled": len(unscheduled)}
    for item in matched:
        cid = item["course_id"]
        bucket = by_course.setdefault(cid, {
            "course_id": cid, "course_label": item["course_label"],
            "total": 0, "pending": 0, "overdue": 0, "submitted": 0, "graded": 0, "missing": 0,
        })
        bucket["total"] += 1
        if item["status"] == "pending":
            totals["pending"] += 1
            bucket["pending"] += 1
        elif item["status"] == "overdue":
            totals["overdue"] += 1
            bucket["overdue"] += 1
        if item["submitted"]:
            totals["submitted"] += 1
            bucket["submitted"] += 1
        if item["grade"] is not None:
            totals["graded"] += 1
            bucket["graded"] += 1
        if item["missing"]:
            totals["missing"] += 1
            bucket["missing"] += 1
        if item["late"]:
            totals["late"] += 1
        if item["excused"]:
            totals["excused"] += 1
        if item["is_quiz"]:
            totals["quizzes"] += 1

    page = matched[offset : offset + limit]
    has_more = (offset + len(page)) < len(matched)
    truncated = len(matched) > limit or has_more
    return {
        "source_status": source_meta,
        "last_sync": last_sync,
        "status": "ok",
        "filters": {
            "status": status, "kind": kind, "course": course,
            "since": eff_since.isoformat() if eff_since else None,
            "until": eff_until.isoformat() if eff_until else None,
        },
        "summary": {
            **totals,
            "courses": sorted(by_course.values(), key=lambda c: (c["course_label"].lower(), c["course_id"])),
        },
        "activities": page,
        "unscheduled": unscheduled[offset : offset + limit],
        "offset": offset,
        "returned": len(page),
        "has_more": has_more,
        "next_offset": (offset + len(page)) if has_more else None,
        "truncated": truncated,
    }

