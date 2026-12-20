"""Oral-B adapter: guided vs unguided, absent ≠ zero, daily aggregate, local day boundary,
idempotency, deletions with a brake and read-only reading."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, date, datetime

import pytest

from diego_os import config, db
from diego_os.adapters import oralb
from diego_os.adapters.oralb import OralBAdapter, SuspiciousDeletion, UnknownSessionStatus

# Schema of oralb_kpis.storage (without the PRAGMA).
SCHEMA = """
CREATE TABLE raw_observations (id INTEGER PRIMARY KEY, source TEXT NOT NULL, source_id TEXT NOT NULL,
    content_hash TEXT NOT NULL, observed_at TEXT NOT NULL, start_at TEXT, payload_json TEXT NOT NULL,
    UNIQUE(source, source_id), UNIQUE(source, content_hash));
CREATE TABLE normalized_sessions (session_id TEXT PRIMARY KEY, start_at TEXT NOT NULL, status TEXT NOT NULL,
    summary_json TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE metric_provenance (session_id TEXT NOT NULL REFERENCES normalized_sessions(session_id)
    ON DELETE CASCADE, metric_name TEXT NOT NULL, value_json TEXT NOT NULL, source TEXT NOT NULL,
    observed_at TEXT NOT NULL, quality TEXT NOT NULL, PRIMARY KEY(session_id, metric_name));
CREATE TABLE sync_ledger (id INTEGER PRIMARY KEY, source TEXT NOT NULL, started_at TEXT NOT NULL,
    completed_at TEXT, status TEXT NOT NULL, error_code TEXT);
"""
ZONES = ("topLeft", "topCenter", "topRight", "bottomLeft", "bottomCenter", "bottomRight")


def sid(n: int) -> str:
    return "session-" + hashlib.sha256(str(n).encode()).hexdigest()[:24]


def metric(value, source="cloud"):
    if value is None:
        return None
    return {"value": value, "source": source, "observed_at": "2026-12-04T12:00:00+00:00",
            "quality": "measured"}


def session(n: int, start_at: str, *, duration=None, mode=None, pressure=None, coverage=None, zones=None,
            status: str = "partial", source: str = "cloud") -> tuple[str, str, str, str]:
    summary = {"session_id": sid(n), "start_at": start_at, "status": status,
               "duration": metric(duration, source), "mode": metric(mode, source),
               "pressure": metric(pressure, source), "coverage": metric(coverage, source),
               "zones": metric(zones, source), "timeline": None, "observation_ids": [f"{source}-{n}"]}
    return sid(n), start_at, status, json.dumps(summary, sort_keys=True)


# Synthetic data (not Diego's).
GUIDED = session(1, "2026-12-01T08:00:00-06:00", duration=130, mode="DAILY_CLEAN", coverage=92.5,
                 zones=dict.fromkeys(ZONES, 20.0),
                 pressure={"duration_s": 0, "event_count": 0, "zones": dict.fromkeys(ZONES, 0.0)})
# 23:50 in CDMX = 05:50 UTC the next day; it has cloud pressure even though it is not guided.
LATE = session(2, "2026-12-02T05:50:00+00:00", duration=96, mode="DAILY_CLEAN",
               pressure={"duration_s": 3, "event_count": 2})
NO_DURATION = session(3, "2026-12-03T13:30:00+00:00", mode="SENSITIVE")
EMPTY = session(4, "2026-12-04T09:00:00-06:00")  # no value at all: not emitted
BASE = [GUIDED, LATE, NO_DURATION, EMPTY]


def make_db(path, rows) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.executemany("INSERT INTO normalized_sessions VALUES (?, ?, ?, ?, '2026-12-04T12:00:00+00:00')", rows)
    conn.commit()
    conn.close()


def resync(path) -> None:
    """Like an oralb-kpis sync: deletes and rewrites everything (another order, another `updated_at`, the JSON with
    compact separators and the same start instant with the other offset, -06:00 ↔ +00:00)."""
    conn = sqlite3.connect(path)
    rows = conn.execute("SELECT session_id, start_at, status, summary_json FROM normalized_sessions "
                        "ORDER BY session_id DESC").fetchall()
    conn.execute("DELETE FROM normalized_sessions")
    for session_id, start_at, status, summary_json in rows:
        start = datetime.fromisoformat(start_at)
        other = start.astimezone(UTC if start.utcoffset() else config.TZ).isoformat()
        assert other != start_at and datetime.fromisoformat(other) == start
        summary = {**json.loads(summary_json), "start_at": other}
        conn.execute("INSERT INTO normalized_sessions VALUES (?, ?, ?, ?, ?)",
                     (session_id, other, status, json.dumps(summary, sort_keys=True, separators=(",", ":")),
                      "2026-12-13T06:00:00.123456+00:00"))
    conn.commit()
    conn.close()


def delete_sessions(path, ids) -> None:
    conn = sqlite3.connect(path)
    conn.executemany("DELETE FROM normalized_sessions WHERE session_id = ?", [(i,) for i in ids])
    conn.commit()
    conn.close()


def by_key(events):
    return {(e.type, e.source_id): e for e in events}


def test_guided_session_keeps_measured_values(tmp_path):
    make_db(tmp_path / "o.db", BASE)
    events = by_key(OralBAdapter(days=None, db_path=tmp_path / "o.db").events())
    e = events[("brushing_session", sid(1))]
    assert e.ts == datetime(2026, 12, 1, 14, 0, tzinfo=UTC)
    assert e.data == {
        "start_local": "2026-12-01T08:00:00-06:00", "guided": True, "duration_seconds": 130,
        "mode": "DAILY_CLEAN", "coverage_pct": 92.5, "zone_seconds": dict.fromkeys(ZONES, 20.0),
        # in a guided session pressure is measured live: the 0 is data
        "pressure_events": 0, "pressure_seconds": 0, "pressure_zone_seconds": dict.fromkeys(ZONES, 0.0),
    }
    assert e.domain == "salud" and e.provenance["metric_sources"] == ["cloud"]


def test_absent_is_not_zero(tmp_path):
    make_db(tmp_path / "o.db", BASE)
    events = by_key(OralBAdapter(days=None, db_path=tmp_path / "o.db").events())
    # Unguided: pressure sent by the cloud does not get in (iO Series 6 without iO Sense).
    assert events[("brushing_session", sid(2))].data == {
        "start_local": "2026-12-01T23:50:00-06:00", "guided": False, "duration_seconds": 96,
        "mode": "DAILY_CLEAN"}
    # No duration: the key is omitted, 0 is not written.
    assert events[("brushing_session", sid(3))].data == {
        "start_local": "2026-12-03T07:30:00-06:00", "guided": False, "mode": "SENSITIVE"}
    # No value at all: no event and no day.
    assert ("brushing_session", sid(4)) not in events and ("brushing_day", "2026-12-04") not in events


def test_brushing_day_aggregation_and_local_day_boundary(tmp_path):
    make_db(tmp_path / "o.db", BASE)
    events = by_key(OralBAdapter(days=None, db_path=tmp_path / "o.db").events())
    days = {k[1]: e for k, e in events.items() if k[0] == "brushing_day"}
    assert set(days) == {"2026-12-01", "2026-12-03"}  # 23:50 local counts on its own day; the 2nd had no sessions
    assert days["2026-12-01"].ts == datetime(2026, 12, 1, tzinfo=config.TZ)
    assert days["2026-12-01"].data == {"sessions": 2, "guided_sessions": 1, "total_seconds": 226,
                                       "avg_seconds": 113, "first_start_local": "08:00",
                                       "last_start_local": "23:50"}
    # Without known durations there is no total or average (never 0).
    assert days["2026-12-03"].data == {"sessions": 1, "guided_sessions": 0,
                                       "first_start_local": "07:30", "last_start_local": "07:30"}
    assert events[("brushing_session", sid(2))].local_date == date(2026, 12, 1)


def test_day_with_missing_duration_and_guided_without_pressure(tmp_path):
    rows = [session(7, "2026-12-05T08:00:00-06:00", duration=120, mode="DAILY_CLEAN", coverage=80.0),
            session(8, "2026-12-05T13:00:00-06:00", duration=100, mode="DAILY_CLEAN"),
            session(9, "2026-12-05T21:00:00-06:00", mode="DAILY_CLEAN")]
    make_db(tmp_path / "o.db", rows)
    events = by_key(OralBAdapter(days=None, db_path=tmp_path / "o.db").events())
    # Guided without pressure or zones: no pressure_* or zone_seconds keys appear.
    assert events[("brushing_session", sid(7))].data == {
        "start_local": "2026-12-05T08:00:00-06:00", "guided": True, "duration_seconds": 120,
        "mode": "DAILY_CLEAN", "coverage_pct": 80.0}
    # A session without a duration: no total (it would undercount the day) and the average uses only the known ones.
    assert events[("brushing_day", "2026-12-05")].data == {
        "sessions": 3, "guided_sessions": 1, "avg_seconds": 110, "first_start_local": "08:00",
        "last_start_local": "21:00"}


def test_ble_duplicate_of_a_cloud_session_is_dropped(tmp_path):
    rows = [session(10, "2026-12-06T08:00:00-06:00", duration=120, mode="DAILY_CLEAN"),
            # oralb-kpis did not merge them (another device_id): the same brushing seen over BLE, 80 s later
            session(11, "2026-12-06T14:01:20+00:00", duration=118, mode="DAILY_CLEAN", source="ble_passive"),
            session(12, "2026-12-06T20:00:00-06:00", duration=90, mode="DAILY_CLEAN", source="ble_passive"),
            # boundary: cloud at 23:59:30 on the 6th and its BLE duplicate at 00:00:20 on the 7th
            session(13, "2026-12-06T23:59:30-06:00", duration=100, mode="DAILY_CLEAN"),
            session(14, "2026-12-07T00:00:20-06:00", duration=101, mode="DAILY_CLEAN", source="gatt_ff29")]
    make_db(tmp_path / "o.db", rows)
    events = by_key(OralBAdapter(days=None, db_path=tmp_path / "o.db").events())
    # With no cloud session within ≤ 90 s, the 20:00 BLE session does count.
    assert {k for k in events if k[0] == "brushing_session"} == {
        ("brushing_session", sid(10)), ("brushing_session", sid(12)), ("brushing_session", sid(13))}
    assert events[("brushing_session", sid(12))].provenance["metric_sources"] == ["ble_passive"]
    assert events[("brushing_day", "2026-12-06")].data["sessions"] == 3
    assert ("brushing_day", "2026-12-07") not in events
    # With the window starting on the 7th, the 23:59 cloud session still serves as context.
    assert list(OralBAdapter(days=1, today=date(2026, 12, 7), db_path=tmp_path / "o.db").events()) == []


def test_window_uses_local_days(tmp_path):
    make_db(tmp_path / "o.db", BASE)
    adapter = OralBAdapter(days=2, today=date(2026, 12, 3), db_path=tmp_path / "o.db")
    keys = set(by_key(adapter.events()))
    # From the 2nd local: the 23:50 session on the 1st (05:50 UTC on the 2nd) is left out.
    assert keys == {("brushing_session", sid(3)), ("brushing_day", "2026-12-03")}
    assert adapter.window() == (datetime(2026, 12, 2, tzinfo=config.TZ), None)


def test_source_is_opened_read_only(tmp_path, monkeypatch):
    path = tmp_path / "o.db"
    make_db(path, BASE)
    before = (path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())
    real_connect = sqlite3.connect
    calls = []

    def spy(*args, **kwargs):
        calls.append((args, kwargs))
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(oralb.sqlite3, "connect", spy)
    assert len(list(OralBAdapter(days=None, db_path=path).events())) == 5
    monkeypatch.undo()
    assert len(calls) == 1
    args, kwargs = calls[0]
    assert args[0].startswith("file:") and args[0].endswith("?mode=ro") and kwargs.get("uri") is True
    # The connection the adapter opens cannot write.
    conn = real_connect(*args, **kwargs)
    try:
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            conn.execute("DELETE FROM normalized_sessions")
    finally:
        conn.close()
    assert (path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest()) == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["o.db"]  # no -journal or -wal


def test_resync_of_the_source_is_idempotent(dsns, tmp_path):
    path = tmp_path / "o.db"
    make_db(path, BASE)
    with db.connect("dos_writer") as conn:
        first = OralBAdapter(days=None, db_path=path).run(conn)
    resync(path)  # oralb-kpis rewrites the window on every sync; none of that is a real change
    with db.connect("dos_writer") as conn:
        second = OralBAdapter(days=None, db_path=path).run(conn)
    assert (first.seen, first.inserted, first.updated) == (5, 5, 0)
    assert (second.seen, second.inserted, second.updated, second.unchanged, second.deleted) == (5, 0, 0, 5, 0)
    with db.connect("dos_reader") as conn:
        assert conn.execute("SELECT status FROM sources WHERE source = 'oralb'").fetchone() == ("ok",)
        rows = conn.execute("SELECT type, local_date, domain FROM events WHERE source_id = %s",
                            (sid(2),)).fetchall()
        assert rows == [("brushing_session", date(2026, 12, 1), "salud")]


def test_vanished_session_is_soft_deleted_and_day_recomputed(dsns, tmp_path):
    path = tmp_path / "o.db"
    # Reconciliation with BLE: the id of session 2 changes (same content, another observations hash).
    make_db(path, BASE)
    with db.connect("dos_writer") as conn:
        OralBAdapter(days=None, db_path=path).run(conn)
    delete_sessions(path, [sid(2)])
    regrouped = session(22, "2026-12-02T05:50:00+00:00", duration=96, mode="DAILY_CLEAN", status="complete")
    with sqlite3.connect(path) as conn:
        conn.execute("INSERT INTO normalized_sessions VALUES (?, ?, ?, ?, 'x')", regrouped)
    with db.connect("dos_writer") as conn:
        stats = OralBAdapter(days=None, db_path=path).run(conn)
    assert (stats.inserted, stats.updated, stats.deleted) == (1, 0, 1)  # the day does not change
    # If a day's only session disappears, the day is marked too.
    delete_sessions(path, [sid(3)])
    with db.connect("dos_writer") as conn:
        stats = OralBAdapter(days=None, db_path=path).run(conn)
    assert stats.deleted == 2
    with db.connect("dos_reader") as conn:
        deleted = conn.execute("SELECT type, source_id FROM events WHERE deleted_at IS NOT NULL").fetchall()
    assert set(deleted) == {("brushing_day", "2026-12-03"), ("brushing_session", sid(2)),
                            ("brushing_session", sid(3))}


def test_mass_deletion_is_refused(dsns, tmp_path):
    path = tmp_path / "o.db"
    rows = [session(100 + i, f"2026-11-{10 + i:02d}T08:00:00-06:00", duration=120) for i in range(10)]
    make_db(path, rows)
    with db.connect("dos_writer") as conn:
        OralBAdapter(days=None, db_path=path).run(conn)
    delete_sessions(path, [r[0] for r in rows[:6]])  # 6 > max(5, 20 % of 10)
    with db.connect("dos_writer") as conn, pytest.raises(SuspiciousDeletion):
        OralBAdapter(days=None, db_path=path).run(conn)
    with db.connect("dos_reader") as conn:
        assert conn.execute("SELECT count(*) FROM events WHERE deleted_at IS NOT NULL").fetchone() == (0,)
    with sqlite3.connect(path) as conn:  # one comes back: exactly 5 sessions (and their 5 days) are missing, the limit
        conn.execute("INSERT INTO normalized_sessions VALUES (?, ?, ?, ?, 'x')", rows[5])
    with db.connect("dos_writer") as conn:
        assert OralBAdapter(days=None, db_path=path).run(conn).deleted == 10
    delete_sessions(path, [r[0] for r in rows])  # empty db with live events: also refused
    with db.connect("dos_writer") as conn, pytest.raises(SuspiciousDeletion):
        OralBAdapter(days=None, db_path=path).run(conn)
    with db.connect("dos_reader") as conn:
        assert conn.execute("SELECT count(*) FROM events WHERE deleted_at IS NOT NULL").fetchone() == (10,)
        assert conn.execute("SELECT status FROM sources WHERE source = 'oralb'").fetchone() == ("failed",)


def test_window_does_not_delete_outside_it(dsns, tmp_path):
    path = tmp_path / "o.db"
    make_db(path, BASE)
    with db.connect("dos_writer") as conn:
        OralBAdapter(days=None, db_path=path).run(conn)
        stats = OralBAdapter(days=2, today=date(2026, 12, 3), db_path=path).run(conn)
    assert (stats.seen, stats.unchanged, stats.deleted) == (2, 2, 0)


def test_missing_db_fails(dsns, tmp_path):
    with db.connect("dos_writer") as conn, pytest.raises(FileNotFoundError):
        OralBAdapter(days=None, db_path=tmp_path / "missing.db").run(conn)
    assert not (tmp_path / "missing.db").exists()
    with db.connect("dos_reader") as conn:
        assert conn.execute("SELECT status, error_class FROM adapter_runs").fetchone() == (
            "failed", "FileNotFoundError")
        assert conn.execute("SELECT status FROM sources WHERE source = 'oralb'").fetchone() == ("failed",)


def test_unknown_status_fails(tmp_path):
    make_db(tmp_path / "o.db", [session(5, "2026-12-01T08:00:00-06:00", duration=120, status="weird")])
    with pytest.raises(UnknownSessionStatus):
        list(OralBAdapter(days=None, db_path=tmp_path / "o.db").events())


def test_nan_and_bad_types_are_absent(tmp_path):
    row = session(6, "2026-12-01T08:00:00-06:00", duration=True, mode="free text with spaces",
                  coverage=float("nan"), zones={"topLeft": -1, "bad key!": 3.0},
                  pressure={"event_count": None, "duration_s": "3"})
    make_db(tmp_path / "o.db", [row])
    # It is guided (the cloud sent coverage and zones), but no value is valid: not emitted.
    assert list(OralBAdapter(days=None, db_path=tmp_path / "o.db").events()) == []
