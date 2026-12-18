"""Adaptador Fitbit: normalización, idempotencia, actualización de días parciales y permisos."""

from __future__ import annotations

import gzip
import json
import sqlite3
from datetime import date, datetime

import psycopg
import pytest

from diego_os import cli, config, db
from diego_os.adapters.base import event_id
from diego_os.adapters.fitbit import FitbitAdapter, normalize_day

# Datos sintéticos (no son de Diego).
DAY1 = {
    "day": "2026-11-14", "schema_version": 3, "steps": 9123, "distance_km": 6.8,
    "active_minutes_moderate": 22, "active_minutes_vigorous": 5, "active_zone_minutes": 41,
    "sleep_minutes": 401, "sleep_deep_minutes": 60, "sleep_rem_minutes": 80, "sleep_light_minutes": 261,
    "resting_heart_rate_bpm": 58, "hrv_rmssd_ms": 41.2, "exercise_count": None, "exercise_types": None,
    "weight_kg": None, "spo2_average_pct": 96.1,
}
DAY2 = {"day": "2026-11-15", "schema_version": 3, "steps": 3000, "resting_heart_rate_bpm": None}


def make_raw_db(path, entries=None):
    """Imita raw.sqlite3 del colector: una fila gzip de JSON por (tipo, día)."""
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE IF NOT EXISTS raw_days (data_type TEXT NOT NULL, day TEXT NOT NULL, "
                 "fetched_at TEXT, checked_at TEXT, n_points INTEGER, sha256 TEXT, payload_gz BLOB NOT NULL, "
                 "PRIMARY KEY (data_type, day))")
    for (data_type, day), points in (entries or {}).items():
        conn.execute("INSERT OR REPLACE INTO raw_days (data_type, day, n_points, payload_gz) VALUES (?, ?, ?, ?)",
                     (data_type, day, len(points), gzip.compress(json.dumps(points).encode())))
    conn.commit()
    conn.close()


def make_health_db(path, rows):
    make_raw_db(path.with_name("raw.sqlite3"))
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE daily_kpis (day TEXT PRIMARY KEY, payload TEXT NOT NULL, "
                     "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
        for payload in rows:
            conn.execute("INSERT OR REPLACE INTO daily_kpis(day, payload) VALUES (?, ?)",
                         (payload["day"], json.dumps(payload)))


def test_normalize_skips_absent_values():
    events = {e.type: e for e in normalize_day("2026-11-14", DAY1, None)}
    assert set(events) == {"steps_day", "activity_day", "sleep_day", "resting_hr", "hrv", "vitals_day"}
    assert "workout_day" not in events and "body_day" not in events  # ausente ≠ cero
    assert events["steps_day"].data == {"steps": 9123, "distance_km": 6.8}
    assert events["sleep_day"].data["asleep_minutes"] == 401
    e = events["resting_hr"]
    assert e.ts == datetime(2026, 11, 14, tzinfo=config.TZ)
    assert e.local_date == date(2026, 11, 14)
    assert e.id == event_id("fitbit", "resting_hr", e.ts, "2026-11-14")
    assert len(e.id) == 64


def test_nan_from_source_is_absent_not_zero(dsns, tmp_path):
    payload = {**DAY2, "day": "2026-08-03", "skin_temperature_delta_c": float("nan"),
               "skin_temperature_baseline_c": float("inf")}
    events = normalize_day("2026-08-03", payload, None)
    assert [e.type for e in events] == ["steps_day"]
    path = tmp_path / "health.sqlite3"
    make_health_db(path, [payload])
    with db.connect("dos_writer") as conn:
        stats = FitbitAdapter(db_path=path, days=None).run(conn)
    assert stats.inserted == 1


def test_day_with_only_steps():
    events = normalize_day("2026-11-15", DAY2, None)
    assert [e.type for e in events] == ["steps_day"]


def test_ids_are_deterministic():
    a = normalize_day("2026-11-14", DAY1, "x")
    b = normalize_day("2026-11-14", dict(DAY1), "y")
    assert [e.id for e in a] == [e.id for e in b]
    assert [e.data_hash for e in a] == [e.data_hash for e in b]


def test_run_twice_is_idempotent(dsns, tmp_path):
    path = tmp_path / "health.sqlite3"
    make_health_db(path, [DAY1, DAY2])
    adapter = FitbitAdapter(db_path=path, days=None)
    with psycopg.connect(dsns["dos_writer"]) as conn:
        first = adapter.run(conn)
        second = adapter.run(conn)
    assert (first.seen, first.inserted, first.updated) == (7, 7, 0)
    assert (second.seen, second.inserted, second.updated, second.unchanged) == (7, 0, 0, 7)
    with psycopg.connect(dsns["dos_reader"]) as conn:
        assert conn.execute("SELECT count(*) FROM events").fetchone()[0] == 7
        runs = conn.execute("SELECT status, inserted, unchanged FROM adapter_runs ORDER BY started_at").fetchall()
        assert runs == [("ok", 7, 0), ("ok", 0, 7)]
        status, last_ts = conn.execute(
            "SELECT status, last_event_ts FROM sources WHERE source = 'fitbit'").fetchone()
        assert status == "ok" and last_ts == datetime(2026, 11, 15, tzinfo=config.TZ)


def test_partial_day_is_updated_not_duplicated(dsns, tmp_path):
    path = tmp_path / "health.sqlite3"
    make_health_db(path, [DAY2])
    with psycopg.connect(dsns["dos_writer"]) as conn:
        FitbitAdapter(db_path=path, days=None).run(conn)
    make_health_db_update = {**DAY2, "steps": 8800}
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE daily_kpis SET payload = ? WHERE day = ?",
                     (json.dumps(make_health_db_update), DAY2["day"]))
    with psycopg.connect(dsns["dos_writer"]) as conn:
        stats = FitbitAdapter(db_path=path, days=None).run(conn)
    assert (stats.inserted, stats.updated) == (0, 1)
    with psycopg.connect(dsns["dos_reader"]) as conn:
        rows = conn.execute("SELECT data->>'steps' FROM events WHERE type = 'steps_day'").fetchall()
    assert rows == [("8800",)]


def test_window_limits_days(dsns, tmp_path):
    path = tmp_path / "health.sqlite3"
    make_health_db(path, [DAY1, DAY2])
    adapter = FitbitAdapter(db_path=path, days=1, today=date(2026, 11, 15))
    with psycopg.connect(dsns["dos_writer"]) as conn:
        stats = adapter.run(conn)
    assert stats.seen == 1


def test_source_db_is_opened_read_only(dsns, tmp_path):
    path = tmp_path / "health.sqlite3"
    make_health_db(path, [DAY1])
    before = path.stat().st_mtime_ns
    with psycopg.connect(dsns["dos_writer"]) as conn:
        FitbitAdapter(db_path=path, days=None).run(conn)
    assert path.stat().st_mtime_ns == before


def test_failed_run_is_recorded(dsns, tmp_path):
    adapter = FitbitAdapter(db_path=tmp_path / "missing.sqlite3", days=None)
    with psycopg.connect(dsns["dos_writer"]) as conn, pytest.raises(sqlite3.OperationalError):
        adapter.run(conn)
    with psycopg.connect(dsns["dos_reader"]) as conn:
        assert conn.execute("SELECT status, error_class FROM adapter_runs").fetchone() == (
            "failed", "OperationalError")
        assert conn.execute("SELECT status FROM sources WHERE source='fitbit'").fetchone() == ("failed",)


def test_reader_cannot_write_and_writer_cannot_delete(dsns, tmp_path):
    path = tmp_path / "health.sqlite3"
    make_health_db(path, [DAY2])
    with psycopg.connect(dsns["dos_writer"]) as conn:
        FitbitAdapter(db_path=path, days=None).run(conn)
    with psycopg.connect(dsns["dos_reader"]) as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute("UPDATE events SET data = '{}'::jsonb")
    with psycopg.connect(dsns["dos_writer"]) as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute("DELETE FROM events")


def test_cli_is_silent_on_success_and_sanitized_on_failure(dsns, tmp_path, monkeypatch, capsys):
    path = tmp_path / "health.sqlite3"
    make_health_db(path, [DAY1])
    monkeypatch.setattr(config, "HEALTH_DB", path)
    assert cli.main(["run", "fitbit", "--all"]) == 0
    out = capsys.readouterr()
    assert out.out == "" and out.err == ""
    monkeypatch.setattr(config, "HEALTH_DB", tmp_path / "missing.sqlite3")
    assert cli.main(["run", "fitbit", "--all"]) == 1
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err.strip() == "Diego OS run fitbit failed: OperationalError"
