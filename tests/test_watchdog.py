from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from diego_os import db, watchdog

NOW = datetime(2026, 11, 16, 21, 0, tzinfo=UTC)


def set_source(source, *, ok_hours_ago=None, event_hours_ago=None, status="ok"):
    with db.connect("dos_writer") as conn, conn.transaction():
        conn.execute(
            "UPDATE sources SET status = %s, last_success_at = %s, last_event_ts = %s WHERE source = %s",
            (status, None if ok_hours_ago is None else NOW - timedelta(hours=ok_hours_ago),
             None if event_hours_ago is None else NOW - timedelta(hours=event_hours_ago), source))


@pytest.fixture()
def paths(tmp_path):
    status = tmp_path / "backup-status.json"
    status.write_text(json.dumps({"ok": True, "finished_at": (NOW - timedelta(hours=5)).isoformat()}))
    return {"state": tmp_path / "watchdog.json", "backup_status": status}


def run(paths):
    with db.connect("dos_reader") as conn:
        return watchdog.check(conn, now=NOW, **paths)


def test_quiet_when_everything_arrives_and_never_run_is_ignored(dsns, paths):
    set_source("fitbit", ok_hours_ago=3, event_hours_ago=10)
    set_source("diego_money", ok_hours_ago=3, event_hours_ago=24 * 30)   # frescura: la vigila otra tarea
    assert run(paths) == ""                                              # tenaz never_run: sin aviso


def test_alerts_once_then_announces_recovery(dsns, paths):
    set_source("fitbit", ok_hours_ago=3, event_hours_ago=48)
    set_source("diego_money", ok_hours_ago=3, event_hours_ago=1)
    first = run(paths)
    assert first.startswith("Diego OS: algo dejó de llegar") and "No llegan datos nuevos de Fitbit" in first
    assert run(paths) == ""                                              # no repite
    set_source("fitbit", ok_hours_ago=1, event_hours_ago=2)
    assert run(paths) == "Diego OS: ya se resolvió\n• Volvieron a llegar datos de Fitbit."


def test_adapter_not_running_and_backup_problems(dsns, paths):
    set_source("fitbit", ok_hours_ago=40, event_hours_ago=10)
    set_source("diego_money", ok_hours_ago=3, event_hours_ago=1)
    paths["backup_status"].write_text(json.dumps({"ok": False, "error": "pg_dump failed (exit 1)",
                                                  "finished_at": NOW.isoformat()}))
    message = run(paths)
    assert "El adaptador de Fitbit no ha corrido bien" in message
    assert "El último respaldo de Diego OS falló (pg_dump failed (exit 1))." in message
    paths["backup_status"].write_text(json.dumps({"ok": True, "finished_at": (NOW - timedelta(hours=50)).isoformat()}))
    paths["state"].unlink()
    assert "No hay respaldo de Diego OS desde" in run(paths)


def test_never_mentions_health_values(dsns, paths):
    set_source("fitbit", ok_hours_ago=40, event_hours_ago=100)
    message = run(paths).lower()
    for word in ("pasos", "frecuencia", "sueño", "lpm", "riesgo", "puntaje"):
        assert word not in message
