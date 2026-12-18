"""Pruebas de `_energy_section` en deploy/hermes/life_brief_context.py (guardas DP-2, DP-3 y ausente ≠ cero)."""

from __future__ import annotations

import importlib.util
import sqlite3
from datetime import date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy" / "hermes" / "life_brief_context.py"
SCHEMA = """
CREATE TABLE readings(ts TEXT, outlet TEXT, on_state INTEGER, power_w REAL, voltage_v REAL,
                      current_a REAL, total_wh REAL);
CREATE TABLE daily(day TEXT, outlet TEXT, energy_wh REAL, updated_at TEXT, PRIMARY KEY(day, outlet));
CREATE TABLE presence(ts TEXT, presence TEXT, mac_idle_min REAL, monitor_w REAL, speakers_w REAL,
                      phone_w REAL, mac_w REAL, mode TEXT, decisions TEXT);
"""


def load_lbc(db_path: Path, now: datetime):
    spec = importlib.util.spec_from_file_location("life_brief_context_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.KASA_DB = db_path
    mod._now = lambda: now
    return mod


def make_db(path: Path, readings: list[tuple], daily: list[tuple]) -> Path:
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    con.executemany("INSERT INTO readings VALUES (?, ?, 1, ?, ?, 0.0, ?)", readings)
    con.executemany("INSERT INTO daily VALUES (?, ?, ?, ?)", daily)
    con.commit()
    con.close()
    return path


def test_energy_section_guards_rename_swap_duplicate_and_zero_emeter_failure(tmp_path):
    now = datetime(2026, 12, 12, 20, 0, tzinfo=load_lbc(tmp_path / "x", datetime.now()).TZ)

    # 1) Renombre (DP-2): Plug 6 renombrado a Lampara -> sin doble conteo, total_wh=None.
    before, after = "2026-12-10T06:15:31-06:00", "2026-12-10T18:15:31-06:00"
    p_rename = make_db(
        tmp_path / "rename.sqlite3",
        [(after, "Monitor", 20.0, 127.0, 900.0), (after, "Mac", 25.0, 127.0, 1200.0),
         (after, "Lampara", 10.0, 127.0, 400.0)],
        [("2026-12-05", "Monitor", 300.0, after), ("2026-12-05", "Mac", 500.0, after),
         ("2026-12-05", "Lampara", 120.0, after), ("2026-12-05", "Plug 6", 120.0, before)],
    )
    out = load_lbc(p_rename, now)._energy_section(date(2026, 12, 5))
    assert out["total_wh"] is None and out["total_wh_reason"] == "stale_outlets"
    assert out["day_final"] is False and out["stale_outlets"] == ["Plug 6"]
    assert sorted(out["by_outlet_wh"]) == ["Lampara", "Mac", "Monitor"]

    # 2) Swap de alias: ambos vigentes, pero Lamp quedó atrasada en daily > 20 min.
    p_swap = make_db(
        tmp_path / "swap.sqlite3",
        [(after, "Monitor", 20.0, 127.0, 900.0), (after, "Desk", 10.0, 127.0, 400.0),
         (after, "Lamp", 0.0, 127.0, 0.0)],
        [("2026-12-05", "Monitor", 300.0, after), ("2026-12-05", "Desk", 100.0, after),
         ("2026-12-05", "Lamp", 100.0, before)],
    )
    out = load_lbc(p_swap, now)._energy_section(date(2026, 12, 5))
    assert out["total_wh"] is None and out["total_wh_reason"] == "stale_outlets"
    assert out["stale_outlets"] == ["Lamp"]

    # 3) Alias duplicado en la misma corrida -> ambiguous_outlets, total_wh=None.
    p_dup = make_db(
        tmp_path / "dup.sqlite3",
        [(after, "Monitor", 20.0, 127.0, 900.0), (after, "Lampara", 10.0, 127.0, 400.0),
         (after, "Lampara", 5.0, 127.0, 200.0)],
        [("2026-12-05", "Monitor", 300.0, after), ("2026-12-05", "Lampara", 50.0, after)],
    )
    out = load_lbc(p_dup, now)._energy_section(date(2026, 12, 5))
    assert out["total_wh"] is None and out["total_wh_reason"] == "ambiguous_outlets"
    assert out["ambiguous_outlets"] == ["Lampara"]

    # 4) DP-3: 0 Wh con emeter fallido el resto del mes (cruce de fin de mes) -> not_final, total_wh=None.
    n29, n30, d01 = "2026-11-29T09:15:31-06:00", "2026-11-30T21:15:31-06:00", "2026-12-01T06:15:31-06:00"
    p_zero = make_db(
        tmp_path / "zero.sqlite3",
        [(n29, "Monitor", 20.0, 127.0, 900.0), (n29, "Bocinas", 0.0, 127.0, 500.0),
         (n30, "Monitor", 20.0, 127.0, 1200.0), (n30, "Bocinas", 0.0, 0.0, None),
         (d01, "Monitor", 20.0, 127.0, 1500.0), (d01, "Bocinas", 20.0, 127.0, 800.0)],
        [("2026-11-29", "Monitor", 300.0, n30), ("2026-11-29", "Bocinas", 0.0, n29)],
    )
    out = load_lbc(p_zero, now)._energy_section(date(2026, 11, 29))
    assert out["total_wh"] is None and out["total_wh_reason"] == "not_final" and out["day_final"] is False


def test_energy_section_normal_fifo_null_in_progress_and_slot_dedup(tmp_path):
    now = datetime(2026, 12, 12, 20, 0, tzinfo=load_lbc(tmp_path / "x", datetime.now()).TZ)
    fifo_drop = "2026-12-09T23:45:31-06:00"
    latest = "2026-12-12T19:45:31-06:00"
    daily = [
        ("2026-12-03", "Monitor", 300.0, latest), ("2026-12-03", "O5", 120.0, fifo_drop),
        ("2026-12-03", "Plug 6", 0.0, "2026-12-03T23:45:31-06:00"),
        ("2026-12-11", "Monitor", 250.0, latest), ("2026-12-11", "Plug 6", None, latest),  # NULL != 0
        ("2026-12-12", "Monitor", 180.0, latest),
    ]
    for d in range(4, 10):
        daily.append((f"2026-12-{d:02d}", "Monitor", 300.0, latest))
        daily.append((f"2026-12-{d:02d}", "O5", 110.0, latest))
    readings = [
        # Día 3: dos corridas en el mismo bloque de 15 min + una lectura fallida (0 V)
        ("2026-12-03T10:00:31-06:00", "Monitor", 40.0, 127.0, 100.0),
        ("2026-12-03T10:07:10-06:00", "Monitor", 40.0, 127.0, 105.0),
        ("2026-12-03T10:15:31-06:00", "Monitor", 40.0, 0.0, None),   # sin voltaje: ignorada
        (latest, "Monitor", 20.0, 127.0, 900.0), (latest, "O5", 15.0, 127.0, 700.0),
        (latest, "Plug 6", 0.0, 127.0, 0.0),
    ]
    lbc = load_lbc(make_db(tmp_path / "ok.sqlite3", readings, daily), now)

    dec3 = lbc._energy_section(date(2026, 12, 3))
    assert dec3["day_complete"] is True and dec3["day_final"] is True
    assert dec3["total_wh"] == 420.0 and "total_wh_reason" not in dec3
    assert dec3["hours_in_use"] == {"Monitor": 0.25}   # deduplicado por bloque de 15 min y sin la lectura con 0 V

    dec11 = lbc._energy_section(date(2026, 12, 11))
    assert dec11["total_wh"] is None and dec11["total_wh_reason"] == "not_final"
    assert "Plug 6" not in dec11["by_outlet_wh"]

    dec12 = lbc._energy_section(date(2026, 12, 12))
    assert dec12["day_complete"] is False and dec12["total_wh"] is None and dec12["total_wh_reason"] == "in_progress"
