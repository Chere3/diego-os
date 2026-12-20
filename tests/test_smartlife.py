"""Smart Life snapshot: writer (compact history, retention) and readers (freshness, absent ≠ zero, hostile
files). See src/diego_os/gateway/smartlife.py."""

from __future__ import annotations

import json
import os
import stat
from datetime import date, datetime, timedelta

import pytest

from diego_os import config
from diego_os.gateway import smartlife
from diego_os.gateway.local import BadArguments, LocalSourceUnavailable

TZ = config.TZ
DAY = date(2026, 12, 10)


def at(hour: int, minute: int = 0, day: date = DAY) -> datetime:
    return datetime(day.year, day.month, day.day, hour, minute, tzinfo=TZ)


def devices(aire: bool = False, online: bool = True, temp: int = 24) -> list[dict]:
    return [
        {"name": "Aire", "category": "kt", "online": online,
         "status": {"switch": aire, "temp_current": temp, "mode": "cold"}},
        {"name": "porton", "category": "ckmkzq", "online": True,
         "status": {"switch_1": False, "doorcontact_state": True}},
        {"name": "360", "category": "sp", "online": True, "status": {"motion_switch": True, "basic_private": False}},
    ]


def lines(snap, day=DAY):
    return [json.loads(x) for x in (snap / "history" / f"{day.isoformat()}.jsonl").read_text().splitlines()]


def test_history_keeps_only_online_and_switches_and_writes_heartbeats(tmp_path):
    snap = tmp_path / "snap"
    smartlife.write_snapshot(devices(), snap, now=at(8))
    smartlife.write_snapshot(devices(temp=26), snap, now=at(8, 5))        # only a sensor changed: heartbeat
    smartlife.write_snapshot(devices(aire=True), snap, now=at(8, 10))
    rows = lines(snap)
    assert [sorted(r) for r in rows] == [["state", "ts"], ["ts"], ["state", "ts"]]
    # Gate and camera outside STATUS_CATEGORIES: online only (on a gate switch_1 is the door relay).
    assert rows[0]["state"] == {"Aire": {"category": "kt", "online": True, "on": {"switch": False}},
                                "porton": {"category": "ckmkzq", "online": True},
                                "360": {"category": "sp", "online": True}}
    text = (snap / "history" / "2026-12-10.jsonl").read_text()
    assert "doorcontact" not in text and "motion" not in text and "temp_current" not in text
    for path in (snap, snap / "history"):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
    for path in (snap / smartlife.STATES, snap / "history" / "2026-12-10.jsonl"):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    smartlife.write_snapshot(devices(), snap, now=at(0, 2, DAY + timedelta(days=1)))
    assert "state" in lines(snap, DAY + timedelta(days=1))[0]             # each day starts with a full state


def test_states_must_be_fresh(tmp_path):
    snap = tmp_path / "snap"
    smartlife.write_snapshot(devices(), snap, now=at(8))
    out = smartlife.read_states(snap, 900, now=at(8, 10))
    assert out["age_seconds"] == 600 and out["count"] == 3 and out["sampled_at"].startswith("2026-12-10T08:00")
    with pytest.raises(LocalSourceUnavailable):
        smartlife.read_states(snap, 900, now=at(8, 16))                    # stale: no data, not "the last known"
    with pytest.raises(LocalSourceUnavailable):
        smartlife.read_states(snap, 900, now=at(7, 50))                    # from the future: broken clock
    with pytest.raises(BadArguments):
        smartlife.read_states(snap, 900, device="x" * 65, now=at(8, 1))


def test_readers_refuse_symlinks_and_huge_files(tmp_path):
    snap = tmp_path / "snap"
    smartlife.write_snapshot(devices(), snap, now=at(8))
    secret = tmp_path / "secret"
    secret.write_text(json.dumps({"v": 1, "sampled_at": at(8).isoformat(), "devices": [{"name": "TOKEN-XYZ"}]}))
    (snap / smartlife.STATES).unlink()
    os.symlink(secret, snap / smartlife.STATES)
    with pytest.raises(LocalSourceUnavailable):
        smartlife.read_states(snap, 900, now=at(8, 1))
    (snap / smartlife.STATES).unlink()
    (snap / smartlife.STATES).write_bytes(b" " * (smartlife.MAX_STATES_BYTES + 1))
    with pytest.raises(LocalSourceUnavailable):
        smartlife.read_states(snap, 900, now=at(8, 1))


def test_reader_recleans_whatever_the_file_says(tmp_path):
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / smartlife.STATES).write_text(json.dumps({"v": 1, "sampled_at": at(8).isoformat(), "devices": [
        {"name": "Aire\u0007", "category": "kt", "id": "DEV-1", "local_key": "KEY", "ip": "10.0.0.9",
         "status": {"switch": True, "cycle_time": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB", "Bad": 1}},
        "nope", {"category": "kt"}]}))
    out = smartlife.read_states(snap, 900, now=at(8, 1))
    assert out["devices"] == [{"name": "Aire", "category": "kt", "status": {"switch": True}}]


def test_day_counts_on_hours_only_while_observed_and_online(tmp_path):
    snap = tmp_path / "snap"
    for minute in range(0, 60, 5):                                          # 10:00-10:55 apagado
        smartlife.write_snapshot(devices(), snap, now=at(10, minute))
    for minute in range(0, 60, 5):                                          # 11:00-11:55 encendido
        smartlife.write_snapshot(devices(aire=True), snap, now=at(11, minute))
    for minute in range(0, 30, 5):                                          # 12:00-12:25 offline
        smartlife.write_snapshot(devices(aire=True, online=False), snap, now=at(12, minute))
    # 12:30-14:00 the timer did not run (gap > 15 min): unknown
    smartlife.write_snapshot(devices(aire=True), snap, now=at(14))
    out = smartlife.day_summary(snap, DAY, now=at(23, 59))
    aire = next(d for d in out["devices"] if d["name"] == "Aire")
    assert aire["category"] == "kt"
    assert aire["observed_hours"] == 2.58                                   # 10:00-12:30 + 14:00-14:05
    assert aire["online_hours"] == 2.08                                     # without 12:00-12:30
    assert aire["on_hours"] == {"switch": 1.08}                             # 11:00-12:00 + 14:00-14:05
    assert out["samples"] == 31 and out["observed_hours"] == 2.58
    assert {"time": "11:00", "device": "Aire", "code": "switch", "on": True} in out["transitions"]
    assert {"time": "12:00", "device": "Aire", "online": False} in out["transitions"]
    assert not any(t["time"] == "14:00" for t in out["transitions"])        # after a gap there is no telling when it changed
    only = smartlife.day_summary(snap, DAY, device="aire", now=at(23, 59))
    assert [d["name"] for d in only["devices"]] == ["Aire"] and all(t["device"] == "Aire" for t in only["transitions"])
    assert smartlife.day_summary(snap, DAY, device="nope", now=at(23, 59))["status"] == "no_data"


def test_day_carries_the_state_from_the_night_before_and_stops_at_now(tmp_path):
    snap = tmp_path / "snap"
    smartlife.write_snapshot(devices(aire=True), snap, now=at(23, 55, DAY - timedelta(days=1)))
    smartlife.write_snapshot(devices(aire=True), snap, now=at(0, 5))
    out = smartlife.day_summary(snap, DAY, now=at(0, 7))
    aire = next(d for d in out["devices"] if d["name"] == "Aire")
    assert aire["observed_hours"] == round(7 / 60, 2)                       # 00:00-00:07, nothing after "now"


def test_day_without_samples_is_no_data_not_zero(tmp_path):
    out = smartlife.day_summary(tmp_path / "snap", DAY, now=at(12))
    assert out == {"day": "2026-12-10", "timezone": str(TZ), "sample_seconds": 300, "status": "no_data"}
    smartlife.write_snapshot(devices(), tmp_path / "snap", now=at(12))
    assert smartlife.day_summary(tmp_path / "snap", DAY + timedelta(days=3), now=at(12))["status"] == "no_data"


def test_history_ignores_hostile_lines(tmp_path):
    snap = tmp_path / "snap"
    smartlife.write_snapshot(devices(), snap, now=at(10))
    path = snap / "history" / "2026-12-10.jsonl"
    with path.open("a") as fh:
        fh.write("garbage\n")
        fh.write(json.dumps({"ts": at(9).isoformat(), "state": {}}) + "\n")             # going backwards: dropped
        fh.write(json.dumps({"ts": "2026-12-10T10:05:00", "state": {}}) + "\n")         # no time zone: dropped
        fh.write(json.dumps({"ts": at(10, 5).isoformat(), "state": {
            "Aire": {"category": "kt", "online": True,
                     "on": {"switch": "yes", "doorcontact_state": True, "switch_1": True}},
            "porton": {"category": "ckmkzq", "online": True, "on": {"switch_1": True}},     # gate: never
            "X\u0007": {"online": True}}}) + "\n")
    out = smartlife.day_summary(snap, DAY, now=at(10, 10))
    assert [d["name"] for d in out["devices"]] == ["360", "Aire", "porton"]
    aire = next(d for d in out["devices"] if d["name"] == "Aire")
    assert aire["on_hours"] == {"switch": 0.0, "switch_1": round(5 / 60, 2)}
    assert "on_hours" not in next(d for d in out["devices"] if d["name"] == "porton")


def test_retention_prunes_only_old_history_files(tmp_path):
    snap = tmp_path / "snap"
    history = snap / "history"
    history.mkdir(parents=True, mode=0o700)
    old = history / f"{(DAY - timedelta(days=smartlife.RETENTION_DAYS + 1)).isoformat()}.jsonl"
    keep = history / f"{(DAY - timedelta(days=smartlife.RETENTION_DAYS)).isoformat()}.jsonl"
    other = history / "notes.txt"
    for path in (old, keep, other):
        path.write_text("")
    smartlife.write_snapshot(devices(), snap, now=at(10))
    assert not old.exists() and keep.exists() and other.exists()


def test_cli_writes_the_snapshot_and_fails_closed(tmp_path, capsys):
    from diego_os import cli

    script = tmp_path / "devices.py"
    script.write_text("import json\nprint(json.dumps({'name': 'Aire', 'online': True, 'status': {'switch': True},"
                      " 'local_key': 'KEY'}))\n")
    import sys

    args = ["smartlife-snapshot", "--python", sys.executable, "--script", str(script), "--dir", str(tmp_path / "s"),
            "-v"]
    assert cli.main(args) == 0
    assert json.loads(capsys.readouterr().out)["devices"] == 1
    assert "KEY" not in (tmp_path / "s" / smartlife.STATES).read_text()
    script.write_text("import sys; print('LEAK-ME'); sys.exit(3)\n")
    assert cli.main(args) == 1
    err = capsys.readouterr().err
    assert "SnapshotError" in err and "devices.py exited 3" in err and "LEAK-ME" not in err


def test_door_and_camera_status_never_leave_the_writer(tmp_path):
    snap = tmp_path / "snap"
    smartlife.write_snapshot(devices(), snap, now=at(8))
    out = smartlife.read_states(snap, 900, now=at(8, 1))
    by_name = {d["name"]: d for d in out["devices"]}
    assert by_name["porton"] == {"name": "porton", "category": "ckmkzq", "online": True}
    assert by_name["360"] == {"name": "360", "category": "sp", "online": True}
    assert by_name["Aire"]["status"] == {"mode": "cold", "switch": False, "temp_current": 24}
    text = (snap / smartlife.STATES).read_text() + (snap / "history" / "2026-12-10.jsonl").read_text()
    assert not any(s in text for s in ("doorcontact", "motion", "basic_private"))
    unknown = [{"name": "X", "online": True, "status": {"switch_1": True}}]         # no category: no state
    assert smartlife.clean_devices(unknown) == [{"name": "X", "online": True}]


def test_a_fifo_never_blocks_the_reader(tmp_path):
    snap = tmp_path / "snap"
    smartlife.write_snapshot(devices(), snap, now=at(8))
    (snap / smartlife.STATES).unlink()
    os.mkfifo(snap / smartlife.STATES)
    day_file = snap / "history" / "2026-12-10.jsonl"
    day_file.unlink()
    os.mkfifo(day_file)
    with pytest.raises(LocalSourceUnavailable):                               # at once, without hanging
        smartlife.read_states(snap, 900, now=at(8, 1))
    with pytest.raises(LocalSourceUnavailable):
        smartlife.day_summary(snap, DAY, now=at(9))


def test_a_symlinked_snapshot_or_history_dir_is_refused(tmp_path):
    elsewhere = tmp_path / "elsewhere"
    smartlife.write_snapshot(devices(), elsewhere, now=at(8))
    snap = tmp_path / "snap"
    snap.mkdir()
    os.symlink(elsewhere / "history", snap / "history")
    with pytest.raises(LocalSourceUnavailable):
        smartlife.day_summary(snap, DAY, now=at(9))
    link = tmp_path / "link"
    os.symlink(elsewhere, link)
    with pytest.raises(LocalSourceUnavailable):
        smartlife.read_states(link, 900, now=at(8, 1))


def test_deeply_nested_json_is_unreadable_not_a_crash(tmp_path):
    snap = tmp_path / "snap"
    smartlife.write_snapshot(devices(), snap, now=at(8))
    nested = "[" * 100_000 + "]" * 100_000
    (snap / smartlife.STATES).write_text(nested)
    with pytest.raises(LocalSourceUnavailable):
        smartlife.read_states(snap, 900, now=at(8, 1))
    with (snap / "history" / "2026-12-10.jsonl").open("a") as fh:
        fh.write(nested + "\n")
    assert smartlife.day_summary(snap, DAY, now=at(9))["samples"] == 1      # the bad line is skipped
    smartlife.write_snapshot(devices(aire=True), snap, now=at(8, 5))       # the writer keeps appending
    assert "state" in lines_tail(snap)


def lines_tail(snap):
    return json.loads((snap / "history" / "2026-12-10.jsonl").read_text().splitlines()[-1])


def test_extreme_days_are_bad_arguments_and_absent_devices_no_data(tmp_path):
    snap = tmp_path / "snap"
    smartlife.write_snapshot(devices(), snap, now=at(8))
    for day in (date(1, 1, 1), date(9999, 12, 31)):
        with pytest.raises(BadArguments):
            smartlife.day_summary(snap, day, now=at(9))
    out = smartlife.day_summary(snap, DAY, device="Lámpara nueva", now=at(9))
    assert out["status"] == "no_data" and out["device"] == "Lámpara nueva"
