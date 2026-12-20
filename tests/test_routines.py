"""Hermes routines (smart_wake, bedroom_ops, hidro): allowlist, absent ≠ zero, unreadable files and idempotency."""

from __future__ import annotations

import hashlib
import json
from datetime import date, datetime
from pathlib import Path

import pytest

from diego_os import config, db
from diego_os.adapters import routines
from diego_os.adapters.routines import (
    BedroomOpsAdapter,
    HidroAdapter,
    LedgerUnreadable,
    SmartWakeAdapter,
    normalize_hidro,
    normalize_night,
    normalize_wake,
)

# Synthetic data (not Diego's). The sentinels mimic free text that must never get in.
SENTINELS = ("SENTINEL calendar title", "SENTINEL snooze by", "SENTINEL log message", "SENTINEL_DEVICE_ID_9f2",
             "SENTINEL days off note", "SENTINEL json detail")
TODAY = date(2026, 12, 11)


def wake_confirmed() -> dict:
    return {
        "date": "2026-12-10", "timezone": "America/Mexico_City", "enabled": True, "day_off": False,
        "wake_at": "2026-12-10T06:00-06:00", "active_until": "2026-12-10T07:00-06:00",
        "reason": {"type": "early_calendar_event", "first_event_start": "2026-12-10T07:30-06:00",
                   "first_event_summary": SENTINELS[0], "prep_buffer_minutes": 120},
        "calendar_status": "available", "planned_at": "2026-12-10T00:05:01-06:00", "target": "ALEXA TEST",
        "confirmed_at": "2026-12-10T06:07:30-06:00", "confirmation_method": "bathroom_qr",
        "attempts": [
            {"attempt": 1, "attempted_at": "2026-12-10T06:00:04-06:00", "status": "accepted", "volume_set": True},
            {"attempt": 2, "attempted_at": "2026-12-10T06:01:03-06:00", "status": "speaker_nonzero_exit",
             "volume_set": False},
            {"attempt": 3, "attempted_at": "2026-12-10T06:02:02-06:00", "status": "accepted", "volume_set": True},
        ],
        "native_alarm": {"action": "alarm", "at": "2026-12-10T06:00:00-06:00", "result": "created",
                         "http_status": 200, "verified": True},
        "native_repeats": [{"at": "2026-12-10T06:11", "verified": True}, {"at": "2026-12-10T06:21", "verified": False}],
        "volume_restore": {"action": "volume", "value": 70, "http_status": 200, "success": True},
        "volume_restored_at": "2026-12-10T06:08:00-06:00",
    }


def wake_unconfirmed() -> dict:
    return {
        "date": "2026-12-11", "enabled": True, "day_off": False, "wake_at": "2026-12-11T06:00-06:00",
        "active_until": "2026-12-11T07:00-06:00", "reason": {"type": "weekday_base", "base": "2026-12-11T06:00-06:00"},
        "calendar_status": "unavailable", "planned_at": "2026-12-11T00:05:00-06:00", "confirmed_at": None,
        "attempts": [{"attempt": 1, "attempted_at": "2026-12-11T06:00:05-06:00", "status": "accepted",
                      "volume_set": True}],
        "native_alarm": {"action": "alarm", "success": False, "verified": False, "error_type": "RuntimeError"},
        "native_repeats": [], "missing_alert_sent_at": "2026-12-11T07:01:00-06:00",
    }


def wake_day_off() -> dict:
    return {"date": "2026-12-09", "enabled": False, "day_off": True, "wake_at": "2026-12-09T06:00-06:00",
            "active_until": "2026-12-09T07:00-06:00", "reason": {"type": "weekday_base"},
            "calendar_status": "available", "planned_at": "2026-12-09T00:05:00-06:00", "confirmed_at": None,
            "attempts": []}


def wake_snoozed() -> dict:
    return {**wake_confirmed(), "date": "2026-12-08", "wake_at": "2026-12-08T06:30-06:00",
            "confirmed_at": "2026-12-08T06:40:00-06:00", "confirmation_method": "temporary_wake_challenge",
            "snoozes": [{"at": "2026-12-08T06:01:10-06:00", "from": "2026-12-08T06:00-06:00",
                         "to": "2026-12-08T06:30", "by": SENTINELS[1]}]}


def night_ok() -> dict:
    return {
        "plan": {"evening": "2026-12-10", "calendar_status": "available", "computed_at": "2026-12-10T22:25:00-06:00",
                 "bedtime": "2026-12-10T22:30-06:00", "bedtime_source": "wake_minus_sleep_need",
                 "routine_start": "2026-12-10T22:00-06:00", "wake": "2026-12-11T06:00-06:00",
                 "wake_source": "smart_wake_alarm"},
        "start": {"attempts": 1, "at": "2026-12-10T22:00:12-06:00",
                  "ac_pre": {"power": "OFF", "mode": "OFF", "setpoint": 20, "connectivity": "OK"},
                  "ac_post": {"power": "ON", "mode": "COOL", "setpoint": 16, "connectivity": "OK"}, "ac_ok": True,
                  "conditioned_at": "2026-12-10T22:00:12-06:00",
                  "hum_pre": {"power": "OFF", "connectivity": "OK", "via": "smartlife"}, "hum_ok": True},
        "start_done": True, "ac_off_at": "2026-12-11T03:00-06:00", "ac_expected": {"mode": "COOL", "setpoint": 16},
        "hum_off_at": "2026-12-11T00:30-06:00",
        "ac_off": {"attempts": 1, "pre": {"power": "ON", "mode": "COOL", "setpoint": 16, "connectivity": "OK"},
                   "post": {"power": "OFF", "mode": "OFF", "setpoint": 16, "connectivity": "OK"},
                   "result": "off_confirmed"},
        "ac_off_done": True,
        "hum_off": {"attempts": 1, "pre": {"power": "ON", "connectivity": "OK", "via": "smartlife"},
                    "post": {"power": "OFF", "connectivity": "OK", "via": "smartlife"}, "result": "off_confirmed"},
        "hum_off_done": True,
        "desk": {"desk_monitor": {"at": "2026-12-10T22:00:20-06:00", "outlet": "Monitor", "pre": "ON", "post": "OFF",
                                  "changed": True, "ok": True},
                 "desk_speakers": {"at": "2026-12-10T23:00:05-06:00", "skipped": "monitor_back_on"}},
        "desk_monitor_done": True, "desk_speakers_done": True,
        "log": [{"at": "2026-12-10T22:00:30-06:00", "msg": SENTINELS[2]}],
    }


def night_humidifier_unreachable() -> dict:
    night = night_ok()
    night["plan"] = {**night["plan"], "evening": "2026-12-09", "bedtime": "2026-12-09T23:00-06:00",
                     "routine_start": "2026-12-09T22:30-06:00", "wake": "2026-12-10T06:00-06:00"}
    night["start"] = {**night["start"], "attempts": 3, "hum_ok": False, "hum_error": "UNREACHABLE:UNREACHABLE",
                      "hum_pre": {"power": "OFF", "connectivity": "UNREACHABLE"},
                      "ac_error": 'NOT_CONFIRMED:{"power": "ON", "detail": "' + SENTINELS[5] + '"}'}
    for key in ("hum_off_at", "hum_off", "hum_off_done", "desk", "desk_monitor_done", "desk_speakers_done"):
        night.pop(key)
    night["log"] = [{"at": "2026-12-09T22:30:00-06:00", "msg": SENTINELS[2] + " humidificador"}]
    return night


def hidro_office() -> dict:
    return {"office": True, "source": "google_calendar", "fails": 0, "pre_on": False,
            "turned_on": [{"at": "2026-12-10T05:00-06:00", "ok": True, "error": None},
                          {"at": "2026-12-10T05:40-06:00", "ok": False, "error": "OFFLINE"},
                          {"at": "2026-12-10T05:45-06:00", "ok": True, "error": None}],
            "off_done": True, "off": {"at": "2026-12-10T06:30-06:00", "ok": True, "error": None}}


def write(folder: Path, name: str, payload: object) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, indent=2)
    (folder / name).write_text(text, encoding="utf-8")


@pytest.fixture()
def ledgers(tmp_path: Path) -> dict[str, Path]:
    wake, nights, hidro = tmp_path / "smart-wake" / "days", tmp_path / "bedroom-ops" / "nights", tmp_path / "hidro"
    write(wake, "2026-12-08.json", wake_snoozed())
    write(wake, "2026-12-09.json", wake_day_off())
    write(wake, "2026-12-10.json", wake_confirmed())
    write(wake, "2026-12-11.json", wake_unconfirmed())
    write(wake, "days-off.json", {"dates": ["2026-12-09"], "note": SENTINELS[4]})
    write(wake, "confirm.token", "not-a-real-token")
    write(nights, "2026-12-09.json", night_humidifier_unreachable())
    write(nights, "2026-12-10.json", night_ok())
    write(hidro, "config.json", {"enabled": True, "device_id": SENTINELS[3], "switch": "switch_1",
                                 "on_at": "05:00", "until": "06:30"})
    write(hidro, "2026-12-10.json", hidro_office())
    write(hidro, "2026-12-11.json", {"office": False, "source": "days_off"})
    return {"wake": wake, "nights": nights, "hidro": hidro}


def adapters(ledgers: dict[str, Path], days: int | None = None):
    return [SmartWakeAdapter(days=days, directory=ledgers["wake"], today=TODAY),
            BedroomOpsAdapter(days=days, directory=ledgers["nights"], today=TODAY),
            HidroAdapter(days=days, directory=ledgers["hidro"], today=TODAY)]


def test_confirmed_wake_counts_attempts_and_minutes():
    e = normalize_wake(date(2026, 12, 10), wake_confirmed())
    assert (e.source, e.domain, e.type, e.source_id) == ("smart_wake", "rutina", "wake", "2026-12-10")
    assert e.ts == datetime(2026, 12, 10, 6, 0, tzinfo=config.TZ)
    assert e.data["minutes_to_confirm"] == 7.5
    assert e.data["confirmed_at"] == "2026-12-10T06:07:30-06:00"
    assert e.data["confirmation_method"] == "bathroom_qr"
    assert e.data["attempts"] == 3
    assert e.data["attempts_by_status"] == {"accepted": 2, "speaker_nonzero_exit": 1}
    assert (e.data["native_alarm_result"], e.data["native_alarm_verified"]) == ("created", True)
    assert (e.data["native_repeats"], e.data["native_repeats_verified"]) == (2, 1)
    assert e.data["reason_type"] == "early_calendar_event" and e.data["volume_restore_ok"] is True
    assert "missing_alert_sent" not in e.data  # without the key nothing is asserted


def test_unconfirmed_wake_has_no_minutes_not_zero():
    e = normalize_wake(date(2026, 12, 11), wake_unconfirmed())
    for key in ("confirmed_at", "minutes_to_confirm", "confirmation_method", "native_repeats",
                "native_repeats_verified"):
        assert key not in e.data
    assert e.data["missing_alert_sent"] is True
    assert e.data["native_alarm_verified"] is False and e.data["native_alarm_error"] == "RuntimeError"
    assert e.data["calendar_status"] == "unavailable"


def test_day_off_and_snooze_keep_the_planned_time():
    off = normalize_wake(date(2026, 12, 9), wake_day_off())
    assert off.data["enabled"] is False and off.data["day_off"] is True
    assert "attempts" not in off.data and "attempts_by_status" not in off.data  # [] is absent, not 0
    snoozed = normalize_wake(date(2026, 12, 8), wake_snoozed())
    assert snoozed.ts == datetime(2026, 12, 8, 6, 0, tzinfo=config.TZ)  # the planned one, not the snooze's
    assert snoozed.data["wake_at"] == "2026-12-08T06:00:00-06:00"
    assert snoozed.data["wake_at_final"] == "2026-12-08T06:30:00-06:00"
    assert snoozed.data["snoozes"] == 1 and snoozed.data["minutes_to_confirm"] == 10.0


@pytest.mark.parametrize("method", ["cancelled_by_diego_whatsapp", "manual_skip_home_office_whatsapp", None])
def test_cancel_or_skip_is_not_time_to_get_up(method):
    doc = {**wake_confirmed(), "confirmed_at": "2026-12-10T05:10:00-06:00", "confirmation_method": method}
    e = normalize_wake(date(2026, 12, 10), doc)
    assert e.data["confirmed_at"] == "2026-12-10T05:10:00-06:00"
    assert e.data.get("confirmation_method") == method
    assert "minutes_to_confirm" not in e.data  # did not get up for the alarm: neither -50 nor 0


def test_bedroom_night_with_unreachable_humidifier():
    e = normalize_night(date(2026, 12, 9), night_humidifier_unreachable())
    assert (e.source, e.type, e.source_id) == ("bedroom_ops", "bedroom_night", "2026-12-09")
    assert e.ts == datetime(2026, 12, 9, 23, 0, tzinfo=config.TZ)
    assert e.data["evening"] == "2026-12-09" and e.data["wake_date"] == "2026-12-10"
    assert e.data["humidifier"] == {"pre": {"power": "OFF", "connectivity": "UNREACHABLE"}, "ok": False,
                                    "error": "UNREACHABLE:UNREACHABLE"}
    # The AC failed on attempt 1 and worked on another: the old error is not stored next to ok=true.
    assert e.data["ac"]["ok"] is True and "error" not in e.data["ac"]
    assert e.data["start_attempts"] == 3
    assert "monitor" not in e.data and "speakers" not in e.data


def test_bedroom_errors_only_when_the_outcome_failed():
    night = night_ok()
    night["start"] = {**night["start"], "ac_ok": False,
                      "ac_error": 'NOT_CONFIRMED:{"power": "ON", "detail": "' + SENTINELS[5] + '"}',
                      "hum_error": "UNREACHABLE:UNREACHABLE"}  # hum_ok is still true: old error
    night["ac_off"] = {"attempts": 4, "error": "TimeoutError"}  # no result: the error is the outcome
    night["hum_off"] = {**night["hum_off"], "attempts": 2, "error": "TimeoutError"}  # then off_confirmed
    e = normalize_night(date(2026, 12, 10), night)
    assert e.data["ac"]["ok"] is False and e.data["ac"]["error"] == "NOT_CONFIRMED"  # only the code
    assert (e.data["ac"]["off_attempts"], e.data["ac"]["off_error"]) == (4, "TimeoutError")
    assert "off_result" not in e.data["ac"]
    hum = e.data["humidifier"]
    assert hum["ok"] is True and "error" not in hum
    assert (hum["off_result"], hum["off_attempts"]) == ("off_confirmed", 2) and "off_error" not in hum
    assert SENTINELS[5] not in json.dumps(e.data)


def test_bedroom_night_full():
    e = normalize_night(date(2026, 12, 10), night_ok())
    assert e.data["bedtime_source"] == "wake_minus_sleep_need" and e.data["wake_source"] == "smart_wake_alarm"
    assert e.data["routine_start"] == "2026-12-10T22:00:00-06:00"
    ac = e.data["ac"]
    assert (ac["ok"], ac["power"], ac["mode"], ac["setpoint"], ac["target_setpoint"]) == (True, "ON", "COOL", 16, 16)
    assert ac["pre"]["setpoint"] == 20
    assert (ac["off_at"], ac["off_result"], ac["off_post_power"]) == ("2026-12-11T03:00:00-06:00", "off_confirmed", "OFF")
    assert e.data["humidifier"]["via"] == "smartlife" and e.data["humidifier"]["off_result"] == "off_confirmed"
    assert e.data["monitor"] == {"at": "2026-12-10T22:00:20-06:00", "ok": True, "changed": True, "pre": "ON",
                                 "post": "OFF"}
    assert e.data["speakers"] == {"at": "2026-12-10T23:00:05-06:00", "skipped": "monitor_back_on"}
    assert "computed_at" not in json.dumps(e.data)


def test_hidro_office_and_non_office_days():
    e = normalize_hidro(date(2026, 12, 10), hidro_office())
    assert (e.source, e.type, e.source_id) == ("hidro", "hidro_morning", "2026-12-10")
    assert e.ts == datetime(2026, 12, 10, 5, 0, tzinfo=config.TZ)
    assert e.data == {"date": "2026-12-10", "office": True, "office_source": "google_calendar", "pump_pre_on": False,
                      "pump_on_requests": 3, "pump_on_ok": 2, "pump_on_errors": ["OFFLINE"],
                      "first_on_at": "2026-12-10T05:00:00-06:00", "last_on_at": "2026-12-10T05:45:00-06:00",
                      "state_read_fail_streak": 0, "pump_off_at": "2026-12-10T06:30:00-06:00",
                      "pump_off_result": "off_confirmed"}
    off = normalize_hidro(date(2026, 12, 11), {"office": False, "source": "days_off"})
    assert off.data == {"date": "2026-12-11", "office": False, "office_source": "days_off"}
    assert off.ts == datetime(2026, 12, 11, tzinfo=config.TZ)
    assert normalize_hidro(date(2026, 12, 12), {"office": None, "source": "none"}).data == {
        "date": "2026-12-12", "office_source": "none"}  # no calendar: neither yes nor no
    assert normalize_hidro(date(2026, 12, 12), {}) is None
    skipped = normalize_hidro(date(2026, 12, 12), {"office": True, "source": "google_calendar", "pre_on": True,
                                                   "off": {"at": "2026-12-12T06:30-06:00",
                                                           "skipped": "was_already_on_or_not_started"}})
    assert skipped.data["pump_off_result"] == "was_already_on_or_not_started"
    assert "pump_on_requests" not in skipped.data and "first_on_at" not in skipped.data


def test_free_text_and_config_never_enter(ledgers):
    events = [e for a in adapters(ledgers) for e in a.events()]
    assert sorted((e.source, e.source_id) for e in events) == [
        ("bedroom_ops", "2026-12-09"), ("bedroom_ops", "2026-12-10"), ("hidro", "2026-12-10"), ("hidro", "2026-12-11"),
        ("smart_wake", "2026-12-08"), ("smart_wake", "2026-12-09"), ("smart_wake", "2026-12-10"),
        ("smart_wake", "2026-12-11")]
    dumped = json.dumps([e.data for e in events]) + json.dumps([e.provenance for e in events])
    for sentinel in (*SENTINELS, "not-a-real-token", "device_id", "\"log\"", "first_event_summary", "ALEXA TEST"):
        assert sentinel not in dumped


def test_malformed_files_are_skipped_counted_or_fatal(ledgers):
    write(ledgers["wake"], "2026-12-07.json", "{not json")
    write(ledgers["wake"], "2026-12-06.json", "[1, 2]")
    write(ledgers["wake"], "2026-12-05.json.tmp", "{half")  # half-done atomic write: not even looked at
    adapter = SmartWakeAdapter(days=None, directory=ledgers["wake"], today=TODAY)
    assert len(list(adapter.events())) == 4
    assert adapter.skipped_files == ["2026-12-06.json", "2026-12-07.json"]
    assert len(list(adapter.events())) == 4 and len(adapter.skipped_files) == 2  # deterministic
    broken = ledgers["wake"].parent / "broken"
    write(broken, "2026-12-10.json", "{")
    with pytest.raises(LedgerUnreadable):
        list(SmartWakeAdapter(days=None, directory=broken, today=TODAY).events())
    with pytest.raises(FileNotFoundError):
        list(HidroAdapter(days=None, directory=ledgers["hidro"] / "missing", today=TODAY).events())
    empty = ledgers["hidro"].parent / "empty"
    empty.mkdir()
    assert list(HidroAdapter(days=None, directory=empty, today=TODAY).events()) == []


def test_nan_inf_and_wrong_types_are_absent_not_zero(tmp_path):
    # json.loads accepts NaN/Infinity; canonical_json (allow_nan=False) would reject them when storing.
    write(tmp_path / "hidro", "2026-12-10.json", '{"office": true, "source": "google_calendar", "fails": NaN, '
                                                 '"pre_on": false, "turned_on": "x", "off": []}')
    write(tmp_path / "hidro", "2026-12-11.json", '{"fails": Infinity, "turned_on": {"at": 1}, "office": "yes"}')
    write(tmp_path / "nights", "2026-12-10.json", json.dumps({
        "plan": [], "start": {"attempts": float("-inf"), "ac_ok": "yes", "hum_pre": "OFF",
                              "ac_post": {"power": "ON", "setpoint": float("inf")}},
        "ac_expected": {"setpoint": float("nan"), "mode": ["COOL"]}, "ac_off": "x", "desk": [1]}))
    write(tmp_path / "days", "2026-12-10.json", '{"enabled": true, "wake_at": 5, "attempts": {"a": 1}, '
                                                '"native_repeats": "x", "snoozes": [1], "reason": "early", '
                                                '"native_alarm": [], "confirmed_at": NaN}')
    hidro = HidroAdapter(days=None, directory=tmp_path / "hidro", today=TODAY)
    events = list(hidro.events())
    assert [e.data for e in events] == [{"date": "2026-12-10", "office": True, "office_source": "google_calendar",
                                         "pump_pre_on": False}]
    assert events[0].ts == datetime(2026, 12, 10, tzinfo=config.TZ) and hidro.skipped_files == []
    night = list(BedroomOpsAdapter(days=None, directory=tmp_path / "nights", today=TODAY).events())
    assert [(e.ts, e.data) for e in night] == [(datetime(2026, 12, 10, tzinfo=config.TZ),
                                                {"evening": "2026-12-10", "ac": {"power": "ON"}})]
    wake = list(SmartWakeAdapter(days=None, directory=tmp_path / "days", today=TODAY).events())
    assert [(e.ts, e.data) for e in wake] == [(datetime(2026, 12, 10, tzinfo=config.TZ),
                                               {"date": "2026-12-10", "enabled": True})]
    for e in events + night + wake:
        assert e.data_hash  # serializes as canonical JSON


def test_pathological_files_are_skipped_not_fatal(tmp_path, monkeypatch):
    folder = tmp_path / "hidro"
    write(folder, "2026-12-08.json", '{"a": ' + "[" * 200_000 + "]" * 200_000 + "}")  # RecursionError while parsing
    write(folder, "2026-12-09.json", '{"office": true, "source": "google_calendar", "fails": 1' + "0" * 400 + ", "
                                     '"turned_on": [{"at": "0001-01-01T00:00+01:00", "ok": true}, '
                                     '{"at": "9999-12-31T23:59-12:00", "ok": false, "error": "OFFLINE"}]}')
    write(folder, "2026-12-10.json", hidro_office())
    write(folder, "2026-12-11.json", {"office": False, "source": "days_off"})
    adapter = HidroAdapter(days=None, directory=folder, today=TODAY)
    events = {e.source_id: e for e in adapter.events()}
    assert adapter.skipped_files == ["2026-12-08.json"]
    # Huge integer and out-of-range dates: the key is missing (not 0) and the event remains.
    assert events["2026-12-09"].data == {"date": "2026-12-09", "office": True, "office_source": "google_calendar",
                                         "pump_on_requests": 2, "pump_on_ok": 1, "pump_on_errors": ["OFFLINE"]}
    assert events["2026-12-09"].ts == datetime(2026, 12, 9, tzinfo=config.TZ)
    assert set(events) == {"2026-12-09", "2026-12-10", "2026-12-11"}
    # If the normalizer trips on an impossible value, that file is skipped, not the run.
    real = routines.normalize_hidro

    def explode(day, doc):
        if day == date(2026, 12, 10):
            raise OverflowError("synthetic")
        return real(day, doc)

    monkeypatch.setattr(routines, "normalize_hidro", explode)
    assert sorted(e.source_id for e in adapter.events()) == ["2026-12-09", "2026-12-11"]
    assert adapter.skipped_files == ["2026-12-08.json", "2026-12-10.json"]
    def always(day, doc):
        raise RecursionError

    monkeypatch.setattr(routines, "normalize_hidro", always)
    with pytest.raises(LedgerUnreadable):
        list(adapter.events())


def test_window_by_file_date(ledgers):
    wake = SmartWakeAdapter(days=2, directory=ledgers["wake"], today=TODAY)
    assert [e.source_id for e in wake.events()] == ["2026-12-10", "2026-12-11"]
    assert wake.window() == (datetime(2026, 12, 10, tzinfo=config.TZ), None)
    assert SmartWakeAdapter(days=None, directory=ledgers["wake"]).window() == (None, None)


def test_default_directories_follow_module_constants(ledgers, monkeypatch):
    monkeypatch.setattr(routines, "HIDRO_DIR", ledgers["hidro"])
    assert HidroAdapter(days=None).directory == ledgers["hidro"]
    assert routines.SMART_WAKE_DAYS == config.HOME / ".hermes" / "state" / "smart-wake" / "days"


def _fingerprint(folder: Path) -> dict[str, tuple[str, int]]:
    return {p.name: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns) for p in folder.iterdir()}


def test_runs_are_idempotent_and_read_only(dsns, ledgers):
    before = {k: _fingerprint(v) for k, v in ledgers.items()}
    with db.connect("dos_writer") as conn:
        first = [a.run(conn) for a in adapters(ledgers)]
        again = [a.run(conn) for a in adapters(ledgers)]
    assert [(s.seen, s.inserted) for s in first] == [(4, 4), (2, 2), (2, 2)]
    assert [(s.inserted, s.updated, s.unchanged) for s in again] == [(0, 0, 4), (0, 0, 2), (0, 0, 2)]
    assert {k: _fingerprint(v) for k, v in ledgers.items()} == before  # nothing was written or touched
    # Today still changes: Diego confirms late. The row is updated; the ts (planned time) does not move.
    write(ledgers["wake"], "2026-12-11.json", {**wake_unconfirmed(), "confirmed_at": "2026-12-11T06:20:00-06:00",
                                               "confirmation_method": "bathroom_qr"})
    # Hermes prunes by retention: a file that disappears is not deleted in Diego OS.
    (ledgers["hidro"] / "2026-12-10.json").unlink()
    with db.connect("dos_writer") as conn:
        wake, _, hidro = [a.run(conn) for a in adapters(ledgers)]
        rows = conn.execute("SELECT source, ts, data, deleted_at FROM events ORDER BY source, source_id").fetchall()
        status = conn.execute("SELECT source, status, domain FROM sources WHERE domain = 'rutina' "
                              "ORDER BY source").fetchall()
    assert (wake.inserted, wake.updated, wake.unchanged) == (0, 1, 3)
    assert (hidro.seen, hidro.deleted) == (1, 0)
    assert len(rows) == 8 and all(r[3] is None for r in rows)
    today = next(r for r in rows if r[0] == "smart_wake" and r[2]["date"] == "2026-12-11")
    assert today[1] == datetime(2026, 12, 11, 6, 0, tzinfo=config.TZ) and today[2]["minutes_to_confirm"] == 20.0
    assert status == [("bedroom_ops", "ok", "rutina"), ("hidro", "ok", "rutina"), ("smart_wake", "ok", "rutina")]


def test_unreadable_run_is_recorded(dsns, tmp_path):
    write(tmp_path / "days", "2026-12-10.json", "{")
    with db.connect("dos_writer") as conn, pytest.raises(LedgerUnreadable):
        SmartWakeAdapter(days=None, directory=tmp_path / "days", today=TODAY).run(conn)
    with db.connect("dos_reader") as conn:
        assert conn.execute("SELECT status, error_class FROM adapter_runs").fetchone() == (
            "failed", "LedgerUnreadable")
        assert conn.execute("SELECT count(*) FROM events").fetchone()[0] == 0
