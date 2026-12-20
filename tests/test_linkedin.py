"""linkedin adapter: KPIs per day, absent ≠ zero, no free text, unreadable files, idempotency and regeneration."""

from __future__ import annotations

import hashlib
import json
from datetime import date, datetime
from pathlib import Path

import pytest

from diego_os import config, db
from diego_os.adapters import linkedin
from diego_os.adapters.linkedin import LinkedinAdapter, LinkedinUnreadable, normalize_day

# Synthetic data (not Diego's). The sentinels mimic free text and slugs that must never get in.
SLUGS = ("sentinel-slug-ana-perez-2026-12-09", "sentinel-slug-post-retiva-launch")
SENTINELS = ("SENTINEL alert: 4/6 artifacts <7d have NO snapshot", "SENTINEL method interpolated text",
             "LinkedIn card: SENTINEL 90-day total (measured on /analytics/profile-views/)",
             "SENTINEL notes free text", "SENTINEL plan text")
TODAY = date(2026, 12, 11)
GROWTH = ("interactions", "impressions")


def kpi_doc(day: str, generated_at: str) -> dict:
    """Same schema as kpi_daily.py build()."""
    return {
        "date": day,
        "generated_at": generated_at,
        "day": {"interactions": 14, "impressions": 2310, "messages": 2, "profile_viewers": 3},
        "rolling_7d": {"interactions": 97, "impressions": 15400, "messages": 9, "profile_viewers": 21},
        "vs_target": {"interactions": {"target": 12, "actual": 14, "ratio": 1.17},
                      "impressions": {"target": 2000, "actual": 2310, "ratio": 1.16},
                      "messages": {"target": 2, "actual": 2, "ratio": 1.0},
                      "profile_viewers": {"target": 0, "actual": 3, "ratio": None}},  # target 0: no ratio
        "profile": {"level": 412, "window": SENTINELS[2], "measured_at": f"{day}T19:06:31-06:00",
                    "measured_today": True, "change_1d": 3, "change_7d": 21, "followers": 1530,
                    "search_appearances": 88},
        "messages_detail": {"inbound": 2, "people": 1},
        "output_day": {"comments_sent": 9, "thread_replies": 2, "posts_published": 1, "dms_sent": 3,
                       "invites_sent": 5, "catchup_actions": 0},
        "output_7d": {"comments_sent": 61, "thread_replies": 11, "posts_published": 3, "dms_sent": 17,
                      "invites_sent": 30, "catchup_actions": 4},
        "coverage": {"artifacts_7d": 31, "unmeasured": 0, "stale_24h": 2, "unmeasured_slugs": []},
        "alerts": [SENTINELS[0]],
        "method": SENTINELS[1],
    }


def kpi_null_profile(day: str, generated_at: str) -> dict:
    """No profile reading at all: kpi_daily.py writes None in the whole block and there is no profile target."""
    doc = kpi_doc(day, generated_at)
    doc["day"]["profile_viewers"] = None
    doc["rolling_7d"]["profile_viewers"] = None
    doc["vs_target"].pop("profile_viewers")
    doc["profile"] = {"level": None, "window": SENTINELS[2], "measured_at": None, "measured_today": False,
                      "change_1d": None, "change_7d": None, "followers": None, "search_appearances": None}
    doc["alerts"].append("Profile viewers not measured today (R17 / profile snapshot missing).")
    return doc


def kpi_unmeasured(day: str, generated_at: str) -> dict:
    doc = kpi_doc(day, generated_at)
    doc["day"].update({"interactions": 1, "impressions": 40})
    doc["coverage"] = {"artifacts_7d": 6, "unmeasured": 4, "stale_24h": 1, "unmeasured_slugs": list(SLUGS)}
    doc["alerts"] = [SENTINELS[0], f"{SLUGS[0]} not snapshotted"]
    return doc


def kpi_blind(day: str, generated_at: str) -> dict:
    """Like a real day: no artifact <7d had a snapshot; kpi_daily.py left the series flat → 0 and 0."""
    doc = kpi_doc(day, generated_at)
    doc["day"].update({"interactions": 0, "impressions": 0})
    doc["vs_target"]["interactions"].update({"actual": 0, "ratio": 0.0})
    doc["vs_target"]["impressions"].update({"actual": 0, "ratio": 0.0})
    doc["coverage"] = {"artifacts_7d": 5, "unmeasured": 2, "stale_24h": 3, "unmeasured_slugs": list(SLUGS)}
    doc["alerts"] = [SENTINELS[0], "3 artifacts <7d not snapshotted in 24h — today's growth held flat."]
    return doc


def write(folder: Path, name: str, payload: object) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, indent=2)
    (folder / name).write_text(text, encoding="utf-8")


@pytest.fixture()
def days_dir(tmp_path: Path) -> Path:
    root = tmp_path / "metrics" / "days"
    write(root / "2026-12-04", "kpi.json", kpi_blind("2026-12-04", "2026-12-05T07:30:02-06:00"))  # unmeasured 0
    write(root / "2026-12-05", "kpi.json", {"date": "2026-12-05", "generated_at": "2026-12-06T07:30:00-06:00",
                                            "alerts": [SENTINELS[0]], "method": SENTINELS[1]})  # no values
    write(root / "2026-12-06", "notes.md", SENTINELS[3])  # the Director did not run kpi_daily.py: missing
    write(root / "2026-12-06", "plan.json", {"kpi_targets": {"impressions": 2000}, "why": SENTINELS[4]})
    write(root / "2026-12-07", "kpi.json", kpi_doc("2026-12-07", "2026-12-08T07:30:12-06:00"))
    write(root / "2026-12-07", "plan.md", SENTINELS[4])
    write(root / "2026-12-07", "ticks.jsonl", json.dumps({"msg": SENTINELS[3]}) + "\n")
    write(root / "2026-12-08", "kpi.json", kpi_null_profile("2026-12-08", "2026-12-09T07:30:09-06:00"))
    write(root / "2026-12-09", "kpi.json", kpi_unmeasured("2026-12-09", "2026-12-10T07:30:10-06:00"))
    write(root / "2026-12-10", "kpi.json", "{not json")  # half-written
    write(root / "2026-12-11", "kpi.json", kpi_doc("2026-12-11", "2026-12-11T07:30:05-06:00"))  # partial day
    write(root, "README.md", SENTINELS[3])
    write(root / "weekly", "kpi.json", kpi_doc("2026-12-07", "2026-12-08T07:30:00-06:00"))  # not a day
    return root


def by_day(events) -> dict[str, object]:
    return {e.source_id: e for e in events}


def test_full_day_maps_every_number_and_nothing_else(days_dir):
    adapter = LinkedinAdapter(days=None, directory=days_dir, today=TODAY)
    events = by_day(adapter.events())
    assert sorted(events) == ["2026-12-04", "2026-12-07", "2026-12-08", "2026-12-09", "2026-12-11"]
    e = events["2026-12-07"]
    assert (e.source, e.domain, e.type) == ("linkedin", "social", "linkedin_day")
    assert e.ts == datetime(2026, 12, 7, tzinfo=config.TZ)
    assert e.data == {
        "date": "2026-12-07", "generated_at": "2026-12-08T07:30:12-06:00", "partial_day": False,
        "interactions": 14, "impressions": 2310, "messages_inbound": 2, "messages_inbound_people": 1,
        "followers": 1530, "search_appearances_card_level": 88, "profile_viewers_card_level": 412,
        "profile_viewers_card_change_1d": 3, "profile_viewers_card_change_7d": 21,
        "profile_measured_at": "2026-12-07T19:06:31-06:00", "profile_measured_today": True,
        "output": {"comments_sent": 9, "thread_replies": 2, "posts_published": 1, "dms_sent": 3,
                   "invites_sent": 5, "catchup_actions": 0},  # 0 counted by kpi_daily.py: it does get in
        "targets": {"interactions": 12, "impressions": 2000, "messages_inbound": 2,
                    "profile_viewers_card_change_1d": 0},
        "target_ratios": {"interactions": 1.17, "impressions": 1.16, "messages_inbound": 1.0},
        "coverage": {"artifacts_7d": 31, "unmeasured": 0, "stale_24h": 2},
    }
    assert events["2026-12-11"].data["partial_day"] is True  # generated at 07:30 the same day
    assert events["2026-12-11"].ts == datetime(2026, 12, 11, tzinfo=config.TZ)


def test_zero_growth_without_a_fresh_snapshot_is_absent_not_zero(days_dir):
    # Closed day on which no artifact <7d had a snapshot: kpi_daily.py writes 0 and 0 ("flat"), not measured.
    e = by_day(LinkedinAdapter(days=None, directory=days_dir, today=TODAY).events())["2026-12-04"]
    for key in GROWTH:
        assert key not in e.data and key not in e.data["target_ratios"]  # nor its 0.0 ratio
    assert e.data["partial_day"] is False
    assert e.data["coverage"] == {"artifacts_7d": 5, "unmeasured": 2, "stale_24h": 3}  # the blind spot is visible
    assert e.data["targets"]["impressions"] == 2000 and e.data["target_ratios"] == {"messages_inbound": 1.0}
    assert e.data["followers"] == 1530 and e.data["output"]["comments_sent"] == 9  # the rest was measured

    def growth(doc: dict) -> dict:
        event = normalize_day(date(2026, 12, 4), doc)
        return {key: event.data.get(key, "absent") for key in GROWTH}

    # With a fresh artifact the 0 is data: there was a snapshot and it did not grow.
    fresh = kpi_blind("2026-12-04", "2026-12-05T07:30:02-06:00")
    fresh["coverage"]["stale_24h"] = 2
    assert growth(fresh) == {"interactions": 0, "impressions": 0}
    assert normalize_day(date(2026, 12, 4), fresh).data["target_ratios"]["impressions"] == 0.0
    # Partial day: before closing, a 0 means "no snapshot yet", even if there are fresh artifacts from the day before.
    assert growth({**fresh, "generated_at": "2026-12-04T23:15:00-06:00"}) == {"interactions": "absent",
                                                                               "impressions": "absent"}
    # Without full coverage, without artifacts <7d or without generated_at there is nothing to prove the 0.
    assert growth({**fresh, "coverage": {"artifacts_7d": 5, "unmeasured": 0}})["impressions"] == "absent"
    assert growth({**fresh, "coverage": {"artifacts_7d": 0, "unmeasured": 0, "stale_24h": 0}}) == {
        "interactions": "absent", "impressions": "absent"}
    assert growth({**fresh, "generated_at": None})["interactions"] == "absent"
    # A positive number was measured (something had a snapshot); undercounted, and the coverage says so.
    blind_positive = kpi_blind("2026-12-04", "2026-12-05T07:30:02-06:00")
    blind_positive["day"].update({"interactions": 0, "impressions": 37})
    assert growth(blind_positive) == {"interactions": "absent", "impressions": 37}


def test_null_profile_is_absent_not_zero(days_dir):
    e = by_day(LinkedinAdapter(days=None, directory=days_dir, today=TODAY).events())["2026-12-08"]
    for key in ("followers", "search_appearances_card_level", "profile_viewers_card_level",
                "profile_viewers_card_change_1d", "profile_viewers_card_change_7d", "profile_measured_at"):
        assert key not in e.data
    assert e.data["profile_measured_today"] is False  # this is stated: the profile was not read that day
    assert "profile_viewers_card_change_1d" not in e.data["targets"]
    assert e.data["impressions"] == 2310 and e.data["coverage"]["unmeasured"] == 0


def test_profile_reading_from_another_day_is_not_carried_forward():
    # With no reading that day, kpi_daily.py carries the previous night's forward: that level is from the day before.
    doc = kpi_doc("2026-12-08", "2026-12-09T07:30:00-06:00")
    doc["day"]["profile_viewers"] = None
    doc["profile"].update({"measured_at": "2026-12-07T19:06:31-06:00", "measured_today": False, "change_1d": None})
    e = normalize_day(date(2026, 12, 8), doc)
    assert e.data["profile_measured_today"] is False
    for key in ("followers", "search_appearances_card_level", "profile_viewers_card_level",
                "profile_viewers_card_change_1d", "profile_viewers_card_change_7d", "profile_measured_at"):
        assert key not in e.data
    assert e.data["impressions"] == 2310  # the rest of the day is not lost
    # Decided by the local time of the reading, not by the flag: 23:59 local on the 8th (05:59Z on the 9th) is the 8th.
    doc["profile"].update({"measured_at": "2026-12-09T05:59:00Z", "measured_today": False})
    e = normalize_day(date(2026, 12, 8), doc)
    assert (e.data["followers"], e.data["profile_measured_today"]) == (1530, True)
    assert e.data["profile_measured_at"] == "2026-12-08T23:59:00-06:00"
    doc["profile"].update({"measured_at": "2026-12-09T06:00:00Z", "measured_today": True})  # already the 9th
    e = normalize_day(date(2026, 12, 8), doc)
    assert "followers" not in e.data and e.data["profile_measured_today"] is False


def test_unmeasured_artifacts_are_a_visible_blind_spot(days_dir):
    e = by_day(LinkedinAdapter(days=None, directory=days_dir, today=TODAY).events())["2026-12-09"]
    assert e.data["coverage"] == {"artifacts_7d": 6, "unmeasured": 4, "stale_24h": 1}
    assert (e.data["impressions"], e.data["interactions"]) == (40, 1)  # undercounted: the coverage says so


def test_partial_day_uses_the_local_day_boundary():
    def partial(generated_at: str) -> bool:
        return normalize_day(date(2026, 12, 11), kpi_doc("2026-12-11", generated_at)).data["partial_day"]

    # The 23:15 local close is already another day in UTC: it is still partial.
    assert partial("2026-12-11T23:15:08-06:00") is True
    assert partial("2026-12-12T05:15:08Z") is True
    assert partial("2026-12-11T23:59:59-06:00") is True
    assert partial("2026-12-12T00:00:00-06:00") is False
    assert partial("2026-12-12T06:00:00Z") is False  # exact local midnight: the day is closed


def test_free_text_slugs_alerts_and_method_never_enter(days_dir, monkeypatch):
    opened: list[str] = []
    real = Path.read_bytes

    def spy(self: Path) -> bytes:
        opened.append(self.name)
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", spy)
    events = list(LinkedinAdapter(days=None, directory=days_dir, today=TODAY).events())
    assert opened and set(opened) == {"kpi.json"}  # never notes.md, plan.*, ticks.jsonl or README
    dumped = json.dumps([e.data for e in events]) + json.dumps([e.provenance for e in events])
    for needle in (*SLUGS, *SENTINELS, "SENTINEL", "unmeasured_slugs", "alerts", "method", "rolling_7d",
                   "output_7d", "analytics", "snapshot missing", "held flat"):
        assert needle not in dumped
    # Numeric fields with text, lists or dicts (people names, slugs) do not get in, not even as a count.
    names = ["SENTINEL Ana Pérez", SLUGS[0]]
    doc = kpi_doc("2026-12-07", "2026-12-08T07:30:00-06:00")
    doc["messages_detail"] = {"inbound": 2, "people": names}
    doc["profile"].update({"followers": SLUGS[1], "level": {"name": names[0]}, "change_7d": names})
    doc["output_day"]["comments_sent"] = [SLUGS[0]]
    doc["coverage"].update({"unmeasured": SLUGS[0], "stale_24h": {"slug": SLUGS[1]}})
    doc["vs_target"]["impressions"] = {"target": names[0], "ratio": SLUGS[0]}
    e = normalize_day(date(2026, 12, 7), doc)
    for key in ("messages_inbound_people", "followers", "profile_viewers_card_level",
                "profile_viewers_card_change_7d"):
        assert key not in e.data
    assert "comments_sent" not in e.data["output"] and e.data["coverage"] == {"artifacts_7d": 31}
    assert "impressions" not in e.data["targets"] and "impressions" not in e.data["target_ratios"]
    dumped = json.dumps(e.data) + json.dumps(e.provenance)
    assert "SENTINEL" not in dumped and not any(slug in dumped for slug in SLUGS)
    # The window label only gets in when shaped like a window; a slug that "looks like an enum" does not.
    for window, expected in (("90d", "90d"), ("ana-perez-123", None), ("last_90_days", None), (SLUGS[0], None)):
        doc = kpi_doc("2026-12-07", "2026-12-08T07:30:00-06:00")
        doc["profile"]["window"] = window
        assert normalize_day(date(2026, 12, 7), doc).data.get("profile_viewers_card_window") == expected


def test_nan_inf_and_wrong_types_are_absent_not_zero():
    raw = ('{"date": "2026-12-07", "generated_at": "2026-12-08T07:30", '
           '"day": {"interactions": NaN, "impressions": Infinity, "messages": true, "profile_viewers": "3"}, '
           '"profile": {"followers": 1530.5, "level": -1, "change_1d": -2, "change_7d": 4.0, '
           '"search_appearances": 1' + "0" * 400 + ', "measured_at": "2026-12-07T19:00:00-06:00", '
           '"measured_today": "yes"}, '
           '"messages_detail": [], "vs_target": {"impressions": {"target": "2000"}, '
           '"messages": {"target": 2, "ratio": NaN}, "made_up_kpi": {"target": 5}}, '
           '"output_day": {"comments_sent": "9", "dms_sent": 3.0, "posts_published": -Infinity}, '
           '"coverage": {"artifacts_7d": null, "unmeasured": 2.5, "stale_24h": 0}}')
    e = normalize_day(date(2026, 12, 7), json.loads(raw))
    # generated_at without offset is absent: no partial_day either.
    assert e.data == {"date": "2026-12-07", "profile_viewers_card_change_1d": -2,
                      "profile_viewers_card_change_7d": 4, "profile_measured_at": "2026-12-07T19:00:00-06:00",
                      "profile_measured_today": True, "targets": {"messages_inbound": 2},
                      "output": {"dms_sent": 3}, "coverage": {"stale_24h": 0}}
    assert e.data_hash  # serializes as canonical JSON
    # Unreadable reading time: unknown which day the level is from, or whether it was measured.
    unknown = {"date": "2026-12-07", "profile": {"measured_at": "yesterday", "measured_today": True,
                                                 "followers": 1530}, "day": {"messages": 1}}
    assert normalize_day(date(2026, 12, 7), unknown).data == {"date": "2026-12-07", "messages_inbound": 1}
    only_meta = {"date": "2026-12-07", "generated_at": "2026-12-08T07:30:00-06:00",
                 "profile": {"measured_today": False, "window": "90d", "measured_at": "2026-12-07T19:00:00-06:00"},
                 "day": {"impressions": None}, "output_day": {}, "coverage": {"unmeasured_slugs": list(SLUGS)}}
    assert normalize_day(date(2026, 12, 7), only_meta) is None  # no value at all, no event


def test_missing_and_malformed_days_are_skipped_and_counted(days_dir):
    write(days_dir / "2026-11-30", "kpi.json", [1, 2])
    write(days_dir / "2026-12-03", "kpi.json", kpi_doc("2026-12-02", "2026-12-03T07:30:00-06:00"))  # another date
    write(days_dir / "2026-12-02", "kpi.json", '{"day": ' + "[" * 200_000 + "]" * 200_000 + "}")
    write(days_dir / "2026-12-01", "kpi.json.tmp", "{half")  # not even looked at
    write(days_dir / "2026-13-45", "kpi.json", kpi_doc("2026-13-45", "x"))  # not a date
    # Valid JSON but > 1 MiB: not loaded.
    big = json.dumps(kpi_doc("2026-11-29", "2026-11-30T07:30:00-06:00")) + " " * linkedin.MAX_FILE_BYTES
    write(days_dir / "2026-11-29", "kpi.json", big)
    adapter = LinkedinAdapter(days=None, directory=days_dir, today=TODAY)
    assert len(list(adapter.events())) == 5
    assert adapter.missing_days == ["2026-12-01", "2026-12-06"]
    assert adapter.malformed_days == ["2026-11-29", "2026-11-30", "2026-12-02", "2026-12-03", "2026-12-10"]
    assert adapter.skipped_days == ["2026-11-29", "2026-11-30", "2026-12-01", "2026-12-02", "2026-12-03",
                                    "2026-12-06", "2026-12-10"]
    assert len(list(adapter.events())) == 5 and len(adapter.skipped_days) == 7  # deterministic


def test_unreadable_window_and_missing_folder_fail(days_dir, tmp_path):
    with pytest.raises(FileNotFoundError) as missing:
        list(LinkedinAdapter(days=None, directory=tmp_path / "nope", today=TODAY).events())
    assert "nope" in str(missing.value) and str(tmp_path) not in str(missing.value)  # without the full path
    broken = tmp_path / "broken"
    write(broken / "2026-12-10", "kpi.json", "{")
    write(broken / "2026-12-11", "notes.md", SENTINELS[3])
    with pytest.raises(LinkedinUnreadable):
        list(LinkedinAdapter(days=None, directory=broken, today=TODAY).events())
    (tmp_path / "empty").mkdir()
    with pytest.raises(LinkedinUnreadable):
        list(LinkedinAdapter(days=None, directory=tmp_path / "empty", today=TODAY).events())
    # Only the bad day in the window: it also fails, even if there are good days outside it.
    with pytest.raises(LinkedinUnreadable):
        list(LinkedinAdapter(days=1, directory=days_dir, today=date(2026, 12, 10)).events())
    # A file with only text (readable, no values) is not a failure: there is just no event.
    assert list(LinkedinAdapter(days=1, directory=days_dir, today=date(2026, 12, 5)).events()) == []


def test_window_by_folder_date(days_dir):
    write(days_dir / "2026-12-12", "kpi.json", kpi_doc("2026-12-12", "2026-12-12T07:30:00-06:00"))  # future
    adapter = LinkedinAdapter(days=3, directory=days_dir, today=TODAY)
    assert [e.source_id for e in adapter.events()] == ["2026-12-09", "2026-12-11"]
    assert adapter.malformed_days == ["2026-12-10"] and adapter.missing_days == []
    assert adapter.window() == (datetime(2026, 12, 9, tzinfo=config.TZ), datetime(2026, 12, 12, tzinfo=config.TZ))
    assert LinkedinAdapter(days=None, directory=days_dir).window() == (None, None)
    assert "2026-12-12" not in [e.source_id for e in LinkedinAdapter(days=None, directory=days_dir,
                                                                      today=TODAY).events()]


def test_default_directory_follows_module_constant(days_dir, monkeypatch):
    assert linkedin.DAYS_DIR == config.HOME / "linkedin" / "metrics" / "days"
    assert linkedin.DEFAULT_DAYS == 14 and LinkedinAdapter().days == 14
    monkeypatch.setattr(linkedin, "DAYS_DIR", days_dir)
    assert LinkedinAdapter(days=None).directory == days_dir


def _fingerprint(root: Path) -> dict[str, tuple[str, int]]:
    return {str(p.relative_to(root)): (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
            for p in sorted(root.rglob("*")) if p.is_file()}


def _row(conn, source_id: str):
    return conn.execute("SELECT ts, data FROM events WHERE source = 'linkedin' AND source_id = %s",
                        (source_id,)).fetchone()


def test_runs_are_idempotent_read_only_and_follow_regeneration(dsns, days_dir):
    before = _fingerprint(days_dir)
    with db.connect("dos_writer") as conn:
        first = LinkedinAdapter(days=None, directory=days_dir, today=TODAY).run(conn)
        again = LinkedinAdapter(days=None, directory=days_dir, today=TODAY).run(conn)
    assert (first.seen, first.inserted, first.updated) == (5, 5, 0)
    assert (again.inserted, again.updated, again.unchanged) == (0, 0, 5)
    assert _fingerprint(days_dir) == before  # nothing was written, touched or created
    # The 23:15 close regenerates the day: same event, new numbers, the ts does not move, still partial.
    close = kpi_doc("2026-12-11", "2026-12-11T23:15:08-06:00")
    close["day"].update({"interactions": 31, "impressions": 5120})
    write(days_dir / "2026-12-11", "kpi.json", close)
    with db.connect("dos_writer") as conn:
        regen = LinkedinAdapter(days=None, directory=days_dir, today=TODAY).run(conn)
        ts, data = _row(conn, "2026-12-11")
    assert (regen.inserted, regen.updated, regen.unchanged) == (0, 1, 4)
    assert ts == datetime(2026, 12, 11, tzinfo=config.TZ)
    assert (data["interactions"], data["partial_day"], data["generated_at"]) == (31, True, "2026-12-11T23:15:08-06:00")
    # The next day's opening closes it; and a folder that disappears is not a deletion.
    final = {**close, "generated_at": "2026-12-12T07:30:04-06:00"}
    write(days_dir / "2026-12-11", "kpi.json", final)
    for path in (days_dir / "2026-12-07").iterdir():
        path.unlink()
    (days_dir / "2026-12-07").rmdir()
    with db.connect("dos_writer") as conn:
        closed = LinkedinAdapter(days=None, directory=days_dir, today=date(2026, 12, 12)).run(conn)
        rows = conn.execute("SELECT source_id, ts, data, deleted_at FROM events WHERE source = 'linkedin' "
                            "ORDER BY source_id").fetchall()
        status = conn.execute("SELECT domain, status, last_event_ts FROM sources WHERE source = 'linkedin'").fetchone()
    assert (closed.seen, closed.inserted, closed.updated, closed.unchanged, closed.deleted) == (4, 0, 1, 3, 0)
    assert [r[0] for r in rows] == ["2026-12-04", "2026-12-07", "2026-12-08", "2026-12-09", "2026-12-11"]
    assert all(r[3] is None for r in rows)
    assert not any(key in rows[0][2] for key in GROWTH)  # the unmeasured 0 did not reach the db either
    today = rows[-1]
    assert today[1] == datetime(2026, 12, 11, tzinfo=config.TZ)
    assert (today[2]["interactions"], today[2]["impressions"], today[2]["partial_day"]) == (31, 5120, False)
    assert today[2]["generated_at"] == "2026-12-12T07:30:04-06:00"
    assert status == ("social", "ok", datetime(2026, 12, 11, tzinfo=config.TZ))
