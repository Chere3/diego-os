"""Tivra history adapter: one `attention_day` event per day, aggregates only, gaps are not zeros."""

from __future__ import annotations

import json
import urllib.error
from datetime import date, datetime, timedelta
from typing import Any

import pytest

from diego_os import attention, config, db
from diego_os.adapters import ADAPTERS
from diego_os.adapters import tivra as adapter_mod
from diego_os.adapters.tivra import TivraAdapter, TivraReadError, normalize
from tests.seed import seed
from tests.test_attention import HI, LO, block, ms, span

TODAY = date(2026, 12, 20)
NOON_TODAY = int(datetime(2026, 12, 20, 12, 0, tzinfo=config.TZ).timestamp() * 1000)
SECRETS = ("SECRET-APP", "secret-host.example", "SECRET-TITLE")


def day_summary_like() -> dict[str, Any]:
    """What attention.day_summary returns, built from the real summarize/ledger on spans that carry sentinels."""
    spans = [span((9, 0), (9, 30), captured_app="SECRET-APP", captured_domain="secret-host.example"),
             span((10, 0), (10, 20), device_id="pixel-phone", category="ocio", captured_app="SECRET-APP")]
    out = attention.summarize(attention.usable_spans(spans, LO, HI), [block((9, 0), (10, 0))], LO, HI)
    rows = [{"minute_ts": ms(9, m), "verdict": "cumple", "active_s": 60, "passive_s": 0, "observed_category": "trabajo",
             "planned_category": "trabajo"} for m in range(30)]
    out.update(attention.ledger(rows, LO, HI))
    out.update({"date": "2026-12-20", "spans_truncated": False,
                "coverage": {"through_ts": NOON_TODAY, "complete": False}})
    return out


ADHERENCE = {"adherence_pct": 62.5, "coverage_pct": 80.0, "found": True}


def test_event_has_aggregates_and_never_an_app_a_domain_or_a_title():
    event = normalize(TODAY, day_summary_like(), ADHERENCE)
    assert event is not None
    assert (event.source, event.domain, event.type, event.source_id) == ("tivra", "atencion", "attention_day", "2026-12-20")
    assert event.local_date == TODAY
    data = event.data
    assert data["screen_minutes"] == 50 and set(data["minutes_by_device"]) == {"mac", "phone"}
    assert len(data["minutes_by_hour"]) == 24 and data["verdict_minutes"]["cumple"] == 30
    assert data["adherence_pct"] == 62.5 and data["coverage_pct"] == 80.0 and data["complete"] is False
    assert data["plan_blocks"][0]["category"] == "trabajo"
    text = json.dumps(event.data, ensure_ascii=False) + json.dumps(event.provenance)
    assert not [w for w in SECRETS if w.casefold() in text.casefold()]
    for forbidden in ("apps", "domains", "top_apps", "app", "domain", "title", "url"):
        assert forbidden not in event.data and all(forbidden != k for b in data["plan_blocks"] for k in b)


def test_even_a_summary_stuffed_with_text_stores_only_words_and_numbers():
    nasty = day_summary_like()
    nasty["categories"] = [{"category": "x" * 500 + "http://leak.example/?t=SECRET-TITLE", "minutes": 5}]
    nasty["blocks"] = [{"category": "<b>SECRET-TITLE</b>", "start_ts": ms(9), "end_ts": ms(10), "on_plan_min": "9",
                        "title": "SECRET-TITLE", "top_apps": [{"app": "SECRET-APP"}]}]
    data = normalize(TODAY, nasty, None).data
    text = json.dumps(data)
    assert "SECRET-APP" not in text and "http" not in text and "://" not in text and "<" not in text
    assert "minutes_by_category" not in data and "plan_blocks" not in data     # free text is dropped, not cleaned
    assert "adherence_pct" not in data and "coverage_pct" not in data


def test_adherence_without_coverage_is_absent_not_zero():
    for adherence in ({"adherence_pct": 0, "coverage_pct": 0}, {"adherence_pct": 0, "coverage_pct": None},
                      {"found": False, "adherence_pct": 0, "coverage_pct": 50}, {"adherence_pct": 7, "coverage_pct": 150},
                      {"adherence_pct": float("nan"), "coverage_pct": 50}):
        data = normalize(TODAY, day_summary_like(), adherence).data
        assert "adherence_pct" not in data, adherence


def test_a_summary_with_nothing_in_it_is_no_event():
    assert normalize(TODAY, {}, None) is None
    assert normalize(TODAY, {"screen_minutes_total": None, "verdict_minutes": []}, ADHERENCE) is None


class Scripted(TivraAdapter):
    """The adapter with its HTTP replaced: answers[(key, day)] is a dict (the live `data`) or an exception."""

    def __init__(self, answers, **kw):
        super().__init__(token="t" * 40, sleep=lambda _s: None, today=TODAY, **kw)
        self.answers, self.asked = answers, []

    def _get(self, key, day):
        self.asked.append((key, day))
        answer = self.answers(key, day)
        if isinstance(answer, Exception):
            raise answer
        return answer


def good(key, day):
    return day_summary_like() if key == "tivra_day" else {"aviso": "x", "data": ADHERENCE}


def test_default_window_is_today_and_two_days_back_oldest_first():
    adapter = Scripted(good, days=3)
    events = list(adapter.events())
    assert [e.source_id for e in events] == ["2026-12-18", "2026-12-19", "2026-12-20"]
    assert [d for k, d in adapter.asked if k == "tivra_day"] == [TODAY - timedelta(days=2), TODAY - timedelta(days=1), TODAY]
    assert adapter.counts == {"days": 3, "events": 3, "gaps": 0, "failed": 0}


@pytest.mark.parametrize("word", ["locked", "no_derived_data", "paused"])
def test_a_gap_day_emits_nothing_and_the_run_still_succeeds(word):
    def answers(key, day):
        return {"gap": word} if day != TODAY else good(key, day)

    adapter = Scripted(answers, days=3)
    events = list(adapter.events())
    assert [e.source_id for e in events] == ["2026-12-20"] and adapter.counts["gaps"] == 2
    all_locked = Scripted(lambda k, d: {"gap": word}, days=2)
    assert list(all_locked.events()) == []              # locked everywhere: 0 events, no error, never zeros


def test_adherence_gap_keeps_the_day_but_drops_adherence():
    adapter = Scripted(lambda k, d: day_summary_like() if k == "tivra_day" else {"gap": "no_derived_data"}, days=1)
    (event,) = list(adapter.events())
    assert "adherence_pct" not in event.data and event.data["screen_minutes"] == 50


def test_one_failed_day_is_tolerated_but_all_failed_fails_the_run():
    def some(key, day):
        return TivraReadError("tivra_day: HTTP 503") if day == TODAY else good(key, day)

    adapter = Scripted(some, days=3)
    assert len(list(adapter.events())) == 2 and adapter.counts["failed"] == 1
    with pytest.raises(TivraReadError):
        list(Scripted(lambda k, d: TivraReadError("down"), days=3).events())


def test_an_unknown_gap_word_is_a_failure_not_a_gap():
    with pytest.raises(TivraReadError):
        list(Scripted(lambda k, d: {"gap": "whatever"}, days=1).events())


@pytest.mark.parametrize("url", ["https://127.0.0.1:18794", "http://example.com", "http://127.0.0.1.evil.example",
                                 "http://127.0.0.1:18794/x", "http://user@evil.example", "ftp://127.0.0.1"])
def test_the_api_url_must_be_plain_loopback_http(url):
    with pytest.raises(ValueError):
        TivraAdapter(base_url=url, token="t")


def test_bad_days_and_registration():
    with pytest.raises(ValueError):
        TivraAdapter(days=0, token="t")
    assert TivraAdapter(days=500, token="t").days == adapter_mod.MAX_DAYS
    assert ADAPTERS["tivra"] is TivraAdapter


def test_the_bearer_never_follows_a_redirect():
    handler = adapter_mod._NoRedirect()
    assert handler.redirect_request() is None


class FakeResponse:
    def __init__(self, body: bytes):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n=-1):
        return self.body[:n] if n >= 0 else self.body


def _http(monkeypatch, adapter, outcome):
    seen = []

    def opener(request, timeout=None):
        seen.append((request.full_url, request.get_header("Authorization"), timeout))
        if isinstance(outcome, Exception):
            raise outcome
        return FakeResponse(outcome)

    monkeypatch.setattr(adapter._opener, "open", opener)
    monkeypatch.setattr(adapter_mod, "loopback_listener_owned", lambda port: True)
    return seen


def test_real_get_sends_the_owner_bearer_to_loopback_and_unwraps_data(monkeypatch):
    adapter = TivraAdapter(token="tok-" + "x" * 40, today=TODAY)
    seen = _http(monkeypatch, adapter, json.dumps({"key": "tivra_day", "data": {"screen_minutes_total": 3}}).encode())
    assert adapter._get("tivra_day", TODAY) == {"screen_minutes_total": 3}
    url, auth, timeout = seen[0]
    assert url == "http://127.0.0.1:18794/os/api/live/tivra_day?day=2026-12-20" and auth == "Bearer tok-" + "x" * 40
    assert timeout == adapter_mod.READ_TIMEOUT_SECONDS


@pytest.mark.parametrize("outcome", [urllib.error.URLError("secret-reason"), TimeoutError("t"), b"not json",
                                     b'{"data": 5}', b"[1]", b"x" * (adapter_mod.MAX_BODY_BYTES + 5)])
def test_real_get_failures_are_read_errors_without_remote_text(monkeypatch, outcome):
    adapter = TivraAdapter(token="t" * 40, today=TODAY)
    _http(monkeypatch, adapter, outcome)
    with pytest.raises(TivraReadError) as info:
        adapter._get("tivra_day", TODAY)
    assert "secret" not in str(info.value)


def test_http_error_status_is_a_read_error(monkeypatch):
    adapter = TivraAdapter(token="t" * 40, today=TODAY)
    _http(monkeypatch, adapter, urllib.error.HTTPError("u", 503, "busy", {}, None))
    with pytest.raises(TivraReadError, match="HTTP 503"):
        adapter._get("tivra_day", TODAY)


def test_run_writes_the_event_and_marks_the_source_ok(dsns):
    seed()
    adapter = Scripted(good, days=2)
    with db.connect("dos_writer") as conn:
        stats = adapter.run(conn)
        assert (stats.inserted, stats.unchanged) == (2, 0)
        assert adapter.run(conn).unchanged == 2                      # same data: idempotent
    with db.connect("dos_reader") as conn:
        rows = conn.execute("SELECT domain, type, source_id, data FROM events WHERE source = 'tivra' ORDER BY source_id").fetchall()
        status = conn.execute("SELECT enabled, status, manual_action FROM sources WHERE source = 'tivra'").fetchone()
    assert [(r[0], r[1], r[2]) for r in rows] == [("atencion", "attention_day", "2026-12-19"),
                                                  ("atencion", "attention_day", "2026-12-20")]
    assert not [w for w in SECRETS if w.casefold() in json.dumps(rows[0][3]).casefold()]
    assert status == (True, "ok", None)                              # migration 0007 turned it on


@pytest.mark.parametrize("word", ["youtube.com", "Netflix - Stranger Things S01E01", "https://evil.example/p?q=1",
                                  "Trabajo", "a" * 31, "two words", "x/y", ""])
def test_only_tivras_own_lowercase_words_become_keys(word):
    summary = day_summary_like()
    summary["categories"] = [{"category": word, "minutes": 5}, {"category": "trabajo", "minutes": 2}]
    summary["verdict_minutes"] = [{"verdict": word, "minutes": 9}, {"verdict": "cumple", "minutes": 1}]
    summary["by_device"] = {word: 3, "mac": 4, "mac.example.local": 1}
    summary["blocks"] = [{"category": word, "start_ts": 1, "end_ts": 2}]
    data = normalize(TODAY, summary, None).data
    assert data["minutes_by_category"] == {"trabajo": 2} and data["verdict_minutes"] == {"cumple": 1}
    assert data["minutes_by_device"] == {"mac": 4} and "plan_blocks" not in data


def test_a_day_the_mac_never_mirrored_is_a_gap_not_zero_minutes():
    empty = {"screen_minutes_total": 0, "verdict_minutes": [{"verdict": "sin_datos", "minutes": 1440}]}
    for coverage in ({"through_ts": None, "complete": False}, {}, {"through_ts": NOON_TODAY - 86_400_000 * 2},
                     {"through_ts": int(datetime(2026, 12, 20, 0, 0, tzinfo=config.TZ).timestamp() * 1000)}):
        assert normalize(TODAY, {**empty, "coverage": coverage}, None) is None, coverage
    assert normalize(TODAY, {**empty, "coverage": {"through_ts": NOON_TODAY}}, None) is not None


def test_hours_the_mirror_has_not_reached_are_null_not_zero():
    data = normalize(TODAY, day_summary_like(), None).data
    hours = data["minutes_by_hour"]
    assert len(hours) == 24 and all(h is not None for h in hours[:12]) and all(h is None for h in hours[12:])


def test_a_failed_adherence_read_keeps_the_day():
    def answers(key, day):
        return day_summary_like() if key == "tivra_day" else TivraReadError("tivra_adherence_day: HTTP 503")

    adapter = Scripted(answers, days=2)
    events = list(adapter.events())
    assert len(events) == 2 and all("adherence_pct" not in e.data for e in events) and adapter.counts["failed"] == 0


def test_the_bearer_is_only_sent_to_a_listener_that_is_ours(monkeypatch):
    adapter = TivraAdapter(token="t" * 40, today=TODAY)
    seen = _http(monkeypatch, adapter, b'{"data": {}}')
    monkeypatch.setattr(adapter_mod, "loopback_listener_owned", lambda port: port != 18794)
    with pytest.raises(TivraReadError, match="not held by this user"):
        adapter._get("tivra_day", TODAY)
    assert seen == []                                          # nothing was sent


def test_an_interrupted_read_is_one_failed_day_not_a_crash(monkeypatch):
    import http.client

    adapter = TivraAdapter(token="t" * 40, today=TODAY)
    _http(monkeypatch, adapter, http.client.IncompleteRead(b"abc", 10))
    with pytest.raises(TivraReadError):
        adapter._get("tivra_day", TODAY)
