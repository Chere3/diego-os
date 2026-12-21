"""attention.py (one Tivra day in aggregates for the dashboard) and its composed live key `tivra_day`."""

from __future__ import annotations

import asyncio
import itertools
import json
from datetime import date, datetime
from typing import Any

import pytest

from diego_os import attention, config
from diego_os.api_live import LiveHub
from tests.test_api_live import FakeGateway, _err, _result

DAY = date(2026, 12, 16)
NOW = datetime(2026, 12, 17, 9, 0, tzinfo=config.TZ)
LO, HI = attention.day_bounds(DAY, NOW)


def ms(hh: int, mm: int = 0) -> int:
    return int(datetime(2026, 12, 16, hh, mm, tzinfo=config.TZ).timestamp() * 1000)


def span(start, end, **kw) -> dict[str, Any]:
    return {"start_ts": ms(*start), "end_ts": ms(*end), "kind": "active", "method": "rule", "category": "trabajo",
            "device_id": "mac-local", "captured_app": "Xcode", "locked": False, **kw}


def block(start, end, category="trabajo", **kw) -> dict[str, Any]:
    return {"start_ts": ms(*start), "end_ts": ms(*end), "category": category, "state": "done", "evidence": "full",
            "on_plan_min": 50, "off_plan_min": 10, "no_data_min": 0, **kw}


def summary(spans, blocks=()):
    return attention.summarize(attention.usable_spans(list(spans), LO, HI), list(blocks), LO, HI)


def test_day_bounds_today_ends_now():
    lo, hi = attention.day_bounds(date(2026, 12, 17), NOW)
    assert hi - lo == 9 * 3600 * 1000
    assert HI - LO == 24 * 3600 * 1000


def test_screen_time_counts_overlap_once_and_apps_keep_their_own_time():
    out = summary([span((9, 0), (10, 0)), span((9, 30), (10, 30), captured_app="Safari", category="ocio"),
                   span((9, 0), (9, 20), device_id="pixel-9", captured_app="Instagram", category="ocio")])
    assert out["screen_minutes_total"] == 90                          # 09:00–10:30, never 140
    assert out["by_device"] == {"mac": 90, "phone": 20}
    assert [(a["app"], a["minutes"]) for a in out["apps"]] == [("Safari", 60), ("Xcode", 60), ("Instagram", 20)]
    assert out["apps"][0]["category"] == "ocio" and out["apps"][2]["devices"] == ["phone"]
    assert out["categories"] == [{"category": "ocio", "minutes": 80}, {"category": "trabajo", "minutes": 60}]
    assert out["minutes_by_hour"][9] == 60 and out["minutes_by_hour"][10] == 30 and sum(out["minutes_by_hour"]) == 90
    assert out["first_activity_ts"] == ms(9) and out["last_activity_ts"] == ms(10, 30)


def test_spans_that_do_not_count_and_clipping_to_the_day():
    out = summary([span((9, 0), (9, 30), locked=True), span((9, 0), (9, 30), method="seed"),
                   span((9, 0), (9, 30), kind="idle"), span((9, 0), (9, 30), start_ts="x"),
                   {"start_ts": LO - 3_600_000, "end_ts": LO + 600_000, "kind": "active", "captured_app": "Late"},
                   span((11, 0), (11, 10), id=7), span((11, 0), (11, 10), id=7), "not a span"])
    assert [(a["app"], a["minutes"]) for a in out["apps"]] == [("Late", 10), ("Xcode", 10)]   # clipped; id 7 once
    assert out["screen_minutes_total"] == 20


def test_third_party_text_is_cut_and_cleaned_and_domains_are_hosts_only():
    out = summary([span((9, 0), (9, 30), captured_app="Sa\u202efari<script>" + "x" * 80, category="tra\u0007bajo\n",
                        captured_domain="WWW.Example.org"),
                   span((10, 0), (10, 30), captured_app=None, bundle_id="com.apple.Terminal",
                        captured_domain="https://bank.example/account"),
                   span((11, 0), (11, 30), captured_app="", bundle_id=None, captured_domain="not a host")])
    names = [a["app"] for a in out["apps"]]
    assert all(len(n) <= 40 and "\u202e" not in n and "<" not in n for n in names)
    assert "Terminal" in names and "unknown" in names
    assert out["domains"] == [{"domain": "example.org", "minutes": 30}]       # a URL or free text is never a domain
    assert {c["category"] for c in out["categories"]} == {"trabajo"}
    assert "captured_title" not in json.dumps(out)


def test_blocks_cross_check_what_was_observed_inside_each_and_outside_all():
    spans = [span((9, 0), (9, 40)), span((9, 40), (10, 0), captured_app="YouTube", category="ocio"),
             span((12, 0), (12, 30), captured_app="YouTube", category="ocio")]
    out = summary(spans, [block((9, 0), (10, 0)), block((7, 0), (8, 0), "rutina", evidence="none"),
                          {"start_ts": "bad"}, "nope", block((15, 0), (14, 0))])
    assert len(out["blocks"]) == 1                                    # routine without evidence and broken rows: out
    b = out["blocks"][0]
    assert b["observed"] == [{"category": "trabajo", "minutes": 40}, {"category": "ocio", "minutes": 20}]
    assert b["top_apps"] == [{"app": "Xcode", "minutes": 40}, {"app": "YouTube", "minutes": 20}]
    assert b["on_plan_min"] == 50 and b["off_plan_min"] == 10
    assert "plan_vs_observed" not in out and "timeline" not in out      # those come from the minute ledger


def test_one_app_under_two_spellings_is_one_row():
    out = summary([span((9, 0), (9, 40), captured_app="Dia"), span((10, 0), (10, 10), captured_app=None, bundle_id="company.thebrowser.dia"),
                   span((11, 0), (11, 5), captured_app="DIA")])
    assert [(a["app"], a["minutes"]) for a in out["apps"]] == [("Dia", 55)] and out["apps_counted"] == 1


def test_block_minutes_absent_stay_absent():
    out = summary([span((9, 0), (9, 30))], [{"start_ts": ms(9), "end_ts": ms(10), "category": "trabajo"}])
    b = out["blocks"][0]
    assert b["on_plan_min"] is None and b["off_plan_min"] is None and b["no_data_min"] is None


COLUMNS = ["minute_ts", "tz_offset_min", "planned_block_id", "planned_category", "observed_category", "observed_device_id",
           "active_s", "passive_s", "idle_s", "away_s", "paused_s", "excluded_s", "no_data_s", "band", "verdict", "replanned",
           "evidence", "hidden"]


def minute(hh, mm, verdict, *, planned=None, watched=None, active=60, passive=0, hidden=False) -> list[Any]:
    return [ms(hh, mm), -360, 1 if planned else None, planned, watched, "mac-local" if watched else None,
            active, passive, 0, 0, 0, 0, 0, None, verdict, False, "live", hidden]


def table(rows) -> dict[str, Any]:
    return {"columns": COLUMNS, "rows": list(rows)}


def ledger(rows):
    return attention.ledger(attention._table(table(rows)), LO, HI)


def test_ledger_uses_tivras_verdict_and_counts_minutes():
    rows = ([minute(9, m, "cumple", planned="trabajo", watched="trabajo") for m in range(7)]
            + [minute(9, m, "fuera_de_plan", planned="trabajo", watched="ocio") for m in range(7, 10)]
            + [minute(9, m, "ausente", planned="trabajo", active=0) for m in range(10, 20)]
            + [minute(12, m, "no_planeado", watched="ocio", active=30, passive=45) for m in range(5)]
            + [minute(13, m, "no_planeado", active=0) for m in range(10)]            # nothing at all: no bar
            + [minute(9, 0, "fuera_de_plan", planned="trabajo", watched="ocio")]        # the same minute twice: once
            + [[LO - 60_000, 0], ["x"]])                                                # outside the day, broken
    out = ledger(rows)
    assert {v["verdict"]: v["minutes"] for v in out["verdict_minutes"]} == {
        "cumple": 7, "fuera_de_plan": 3, "ausente": 10, "no_planeado": 15}
    assert [v["verdict"] for v in out["verdict_minutes"]] == ["cumple", "fuera_de_plan", "ausente", "no_planeado"]
    matrix = {(m["planned"], m["observed"]): m["minutes"] for m in out["plan_vs_observed"]}
    assert matrix == {("trabajo", "trabajo"): 7, ("trabajo", "ocio"): 3, ("unplanned", "ocio"): 5}
    assert out["timeline"] == [
        {"start_ts": ms(9), "seconds": 600, "verdict": "cumple", "category": "trabajo"},
        {"start_ts": ms(9, 10), "seconds": 0, "verdict": "ausente", "category": None},   # planned and away: still drawn
        {"start_ts": ms(12), "seconds": 300, "verdict": "no_planeado", "category": "ocio"},   # 60 s at most per minute
    ]
    assert out["bucket_minutes"] == 10 and out["minutes_read"] == 35 and out["hidden_minutes"] == 0


def test_ledger_ties_hidden_minutes_and_odd_verdicts():
    rows = ([minute(9, m, "cumple", planned="trabajo", watched="trabajo") for m in range(5)]
            + [minute(9, m, "no_planeado", watched="ocio") for m in range(5, 10)]
            + [minute(10, 0, "excluido", planned="trabajo", active=0, hidden=True), minute(10, 1, "ver\u202edict<b>", watched="x")])
    out = ledger(rows)
    assert out["timeline"][0]["verdict"] == "cumple"                  # a tie: what was judged against the plan wins
    assert out["hidden_minutes"] == 1
    assert all("\u202e" not in v["verdict"] and "<" not in v["verdict"] for v in out["verdict_minutes"])
    with pytest.raises(attention.BadShape):
        attention._table({"rows": []})
    with pytest.raises(attention.BadShape):
        attention._table({"columns": [1], "rows": []})


def test_an_empty_day_has_no_invented_numbers():
    out = summary([])
    assert out["screen_minutes_total"] == 0 and out["apps"] == [] and out["blocks"] == []
    assert out["first_activity_ts"] is None and out["by_device"] == {}
    assert ledger([]) == {"verdict_minutes": [], "plan_vs_observed": [], "timeline": [], "bucket_minutes": 10,
                          "minutes_read": 0, "hidden_minutes": 0}


# --- day_summary: paging -------------------------------------------------------------------------------------------

class Pages:
    def __init__(self, pages, blocks=None):
        self.pages, self.blocks, self.calls = list(pages), blocks, []

    async def __call__(self, tool: str, arguments: dict[str, Any]) -> Any:
        self.calls.append((tool, dict(arguments)))
        if tool == "tivra_blocks":
            return self.blocks if self.blocks is not None else {"blocks": []}
        if tool == "tivra_minutes":
            first = arguments["from"] == LO
            return table([minute(9, 0, "cumple", planned="trabajo", watched="trabajo")] if first else [])
        return self.pages.pop(0)


def run(coro):
    return asyncio.run(coro)


def test_day_summary_pages_until_there_is_no_cursor_and_adds_hidden():
    pages = Pages([{"spans": [span((9, 0), (9, 30), id=1)], "hidden": 2, "next_cursor": "c1"},
                   {"spans": [span((10, 0), (10, 30), id=2)], "hidden": 1, "coverage": {"through_ts": ms(23), "complete": True}}],
                  {"blocks": [block((9, 0), (10, 0))]})
    out = run(attention.day_summary(pages, DAY, NOW))
    windows = [c[1] for c in pages.calls if c[0] == "tivra_minutes"]
    assert [c[0] for c in pages.calls[:3]] == ["tivra_blocks", "tivra_spans", "tivra_spans"] and len(pages.calls) == 3 + len(windows)
    assert len(windows) == 10 and windows[0]["from"] == LO and windows[-1]["to"] == HI              # the whole day, no gaps
    assert all(a["to"] == b["from"] for a, b in itertools.pairwise(windows))
    assert all(w["to"] - w["from"] <= attention.MINUTES_WINDOW * 60_000 for w in windows)
    assert pages.calls[0][1] == {"date": "2026-12-16"}
    assert pages.calls[1][1] == {"from": LO, "to": HI, "limit": attention.PAGE_SIZE}
    assert pages.calls[2][1]["cursor"] == "c1"
    assert out["screen_minutes_total"] == 60 and out["hidden_spans"] == 3 and out["spans_read"] == 2
    assert out["spans_truncated"] is False and out["coverage"] == {"through_ts": ms(23), "complete": True}
    assert out["date"] == "2026-12-16" and out["plan_found"] is True and len(out["blocks"]) == 1
    assert out["verdict_minutes"] == [{"verdict": "cumple", "minutes": 1}] and len(out["timeline"]) == 1


def test_day_summary_marks_a_day_that_does_not_fit_and_refuses_a_loop(monkeypatch):
    monkeypatch.setattr(attention, "MAX_PAGES", 2)
    endless = Pages([{"spans": [span((9, 0), (9, 5), id=i)], "next_cursor": f"c{i}"} for i in range(5)])
    out = run(attention.day_summary(endless, DAY, NOW))
    assert out["spans_truncated"] is True and out["spans_read"] == 2          # a minimum, and it says so
    loop = Pages([{"spans": [], "next_cursor": "same"}, {"spans": [], "next_cursor": "same"}])
    monkeypatch.setattr(attention, "MAX_PAGES", 5)
    with pytest.raises(attention.BadShape):
        run(attention.day_summary(loop, DAY, NOW))
    with pytest.raises(attention.BadShape):
        run(attention.day_summary(Pages([{"rows": []}]), DAY, NOW))


# --- the live key ---------------------------------------------------------------------------------------------------

def wrapped(data, *, error=False):
    return _result({"aviso": "x", "data": data}, error=error)


class PagedGateway(FakeGateway):
    """tivra_spans answers a different page per call."""

    def __init__(self, pages, **kw):
        super().__init__(**kw)
        self.pages = list(pages)

    async def call_tool(self, name, arguments, *, client=None):
        if name == "tivra.tivra_spans":
            self.calls.append((name, arguments, client))
            return self.pages.pop(0)
        return await super().call_tool(name, arguments, client=client)


def live(gw):
    return LiveHub(gw, today=lambda: date(2026, 12, 17))


def test_tivra_day_live_key_composes_blocks_and_spans_for_the_owner_only():
    gw = PagedGateway([wrapped({"spans": [span((9, 0), (9, 30), id=1)], "next_cursor": "c1"}),
                       wrapped({"spans": [span((10, 0), (10, 30), id=2, captured_app="Safari")]})],
                      results={"tivra.tivra_blocks": wrapped({"blocks": [block((9, 0), (10, 0))]}),
                               "tivra.tivra_minutes": wrapped(table([minute(9, 0, "cumple", planned="trabajo", watched="trabajo")]))})
    h = live(gw)
    assert _err(h.get("tivra_day", DAY, client="family")).code == "unknown_key" and gw.calls == []
    assert _err(h.get("tivra_day")).code == "day_required"
    out = run(h.get("tivra_day", DAY))
    assert [c[0] for c in gw.calls] == ["tivra.tivra_blocks", "tivra.tivra_spans", "tivra.tivra_spans"] + ["tivra.tivra_minutes"] * 10
    assert all(c[2] == "dashboard" for c in gw.calls)
    assert out["tool"] == "tivra.tivra_spans" and out["data"]["screen_minutes_total"] == 60
    assert [a["app"] for a in out["data"]["apps"]] == ["Safari", "Xcode"]
    assert "spans" not in out["data"] and "rows" not in out["data"]                           # aggregates, never rows
    assert out["data"]["verdict_minutes"] == [{"verdict": "cumple", "minutes": 1}]
    assert run(h.get("tivra_day", DAY))["cached"] is True and len(gw.calls) == 13


@pytest.mark.parametrize("first, expected", [
    (wrapped({"error": "no_derived_data"}, error=True), {"gap": "no_derived_data"}),
    (_result({"error": "locked"}, error=True), {"gap": "locked"}),
])
def test_tivra_day_gaps_stay_gaps(first, expected):
    gw = PagedGateway([], results={"tivra.tivra_blocks": first})
    assert run(live(gw).get("tivra_day", DAY))["data"] == expected


def test_tivra_day_fails_as_a_source_gap_on_bad_pages_or_errors():
    for page in (wrapped({"rows": []}), _result({"error": "source_unavailable", "namespace": "tivra"}, error=True),
                 _result(None, raw="[TRUNCATED: too long]")):
        gw = PagedGateway([page], results={"tivra.tivra_blocks": wrapped({"blocks": []})})
        err = _err(live(gw).get("tivra_day", DAY))
        assert err.status == 503 and err.code in ("source_unavailable", "too_large")
    gw = PagedGateway([wrapped({"spans": []})], results={"tivra.tivra_blocks": wrapped({"blocks": []}),
                                                         "tivra.tivra_minutes": wrapped({"nothing": 1})})
    assert _err(live(gw).get("tivra_day", DAY)).code == "source_unavailable"      # no minute table: no half summary
