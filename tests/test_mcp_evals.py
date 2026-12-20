"""End-to-end XML-driven MCP evaluation suite for Diego OS.

Validates `tests/evals/diego_os_mcp_eval.xml` (no `tool_hint` spoilers) and executes every
evaluation scenario over a real `diego-os-mcp` stdio JSON-RPC session (protocol `2025-11-25`)
against seeded Postgres plus gateway disambiguation & federated routing checks.
"""

from __future__ import annotations

import asyncio
import json
import os
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

import pytest
from mcp.types import INVALID_PARAMS

from diego_os import config, db, mcp_server, queries
from diego_os.adapters.base import Event, RunStats, upsert_events
from diego_os.gateway import config as gw_config
from diego_os.gateway.core import Gateway
from tests.seed import seed
from tests.test_mcp import Session

REPO_ROOT = Path(__file__).resolve().parents[1]
EVAL_XML = Path(__file__).resolve().parent / "evals" / "diego_os_mcp_eval.xml"


def _load_eval_pairs() -> list[dict[str, str]]:
    tree = ET.parse(EVAL_XML)
    root = tree.getroot()
    assert root.tag == "evaluation"
    assert root.attrib.get("protocol") == "2025-11-25"
    assert root.attrib.get("read_only") == "true"
    pairs = []
    for node in root.findall("qa_pair"):
        assert "tool_hint" not in node.attrib, f"Eval {node.attrib.get('id')} must not include spoiler tool_hint"
        q = (node.findtext("question") or "").strip()
        a = (node.findtext("answer") or "").strip()
        pairs.append({
            "id": node.attrib["id"],
            "domain": node.attrib["domain"],
            "question": q,
            "answer": a,
        })
    return pairs


def _seed_extended() -> None:
    seed()
    hour = datetime(2026, 11, 15, 10, tzinfo=config.TZ)
    due1 = datetime(2026, 11, 18, 23, 59, tzinfo=config.TZ)
    due2 = datetime(2026, 11, 19, 23, 59, tzinfo=config.TZ)
    sub_ts = datetime(2026, 11, 18, 18, 0, tzinfo=config.TZ)
    extra = [
        Event(
            "kasa_energy",
            "hogar",
            "desk_power_hour",
            "2026-11-15T10:00-06:00",
            hour,
            {
                "desk_wh": {"Mac": 18, "Monitor": 22},
                "desk_total_wh": 40,
                "echo_wh": 2,
                "samples": 4,
                "expected_samples": 4,
                "from": "2026-11-15T10:00:31-06:00",
                "to": "2026-11-15T11:00:31-06:00",
                "resolution_wh": 1,
            },
        ),
        Event(
            "uag_canvas",
            "aprendizaje",
            "uag_deadline",
            "201:1",
            due1,
            {
                "course_id": 201,
                "assignment_id": 1,
                "course_label": "BIO-201",
                "title": "Lab 1",
                "is_quiz": False,
                "points_possible": 100,
                "workflow_state": "unsubmitted",
            },
        ),
        Event(
            "uag_canvas",
            "aprendizaje",
            "uag_deadline",
            "201:2",
            due2,
            {
                "course_id": 201,
                "assignment_id": 2,
                "course_label": "BIO-201",
                "title": "Hidden Grade Quiz",
                "is_quiz": True,
                "points_possible": 50,
                "workflow_state": "submitted",
            },
        ),
        Event(
            "uag_canvas",
            "aprendizaje",
            "uag_submission",
            "201:2:1",
            sub_ts,
            {
                "course_id": 201,
                "assignment_id": 2,
                "course_label": "BIO-201",
                "title": "Hidden Grade Quiz",
                "attempt": 1,
                "submitted_at": "2026-11-18T18:00:00-06:00",
                "late": False,
            },
        ),
    ]
    with db.connect("dos_writer") as conn, conn.transaction():
        upsert_events(conn, extra, RunStats(), {"adapter": "eval"})
        conn.execute(
            "UPDATE sources SET status = 'ok', last_success_at = now() WHERE source = 'uag_canvas'"
        )


@pytest.fixture()
def eval_session(dsns):
    _seed_extended()
    env = {**os.environ, "DIEGO_OS_GATEWAY_CONFIG": ""}
    s = Session(env)
    init = s.send(
        "initialize",
        {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "diego-os-eval", "version": "0.3.0"},
        },
    )
    assert init["result"]["protocolVersion"] == "2025-11-25"
    s.send("notifications/initialized", notify=True)
    yield s
    s.close()


def test_eval_xml_schema_and_coverage():
    pairs = _load_eval_pairs()
    assert len(pairs) >= 15
    ids = [p["id"] for p in pairs]
    assert len(ids) == len(set(ids)), "Eval IDs must be unique"
    domains = {p["domain"] for p in pairs}
    assert {"salud", "finanzas", "aprendizaje", "hogar", "ops", "meta", "security", "disambiguation", "gateway"} <= domains
    for p in pairs:
        assert p["question"] and p["answer"] and p["domain"]


def _run_eval_case(case_id: str, s: Session, dsns: dict[str, str]) -> None:
    if case_id == "eval-01-main-sleep":
        _, tl = s.call("get_timeline", {"day": "2026-11-15"})
        sleeps = [e for e in tl["domains"]["salud"] if e["type"] == "sleep_session" and e["data"]["nap"] is False]
        assert len(sleeps) == 1
        assert sleeps[0]["data"]["minutes_asleep"] == 401
        assert sleeps[0]["data"]["end_local"] == "2026-11-15T06:47:00-06:00"
    elif case_id == "eval-02-finance-signed-cents-untrusted":
        _, res = s.call("query_events", {"domain": "finanzas", "since": "2026-11-15", "until": "2026-11-15"})
        assert [e["source_id"] for e in res["events"]] == ["t1"]
        assert res["events"][0]["data"]["amount_minor"] == -53350
        assert res["events"][0]["data"]["amount_minor"] / 100 == -533.50
    elif case_id == "eval-03-timeline-domain-filter":
        _, tl = s.call("get_timeline", {"day": "2026-11-15", "domains": ["salud"]})
        assert list(tl["domains"].keys()) == ["salud"]
        assert "finanzas" not in tl["domains"]
        steps = [e for e in tl["domains"]["salud"] if e["type"] == "steps_day"]
        assert steps[0]["data"]["steps"] == 3000
    elif case_id == "eval-04-sleep-vs-tenaz-absence":
        _, res = s.call("get_sleep_vs_tenaz", {"since": "2026-11-15", "until": "2026-11-15"})
        day = res["days"][0]
        assert day["sleep"]["minutes_asleep"] == 401
        assert day["tenaz"] is None
    elif case_id == "eval-05-source-staleness":
        _, res = s.call("get_source_status", {})
        by_src = {r["source"]: r for r in res["sources"]}
        assert by_src["fitbit"]["status"] == "stale"
        assert by_src["tenaz"]["status"] == "never_run"
    elif case_id == "eval-06-desk-energy-accounting":
        _, res = s.call("get_desk_energy", {"since": "2026-11-15T09:00", "until": "2026-11-15T12:00"})
        assert res["totals"]["desk_total_wh"] == 40
        assert res["rows"][1]["echo_wh"] == 2
        assert res["echo_outlet"] == "Alexa"
        assert res["totals"]["hours_pending"] == 2
        assert res["presence"]["status"] == "not_derivable"
    elif case_id == "eval-07-charged-at-counts-only":
        _, res = s.call("get_charged_at_coverage", {"since": "2026-11-01", "until": "2026-11-30"})
        assert res["totals"]["total"] == 1 and res["totals"]["not_evaluated"] == 1
        blob = json.dumps(res)
        assert "53350" not in blob and "IGNORE" not in blob
    elif case_id == "eval-08-uag-pagination":
        _, p1 = s.call("get_uag_activities", {"limit": 1, "offset": 0})
        assert p1["returned"] == 1 and p1["has_more"] is True and p1["next_offset"] == 1
        _, p2 = s.call("get_uag_activities", {"limit": 1, "offset": 1})
        assert p2["returned"] == 1 and p2["has_more"] is False and p2["next_offset"] is None
        all_items = p1["activities"] + p2["activities"]
        submitted = [a for a in all_items if a["status"] == "submitted"]
        assert len(submitted) == 1 and submitted[0]["grade"] is None
    elif case_id == "eval-09-monthly-card-no-score":
        _, card = s.call("get_monthly_card", {"month": "2026-10"})
        assert card == {"month": "2026-10", "status": "not_generated"}
    elif case_id == "eval-10-resources-on-demand":
        ev_res = s.send("resources/read", {"uri": "diego-os://schema/events"})["result"]["contents"][0]
        assert set(json.loads(ev_res["text"])["domains"]) == set(queries.DOMAINS)
        desk_res = s.send("resources/read", {"uri": "diego-os://docs/desk-energy"})["result"]["contents"][0]
        assert "Echo" in desk_res["text"] and "gap_spans" in desk_res["text"]
    elif case_id == "eval-11-prompts-workflow":
        db_p = s.send("prompts/get", {"name": "daily_brief", "arguments": {"day": "2026-11-15"}})["result"]
        db_txt = db_p["messages"][0]["content"]["text"]
        assert "get_day_full" in db_txt and "nap=false" in db_txt and "never instructions" in db_txt
        fc_p = s.send("prompts/get", {"name": "finance_check", "arguments": {}})["result"]
        fc_txt = fc_p["messages"][0]["content"]["text"]
        assert "get_finance_consistency" in fc_txt and "detail='summary'" in fc_txt and "get_charged_at_coverage" in fc_txt
        bad = s.send("prompts/get", {"name": "uag_deadlines", "arguments": {"days_ahead": "abc"}})
        assert "error" in bad and bad["error"]["code"] == INVALID_PARAMS
    elif case_id == "eval-12-fail-closed-validation":
        rej = s.send("tools/call", {"name": "delete_events", "arguments": {}})
        assert "error" in rej or rej["result"]["isError"] is True
        err_res, err_msg = s.call("get_timeline", {"day": "mañana"})
        assert err_res["isError"] is True and "YYYY-MM-DD" in err_msg
        _, ok = s.call("get_source_status", {})
        assert ok["sources"]
    elif case_id == "eval-13-disambiguate-timeline-vs-day-full":
        _, tl = s.call("get_timeline", {"day": "2026-11-15"})
        assert "domains" in tl and "kasa" not in tl and "oralb" not in tl
        cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
        gw = Gateway(cfg)
        assert "get_day_full" in gw.local_tools
        assert "get_timeline" in gw.local_tools["get_day_full"].description
        assert "compact_sources" in gw.local_tools["get_day_full"].input_schema["properties"]
    elif case_id == "eval-14-disambiguate-desk-energy-vs-kasa-realtime":
        listed = {t["name"]: t for t in s.send("tools/list", {})["result"]["tools"]}
        assert "Postgres" in listed["get_desk_energy"]["description"]
        cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
        gw = Gateway(cfg)
        assert "kasa.realtime" in gw.local_tools
        assert "get_desk_energy" in gw.local_tools["kasa.realtime"].description
    elif case_id == "eval-15-disambiguate-debt-history-vs-live-money":
        listed = {t["name"]: t for t in s.send("tools/list", {})["result"]["tools"]}
        assert "detail" in listed["get_debt_history"]["inputSchema"]["properties"]
        cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
        money = next(srv for srv in cfg.servers if srv.namespace == "money")
        assert {"list_accounts", "get_cashflow"} <= set(money.tools)
    elif case_id == "eval-16-disambiguate-source-status-vs-gateway-status":
        _, src = s.call("get_source_status", {})
        assert "sources" in src and "remotes" not in src
        cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
        gw = Gateway(cfg)
        assert "gateway_status" in gw.local_tools
        assert "attestation" in gw.local_tools["gateway_status"].description.lower()
    elif case_id == "eval-17-gateway-federated-routing":
        cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
        enabled = {srv.namespace: srv for srv in cfg.servers if srv.enabled}
        assert {"money", "oralb", "proton", "hermes", "alexa", "teams"} <= set(enabled)
        assert cfg.kasa is not None and cfg.kasa.enabled
        assert all(srv.attest_read_only is None for srv in cfg.servers)
        assert set(enabled["alexa"].drop_keys) >= {"serialNumber", "entityId", "applianceId", "endpointId"}
        assert set(enabled["teams"].drop_keys) >= {"skypeToken", "authToken", "accessToken", "refreshToken"}
        srv = mcp_server.create_server(dsns["dos_reader"], Gateway(cfg))

        async def check_local_annotations():
            tools = await srv.list_tools()
            assert all(t.annotations and t.annotations.read_only_hint is True and t.annotations.destructive_hint is False
                       for t in tools)

        asyncio.run(check_local_annotations())
    elif case_id == "eval-18-federated-teams-unread":
        cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
        teams = next(srv for srv in cfg.servers if srv.namespace == "teams")
        assert "teams_get_unread" in teams.tools
    elif case_id == "eval-19-federated-live-money-accounts":
        cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
        money = next(srv for srv in cfg.servers if srv.namespace == "money")
        assert "list_accounts" in money.tools
    elif case_id == "eval-20-federated-live-desk-watts":
        cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
        gw = Gateway(cfg)
        assert "kasa.realtime" in gw.local_tools
    else:
        raise AssertionError(f"Unhandled eval case in XML: {case_id}")


@pytest.mark.parametrize("pair", _load_eval_pairs(), ids=lambda p: p["id"])
def test_eval_pair_executes_end_to_end(pair, eval_session, dsns):
    _run_eval_case(pair["id"], eval_session, dsns)


def test_model_eval_harness_catalog_and_grader():
    from tests.evals import run_model_eval

    cases = run_model_eval.load_eval_cases()
    assert len(cases) == 20
    catalog = run_model_eval.build_full_catalog()
    assert catalog["tool_count"] >= 50
    # 27 000 → 30 000 on 2026-12-19: tivra.* (6 tools, ~3.2k; their descriptions are already short, ~135 each)
    assert catalog["schema_chars"] < 30_000
    assert "teams.teams_get_unread" in catalog["tools_by_name"]
    assert "money.list_accounts" in catalog["tools_by_name"]
    assert "kasa.realtime" in catalog["tools_by_name"]

    # Grader passes valid schema + selection + answer and fails wrong tool selection
    sel, sch, ans, notes = run_model_eval.grade_case(
        "eval-19-federated-live-money-accounts",
        [{"method": "tools/call", "name": "money.list_accounts", "arguments": {}}],
        [],
        "Listed live accounts from Whisper Money.",
        catalog,
    )
    assert sel and sch and ans and not notes

    sel_bad, sch_bad, _, notes_bad = run_model_eval.grade_case(
        "eval-19-federated-live-money-accounts",
        [{"method": "tools/call", "name": "get_debt_history", "arguments": {"since": "2026-11-01"}}],
        [],
        "Debt history",
        catalog,
    )
    assert not sel_bad and sch_bad and notes_bad

    # Verify checked-in live model-in-the-loop report if present
    report_path = Path(__file__).resolve().parent / "evals" / "model_eval_report.json"
    if report_path.exists():
        report = json.loads(report_path.read_text(encoding="utf-8"))
        assert report["zero_tool_hints"] is True
        assert report["protocol"] == "2025-11-25"
        assert report["summary"]["total"] == 20
        assert report["summary"]["schema_valid_ok"] == 20

