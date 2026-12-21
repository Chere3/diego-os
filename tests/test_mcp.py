"""MCP over stdio, end to end: spawn `diego-os-mcp` and talk JSON-RPC with it."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

from diego_os import config, db, mcp_server
from diego_os.adapters.base import Event, RunStats, upsert_events
from tests.seed import seed

BIN = Path(sys.executable).with_name("diego-os-mcp")


class Session:
    def __init__(self, env):
        self.proc = subprocess.Popen([str(BIN)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env=env, text=True)
        self.next_id = 0

    def send(self, method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            self.next_id += 1
            msg["id"] = self.next_id
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        if notify:
            return None
        while True:
            line = self.proc.stdout.readline()
            assert line, self.proc.stderr.read()
            reply = json.loads(line)
            if reply.get("id") == msg["id"]:
                return reply

    def call(self, name, arguments):
        result = self.send("tools/call", {"name": name, "arguments": arguments})["result"]
        if result.get("isError"):
            return result, result["content"][0]["text"] if result.get("content") else None
        return result, json.loads(result["content"][0]["text"])

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=10)


@pytest.fixture()
def session(dsns):
    seed()
    # Gateway off: these tests do not touch the real MCP servers (test_gateway_e2e.py tests the gateway).
    env = {**os.environ, "DIEGO_OS_GATEWAY_CONFIG": ""}
    s = Session(env)
    init = s.send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "test", "version": "0"}})
    assert init["result"]["serverInfo"]["name"] == "diego-os"
    s.send("notifications/initialized", notify=True)
    yield s
    s.close()


def test_only_read_only_tools_are_exposed(session):
    tools = session.send("tools/list", {})["result"]["tools"]
    # stdio (Hermes) = native tools + local-only ones (get_presence; the remote does not have them: test_presence.py).
    assert sorted(t["name"] for t in tools) == sorted(mcp_server.TOOL_NAMES + mcp_server.LOCAL_ONLY_TOOL_NAMES)
    for t in tools:
        assert t["annotations"]["readOnlyHint"] is True and t["annotations"]["destructiveHint"] is False
        assert not any(word in t["name"] for word in ("create", "update", "delete", "write", "set"))


def test_query_events_and_timeline(session):
    _, data = session.call("query_events", {"domain": "finanzas"})
    assert [e["source_id"] for e in data["events"]] == ["t1"]
    _, data = session.call("get_timeline", {"day": "2026-11-15"})
    assert "salud" in data["domains"] and "finanzas" in data["domains"]


def test_status_card_and_cross(session):
    _, data = session.call("get_source_status", {})
    assert {s["source"] for s in data["sources"]} == {"fitbit", "diego_money", "tenaz", "diego_money_balances", "oralb", "kasa_energy", "smart_wake", "bedroom_ops", "hidro", "career_ops", "tivra", "linkedin", "whatsapp_bot", "cuadra", "uag_canvas", "agents"}
    _, data = session.call("get_monthly_card", {"month": "2026-10"})
    assert data["status"] == "not_generated"
    _, data = session.call("get_sleep_vs_tenaz", {"since": "2026-11-15", "until": "2026-11-15"})
    assert data["days"][0]["sleep"]["minutes_asleep"] == 401


def test_bad_arguments_are_tool_errors_not_crashes(session):
    result, message = session.call("get_timeline", {"day": "mañana"})
    assert result["isError"] is True and "YYYY-MM-DD" in message
    result, _ = session.call("query_events", {"limit": 10_000})
    assert result["isError"] is True
    _, data = session.call("get_source_status", {})          # the process is still alive
    assert data["sources"]


def test_unknown_tool_is_rejected(session):
    reply = session.send("tools/call", {"name": "delete_events", "arguments": {}})
    assert "error" in reply or reply["result"]["isError"] is True


def test_binary_is_installed():
    assert BIN.exists() or shutil.which("diego-os-mcp")


def _seed_desk_power():
    """One measured (synthetic) hour on 2026-11-15 at 10:00; the rest of the range has no events."""
    hour = datetime(2026, 11, 15, 10, tzinfo=config.TZ)
    data = {"desk_wh": {"Mac": 18, "Monitor": 22}, "desk_total_wh": 40, "echo_wh": 2, "samples": 4,
            "expected_samples": 4, "from": "2026-11-15T10:00:31-06:00", "to": "2026-11-15T11:00:31-06:00",
            "resolution_wh": 1}
    with db.connect("dos_writer") as conn, conn.transaction():
        upsert_events(conn, [Event("kasa_energy", "hogar", "desk_power_hour", "2026-11-15T10:00-06:00", hour, data)],
                      RunStats(), {"adapter": "test"})


def test_get_desk_energy_over_stdio(session):
    tools = {t["name"]: t for t in session.send("tools/list", {})["result"]["tools"]}
    schema = tools["get_desk_energy"]["inputSchema"]
    assert schema["required"] == ["since"] and set(schema["properties"]["resolution"]["enum"]) == {
        "hour", "quarter", "day"}
    assert "echo" in tools["get_desk_energy"]["description"].lower()
    _seed_desk_power()
    _, data = session.call("get_desk_energy", {"since": "2026-11-15T09:00", "until": "2026-11-15T12:00"})
    # The adapter never ran on this database: what has no event is pending, not a gap and not zero.
    assert [(r["start"], r["status"]) for r in data["rows"]] == [
        ("2026-11-15T09:00-06:00", "pending"), ("2026-11-15T10:00-06:00", "ok"), ("2026-11-15T11:00-06:00", "pending")]
    assert data["rows"][1]["desk_total_wh"] == 40 and data["rows"][1]["echo_wh"] == 2
    assert data["totals"]["desk_total_wh"] == 40 and data["totals"]["hours_pending"] == 2
    assert data["echo_outlet"] == "Alexa"
    assert data["presence"] == {"status": "not_derivable", "reason": "no_presence_data"}
    _, timeline = session.call("get_timeline", {"day": "2026-11-15"})
    assert timeline["desk_power"] == {"desk_power_hours": 1, "see": "get_desk_energy"}
    assert all(e["type"] != "desk_power_hour" for events in timeline["domains"].values() for e in events)


def test_get_desk_energy_errors_are_clear(session):
    result, message = session.call("get_desk_energy", {"since": "2026-11-15", "resolution": "minute"})
    assert result["isError"] is True and "hour" in message and "quarter" in message
    result, message = session.call("get_desk_energy", {"since": "2026-11-16", "until": "2026-11-15"})
    assert result["isError"] is True and "since must be before until" in message
    result, message = session.call("get_desk_energy", {"since": "2026-10-01", "until": "2026-11-15"})
    assert result["isError"] is True and "31 days" in message
    _, data = session.call("get_source_status", {})                 # the process is still alive
    assert data["sources"]

def test_charge_date_coverage_over_stdio(session):
    _, data = session.call("get_charged_at_coverage", {"since": "2026-11-01", "until": "2026-11-30"})
    # The seed has a live transaction from before v0.3.0: no charge_match → not_evaluated, counts only.
    assert data["totals"] == {"total": 1, "matched": 0, "ambiguous": 0, "no_candidate": 0, "not_covered": 0,
                              "not_evaluated": 1}
    assert "IGNORE" not in json.dumps(data) and "53350" not in json.dumps(data)
    result, message = session.call("get_charged_at_coverage", {"since": "2026-12-01", "until": "2026-11-01"})
    assert result["isError"] is True and "since" in message


def test_get_uag_activities_over_stdio(session):
    tools = {t["name"]: t for t in session.send("tools/list", {})["result"]["tools"]}
    schema = tools["get_uag_activities"]["inputSchema"]
    assert set(schema["properties"]["status"]["enum"]) >= {"all", "pending", "overdue", "submitted", "graded"}
    assert set(schema["properties"]["kind"]["enum"]) == {"all", "quiz", "assignment"}
    _, data = session.call("get_uag_activities", {})
    assert data["status"] == "never_run" and data["summary"] is None
    result, message = session.call("get_uag_activities", {"days_ahead": 7, "until": "2026-12-31"})
    assert result["isError"] is True and "days_ahead" in message



def test_http_transport_never_follows_redirects_or_proxies(monkeypatch):
    """Adversarial review 2026-12-19 (S1): a 3xx does not resend the bearer elsewhere and http_proxy does not count."""
    import http.server
    import threading

    from diego_os import mcp_client

    hits: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            hits.append(self.path)
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/steal")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    try:
        send = mcp_client._http_transport(f"http://127.0.0.1:{server.server_port}/mcp", timeout=5)
        with pytest.raises(mcp_client.McpError) as caught:
            send({"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"Authorization": "Bearer x"})
        assert caught.value.status == 302 and hits == ["/mcp"]     # arrived directly (no proxy) and did not follow
    finally:
        server.shutdown()
