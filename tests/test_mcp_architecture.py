"""Comprehensive architectural tests covering all 6 Diego OS MCP Executive Verdict areas:

1. Security, Isolation & Auth (RFC 8707 validate_token_resource, RefreshToken.resource,
   psycopg error redaction vs BadQuery self-correction, drop_keys-before-truncation, no oralb override).
2. Transport & Protocol Hygiene (2025-11-25 negotiation, Postgres connection reuse + rollback + lifespan
   close, tools.listChanged capability + notifications/tools/list_changed).
3. Context Efficiency — Upfront (schema/description caps, title stripping without dropping fields
   named 'title', zero outputSchema bloat, pruned deploy/gateway.toml allowlists).
4. Context Efficiency — Responses (compact JSON, 25k char cap + structured_content drop, markdown
   mode across all 6 tools, timeline domains filter, debt detail='summary', UAG offset pagination,
   get_day_full compact_sources).
5. Tool Design & Disambiguation (Pydantic enums/bounds in inputSchema, downstream idempotentHint &
   openWorldHint preservation under forced readOnlyHint=True/destructiveHint=False).
6. MCP Primitives, Skills & Evals (all 6 Resources, all 4 Prompts, SKILL.md, Hermes v0.3 prompt).
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
from datetime import date, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import psycopg
import pytest
from mcp.server.mcpserver.exceptions import ResourceError, ResourceNotFoundError, ToolError
from mcp.shared.exceptions import MCPError
from mcp.types import INVALID_PARAMS, CallToolResult, ImageContent, TextContent

from diego_os import config, db, mcp_client, mcp_server, queries
from diego_os.adapters.base import Event, RunStats, upsert_events
from diego_os.gateway import config as gw_config
from diego_os.gateway import policy
from diego_os.gateway.core import Gateway, _remote_annotations
from diego_os.gateway.store import AuditLog
from diego_os.mcp_format import (
    CHARACTER_LIMIT,
    compact_json,
    format_markdown,
    truncate_call_result,
    truncate_text,
)
from diego_os.remote import server as remote_server
from tests.seed import seed
from tests.test_mcp import Session

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_teams_ro_module():
    path = REPO_ROOT / "deploy" / "teams-ro" / "server.py"
    spec = importlib.util.spec_from_file_location("teams_ro_server_arch", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _has_key_outside_properties(obj: Any, target: str) -> bool:
    """True if `target` appears as a JSON Schema keyword (not as a property name inside `properties`)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == target:
                return True
            if k in ("properties", "$defs", "definitions", "patternProperties") and isinstance(v, dict):
                if any(_has_key_outside_properties(sub, target) for sub in v.values()):
                    return True
            elif _has_key_outside_properties(v, target):
                return True
    elif isinstance(obj, list):
        return any(_has_key_outside_properties(item, target) for item in obj)
    return False


# ---------------------------------------------------------------------------
# Area 1: Security, Isolation & Auth
# ---------------------------------------------------------------------------


def test_zero_annotation_overrides_and_teams_drop_keys_in_gateway_toml():
    cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
    for srv in cfg.servers:
        assert srv.attest_read_only is None, f"{srv.namespace} still has attest_read_only override"
    teams = next(s for s in cfg.servers if s.namespace == "teams")
    assert {"skypeToken", "authToken", "accessToken", "refreshToken"} <= set(teams.drop_keys)


def test_remote_auth_settings_enforce_token_resource_validation():
    src = (REPO_ROOT / "src" / "diego_os" / "remote" / "server.py").read_text(encoding="utf-8")
    assert "validate_token_resource=True" in src
    assert "max_sessions = MAX_SESSIONS" in src
    assert remote_server.MAX_SESSIONS > 0


def test_native_psycopg_error_is_redacted_while_bad_query_passes_through(dsns):
    srv = mcp_server.create_server(dsns["dos_reader"], None)

    async def run():
        # BadQuery surfaces cleanly as self-correcting ToolError
        with pytest.raises(ToolError, match="YYYY-MM-DD"):
            await srv._call_native("get_timeline", {"day": "not-a-date"}, None)

        # Simulated psycopg error with sensitive connection string must be redacted to class name only
        orig = srv._native_tools._acquire_conn

        def boom():
            raise psycopg.OperationalError(
                "connection failed: host=10.0.0.99 user=dos_reader password=SUPER_SECRET_PW"
            )

        srv._native_tools._acquire_conn = boom  # type: ignore[method-assign]
        try:
            with pytest.raises(ToolError) as exc_info:
                await srv._call_native("get_source_status", {}, None)
            with pytest.raises(ResourceError) as res_exc:
                await srv.read_resource("diego-os://sources/status")
        finally:
            srv._native_tools._acquire_conn = orig  # type: ignore[method-assign]
        msg = str(exc_info.value)
        assert "database unavailable (OperationalError)" in msg
        assert "SUPER_SECRET_PW" not in msg and "10.0.0.99" not in msg
        res_msg = str(res_exc.value)
        assert "database unavailable (OperationalError)" in res_msg
        assert "SUPER_SECRET_PW" not in res_msg and "10.0.0.99" not in res_msg

    asyncio.run(run())


def test_resources_and_prompts_enforce_call_guard_audit_and_unsealed_refusal(dsns, tmp_path):
    seed()
    records: list[dict[str, Any]] = []
    guard_calls: list[str | None] = []
    block_guard = False
    seal_ok = True

    class FakeAudit(AuditLog):
        def __init__(self) -> None:
            super().__init__(tmp_path / "audit.jsonl")

        def record(self, tool: str, outcome: str, duration_ms: int, client: str | None = None) -> bool:
            if not seal_ok:
                return False
            records.append({"tool": tool, "outcome": outcome, "client": client})
            return True

    def guard(client_id: str | None) -> None:
        guard_calls.append(client_id)
        if block_guard:
            raise MCPError(mcp_server.AUDIT_UNAVAILABLE, "rate limited")

    srv = mcp_server.create_server(
        dsns["dos_reader"],
        None,
        audit=FakeAudit(),
        call_guard=guard,
        require_audit=True,
    )

    async def run():
        nonlocal block_guard, seal_ok
        # Normal resource read & prompt get must invoke guard + write closed-vocabulary audit records
        res = await srv.read_resource("diego-os://schema/events")
        assert res
        prompt = await srv.get_prompt("daily_brief", {"day": "2026-11-15"})
        assert prompt.messages
        assert len(guard_calls) == 2
        assert [(r["tool"], r["outcome"]) for r in records] == [
            ("resource:events_schema", "ok"),
            ("prompt:daily_brief", "ok"),
        ]

        # Unknown resource/prompt never leaks attacker-supplied strings into audit log
        with pytest.raises(ResourceNotFoundError):
            await srv.read_resource("diego-os://secret/attacker-injected")
        with pytest.raises(MCPError):
            await srv.get_prompt("attacker_injected_prompt", {})
        assert records[-2]["tool"] == "resource:unknown"
        assert records[-1]["tool"] == "prompt:unknown"

        # Call guard refusal blocks both resources and prompts before execution
        block_guard = True
        with pytest.raises(MCPError):
            await srv.read_resource("diego-os://schema/events")
        with pytest.raises(MCPError):
            await srv.get_prompt("daily_brief", {"day": "2026-11-15"})
        block_guard = False

        # Unsealed audit refusal: when sealing fails and require_audit=True, neither result is delivered
        seal_ok = False
        with pytest.raises(MCPError) as res_err:
            await srv.read_resource("diego-os://schema/events")
        assert res_err.value.error.code == mcp_server.AUDIT_UNAVAILABLE
        with pytest.raises(MCPError) as prompt_err:
            await srv.get_prompt("daily_brief", {"day": "2026-11-15"})
        assert prompt_err.value.error.code == mcp_server.AUDIT_UNAVAILABLE

    asyncio.run(run())


def test_truncate_call_result_enforces_cap_across_text_and_non_text_blocks():
    big_text = "x" * (CHARACTER_LIMIT + 5000)
    raw = CallToolResult(
        content=[
            TextContent(type="text", text=big_text),
            ImageContent(type="image", data="AAAA", mimeType="image/png"),
            TextContent(type="text", text="trailing block dropped after cap"),
        ],
        structured_content={"huge": big_text},
        is_error=False,
    )
    capped = truncate_call_result(raw, limit=CHARACTER_LIMIT, hint="Use smaller limit.")
    assert len(capped.content) >= 1
    assert isinstance(capped.content[0], TextContent)
    assert len(capped.content[0].text) <= CHARACTER_LIMIT
    assert "[TRUNCATED:" in capped.content[0].text
    assert "Use smaller limit." in capped.content[0].text
    assert capped.structured_content is None

    # Oversized non-text block (e.g., huge base64 image) must not bypass the character limit
    huge_img = CallToolResult(
        content=[ImageContent(type="image", data="B" * 30_000, mimeType="image/png")],
        is_error=False,
    )
    capped_img = truncate_call_result(huge_img, limit=2000)
    assert len(capped_img.content) == 1
    assert isinstance(capped_img.content[0], TextContent)
    assert "[TRUNCATED:" in capped_img.content[0].text
    assert len(capped_img.content[0].text) <= 2000


def test_gateway_drops_secret_keys_before_truncating_response():
    """Verify drop_keys runs strictly BEFORE truncate_call_result in gateway/core.py."""
    src = (REPO_ROOT / "src" / "diego_os" / "gateway" / "core.py").read_text(encoding="utf-8")
    drop_idx = src.index("remote.drop.result(raw)")
    trunc_idx = src.index("truncate_call_result(")
    assert drop_idx < trunc_idx


# ---------------------------------------------------------------------------
# Area 2: Transport & Protocol Hygiene
# ---------------------------------------------------------------------------


def test_protocol_versions_aligned_to_2025_11_25():
    assert mcp_client.PROTOCOL_VERSION == "2025-11-25"
    assert mcp_client.SUPPORTED_PROTOCOL_VERSIONS == ("2025-11-25", "2025-06-18")
    teams_ro = _load_teams_ro_module()
    assert teams_ro.PROTOCOL_VERSION == "2025-11-25"
    assert teams_ro.SUPPORTED_PROTOCOL_VERSIONS == frozenset({"2025-11-25", "2025-06-18"})


def test_mcp_client_protocol_negotiation_fallback_header_and_rejection():
    seen_requests: list[tuple[dict[str, Any], dict[str, str]]] = []

    def fallback_transport(body: dict[str, Any], headers: dict[str, str]) -> tuple[dict[str, str], str]:
        seen_requests.append((body, dict(headers)))
        method = body["method"]
        if method == "initialize":
            ver = body["params"]["protocolVersion"]
            if ver == "2025-11-25":
                # Simulate older server rejecting 2025-11-25 with JSON-RPC INVALID_PARAMS
                return {}, json.dumps({"jsonrpc": "2.0", "id": body["id"], "error": {"code": -32602, "message": "unsupported"}})
            return {"mcp-session-id": "sess-1"}, json.dumps(
                {"jsonrpc": "2.0", "id": body["id"], "result": {"protocolVersion": "2025-06-18"}}
            )
        if method == "notifications/initialized":
            return {}, ""
        if method == "tools/list":
            return {}, json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {"tools": [{"name": "ping", "annotations": {"readOnlyHint": True}}]},
                }
            )
        raise AssertionError(f"unexpected method {method}")

    client = mcp_client.ReadOnlyMcpClient(
        "http://example.invalid/mcp", "tok", frozenset({"ping"}), transport=fallback_transport
    )
    client.connect()
    assert client.protocol_version == "2025-06-18"
    # First initialize attempted 2025-11-25 without MCP-Protocol-Version header, second fell back to 2025-06-18
    assert seen_requests[0][0]["params"]["protocolVersion"] == "2025-11-25"
    assert "MCP-Protocol-Version" not in seen_requests[0][1]
    assert seen_requests[1][0]["params"]["protocolVersion"] == "2025-06-18"
    # Every post-initialize request carries MCP-Protocol-Version: 2025-06-18
    for body, headers in seen_requests[2:]:
        assert headers.get("MCP-Protocol-Version") == "2025-06-18", f"missing header on {body['method']}"

    # Server negotiating an unsupported protocol version must fail closed
    def bad_version_transport(body: dict[str, Any], headers: dict[str, str]) -> tuple[dict[str, str], str]:
        return {}, json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": {"protocolVersion": "1999-01-01"}})

    bad_client = mcp_client.ReadOnlyMcpClient(
        "http://example.invalid/mcp", "tok", frozenset({"ping"}), transport=bad_version_transport
    )
    with pytest.raises(mcp_client.McpError, match="unsupported protocol version"):
        bad_client.connect()
    assert bad_client.protocol_version is None


def test_stdio_handshake_negotiates_2025_11_25_and_version_0_3_0(dsns):
    seed()
    env = {**os.environ, "DIEGO_OS_GATEWAY_CONFIG": ""}
    s = Session(env)
    try:
        init = s.send(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "arch-test", "version": "1"},
            },
        )
        res = init["result"]
        assert res["protocolVersion"] == "2025-11-25"
        assert res["serverInfo"]["name"] == "diego-os"
        assert res["serverInfo"]["version"] == "0.3.0"
        assert "resources" in res["capabilities"]
        assert "prompts" in res["capabilities"]
    finally:
        s.close()


def test_postgres_connection_reused_per_thread_rolled_back_and_closed(dsns):
    seed()
    tools = mcp_server.DiegoOSTools(dsns["dos_reader"])
    try:
        with tools._conn() as c1:
            id1 = id(c1)
            c1.execute("SELECT 1").fetchone()
        # After context exit, connection stays open, idle (rolled back), and is reused on next call
        assert c1.closed is False
        assert c1.info.transaction_status == psycopg.pq.TransactionStatus.IDLE
        with tools._conn() as c2:
            assert id(c2) == id1
        # If the underlying connection drops, _acquire_conn transparently reconnects
        c1.close()
        with tools._conn() as c3:
            assert id(c3) != id1 and c3.closed is False
            assert c3.execute("SELECT 1").fetchone() == (1,)
    finally:
        tools.close()
    assert tools._local.__dict__.get("conn") is None
    assert not tools._open_conns


def test_tools_list_changed_notifies_every_drifted_session_independently():
    cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
    gw = Gateway(cfg)
    srv = mcp_server.create_server("dbname=unused", gw)

    init_opts = srv._lowlevel_server.create_initialization_options()
    assert init_opts.capabilities.tools is not None
    assert init_opts.capabilities.tools.list_changed is True

    async def run():
        s1 = AsyncMock()
        s2 = AsyncMock()
        ctx1 = type("Ctx", (), {"session": s1})()
        ctx2 = type("Ctx", (), {"session": s2})()

        # Initial observation for both sessions records current signature with no spurious notification
        assert await srv.notify_if_tools_changed(ctx1) is False
        assert await srv.notify_if_tools_changed(ctx2) is False
        assert s1.send_tool_list_changed.await_count == 0
        assert s2.send_tool_list_changed.await_count == 0

        # Simulate tool catalog change: BOTH tracked sessions drifted and BOTH must be notified
        srv._session_tool_sigs[s1] = ("stale.tool",)
        srv._session_tool_sigs[s2] = ("stale.tool",)
        assert await srv.notify_if_tools_changed(ctx1) is True
        assert s1.send_tool_list_changed.await_count == 1
        assert s2.send_tool_list_changed.await_count == 1

        # Next check with unchanged signature -> silent for both
        assert await srv.notify_if_tools_changed(ctx1) is False
        assert s1.send_tool_list_changed.await_count == 1
        assert s2.send_tool_list_changed.await_count == 1

        # If s1 drifts and s2 calls list_tools (exclude_session=s2), only s1 gets notified
        srv._session_tool_sigs[s1] = ("old.tool",)
        srv._session_tool_sigs[s2] = ("old.tool",)
        assert await srv.notify_if_tools_changed(ctx2, exclude_session=s2) is True
        assert s1.send_tool_list_changed.await_count == 2
        assert s2.send_tool_list_changed.await_count == 1

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Area 3: Context Efficiency — Upfront
# ---------------------------------------------------------------------------


def test_native_upfront_schema_budget_and_no_bloat():
    srv = mcp_server.create_server("dbname=unused", None)

    async def run():
        tools = await srv.list_tools()
        assert len(tools) == 11
        total_chars = 0
        for tool in tools:
            dumped = tool.model_dump(by_alias=True, exclude_none=True)
            total_chars += len(json.dumps(dumped, separators=(",", ":")))
            assert "outputSchema" not in dumped, f"{tool.name} should have structured_output=False"
            assert tool.description and len(tool.description) <= 350, (
                f"{tool.name} description too long ({len(tool.description or '')} chars)"
            )
            assert not _has_key_outside_properties(dumped["inputSchema"], "title"), (
                f"{tool.name} still contains Pydantic 'title' bloat in inputSchema"
            )
        # Baseline before optimization was 13,002 chars; keep comfortably under 7,500 chars.
        assert total_chars < 7_500, f"Native schema total {total_chars} exceeded 7,500-char budget"

    asyncio.run(run())


def test_compact_schema_preserves_property_named_title_opaque_literals_and_constraints():
    raw = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "OuterTitle",
        "type": "object",
        "additionalProperties": False,
        "required": ["title", "limit"],
        "dependentSchemas": {
            "title": {
                "title": "DepTitle",
                "type": "object",
                "required": ["limit"],
            }
        },
        "properties": {
            "title": {
                "title": "TitleFieldTitle",
                "type": "string",
                "minLength": 1,
                "maxLength": 80,
                "description": "Search   by   exact   title   " + ("word " * 40),
                "examples": ["Exam 1"],
            },
            "limit": {
                "title": "Limit",
                "type": "integer",
                "minimum": 1,
                "maximum": 500,
                "default": 50,
            },
            "optional_note": {
                "anyOf": [{"type": "string", "maxLength": 64}, {"type": "null"}],
                "default": None,
                "description": "Optional note.",
            },
            "meta": {
                "type": "object",
                "default": {"title": "KeepMe", "description": "Keep literal value intact"},
                "const": {"title": "ConstTitle", "$comment": "literal"},
                "enum": [{"title": "EnumTitle", "examples": ["literal"]}],
            },
        },
    }
    compacted = policy.compact_schema(raw)
    assert "$schema" not in compacted and "title" not in compacted
    assert compacted["additionalProperties"] is False
    assert compacted["required"] == ["title", "limit"]
    # dependentSchemas keeps key name "title" while stripping inner JSON-Schema "title" metadata
    assert "title" in compacted["dependentSchemas"]
    assert "title" not in compacted["dependentSchemas"]["title"]
    # Crucially, the parameter literally named "title" is preserved!
    assert "title" in compacted["properties"]
    title_prop = compacted["properties"]["title"]
    assert "title" not in title_prop and "examples" not in title_prop
    assert title_prop["minLength"] == 1 and title_prop["maxLength"] == 80
    assert len(title_prop["description"]) <= policy.MAX_PROP_DESCRIPTION
    assert title_prop["description"].endswith("…")
    assert compacted["properties"]["limit"] == {
        "type": "integer",
        "minimum": 1,
        "maximum": 500,
        "default": 50,
    }
    assert compacted["properties"]["optional_note"] == {
        "type": ["string", "null"],
        "maxLength": 64,
        "description": "Optional note.",
    }
    # Opaque value literals (default, const, enum) must NOT have keys stripped!
    meta = compacted["properties"]["meta"]
    assert meta["default"] == {"title": "KeepMe", "description": "Keep literal value intact"}
    assert meta["const"] == {"title": "ConstTitle", "$comment": "literal"}
    assert meta["enum"] == [{"title": "EnumTitle", "examples": ["literal"]}]


def test_schema_entry_omits_redundant_title_but_keeps_distinct_title():
    redundant = policy.schema_entry({
        "name": "aggregate_transactions",
        "title": "Aggregate Transactions",
        "inputSchema": {"type": "object"},
    })
    assert "title" not in redundant
    distinct = policy.schema_entry({
        "name": "get_cashflow",
        "title": "Monthly Income vs Expenses",
        "inputSchema": {"type": "object"},
    })
    assert distinct["title"] == "Monthly Income vs Expenses"


def test_gateway_toml_pruned_allowlists_and_policy_caps():
    assert policy.MAX_DESCRIPTION == 140
    assert policy.MAX_PROP_DESCRIPTION == 40
    cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
    by_ns = {s.namespace: s for s in cfg.servers}
    assert len(by_ns["teams"].tools) == 9
    assert len(by_ns["money"].tools) == 10
    assert "list_labels" not in by_ns["money"].tools
    assert "list_savings_goals" not in by_ns["money"].tools
    assert "list_spaces" not in by_ns["money"].tools


# ---------------------------------------------------------------------------
# Area 4: Context Efficiency — Responses
# ---------------------------------------------------------------------------


def test_compact_json_and_stdio_responses_have_no_pretty_print_waste(dsns):
    seed()
    assert compact_json({"a": 1, "b": [2, 3]}) == '{"a":1,"b":[2,3]}'
    env = {**os.environ, "DIEGO_OS_GATEWAY_CONFIG": ""}
    s = Session(env)
    try:
        s.send(
            "initialize",
            {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
        )
        s.send("notifications/initialized", notify=True)
        reply = s.send("tools/call", {"name": "get_timeline", "arguments": {"day": "2026-11-15"}})["result"]
        raw_text = reply["content"][0]["text"]
        assert "\n  " not in raw_text, "Response should be compact JSON without indent=2 whitespace"
        assert "structuredContent" not in reply
        parsed = json.loads(raw_text)
        assert parsed["date"] == "2026-11-15"
    finally:
        s.close()


def test_truncate_text_bounds_output_strictly():
    text = "a" * 1000
    out, truncated = truncate_text(text, limit=200, hint="Use limit=10.")
    assert truncated is True
    assert len(out) <= 200
    assert "Use limit=10." in out
    # Tiny limits must STILL emit an explicit truncation marker instead of silently slicing
    tiny_out, tiny_trunc = truncate_text(text, limit=25, hint="Very long hint that won't fit")
    assert tiny_trunc is True
    assert len(tiny_out) <= 25
    assert "TRUNCATED" in tiny_out
    unchanged, flag = truncate_text("short", limit=200)
    assert flag is False and unchanged == "short"


def test_uag_markdown_labels_filtered_view_honestly():
    # When status != 'all' (e.g. status='pending'), markdown must NOT fabricate 'Overdue: 0'
    filtered = format_markdown(
        "get_uag_activities",
        {
            "status": "ok",
            "filters": {"status": "pending"},
            "last_sync": {"grades_hidden": 2},
            "summary": {"total": 2, "pending": 2, "overdue": 0, "submitted": 0, "graded": 0},
            "activities": [],
        },
    )
    assert "Overdue:" not in filtered
    assert "Filtered by `status=pending`" in filtered
    assert "2 grade(s) hidden" in filtered

    unfiltered = format_markdown(
        "get_uag_activities",
        {
            "status": "ok",
            "filters": {"status": "all"},
            "last_sync": {"grades_hidden": 0},
            "summary": {"total": 3, "pending": 1, "overdue": 1, "submitted": 1, "graded": 0},
            "activities": [],
        },
    )
    assert "Overdue: 1" in unfiltered


def test_markdown_response_format_and_filtering_options(dsns):
    seed()
    hour = datetime(2026, 11, 15, 10, tzinfo=config.TZ)
    with db.connect("dos_writer") as conn, conn.transaction():
        upsert_events(
            conn,
            [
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
            ],
            RunStats(),
            {"adapter": "test"},
        )
    tools = mcp_server.DiegoOSTools(dsns["dos_reader"])
    try:
        # 1. query_events markdown
        md_ev = tools.query_events(domain="finanzas", response_format="markdown")
        assert isinstance(md_ev, str) and "## Events" in md_ev and "transaction" in md_ev

        # 2. get_timeline domain filter + markdown + invalid domain error
        tl_filtered = tools.get_timeline("2026-11-15", domains=["salud"])
        assert set(tl_filtered["domains"].keys()) == {"salud"}
        md_tl = tools.get_timeline("2026-11-15", domains=["salud"], response_format="markdown")
        assert isinstance(md_tl, str) and "## Timeline 2026-11-15" in md_tl and "salud" in md_tl
        with pytest.raises(queries.BadQuery, match="unknown domain"):
            tools.get_timeline("2026-11-15", domains=["not_a_domain"])

        # 3. get_source_status markdown
        md_src = tools.get_source_status(response_format="markdown")
        assert isinstance(md_src, str) and "## Source Status" in md_src and "`fitbit`" in md_src

        # 4. get_desk_energy markdown
        md_desk = tools.get_desk_energy("2026-11-15T09:00", "2026-11-15T12:00", response_format="markdown")
        assert isinstance(md_desk, str) and "## Desk Energy" in md_desk and "40 Wh" in md_desk

        # 5. get_debt_history detail='summary' + markdown
        dh_summary = tools.get_debt_history("2026-11-01", "2026-11-15", detail="summary")
        assert isinstance(dh_summary, dict) and dh_summary["detail"] == "summary"
        assert dh_summary["total_days_in_range"] == 15 and dh_summary["snapshot_days_count"] == 0
        md_debt = tools.get_debt_history("2026-11-01", "2026-11-15", detail="summary", response_format="markdown")
        assert isinstance(md_debt, str) and "## Debt History" in md_debt

        # 6. get_uag_activities markdown
        md_uag = tools.get_uag_activities(response_format="markdown")
        assert isinstance(md_uag, str) and "UAG" in md_uag
        assert format_markdown("unknown_tool", {"k": 1}) == '```json\n{"k":1}\n```'
    finally:
        tools.close()


def test_uag_activities_offset_pagination(dsns):
    seed()
    due1 = datetime(2026, 11, 20, 23, 59, tzinfo=config.TZ)
    due2 = datetime(2026, 11, 22, 23, 59, tzinfo=config.TZ)
    with db.connect("dos_writer") as conn, conn.transaction():
        upsert_events(
            conn,
            [
                Event(
                    "uag_canvas",
                    "aprendizaje",
                    "uag_deadline",
                    "101:1",
                    due1,
                    {
                        "course_id": 101,
                        "assignment_id": 1,
                        "course_label": "QUIM-101",
                        "title": "Lab Report 1",
                        "is_quiz": False,
                        "points_possible": 100,
                        "workflow_state": "unsubmitted",
                    },
                ),
                Event(
                    "uag_canvas",
                    "aprendizaje",
                    "uag_deadline",
                    "101:2",
                    due2,
                    {
                        "course_id": 101,
                        "assignment_id": 2,
                        "course_label": "QUIM-101",
                        "title": "Quiz 2",
                        "is_quiz": True,
                        "points_possible": 20,
                        "workflow_state": "unsubmitted",
                    },
                ),
            ],
            RunStats(),
            {"adapter": "test"},
        )
        conn.execute(
            "UPDATE sources SET status = 'ok', last_success_at = now() WHERE source = 'uag_canvas'"
        )
    tools = mcp_server.DiegoOSTools(dsns["dos_reader"])
    try:
        p1 = tools.get_uag_activities(limit=1, offset=0)
        assert p1["summary"]["total"] == 2
        assert p1["offset"] == 0 and p1["returned"] == 1
        assert p1["has_more"] is True and p1["next_offset"] == 1
        p2 = tools.get_uag_activities(limit=1, offset=1)
        assert p2["offset"] == 1 and p2["returned"] == 1
        assert p2["has_more"] is False and p2["next_offset"] is None
        assert p1["activities"][0]["assignment_id"] != p2["activities"][0]["assignment_id"]
    finally:
        tools.close()


def test_get_day_full_compact_sources_mode():
    cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
    gw = Gateway(cfg)
    gw.attach_native(
        lambda day: {"date": day, "timezone": "America/Mexico_City", "domains": {}},
        lambda: {
            "now": "2026-11-15T12:00:00-06:00",
            "sources": [
                {"source": "fitbit", "status": "stale"},
                {"source": "diego_money", "status": "ok"},
                {"source": "tenaz", "status": "never_run"},
            ],
        },
    )

    async def run():
        full_data = await gw.get_day_full(date(2026, 11, 15))
        assert len(full_data["source_status"]["sources"]) == 3

        compact_data = await gw.get_day_full(date(2026, 11, 15), compact_sources=True)
        assert compact_data["source_status"]["sources_ok_count"] == 1
        assert {s["source"] for s in compact_data["source_status"]["non_ok_sources"]} == {"fitbit", "tenaz"}

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Area 5: Tool Design & Disambiguation
# ---------------------------------------------------------------------------


def test_uag_markdown_never_presents_filtered_counts_as_global():
    base_summary = {"total": 2, "pending": 2, "overdue": 0, "submitted": 0, "graded": 0}
    sample_item = {
        "status": "pending",
        "course_label": "BIO-201",
        "title": "Lab 1",
        "due_local_date": "2026-12-20",
        "grade": None,
    }
    # 1. Unfiltered view shows global totals
    unfiltered = format_markdown("get_uag_activities", {
        "status": "ok",
        "filters": {"status": "all", "kind": "all", "course": None, "since": None, "until": None},
        "summary": base_summary,
        "activities": [sample_item],
    })
    assert "All activities — Pending: 2 | Overdue: 0" in unfiltered

    # 2. Status filter excludes other statuses cleanly (no "Overdue: 0")
    by_status = format_markdown("get_uag_activities", {
        "status": "ok",
        "filters": {"status": "pending", "kind": "all", "course": None, "since": None, "until": None},
        "summary": base_summary,
        "activities": [sample_item],
    })
    assert "Filtered by `status=pending`" in by_status
    assert "Overdue: 0" not in by_status

    # 3. Date-range / days_ahead filter (with status=all) MUST explicitly scope counts to the active filter
    by_window = format_markdown("get_uag_activities", {
        "status": "ok",
        "filters": {"status": "all", "kind": "all", "course": None, "since": "2026-12-17", "until": "2026-12-31"},
        "summary": {"total": 0, "pending": 0, "overdue": 0, "submitted": 0, "graded": 0},
        "activities": [],
    })
    assert "Active filter: `since=2026-12-17`, `until=2026-12-31`" in by_window
    assert "ONLY within this filter" in by_window
    assert "Within filter — Pending: 0 | Overdue: 0" in by_window

    # 4. Course + kind filters also scope counts explicitly
    by_course_kind = format_markdown("get_uag_activities", {
        "status": "ok",
        "filters": {"status": "all", "kind": "quiz", "course": "BIO-201", "since": None, "until": None},
        "summary": {"total": 1, "pending": 1, "overdue": 0, "submitted": 0, "graded": 0},
        "activities": [sample_item],
    })
    assert "`kind=quiz`" in by_course_kind and "`course=BIO-201`" in by_course_kind
    assert "Within filter —" in by_course_kind

    # 5. Missing filters metadata must never claim global totals
    no_filters = format_markdown("get_uag_activities", {
        "status": "ok",
        "summary": base_summary,
        "activities": [sample_item],
    })
    assert "filter scope unspecified" in no_filters


def test_native_tool_schemas_enforce_enums_and_bounds():
    srv = mcp_server.create_server("dbname=unused", None)

    async def run():
        tools = {t.name: t for t in await srv.list_tools()}

        qe = tools["query_events"].input_schema["properties"]
        assert qe["limit"]["minimum"] == 1 and qe["limit"]["maximum"] == queries.MAX_LIMIT
        assert set(qe["response_format"]["enum"]) == {"json", "markdown"}
        domain_enum = next(opt["enum"] for opt in qe["domain"]["anyOf"] if "enum" in opt)
        assert set(domain_enum) == set(queries.DOMAINS)

        tl = tools["get_timeline"].input_schema["properties"]
        assert set(tl["response_format"]["enum"]) == {"json", "markdown"}
        assert tl["domains"]["type"] == ["array", "null"]
        assert set(tl["domains"]["items"]["enum"]) == set(queries.DOMAINS)

        dp = tools["get_debt_projection"].input_schema["properties"]
        assert dp["monthly_payment"]["exclusiveMinimum"] == 0

        dh = tools["get_debt_history"].input_schema["properties"]
        assert set(dh["detail"]["enum"]) == {"full", "summary"}
        assert set(dh["response_format"]["enum"]) == {"json", "markdown"}

        uag = tools["get_uag_activities"].input_schema["properties"]
        assert uag["limit"]["default"] == 50
        assert uag["offset"]["minimum"] == 0
        assert set(uag["kind"]["enum"]) == {"all", "quiz", "assignment"}
        assert set(uag["response_format"]["enum"]) == {"json", "markdown"}

    asyncio.run(run())


def test_remote_annotations_preserve_safe_hints_and_force_read_only():
    # Even if a downstream entry somehow passed readOnlyHint=False or destructiveHint=True,
    # _remote_annotations forces read_only_hint=True and destructive_hint=False while preserving
    # valid idempotentHint / openWorldHint booleans.
    entry = policy.schema_entry(
        {
            "name": "list_accounts",
            "inputSchema": {"type": "object"},
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        }
    )
    assert entry["annotations"] == {"idempotentHint": True, "openWorldHint": False}
    ann = _remote_annotations(entry)
    assert ann.read_only_hint is True
    assert ann.destructive_hint is False
    assert ann.idempotent_hint is True
    assert ann.open_world_hint is False

    # Open-world live search tool keeps openWorldHint=True, idempotentHint=False
    ann_open = _remote_annotations(
        {"annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True}}
    )
    assert ann_open.read_only_hint is True
    assert ann_open.destructive_hint is False
    assert ann_open.idempotent_hint is False
    assert ann_open.open_world_hint is True


# ---------------------------------------------------------------------------
# Area 6: MCP Primitives, Skills & Evals
# ---------------------------------------------------------------------------


def test_resources_and_prompts_over_real_stdio(dsns):
    seed()
    env = {**os.environ, "DIEGO_OS_GATEWAY_CONFIG": ""}
    s = Session(env)
    try:
        s.send(
            "initialize",
            {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "prim", "version": "1"}},
        )
        s.send("notifications/initialized", notify=True)

        # Resources
        res_list = s.send("resources/list", {})["result"]["resources"]
        uris = {r["uri"] for r in res_list}
        expected_uris = {
            "diego-os://schema/events",
            "diego-os://sources/status",
            "diego-os://docs/desk-energy",
            "diego-os://docs/finance",
            "diego-os://docs/uag",
        }
        assert expected_uris <= uris

        schema_res = s.send("resources/read", {"uri": "diego-os://schema/events"})["result"]["contents"][0]
        schema_data = json.loads(schema_res["text"])
        assert set(schema_data["domains"]) == set(queries.DOMAINS)

        status_res = s.send("resources/read", {"uri": "diego-os://sources/status"})["result"]["contents"][0]
        status_data = json.loads(status_res["text"])
        assert any(src["source"] == "fitbit" for src in status_data["sources"])

        for doc_uri, keyword in (
            ("diego-os://docs/desk-energy", "Echo"),
            ("diego-os://docs/finance", "charged_at"),
            ("diego-os://docs/uag", "Canvas"),
        ):
            doc_res = s.send("resources/read", {"uri": doc_uri})["result"]["contents"][0]
            assert keyword in doc_res["text"]

        # Prompts
        prompts = s.send("prompts/list", {})["result"]["prompts"]
        prompt_names = {p["name"] for p in prompts}
        assert {"daily_brief", "finance_check", "uag_deadlines", "health_review"} <= prompt_names

        brief = s.send("prompts/get", {"name": "daily_brief", "arguments": {"day": "2026-11-15"}})["result"]
        brief_text = brief["messages"][0]["content"]["text"]
        assert "2026-11-15" in brief_text and "nap=false" in brief_text

        uag_p = s.send("prompts/get", {"name": "uag_deadlines", "arguments": {"days_ahead": "7"}})["result"]
        assert "days_ahead=7" in uag_p["messages"][0]["content"]["text"]

        # Invalid prompt arguments must return JSON-RPC -32602 (INVALID_PARAMS), not -32603
        for bad_name, bad_args in (
            ("uag_deadlines", {"days_ahead": "abc"}),
            ("uag_deadlines", {"days_ahead": "0"}),
            ("daily_brief", {"day": "not-a-date"}),
            ("finance_check", {"day": "2026-13-99"}),
            ("health_review", {"month": "2026-13"}),
        ):
            err = s.send("prompts/get", {"name": bad_name, "arguments": bad_args})
            assert "error" in err, f"Expected JSON-RPC error for {bad_name}({bad_args})"
            assert err["error"]["code"] == INVALID_PARAMS, f"Expected -32602 for {bad_name}, got {err}"
    finally:
        s.close()


def test_gateway_status_resource_registered_when_gateway_attached():
    cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
    gw = Gateway(cfg)
    srv = mcp_server.create_server("dbname=unused", gw)

    async def run():
        resources = await srv.list_resources()
        uris = {str(r.uri) for r in resources}
        assert "diego-os://gateway/status" in uris

    asyncio.run(run())


def test_skill_and_hermes_v03_docs_are_complete():
    skill_path = REPO_ROOT / "skills" / "diego-os" / "SKILL.md"
    assert skill_path.exists()
    skill = skill_path.read_text(encoding="utf-8")
    assert skill.startswith("---\nname: diego-os\n")
    for tool_name in mcp_server.TOOL_NAMES:
        assert tool_name in skill, f"SKILL.md missing native tool {tool_name}"
    for uri in (
        "diego-os://schema/events",
        "diego-os://sources/status",
        "diego-os://docs/desk-energy",
        "diego-os://docs/finance",
        "diego-os://docs/uag",
        "diego-os://gateway/status",
    ):
        assert uri in skill, f"SKILL.md missing resource {uri}"
    for prompt in ("daily_brief", "finance_check", "uag_deadlines", "health_review"):
        assert prompt in skill, f"SKILL.md missing prompt {prompt}"

    hermes_prompt = (REPO_ROOT / "docs" / "diego-os" / "prompts" / "hermes-diego-os.md").read_text(encoding="utf-8")
    assert "(v0.3)" in hermes_prompt
    for tool_name in mcp_server.TOOL_NAMES:
        assert tool_name in hermes_prompt, f"hermes-diego-os.md missing native tool {tool_name}"
    assert "diego-os://schema/events" in hermes_prompt
    assert "daily_brief" in hermes_prompt
    assert "SKILL.md" in hermes_prompt
