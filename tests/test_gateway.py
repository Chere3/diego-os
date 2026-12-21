"""Gateway (MCP of MCPs): publication rule, forwarding, isolated failures, timeouts, sealed audit and cache.

The remotes are tests/fake_mcp_server.py (hand-written JSON-RPC over stdio) or a fake HTTP transport. Nothing
here touches Diego's real services.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from datetime import date, datetime
from pathlib import Path

import anyio
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from diego_os import config as dos_config
from diego_os.adapters import kasa_energy
from diego_os.gateway import AUDIT_CLIENT, Gateway, core, load_gateway, local, policy, remote, smartlife
from diego_os.gateway import config as gconfig
from diego_os.gateway.config import ConfigError, load
from diego_os.gateway.store import AuditRelay
from diego_os.mcp_client import McpError

FAKE = Path(__file__).with_name("fake_mcp_server.py")
ALL_FAKE = ["get_weather", "list_items", "delete_item", "quiet_mutation", "set_mode", "bare_status", "risky_read",
            "hinted_view", "odd_hint", "typo_hint", "slow_read", "crash_read", "error_read"]
DEPLOY = Path(__file__).resolve().parents[1] / "deploy" / "gateway.toml"
LAUNCHER = Path(__file__).resolve().parents[1] / "deploy" / "launchers" / "readonly_stdio.py"
LANDLOCK_EXEC = LAUNCHER.with_name("landlock_exec.py")
# Production path (the one deploy/gateway.toml writes), even if the tests run in another copy of the repo.
DEPLOY_LAUNCHERS = Path("/home/user/proyectos/diego-os/deploy/launchers")
DEPLOY_READONLY = DEPLOY_LAUNCHERS / "readonly_stdio.py"
DEPLOY_LANDLOCK_EXEC = DEPLOY_LAUNCHERS / "landlock_exec.py"
AUDIT = Path("state") / "gateway-audit.sealed"


def toml_list(values) -> str:
    return "[" + ", ".join(json.dumps(str(v)) for v in values) + "]"


def stdio_stanza(namespace: str, tools=ALL_FAKE, *, mode="normal", attest=None, timeout=5, slow=None,
                 pidfile=None, enabled=True, command=None) -> str:
    args = [str(FAKE), "--mode", mode, "--name", namespace]
    if slow is not None:
        args += ["--slow", str(slow)]
    if pidfile is not None:
        args += ["--pidfile", str(pidfile)]
    lines = ["[[servers]]", f'namespace = "{namespace}"', f"enabled = {'true' if enabled else 'false'}",
             'transport = "stdio"', f"command = {json.dumps(command or sys.executable)}",
             f"args = {toml_list(args)}", 'env = ["HOME", "PATH"]', f"timeout_seconds = {timeout}",
             f"tools = {toml_list(tools)}"]
    if attest:
        lines.append(f"attest_read_only = {json.dumps(attest)}")
    return "\n".join(lines) + "\n"


def write_config(tmp_path: Path, *stanzas: str, discovery=3.0, extra: str = "") -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "gateway.toml"
    path.write_text(
        "[gateway]\n"
        f"discovery_timeout_seconds = {discovery}\n"
        f"cache_path = {json.dumps(str(tmp_path / 'cache' / 'gateway-tools.json'))}\n"
        f"audit_path = {json.dumps(str(tmp_path / AUDIT))}\n\n"
        + "\n".join(stanzas) + "\n" + extra, encoding="utf-8")
    return path


def gateway(tmp_path: Path, *stanzas: str, discovery=3.0, extra: str = "", **kwargs) -> Gateway:
    return Gateway(load(write_config(tmp_path, *stanzas, discovery=discovery, extra=extra)), **kwargs)


def listed(gw: Gateway) -> set[str]:
    return {t.name for t in anyio.run(gw.list_tools)}


def call(gw: Gateway, name: str, arguments=None):
    result = anyio.run(gw.call_tool, name, arguments or {})
    text = result.content[0].text if result.content else ""
    try:
        return result.is_error, json.loads(text)
    except ValueError:
        return result.is_error, text


def status(gw: Gateway, namespace: str) -> dict:
    data = anyio.run(gw.gateway_status)
    return next(r for r in data["remotes"] if r["namespace"] == namespace)


@pytest.fixture()
def closing():
    made: list[Gateway] = []
    yield made.append
    for gw in made:
        gw.close()


# --- publication rule -------------------------------------------------------------------------

ALEXA_WRITES = ["alexa_core_speak_exact", "alexa_core_ensure_weekday_alarm", "alexa_announce", "set_light_power",
                "set_light_brightness", "set_light_color", "set_device_volume", "adjust_device_volume",
                "set_dnd_status"]


# Real Diego Money writes (Str::snake of the classes that extend WriteTool).
MONEY_WRITES = ["apply_automation_rule", "categorize_transaction", "create_account", "create_automation_rule",
                "create_balance", "create_budget", "create_category", "create_label", "create_transaction",
                "delete_automation_rule", "delete_budget", "delete_category", "delete_label", "delete_transaction",
                "label_transaction", "merge_transaction_splits", "split_transaction", "update_account",
                "update_automation_rule", "update_budget", "update_category", "update_label", "update_transaction"]


@pytest.mark.parametrize("name", ["set_mode", "delete_item", "send_email", "sendEmail", "turnOn", "alexa.speak",
                                  "money.transfer_funds", "label_message", "plug_off", "create_transaction",
                                  "turnon", "poweroff", "sendmessage", "deleteitem", "SETMODE", "set2_mode",
                                  "alexa_turnon", "itemdelete", "lights.switchoff", "overwrite_file", "unsplit",
                                  *ALEXA_WRITES, *MONEY_WRITES])
def test_write_names_are_detected(name):
    assert policy.looks_like_write(name)


@pytest.mark.parametrize("name", ["get_weather", "list_items", "search_messages", "read_message",
                                  "oralb_daily_summary", "kasa.realtime", "kasa.day", "smartlife.device_states", "smartlife.day",
                                  "gateway_status", "get_day_full", "list_smarthome_devices", "get_dnd_status",
                                  "alexa_core_list_echoes", "money.get_net_worth", "money.list_labels",
                                  "money.list_categories", "money.spending_by_category", "money.search_transactions",
                                  "proton.list_folders", "alexa.get_all_sensor_data", "get_settings",
                                  "list_speakers", "list_payments"])
def test_read_names_are_not_flagged(name):
    assert not policy.looks_like_write(name)


def test_read_only_verdict_cannot_be_overridden_by_attestation():
    v = policy.read_only_verdict
    assert v({"annotations": {"readOnlyHint": True}}, False) is None
    assert v({"annotations": {"readOnlyHint": True, "destructiveHint": True}}, True) == policy.NOT_READ_ONLY
    assert v({"annotations": {"readOnlyHint": False}}, True) == policy.NOT_READ_ONLY
    assert v({"annotations": {"openWorldHint": True}}, True) == policy.NOT_READ_ONLY
    assert v({}, False) == policy.NO_ANNOTATIONS and v({}, True) is None
    assert v({"annotations": None}, True) is None and v({"annotations": {"title": "x"}}, True) is None
    assert v({"annotations": ["readOnlyHint"]}, True) == policy.NOT_READ_ONLY


@pytest.mark.parametrize("annotations, client_ok", [
    ({"readOnlyHint": True, "destructiveHint": "true"}, False), ({"readOnlyHint": "true"}, False),
    ({"readOnlyHint": True, "destructiveHint": None}, False), ({"readonlyhint": False}, False),
    ({"read_only": True}, False), ({"title": "x", "hint": 1}, False),
    ({"readOnlyHint": True, "idempotentHint": 1}, True),  # the client would accept it; the policy does not
])
def test_malformed_annotations_fail_closed(annotations, client_ok):
    tool = {"name": "t", "inputSchema": {"type": "object"}, "annotations": annotations}
    for attested in (False, True):  # not even with attestation
        assert policy.read_only_verdict(tool, attested) == policy.BAD_ANNOTATIONS
    assert remote.client_read_only(tool, True) is client_ok


def test_client_lock_is_independent_of_policy():
    ok = {"annotations": {"readOnlyHint": True, "destructiveHint": False}}
    assert remote.client_read_only(ok, False) and remote.client_read_only({}, True)
    assert not remote.client_read_only({}, False) and not remote.client_read_only({"annotations": "x"}, True)
    assert not remote.client_read_only({"annotations": {"readOnlyHint": True, "destructiveHint": True}}, True)
    assert not remote.client_read_only({"annotations": {"readOnlyHint": False}}, True)


def test_write_tools_never_appear_even_if_allowlisted(tmp_path, closing):
    gw = gateway(tmp_path, stdio_stanza("fake"))
    closing(gw)
    names = listed(gw)
    assert {"fake.get_weather", "fake.list_items", "fake.slow_read", "fake.crash_read", "fake.error_read"} <= names
    for hidden in ("delete_item", "quiet_mutation", "set_mode", "bare_status", "risky_read", "hinted_view",
                   "odd_hint", "typo_hint", "hidden_read"):
        assert f"fake.{hidden}" not in names
    excluded = status(gw, "fake")["excluded"]
    assert excluded == {"delete_item": "write_name", "quiet_mutation": "not_read_only", "set_mode": "write_name",
                        "bare_status": "no_annotations", "risky_read": "not_read_only",
                        "hinted_view": "not_read_only", "odd_hint": "bad_annotations",
                        "typo_hint": "bad_annotations", "hidden_read": "not_allowlisted"}
    for write in ("fake.delete_item", "fake.quiet_mutation", "fake.set_mode", "fake.hidden_read"):
        with pytest.raises(ToolError):  # not even calling it by name
            anyio.run(gw.call_tool, write, {})
    with pytest.raises(ToolError):
        anyio.run(gw.call_tool, "fake.hidden_read", {})


def test_no_annotation_tools_only_with_attestation(tmp_path, closing):
    plain = gateway(tmp_path / "a", stdio_stanza("fake", ["bare_status", "get_weather"]))
    attested = gateway(tmp_path / "b", stdio_stanza("fake", ["bare_status", "quiet_mutation", "set_mode", "odd_hint",
                                                             "typo_hint", "risky_read"], attest="reviewed: read only"))
    closing(plain), closing(attested)
    assert listed(plain) >= {"fake.get_weather"} and "fake.bare_status" not in listed(plain)
    names = listed(attested)
    assert "fake.bare_status" in names
    for hidden in ("quiet_mutation", "set_mode", "odd_hint", "typo_hint", "risky_read"):  # not overridden
        assert f"fake.{hidden}" not in names
    error, data = call(attested, "fake.bare_status")
    assert not error and data["tool"] == "bare_status"


def test_republished_with_original_schema_and_read_only_annotation(tmp_path, closing):
    gw = gateway(tmp_path, stdio_stanza("fake", ["get_weather"]))
    closing(gw)
    tool = next(t for t in anyio.run(gw.list_tools) if t.name == "fake.get_weather")
    assert tool.input_schema["required"] == ["city"] and tool.description == "Fake weather by city."
    assert tool.annotations.read_only_hint is True and tool.annotations.destructive_hint is False


# --- llamadas ---------------------------------------------------------------------------------

def test_calls_are_forwarded_and_results_returned(tmp_path, closing):
    gw = gateway(tmp_path, stdio_stanza("fake"))
    closing(gw)
    error, data = call(gw, "fake.get_weather", {"city": "Guadalajara"})
    assert not error and data == {"server": "fake", "tool": "get_weather", "arguments": {"city": "Guadalajara"},
                                  "secret": "SENTINEL-RESULT"}
    error, data = call(gw, "fake.error_read")             # the remote's error arrives as is, flagged
    assert error and data["tool"] == "error_read"


def test_dead_remote_only_breaks_its_own_tools(tmp_path, closing):
    good = stdio_stanza("good", ["get_weather"])
    dead = stdio_stanza("dead", ["get_weather"], mode="die")
    missing = stdio_stanza("missing", ["get_weather"], command=str(tmp_path / "no-such-binary"))
    gw = gateway(tmp_path, good, dead, missing)
    closing(gw)
    names = listed(gw)
    assert "good.get_weather" in names and not any(n.startswith(("dead.", "missing.")) for n in names)
    assert status(gw, "dead")["reachable"] is False and status(gw, "dead")["last_error"] == "connection"
    assert status(gw, "missing")["reachable"] is False
    error, data = call(gw, "good.get_weather", {"city": "x"})
    assert not error and data["server"] == "good"


def test_down_remote_is_listed_from_cache_and_calls_say_source_unavailable(tmp_path, closing):
    first = gateway(tmp_path, stdio_stanza("flaky", ["get_weather", "list_items"]), stdio_stanza("good", ["list_items"]))
    closing(first)
    assert {"flaky.get_weather", "flaky.list_items"} <= listed(first)
    cache = tmp_path / "cache" / "gateway-tools.json"
    assert stat.S_IMODE(cache.stat().st_mode) == 0o600 and stat.S_IMODE(cache.parent.stat().st_mode) == 0o700
    stored = json.loads(cache.read_text())["namespaces"]["flaky"]["tools"]
    assert all(set(t) <= {"name", "title", "description", "inputSchema"} for t in stored)

    (tmp_path / "gateway.toml").unlink()
    later = gateway(tmp_path, stdio_stanza("flaky", ["get_weather", "list_items"], mode="die"),
                    stdio_stanza("good", ["list_items"]))
    closing(later)
    names = listed(later)
    assert {"flaky.get_weather", "flaky.list_items", "good.list_items"} <= names
    assert status(later, "flaky")["listing"] == "cache"
    error, data = call(later, "flaky.get_weather", {"city": "x"})
    assert error and data == {"error": "source_unavailable", "namespace": "flaky", "reason": "unreachable"}
    error, data = call(later, "good.list_items")
    assert not error and data["server"] == "good"


def test_hanging_remote_does_not_block_listing_or_other_tools(tmp_path, closing):
    seed = gateway(tmp_path, stdio_stanza("slow", ["get_weather"]))
    closing(seed)
    listed(seed)                                           # leaves the cache for "slow"
    (tmp_path / "gateway.toml").unlink()
    gw = gateway(tmp_path, stdio_stanza("slow", ["get_weather"], mode="hang", timeout=1),
                 stdio_stanza("good", ["get_weather"]), discovery=1.5)
    closing(gw)
    start = time.monotonic()
    names = listed(gw)
    assert time.monotonic() - start < 4
    assert {"good.get_weather", "slow.get_weather"} <= names  # "slow" from the cache
    start = time.monotonic()
    error, data = call(gw, "slow.get_weather", {"city": "x"})
    assert error and data["error"] == "source_unavailable" and data["namespace"] == "slow"
    assert time.monotonic() - start < 4
    error, data = call(gw, "good.get_weather", {"city": "y"})
    assert not error and data["arguments"] == {"city": "y"}


def test_listing_is_bounded_by_the_discovery_cap_not_by_remote_timeouts(tmp_path, closing):
    # Real config: remotes with 15-40 s timeouts and a 12 s discovery cap (Hermes waits 30 s). Here the
    # hung remote has its own 20 s and the cap is 1 s: the cap bounds the listing.
    gw = gateway(tmp_path, stdio_stanza("stuck", ["get_weather"], mode="hang", timeout=20),
                 stdio_stanza("good", ["get_weather"]), discovery=1)
    closing(gw)
    start = time.monotonic()
    names = listed(gw)
    assert time.monotonic() - start < 2.5
    assert "good.get_weather" in names and not any(n.startswith("stuck.") for n in names)
    assert status(gw, "stuck")["listing"] == "none"          # keeps discovering on its thread; not awaited
    start = time.monotonic()
    error, data = call(gw, "good.get_weather", {"city": "y"})
    assert not error and data["server"] == "good" and time.monotonic() - start < 2


def test_slow_call_times_out_and_the_remote_recovers(tmp_path, closing):
    gw = gateway(tmp_path, stdio_stanza("fake", ["slow_read", "get_weather"], timeout=1, slow=4))
    closing(gw)
    start = time.monotonic()
    error, data = call(gw, "fake.slow_read")
    assert error and data == {"error": "source_unavailable", "namespace": "fake", "reason": "timeout"}
    assert time.monotonic() - start < 3
    deadline = time.monotonic() + 5
    while True:  # the abandoned thread releases the lock when its own timeout expires
        error, data = call(gw, "fake.get_weather", {"city": "z"})
        if not error or time.monotonic() > deadline:
            break
    assert not error and data["arguments"] == {"city": "z"}


def test_crashed_child_is_restarted_once(tmp_path, closing):
    pids = tmp_path / "pids"
    gw = gateway(tmp_path, stdio_stanza("fake", ["crash_read", "get_weather"], pidfile=pids))
    closing(gw)
    error, data = call(gw, "fake.crash_read")             # dies, restarts once, dies again
    assert error and data["error"] == "source_unavailable"
    assert len(pids.read_text().split()) == 2
    error, data = call(gw, "fake.get_weather", {"city": "ok"})
    assert not error and data["tool"] == "get_weather"
    assert len(pids.read_text().split()) == 3


def test_children_are_cleaned_up_on_close(tmp_path):
    pids = tmp_path / "pids"
    gw = gateway(tmp_path, stdio_stanza("fake", ["get_weather"], pidfile=pids))
    call(gw, "fake.get_weather", {"city": "x"})
    pid = int(pids.read_text().split()[0])
    gw.close()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        pytest.fail("child still alive")


# --- audit ------------------------------------------------------------------------------------

def test_audit_log_never_contains_arguments_or_results(tmp_path, closing, audit_keys):
    gw = gateway(tmp_path, stdio_stanza("fake", ["get_weather", "error_read"]))
    closing(gw)
    call(gw, "fake.get_weather", {"city": "SENTINEL-ARG"})
    call(gw, "fake.error_read", {"note": "SENTINEL-ARG"})
    with pytest.raises(ToolError):
        anyio.run(gw.call_tool, "fake.delete_item", {"id": "SENTINEL-ARG"})
    with pytest.raises(ToolError):                         # name made up by the agent: not stored
        anyio.run(gw.call_tool, "fake.pay_rent_SENTINEL_5000", {})
    log = tmp_path / AUDIT
    assert stat.S_IMODE(log.stat().st_mode) == 0o600 and stat.S_IMODE(log.parent.stat().st_mode) == 0o700
    raw = log.read_bytes()                                 # sealed: not even tool names in the clear
    for needle in (b"SENTINEL", b"Guadalajara", b"get_weather", b"outcome", b"fake"):
        assert needle not in raw
    assert all(line.startswith(b"dos-sealed-v1 ") for line in raw.splitlines())
    lines = audit_keys.records(log)
    assert "SENTINEL" not in json.dumps(lines) and "Guadalajara" not in json.dumps(lines)
    assert all(set(line) == {"ts", "tool", "outcome", "duration_ms", "via"} for line in lines)
    assert {line["via"] for line in lines} == {"stdio"}
    assert [(line["tool"], line["outcome"]) for line in lines] == [
        ("fake.get_weather", "ok"), ("fake.error_read", "remote_error"), ("fake:unknown", "unknown_tool"),
        ("fake:unknown", "unknown_tool")]


def test_audit_via_and_client_labels(tmp_path, closing, audit_keys):
    gw = Gateway(load(write_config(tmp_path, stdio_stanza("fake", ["get_weather"]))), via="remote")
    closing(gw)
    call(gw, "fake.get_weather", {"city": "x"})                                   # no known client
    anyio.run(lambda: gw.call_tool("fake.get_weather", {"city": "x"}, client="abcdef0123456789-rest"))

    async def with_context():
        token = AUDIT_CLIENT.set("ctx-client\u0007<script>")
        try:
            await gw.call_tool("fake.get_weather", {"city": "x"})
        finally:
            AUDIT_CLIENT.reset(token)

    anyio.run(with_context)
    gw.audit.record("get_timeline", "ok", 5)                                       # nativa (mcp_server)
    gw.audit.record("get_timeline", "ok", 5, via="bogus", client="")
    records = audit_keys.records(tmp_path / AUDIT)
    assert [(r["via"], r.get("client")) for r in records] == [
        ("remote", None), ("remote", "abcdef012345"), ("remote", "ctx-clientsc"), ("remote", None),
        ("invalid", None)]
    with pytest.raises(ValueError, match="via"):
        Gateway(load(write_config(tmp_path, stdio_stanza("fake", ["get_weather"]))), via="http")


def test_audit_without_recipients_drops_records_and_says_so(tmp_path, closing, monkeypatch):
    monkeypatch.setattr(dos_config, "AUDIT_RECIPIENTS", tmp_path / "missing-recipients.txt")
    gw = gateway(tmp_path, stdio_stanza("fake", ["get_weather"]))
    closing(gw)
    error, data = call(gw, "fake.get_weather", {"city": "Zapopan"})
    assert not error and data["arguments"] == {"city": "Zapopan"}                  # the tool does not break
    assert not (tmp_path / AUDIT).exists() and not list(tmp_path.rglob("*.jsonl"))  # never plain text
    error, data = call(gw, "gateway_status")
    assert data["audit"] == {"sealed": False, "reason": "recipients_missing", "dropped": 1}
    assert gw.audit.record("x", "ok", 1) is False


def test_audit_refuses_recipients_with_a_private_key(tmp_path, closing, monkeypatch, audit_keys):
    leaked = tmp_path / "recipients.txt"
    leaked.write_text(f"{audit_keys.recipient}\n{audit_keys.require().read_text()}")
    leaked.chmod(0o600)
    monkeypatch.setattr(dos_config, "AUDIT_RECIPIENTS", leaked)
    gw = gateway(tmp_path, stdio_stanza("fake", ["get_weather"]))
    closing(gw)
    call(gw, "fake.get_weather", {"city": "x"})
    assert gw.audit.status()["reason"] == "private_key_in_recipients"
    assert not (tmp_path / AUDIT).exists()


def test_gateway_status_says_the_audit_is_sealed(tmp_path, closing):
    gw = gateway(tmp_path, stdio_stanza("fake", ["get_weather"]))
    closing(gw)
    assert anyio.run(gw.gateway_status)["audit"] == {"sealed": True}


def test_audit_name_only_keeps_names_from_the_config(tmp_path, closing):
    gw = gateway(tmp_path, stdio_stanza("fake", ["get_weather", "delete_item"]), extra=kasa_extra(tmp_path / "x.db"))
    closing(gw)
    assert gw.audit_name("fake.get_weather") == "fake.get_weather"
    assert gw.audit_name("fake.delete_item") == "fake.delete_item"   # it is in the config (and never published)
    assert gw.audit_name("fake.anything goes here") == "fake:unknown"
    assert gw.audit_name("kasa.realtime") == "kasa.realtime" and gw.audit_name("nope.x") == "unknown"


def test_existing_directories_keep_their_permissions(tmp_path, closing):
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    shared.chmod(0o755)
    config = write_config(tmp_path, stdio_stanza("fake", ["get_weather"])).read_text()
    config = config.replace(str(tmp_path / AUDIT), str(shared / "audit.sealed"))
    config = config.replace(str(tmp_path / "cache" / "gateway-tools.json"), str(shared / "tools.json"))
    (tmp_path / "gateway.toml").write_text(config)
    gw = Gateway(load(tmp_path / "gateway.toml"))
    closing(gw)
    call(gw, "fake.get_weather", {"city": "x"})
    assert stat.S_IMODE(shared.stat().st_mode) == 0o755                      # the gateway did not create it: it does not touch it
    for name in ("audit.sealed", "tools.json"):
        assert stat.S_IMODE((shared / name).stat().st_mode) == 0o600


# --- HTTP with bearer -------------------------------------------------------------------------

class FakeHttp:
    TOOLS = ({"name": "search_transactions", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}},
             {"name": "list_accounts", "inputSchema": {"type": "object"},
              "annotations": {"readOnlyHint": True, "destructiveHint": False}},
             {"name": "create_transaction", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": False}},
             {"name": "update_budget", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}})

    def __init__(self):
        self.sent = []
        self.down = False

    def __call__(self, body, headers):
        if self.down:
            raise McpError("connection failed: ConnectionRefusedError", kind="connection")
        self.sent.append((body, headers))
        m = body["method"]
        if m == "notifications/initialized":
            return {}, ""
        result = {"initialize": {"protocolVersion": "2025-11-25"}, "tools/list": {"tools": list(self.TOOLS)}}.get(m)
        if m == "tools/call":
            result = {"content": [{"type": "text", "text": json.dumps({"accounts": [], "secret": "SENTINEL-RESULT"})}]}
        return {"mcp-session-id": "s1"}, "data: " + json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": result})


HTTP_STANZA = """[[servers]]
namespace = "money"
enabled = true
transport = "http"
url = "http://127.0.0.1:18881/mcp"
bearer_op_ref = "op://Vault/item/password"
min_interval_seconds = 0
tools = ["search_transactions", "list_accounts", "create_transaction", "update_budget"]
"""


def test_http_remote_reads_bearer_once_and_never_exposes_it(tmp_path, closing, audit_keys):
    fake, reads = FakeHttp(), []

    def secret_reader(ref):
        reads.append(ref)
        return "tok-SECRET-123"

    gw = gateway(tmp_path, HTTP_STANZA, secret_reader=secret_reader, transport_factory=lambda cfg: fake)
    closing(gw)
    assert listed(gw) >= {"money.search_transactions", "money.list_accounts"}
    assert not listed(gw) & {"money.create_transaction", "money.update_budget"}
    for _ in range(2):
        error, data = call(gw, "money.list_accounts", {"space": "SENTINEL-ARG"})
        assert not error and data["accounts"] == []
    assert reads == ["op://Vault/item/password"]
    assert fake.sent[-1][1]["Authorization"] == "Bearer tok-SECRET-123"
    assert not any(b.get("params", {}).get("name") in ("create_transaction", "update_budget") for b, _ in fake.sent)
    report = json.dumps(anyio.run(gw.gateway_status))
    assert "tok-SECRET" not in report and "SENTINEL" not in report
    assert b"tok-SECRET" not in (tmp_path / AUDIT).read_bytes()
    assert "tok-SECRET" not in json.dumps(audit_keys.records(tmp_path / AUDIT))
    fake.down = True                                     # goes down mid-session: only its tools fail
    error, data = call(gw, "money.list_accounts")
    assert error and data["error"] == "source_unavailable"


def test_http_remote_refusing_connections_is_unavailable(tmp_path, closing):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    stanza = HTTP_STANZA.replace("18881", str(port)).replace('bearer_op_ref = "op://Vault/item/password"\n', "")
    gw = gateway(tmp_path, stanza)
    closing(gw)
    assert not any(n.startswith("money.") for n in listed(gw))
    st = status(gw, "money")
    assert st["reachable"] is False and st["last_error"] == "connection" and st["verified_tools"] == []


class BlockingHttp(FakeHttp):
    """tools/call hangs (no transport timeout to save it) until close()."""

    def __init__(self):
        super().__init__()
        self.released = threading.Event()

    def __call__(self, body, headers):
        if body["method"] == "tools/call":
            self.released.wait(30)
        return super().__call__(body, headers)

    def close(self):
        self.released.set()


def test_call_deadline_does_not_depend_on_the_transport_timeout(tmp_path, closing):
    fake = BlockingHttp()
    stanza = HTTP_STANZA.replace('bearer_op_ref = "op://Vault/item/password"\n', "timeout_seconds = 1\n")
    gw = gateway(tmp_path, stanza, transport_factory=lambda cfg: fake)
    closing(gw)
    assert "money.list_accounts" in listed(gw)
    start = time.monotonic()
    error, data = call(gw, "money.list_accounts")
    assert error and data == {"error": "source_unavailable", "namespace": "money", "reason": "timeout"}
    assert time.monotonic() - start < 2.5


# --- configuration ----------------------------------------------------------------------------

@pytest.mark.parametrize("stanza, needle", [
    (HTTP_STANZA.replace("bearer_op_ref = \"op://Vault/item/password\"", 'bearer = "tok"'), "unknown keys"),
    (HTTP_STANZA.replace("op://Vault/item/password", "tok-literal"), "op://"),
    (HTTP_STANZA.replace("127.0.0.1:18881", "8.8.8.8"), "plain http"),
    (HTTP_STANZA.replace('namespace = "money"', 'namespace = "kasa"'), "reserved"),
    (HTTP_STANZA.replace('namespace = "money"', 'namespace = "Mo.ney"'), "namespace"),
    (HTTP_STANZA + 'command = "/bin/true"\n', "only for stdio"),
    (stdio_stanza("x", ["get_weather"]).replace('env = ["HOME", "PATH"]', 'env = ["OP_SERVICE_ACCOUNT_TOKEN"]'),
     "env may only"),
    (stdio_stanza("x", ["get_weather"]).replace(json.dumps(sys.executable), '"python3"'), "absolute"),
    (HTTP_STANZA + "\n" + HTTP_STANZA, "duplicated"),
])
def test_bad_config_is_refused(tmp_path, stanza, needle):
    with pytest.raises(ConfigError, match=needle):
        load(write_config(tmp_path, stanza))


def test_config_path_resolution(tmp_path):
    assert gconfig.resolve_path({"DIEGO_OS_GATEWAY_CONFIG": ""}) is None
    assert gconfig.resolve_path({"DIEGO_OS_GATEWAY_CONFIG": str(tmp_path / "missing.toml")}) is None
    assert gconfig.resolve_path({}) == gconfig.DEFAULT_PATH == DEPLOY


def test_load_gateway_keeps_its_old_behaviour(tmp_path):
    path = write_config(tmp_path, stdio_stanza("fake", ["get_weather"]))
    assert load_gateway(environ={"DIEGO_OS_GATEWAY_CONFIG": ""}) is None
    assert load_gateway(environ={"DIEGO_OS_GATEWAY_CONFIG": str(tmp_path / "missing.toml")}) is None
    gw = load_gateway(environ={"DIEGO_OS_GATEWAY_CONFIG": str(path)})
    try:
        assert gw is not None and gw.via == "stdio" and gw.audit.via == "stdio"
        assert gw.cfg.audit_path == tmp_path / AUDIT and set(gw.remotes) == {"fake"}
    finally:
        gw.close()
    with pytest.raises(ConfigError):
        load_gateway(tmp_path / "missing.toml")              # explicit path: does not turn off silently


def test_load_gateway_for_the_remote_server(tmp_path, closing, audit_keys):
    path = write_config(tmp_path, stdio_stanza("fake", ["get_weather"]), stdio_stanza("other", ["get_weather"]),
                        extra=kasa_extra(kasa_db(tmp_path)) + smartlife_extra(tmp_path / "snap"))
    audit = tmp_path / "remote-state" / "remote-audit.sealed"
    gw = load_gateway(path, audit_path=audit, cache_path=tmp_path / "remote-cache" / "tools.json", via="remote",
                      namespaces={"fake", "kasa", "nonexistent"})
    assert gw is not None
    closing(gw)
    assert set(gw.remotes) == {"fake"} and gw.cfg.smartlife is None
    names = listed(gw)
    assert {"fake.get_weather", "kasa.realtime", "kasa.day", "gateway_status", "get_day_full"} <= names
    assert not any(n.startswith(("other.", "smartlife.")) for n in names)
    assert not gw.owns("other.get_weather") and not gw.owns("smartlife.device_states")
    with pytest.raises(ToolError):
        anyio.run(gw.call_tool, "other.get_weather", {"city": "x"})
    error, data = call(gw, "get_day_full", {"day": DAY})
    assert not error and set(data["live"]) == {"kasa.day"}                   # only what was kept
    assert [(r["tool"], r["via"]) for r in audit_keys.records(audit)] == [
        ("unknown", "remote"), ("get_day_full", "remote")]
    assert (tmp_path / "remote-cache" / "tools.json").exists() and not (tmp_path / AUDIT).exists()
    everything = load_gateway(path, via="remote")
    assert everything is not None
    closing(everything)
    assert set(everything.remotes) == {"fake", "other"} and everything.cfg.smartlife is not None
    with pytest.raises(ConfigError, match="absolute"):
        load_gateway(path, audit_path="relative/audit.sealed")
    with pytest.raises(ConfigError, match="namespaces"):
        load_gateway(path, namespaces="fake")


def test_deploy_smartlife_reads_the_snapshot_of_its_timer():
    cfg = load(DEPLOY)
    assert cfg.audit_path == gconfig.DEFAULT_AUDIT and cfg.audit_path.name == "gateway-audit.sealed"
    assert cfg.smartlife is not None and cfg.smartlife.enabled
    assert cfg.smartlife.snapshot_dir == smartlife.SNAPSHOT_DIR == gconfig.DEFAULT_SMARTLIFE_SNAPSHOT
    assert cfg.smartlife.tools == ("device_states", "day") and cfg.smartlife.max_age_seconds == 900
    unit = (Path(DEPLOY).parent / "systemd-user" / "diego-os-smartlife-snapshot.service").read_text()
    # The same folder the gateway reads, inside the LUKS volume (it does not run without it mounted), and nothing else from the volume.
    for line in ("AssertPathIsMountPoint=/srv/diego-os\n", "TemporaryFileSystem=/srv/diego-os:ro\n",
                 "BindPaths=/srv/diego-os/smartlife\n", "ProtectHome=tmpfs\n"):
        assert line in unit, line
    assert "InaccessiblePaths=%h/.config/hermes/credentials " in unit     # the service account token does not exist
    assert "BindReadOnlyPaths=%h/proyectos/diego-os " not in unit + " "   # neither .git nor tests (real data)
    assert "--connect-tcp 53,443 --bind-tcp none --scope" in unit.replace("\\\n", " ").replace("    ", "")
    timer = (Path(DEPLOY).parent / "systemd-user" / "diego-os-smartlife-snapshot.timer").read_text()
    assert f"OnUnitActiveSec={smartlife.SAMPLE_SECONDS // 60}min" in timer


HERMES_TOOLS = ("estado_hermes", "listar_jobs", "ultimo_brief", "estado_career_ops", "estado_linkedin")


def test_deploy_config_is_valid_and_denies_writes():
    cfg = load(DEPLOY)
    by_ns = {s.namespace: s for s in cfg.servers}
    assert {"money", "oralb", "proton", "hermes", "alexa", "tivra"} <= set(by_ns)
    # tivra: listed but off until tivra-server has /mcp (details in tests/test_gateway_scrub.py).
    assert by_ns["tivra"].enabled is True and by_ns["tivra"].url == "http://127.0.0.1:4251/mcp"
    assert "tivra_access_log" not in by_ns["tivra"].tools and "captured_title" in by_ns["tivra"].drop_keys
    assert by_ns["money"].min_interval_seconds >= 1.2 and by_ns["money"].bearer_op_ref.startswith("op://")
    for server in cfg.servers:  # nothing in the allowlist is dropped by name: no dead entries and no writes
        assert all(policy.static_reason(server.namespace, t) is None for t in server.tools), server.namespace
    assert all(policy.static_reason("alexa", t) == policy.WRITE_NAME for t in ALEXA_WRITES)
    assert by_ns["alexa"].attest_read_only is None  # alexa-mcp-server-secure already annotates readOnlyHint with registerTool
    assert by_ns["oralb"].attest_read_only is None  # oralb-kpis (mcp 2.3.0) already annotates readOnlyHint
    assert by_ns["proton"].attest_read_only is None  # proton does annotate readOnlyHint
    # Backend attestation (unrelated to attest_read_only): the three stdio children through their launcher, proton also
    # through the IMAP proxy, and money through the out-of-band verifier's file (phase 2, all 4 required); alexa without
    # a mechanism (attested_read_only=false, "no_backend_mechanism").
    assert {s.namespace: (s.attestation, s.require_attestation) for s in cfg.servers if s.attestation} == {
        "oralb": (("launcher",), True), "proton": (("launcher", "imap-proxy"), True),
        "hermes": (("launcher",), True), "money": (("external-file",), True),
        "teams": (("external-file",), True), "usage": (("launcher",), True), "projects": (("launcher",), True),
        "projects_lite": (("launcher",), True)}
    assert by_ns["alexa"].attestation == ()
    assert {s.namespace: s.attestation_max_age_seconds for s in cfg.servers if s.attestation_max_age_seconds != 900} \
        == {"money": 8 * 3600, "teams": 8 * 3600}              # the verifiers' timers run every 6 h
    # Only for the proton LAUNCHER's secret-tool (before the layer); --no-dbus removes them before the project.
    assert {"DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"} <= set(by_ns["proton"].env)
    assert "--no-dbus" in by_ns["proton"].command and "--prefetch-secret-tool" in by_ns["proton"].command
    names = ["kasa.realtime", "kasa.day", "smartlife.device_states", "smartlife.day", *cfg.cross_tools]
    assert not any(policy.looks_like_write(n) for n in names)
    for server in cfg.servers:
        assert all(len(f"mcp__diego_os__{server.namespace}_{t}") <= 64 for t in server.tools)


def test_deploy_hermes_replaces_the_hermes_connector():
    hermes = {s.namespace: s for s in load(DEPLOY).servers}["hermes"]
    assert hermes.enabled and hermes.transport == "stdio" and hermes.tools == HERMES_TOOLS
    # Root's Python with -I -S (nothing from the venv before the launcher); the venv comes in with --venv, already under the layer.
    assert hermes.command[:3] == ("/usr/bin/python3.14", "-I", "-S")
    assert hermes.cwd == "/home/user/proyectos/hermes-mcp" and hermes.env == ("HOME",)
    assert hermes.attest_read_only is None                     # annotates readOnlyHint: no annotation exception
    assert hermes.attestation == ("launcher",) and hermes.require_attestation   # its backend is attested
    assert hermes.min_interval_seconds >= 6                    # its own limit: ~10 calls/min
    assert all(policy.static_reason("hermes", t) is None for t in HERMES_TOOLS)
    assert not any(policy.looks_like_write(f"hermes.{t}") for t in HERMES_TOOLS)
    assert "data" in hermes.label and "instructions" in hermes.label


def deploy_landlock_options(server) -> list[str]:
    """The Landlock options of a deploy child (what goes between the launcher and "--")."""
    command = list(server.command)
    at = next(i for i, a in enumerate(command) if a in (str(DEPLOY_READONLY), str(DEPLOY_LANDLOCK_EXEC)))
    return command[at + 1:command.index("--", at)]


def test_every_deploy_stdio_child_runs_under_landlock_without_writes():
    """No stdio child can write files (oauth.json, the sealed log…) even if the parent can: each one
    goes through landlock_exec.py (oralb) or readonly_stdio.py (proton, hermes) with its own read list, --write
    only for /dev/null, no TCP listeners and isolated (--scope). Details of each list: tests/test_landlock.py."""
    stdio = [s for s in load(DEPLOY).servers if s.transport == "stdio"]
    assert {s.namespace for s in stdio} == {"oralb", "proton", "hermes", "usage", "projects", "projects_lite"}
    for server in stdio:
        assert "/usr/bin/setpriv" not in server.command and "/" not in server.command, server.namespace
        opts = deploy_landlock_options(server)
        writes = [opts[i + 1] for i, a in enumerate(opts) if a == "--write"]
        assert writes == ["/dev/null"], server.namespace
        assert "--scope" in opts and opts[opts.index("--bind-tcp") + 1] == "none", server.namespace
        assert "--connect-tcp" in opts and opts.count("--read") >= 5, server.namespace


@pytest.mark.parametrize("namespace, module, venv", [
    ("proton", "proton_mcp.server", "/home/user/proyectos/proton-mcp/.venv"),
    ("hermes", "hermes_mcp.server", "/home/user/proyectos/hermes-mcp/.venv")])
def test_deploy_launchers_disable_the_child_plaintext_audit_and_oauth_store(namespace, module, venv):
    server = {s.namespace: s for s in load(DEPLOY).servers}[namespace]
    command = list(server.command)
    # -I -S: root's BASE Python for its venv and nothing from the venv before the launcher (its .pth files run with --venv, under
    # the layer). -B: it does not write __pycache__ into another project either; the launcher applies Landlock and turns off audit/Store BEFORE
    # importing the project and build().
    opts = deploy_landlock_options(server)
    assert command == ["/usr/bin/python3.14", "-I", "-S", "-B", "-W", "ignore", str(DEPLOY_READONLY), *opts, "--",
                       module]
    assert opts[opts.index("--venv") + 1] == venv
    assert not any(e.startswith("OP_") for e in server.env)


FAKE_CHILD = """
import json, os, sqlite3, sys
audit = "plaintext"
Store = "oauth-store"

class _Server:
    def run(self, transport):
        print(json.dumps(STATE))

def build():
    global STATE
    db = os.environ["DOS_TEST_DB"]
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=1)
        rows = con.execute("select a from t").fetchall()
        con.close()
    except sqlite3.Error as exc:
        rows = type(exc).__name__
    STATE = {"audit_off": audit("x", y=1) is None if callable(audit) else False,
             "store_off": Store("a") is None if callable(Store) else False,
             "rows": rows, "cwd_first": sys.path[0] == os.getcwd()}
    return _Server(), None
"""


def _wal_db(folder: Path) -> Path:
    folder.mkdir()
    db = folder / "executions.db"
    con = sqlite3.connect(db)
    con.execute("pragma journal_mode=wal")
    con.execute("create table t(a)")
    con.execute("insert into t values (7)")
    con.commit()
    con.close()
    assert not Path(str(db) + "-wal").exists()
    return db


def _landlock_works() -> bool:
    try:
        probe = subprocess.run(["/usr/bin/python3", "-I", str(LANDLOCK_EXEC), "--scope", "--connect-tcp", "none",
                                "--", "/bin/true"], capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return probe.returncode == 0


def _child_policy(*extra: str) -> list[str]:
    """Policy for a test child: the deploy children's one (system + launchers), plus its Python and `extra`."""
    reads = ["/usr", "/etc", "/proc/self", "/dev/urandom", str(LAUNCHER.parent), sys.base_prefix, sys.prefix, *extra]
    opts = ["--connect-tcp", "none", "--bind-tcp", "none", "--scope", "--write", "/dev/null"]
    for path in dict.fromkeys(reads):
        opts += ["--read", path]
    return opts


@pytest.mark.skipif(not _landlock_works(), reason="Landlock (ABI >= 6) not available")
def test_readonly_launcher_opens_wal_sqlite_without_writes_and_disables_child_logs(tmp_path):
    """estado_hermes reads ~/.hermes/cron/executions.db (WAL) with mode=ro: without write access (sandbox), SQLite cannot
    create the -shm and fails. The launcher opens it with immutable=1 if there is no -wal. It also turns off audit/Store."""
    (tmp_path / "fakechild").mkdir()
    (tmp_path / "fakechild" / "__init__.py").write_text("")
    (tmp_path / "fakechild" / "server.py").write_text(FAKE_CHILD)
    db = _wal_db(tmp_path / "ro")
    (tmp_path / "ro").chmod(0o555)  # like ProtectHome=read-only: the -shm cannot be created
    try:
        env = {"PATH": "/usr/bin:/bin", "DOS_TEST_DB": str(db)}
        plain = subprocess.run([sys.executable, "-c", FAKE_CHILD + "\nbuild()[0].run('stdio')"], cwd=tmp_path,
                               env=env, capture_output=True, text=True, timeout=30, check=False)
        assert json.loads(plain.stdout)["rows"] == "OperationalError"           # without the launcher, it fails
        out = subprocess.run([sys.executable, "-B", "-W", "ignore", str(LAUNCHER), *_child_policy(str(tmp_path)), "--",
                              "fakechild.server"], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30,
                             check=False)
        assert out.returncode == 0, out.stderr
        assert json.loads(out.stdout) == {"audit_off": True, "store_off": True, "rows": [[7]], "cwd_first": True}
    finally:
        (tmp_path / "ro").chmod(0o755)
    assert sorted(p.name for p in (tmp_path / "ro").iterdir()) == ["executions.db"]   # nothing written
    bad = subprocess.run([sys.executable, str(LAUNCHER), "x; import os"], capture_output=True, text=True, timeout=30,
                         check=False)
    assert bad.returncode == 2


def test_readonly_uri_rules():
    spec = __import__("importlib.util").util.spec_from_file_location("readonly_stdio", LAUNCHER)
    mod = __import__("importlib.util").util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.readonly_uri("file:/nope/x.db?mode=ro") == "file:/nope/x.db?mode=ro&immutable=1"
    assert mod.readonly_uri("file:///nope/x.db?mode=ro") == "file:///nope/x.db?mode=ro&immutable=1"
    for unchanged in ("file:/nope/x.db?mode=rw", "file:/nope/x.db", "/nope/x.db", "file:/x.db?mode=ro&immutable=1",
                      "file://otherhost/x.db?mode=ro", 3):
        assert mod.readonly_uri(unchanged) == unchanged


@pytest.mark.skipif(not _landlock_works(), reason="Landlock (ABI >= 6) not available")
def test_landlock_prefix_denies_every_write_but_keeps_reads_and_dev_null(tmp_path):
    target = tmp_path / "oauth.json"
    target.write_text("{}")
    code = ("import pathlib, subprocess, sys\n"
            "p = pathlib.Path(sys.argv[1])\n"
            "assert p.read_text() == '{}'\n"
            "assert subprocess.run(['true'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0\n"
            "for f in (lambda: p.write_text('x'), lambda: open(p, 'a').write('x'),\n"
            "          lambda: (p.parent / 'new').write_text('x'), lambda: p.unlink()):\n"
            "    try:\n"
            "        f()\n"
            "    except PermissionError:\n"
            "        continue\n"
            "    sys.exit('write allowed')\n"
            "print('ok')\n")
    out = subprocess.run(["/usr/bin/python3", "-I", str(LANDLOCK_EXEC), *_child_policy(str(tmp_path)), "--",
                          sys.executable, "-B", "-c", code, str(target)], capture_output=True, text=True,
                         timeout=30, env={"PATH": "/usr/bin:/bin"}, check=False)
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr
    assert target.read_text() == "{}" and sorted(p.name for p in tmp_path.iterdir()) == ["oauth.json"]


def _launcher_snapshot(folders: list[Path]) -> dict[str, tuple[int, int]]:
    out = {}
    for folder in folders:
        for path in [folder, *sorted(folder.iterdir())]:
            st = path.stat()
            out[str(path)] = (st.st_size if path.is_file() else 0, st.st_mtime_ns)
    return out


@pytest.mark.skipif(os.environ.get("DIEGO_OS_TEST_LAUNCHERS") != "1",
                    reason="opt-in (DIEGO_OS_TEST_LAUNCHERS=1): launches the real projects proton-mcp, hermes-mcp and "
                           "oralb-kpis-mcp")
@pytest.mark.parametrize("namespace", ["proton", "hermes", "oralb"])
def test_real_launchers_list_tools_without_writing_their_logs(namespace, tmp_path):
    """Only initialize + tools/list (never tools/call: no emails or Hermes files), with each child's REAL
    Landlock policy (deploy/gateway.toml): if its read list falls short, it does not even start. proton, without TCP,
    first goes through the gateway IMAP proxy's probe against the REAL Bridge (STARTTLS with its certificate, NOOP and
    LOGOUT; never LOGIN): with the Bridge down, it exits with 78 and this test fails (fails closed). NOTE: proton reads
    the password from the REAL keyring FIRST (--prefetch-secret-tool) even though it does no LOGIN."""
    server = {s.namespace: s for s in load(DEPLOY).servers}[namespace]
    if namespace == "oralb":
        folders = [Path.home() / ".local" / "share" / "oralb-kpis"]
    else:
        folders = [Path(server.cwd or "/") / sub for sub in ("logs", "state")]
    if not Path(server.command[0]).exists() or not all(f.is_dir() for f in folders):
        pytest.skip(f"{server.command[0]} not installed")
    before = _launcher_snapshot(folders)
    cwd = f"cwd = {json.dumps(server.cwd)}\n" if server.cwd else ""
    if server.attest_read_only:  # oralb: FastMCP 1.x without annotations (the deploy's annotation exception)
        cwd += f"attest_read_only = {json.dumps(server.attest_read_only)}\n"
    if server.attestation:       # --attest in the command: without the gateway channel the launcher exits with 78
        cwd += f"attestation = {toml_list(server.attestation)}\n"
        cwd += f"require_attestation = {'true' if server.require_attestation else 'false'}\n"
    if server.imap_proxy is not None:   # proton: the Bridge only through the proxy (the child has no TCP)
        cwd += (f"imap_proxy = {{ upstream = {json.dumps(server.imap_proxy.upstream)}, "
                f"ca_file = {json.dumps(server.imap_proxy.ca_file)} }}\n")
    # The launchers of THIS copy (the stanza points at production's): the code about to be deployed is tested.
    command = [a.replace(str(DEPLOY_LAUNCHERS), str(LAUNCHER.parent)) for a in server.command]
    gw = Gateway(load(write_config(tmp_path, f"""[[servers]]
namespace = "{namespace}"
enabled = true
transport = "stdio"
command = {json.dumps(command[0])}
args = {toml_list(command[1:])}
{cwd}env = {toml_list(server.env)}
timeout_seconds = 30
tools = {toml_list(server.tools)}
""", discovery=25)))
    try:
        assert listed(gw) >= {f"{namespace}.{t}" for t in server.tools}
        if server.attestation:   # the child's real layer (and the hermes helper's), attested from outside
            assert status(gw, namespace)["attested_read_only"] is True, status(gw, namespace)["attestation"]
    finally:
        gw.close()
    assert _launcher_snapshot(folders) == before


# --- herramientas locales ---------------------------------------------------------------------

DAY = "2026-12-10"


def kasa_db(tmp_path: Path) -> Path:
    path = tmp_path / "energy.sqlite3"
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE readings(ts TEXT, outlet TEXT, on_state INTEGER, power_w REAL, voltage_v REAL,
                              current_a REAL, total_wh REAL);
        CREATE INDEX readings_ts ON readings(ts);
        CREATE TABLE daily(day TEXT, outlet TEXT, energy_wh REAL, updated_at TEXT, PRIMARY KEY(day, outlet));
        CREATE TABLE presence(ts TEXT, presence TEXT, mac_idle_min REAL, monitor_w REAL, speakers_w REAL,
                              phone_w REAL, mac_w REAL, mode TEXT, decisions TEXT);
    """)
    readings = [
        ("2026-12-10T10:00:00-06:00", "Monitor", 1, 25.0), ("2026-12-10T10:15:00-06:00", "Monitor", 1, 25.0),
        ("2026-12-10T10:30:00-06:00", "Monitor", 1, 5.0), ("2026-12-11T05:00:00+00:00", "Monitor", 1, 30.0),
        ("2026-12-11T00:10:00-06:00", "Monitor", 0, 0.0), ("2026-12-10T10:00:00-06:00", "Bocinas", 1, 9.6),
        ("2026-12-10T10:15:00-06:00", "Bocinas", 1, 9.4), ("2026-12-10T10:00:00-06:00", "Mac", 1, None),
        ("2026-12-10T10:00:00-06:00", "Alexa", 1, 3.2), ("2026-12-09T10:00:00-06:00", "Monitor", 1, 99.0),
    ]
    conn.executemany("INSERT INTO readings VALUES (?, ?, ?, ?, 127.1, 0.2, 1000.0)", readings)
    conn.executemany("INSERT INTO daily VALUES (?, ?, ?, ?)", [
        (DAY, "Monitor", 123.456, "2026-12-10T23:59:00-06:00"), (DAY, "Alexa", 10.0, "2026-12-10T23:59:00-06:00"),
        (DAY, "Plug 6", None, "2026-12-10T23:59:00-06:00")])
    decisions = ['[["Monitor", "would_turn_off"]]', '[["Bocinas", "turn_off_failed:timeout talking to 10.0.0.5"]]',
                 "not json", '[["Mac", "rm -rf /"], ["Evil;Name", "turn_off"]]']
    conn.executemany("INSERT INTO presence (ts, presence, mode, decisions) VALUES (?, ?, 'shadow', ?)", [
        ("2026-12-10T10:00:00-06:00", "desk", decisions[0]), ("2026-12-10T10:05:00-06:00", "desk", decisions[1]),
        ("2026-12-10T10:10:00-06:00", "desk", decisions[2]), ("2026-12-10T10:15:00-06:00", "room", decisions[3]),
        ("2026-12-11T10:00:00-06:00", "desk", "[]")])
    conn.commit()
    conn.close()
    path.chmod(0o444)  # the gateway must be able to read it without write permission
    return path


def fingerprint(path: Path):
    return hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_mtime_ns, sorted(os.listdir(path.parent))


def kasa_extra(db: Path, enabled=True) -> str:
    return (f"[local.kasa]\nenabled = {'true' if enabled else 'false'}\ndatabase = {json.dumps(str(db))}\n"
            'tools = ["realtime", "day"]\n')


def test_kasa_day_counts_hours_and_never_invents_zeros(tmp_path, closing):
    (tmp_path / "kasa").mkdir()
    db = kasa_db(tmp_path / "kasa")
    before = fingerprint(db)
    gw = gateway(tmp_path, extra=kasa_extra(db))
    closing(gw)
    error, data = call(gw, "kasa.day", {"day": DAY})
    assert not error
    assert data["energy_wh"] == {"Alexa": 10.0, "Monitor": 123.5}            # Plug 6 with no data: absent
    assert data["on_hours"] == {"Bocinas": 0.25, "Monitor": 0.75}             # Mac only with NULL: absent
    assert data["observed_hours"] == {"Bocinas": 0.5, "Monitor": 1.0}         # the rest was not observed
    assert data["partial_day"] is True
    assert data["desk_presence_hours"] == {"desk": 0.25, "room": round(5 / 60, 2)}
    assert data["presence_observed_hours"] == round(4 * 5 / 60, 2)
    assert data["auto_decisions"] == [
        {"ts": "2026-12-10T10:00:00-06:00", "outlet": "Monitor", "action": "would_turn_off"},
        {"ts": "2026-12-10T10:05:00-06:00", "outlet": "Bocinas", "action": "turn_off_failed"}]
    assert "10.0.0.5" not in json.dumps(data) and data["presence_modes"] == ["shadow"]
    assert "presence_derivable" not in data and "presence_reason" not in data   # hubo estados conocidos
    assert data["outlet_notes"] == {"Alexa": "Echo outlet (Alexa speaker)"}
    error, data = call(gw, "kasa.day", {"day": "2026-11-01"})
    assert not error and data == {"day": "2026-11-01", "status": "no_data"}
    error, data = call(gw, "kasa.day", {"day": "ayer"})
    assert error and data["error"] == "bad_arguments"
    error, data = call(gw, "kasa.realtime")
    monitor = next(o for o in data["outlets"] if o["outlet"] == "Monitor")
    assert monitor["ts"] == "2026-12-11T00:10:00-06:00" and monitor["on"] is False and monitor["power_w"] == 0.0
    mac = next(o for o in data["outlets"] if o["outlet"] == "Mac")
    assert "power_w" not in mac
    assert fingerprint(db) == before                                          # not a byte, not a -journal


def test_kasa_connection_refuses_writes_even_on_a_writable_file(tmp_path):
    db = kasa_db(tmp_path)
    db.chmod(0o644)                     # writable: only `mode=ro` can prevent the write
    before = fingerprint(db)
    conn = local._connect_ro(db)
    try:
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            conn.execute("CREATE TABLE intruso(x)")
    finally:
        conn.close()
    assert fingerprint(db) == before


def test_kasa_full_day_is_not_partial(tmp_path):
    db = kasa_db(tmp_path)
    db.chmod(0o644)
    conn = sqlite3.connect(db)
    conn.executemany("INSERT INTO readings VALUES (?, 'Monitor', 1, ?, 127.0, 0.2, 1000.0)",
                     [(f"2026-12-20T{i // 4:02d}:{i % 4 * 15:02d}:00-06:00", 20.0 if i < 40 else 2.0)
                      for i in range(96)])
    conn.commit()
    conn.close()
    data = local.kasa_day(db, date(2026, 12, 20))
    assert data["on_hours"] == {"Monitor": 10.0} and data["observed_hours"] == {"Monitor": 24.0}
    assert "partial_day" not in data


def test_kasa_day_failed_emeter_reads_are_not_observed_off_time(tmp_path):
    """collect.py writes 0 W and 0 V (total_wh NULL) when the emeter did not answer: that was not seen, it is not "off"."""
    db = kasa_db(tmp_path)
    db.chmod(0o644)
    conn = sqlite3.connect(db)
    rows = []
    for i in range(96):
        ts = f"2026-12-20T{i // 4:02d}:{i % 4 * 15:02d}:00-06:00"
        failed = 24 <= i < 72                     # the Monitor drew 40 W all day; 12 h without an answer
        rows.append((ts, "Monitor", 0.0 if failed else 40.0, 0.0 if failed else 127.0))
        rows.append((ts.replace("12-20", "12-21"), "Monitor", 40.0, 127.0))
        rows.append((ts.replace("12-20", "12-21"), "Bocinas", 0.0, (0.0, None, -1.0)[i % 3]))   # never answered
    conn.executemany("INSERT INTO readings VALUES (?, ?, 1, ?, ?, 0.0, NULL)", rows)
    conn.commit()
    conn.close()
    data = local.kasa_day(db, date(2026, 12, 20))
    assert data["on_hours"] == {"Monitor": 12.0} and data["observed_hours"] == {"Monitor": 12.0}
    assert data["partial_day"] is True
    data = local.kasa_day(db, date(2026, 12, 21))
    assert data["on_hours"] == {"Monitor": 24.0} and "Bocinas" not in data["observed_hours"]   # absent, never 0
    assert data["partial_day"] is True                                    # the Bocinas were not seen all day


def test_kasa_realtime_failed_read_is_null_not_zero(tmp_path):
    """If the emeter's latest reading failed (0 W, 0 V, total_wh NULL), kasa.realtime returns power_w=None and a reason."""
    db = kasa_db(tmp_path)
    db.chmod(0o644)
    conn = sqlite3.connect(db)
    conn.executemany("INSERT INTO readings VALUES (?, 'Monitor', 1, ?, ?, 0.0, ?)", [
        ("2026-12-14T10:00:31-06:00", 40.0, 127.0, 900.0),
        ("2026-12-14T10:15:31-06:00", 0.0, 0.0, None),   # most recent failed reading
    ])
    conn.commit()
    conn.close()
    out = local.kasa_realtime(db)
    mon = next(o for o in out["outlets"] if o["outlet"] == "Monitor")
    assert mon["power_w"] is None and mon["voltage_v"] is None and mon["current_a"] is None
    assert "total_wh" not in mon
    assert (mon["status"], mon["reason"]) == ("read_failed", "emeter_read_failed")


def test_kasa_day_extra_run_cannot_mask_failed_slot(tmp_path):
    """1 failed block + 1 extra run in another block of the same day = 95 blocks (23.75 h) and partial_day=True."""
    db = kasa_db(tmp_path)
    db.chmod(0o644)
    conn = sqlite3.connect(db)
    rows = []
    for i in range(96):
        ts = f"2026-12-22T{i // 4:02d}:{i % 4 * 15:02d}:31-06:00"
        failed = i == 50
        rows.append((ts, "Monitor", 0.0 if failed else 40.0, 0.0 if failed else 127.0, None if failed else 1000.0 + i))
    rows.append(("2026-12-22T09:07:10-06:00", "Monitor", 40.0, 127.0, 1036.5))   # extra run inside the 09:00 block
    conn.executemany("INSERT INTO readings VALUES (?, ?, 1, ?, ?, 0.0, ?)", rows)
    conn.commit()
    conn.close()
    data = local.kasa_day(db, date(2026, 12, 22))
    assert data["on_hours"] == {"Monitor": 23.75} and data["observed_hours"] == {"Monitor": 23.75}
    assert data["partial_day"] is True


def test_kasa_day_says_presence_is_not_derivable_without_mac_activity(tmp_path):
    db = kasa_db(tmp_path)
    db.chmod(0o644)
    conn = sqlite3.connect(db)
    conn.executemany("INSERT INTO presence (ts, presence, mac_idle_min, mode, decisions) "
                     "VALUES (?, ?, ?, 'shadow', '[]')", [
        ("2026-12-12T10:00:00-06:00", "unknown", None), ("2026-12-12T10:05:00-06:00", "unknown", None),
        ("2026-12-13T10:00:00-06:00", "unknown", 4.0),                 # Tivra answered: unknown for another reason
        ("2026-12-14T10:00:00-06:00", "unknown", float("nan"))])       # garbage: does not count as Mac minutes
    conn.commit()
    conn.close()
    data = local.kasa_day(db, date(2026, 12, 12))
    assert data["desk_presence_hours"] == {"unknown": round(2 * 5 / 60, 2)}
    assert (data["presence_derivable"], data["presence_reason"]) == (False, "mac_activity_unavailable")
    assert "presence_derivable" not in local.kasa_day(db, date(2026, 12, 13))
    assert local.kasa_day(db, date(2026, 12, 14))["presence_derivable"] is False
    assert local.OUTLET_NOTES == {name: "Echo outlet (Alexa speaker)" for name in kasa_energy.ECHO_OUTLETS}


def test_kasa_missing_database_is_source_unavailable(tmp_path, closing):
    gw = gateway(tmp_path, extra=kasa_extra(tmp_path / "nope.sqlite3"))
    closing(gw)
    error, data = call(gw, "kasa.realtime")
    assert error and data == {"error": "source_unavailable", "namespace": "kasa"}
    assert not (tmp_path / "nope.sqlite3").exists()


SMARTLIFE_SCRIPT = r'''import json, sys
assert sys.argv[1:] == ["list"]
print(json.dumps({"name": "Aire\u0007 recámara", "category": "kt", "product": "Mini split", "online": True,
                  "has_local_key": True, "id": "DEVICE-ID-1", "local_key": "LOCAL-KEY-1", "ip": "192.168.1.9",
                  "status": {"switch": True, "temp_set": 24, "mode": "cold", "temp_current": float("nan"),
                             "cycle_time": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB",
                             "motion_area": "{\"x\": 1}", "Bad Code": 1}}))
print("noise")
print(json.dumps({"category": "kg", "online": False}))
'''


def smartlife_extra(snapshot: Path, tools: str = '["device_states", "day"]') -> str:
    return (f"[local.smartlife]\nenabled = true\nsnapshot_dir = {json.dumps(str(snapshot))}\n"
            f"max_age_seconds = 900\ntools = {tools}\n")


def smartlife_snapshot(tmp_path: Path, now: datetime | None = None) -> Path:
    """Runs the real writer against the fake devices.py and leaves the snapshot in tmp_path/snap."""
    script = tmp_path / "devices.py"
    script.write_text(SMARTLIFE_SCRIPT, encoding="utf-8")
    snap = tmp_path / "snap"
    smartlife.write_snapshot(smartlife.run_devices(sys.executable, script, 10), snap, now=now)
    return snap


def test_smartlife_device_states_never_returns_ids_or_keys(tmp_path, closing):
    snap = smartlife_snapshot(tmp_path)
    gw = gateway(tmp_path, extra=smartlife_extra(snap))
    closing(gw)
    error, data = call(gw, "smartlife.device_states")
    assert not error and data["count"] == 1 and 0 <= data["age_seconds"] < 60
    assert data["devices"] == [{"name": "Aire recámara", "category": "kt", "product": "Mini split", "online": True,
                                "status": {"mode": "cold", "switch": True, "temp_set": 24}}]
    on_disk = (snap / smartlife.STATES).read_text() + "".join(p.read_text() for p in (snap / "history").iterdir())
    for text in (json.dumps(data), on_disk):
        assert not any(s in text for s in ("DEVICE-ID", "LOCAL-KEY", "192.168", "local_key", "QUFB"))
    error, data = call(gw, "smartlife.device_states", {"device": "AIRE RECÁMARA"})
    assert not error and data["count"] == 1
    error, data = call(gw, "smartlife.device_states", {"device": "nope"})
    assert error and data["error"] == "bad_arguments"
    error, data = call(gw, "smartlife.device_states", {"device": "x", "id": "1"})
    assert error and data["error"] == "bad_arguments"
    (snap / smartlife.STATES).unlink()
    error, data = call(gw, "smartlife.device_states")
    assert error and data == {"error": "source_unavailable", "namespace": "smartlife"}


def test_smartlife_writer_fails_without_writing(tmp_path):
    script = tmp_path / "devices.py"
    script.write_text("import sys; sys.exit(2)\n", encoding="utf-8")
    with pytest.raises(smartlife.SnapshotError):
        smartlife.run_devices(sys.executable, script, 10)
    script.write_text("print('ruido')\n", encoding="utf-8")
    with pytest.raises(smartlife.SnapshotError, match="no devices"):
        smartlife.run_devices(sys.executable, script, 10)


# --- herramientas cruzadas --------------------------------------------------------------------

def test_get_day_full_parts_fail_independently(tmp_path, closing, monkeypatch):
    db = kasa_db(tmp_path)
    snap = smartlife_snapshot(tmp_path, now=datetime(2026, 12, 10, 9, 0, tzinfo=dos_config.TZ))
    monkeypatch.setattr(core, "DAY_PARTS", {"fake": ("get_weather", lambda day: {"city": day}),
                                            "dead": ("get_weather", lambda day: {"city": day})})
    gw = gateway(tmp_path, stdio_stanza("fake", ["get_weather"]), stdio_stanza("dead", ["get_weather"], mode="die"),
                 extra=kasa_extra(db) + smartlife_extra(snap), today=lambda: date(2026, 12, 10))
    closing(gw)

    def broken_status():
        raise RuntimeError("db down")

    gw.attach_native(lambda day: {"date": day, "domains": {"salud": []}}, broken_status)
    error, data = call(gw, "get_day_full", {"day": DAY})
    assert not error and data["day"] == DAY
    assert data["timeline"] == {"date": DAY, "domains": {"salud": []}}
    assert data["source_status"] == {"error": "source_unavailable"}
    assert data["live"]["kasa.day"]["energy_wh"]["Monitor"] == 123.5
    assert data["live"]["fake.get_weather"]["arguments"] == {"city": DAY}
    assert data["live"]["dead.get_weather"] == {"error": "source_unavailable"}
    assert data["live"]["smartlife.day"]["devices"][0]["name"] == "Aire recámara"
    error, data = call(gw, "get_day_full", {"day": "2026-12-08"})            # no samples: no data, never zeros
    assert data["live"]["smartlife.day"] == {"day": "2026-12-08", "timezone": str(dos_config.TZ),
                                             "sample_seconds": 300, "status": "no_data"}


def test_get_day_full_respects_local_tool_switches(tmp_path, closing):
    db = kasa_db(tmp_path)
    snap = smartlife_snapshot(tmp_path, now=datetime(2026, 12, 10, 9, 0, tzinfo=dos_config.TZ))
    extra = (kasa_extra(db).replace('tools = ["realtime", "day"]', 'tools = ["realtime"]')
             + smartlife_extra(snap, tools='["device_states"]'))
    gw = gateway(tmp_path, extra=extra, today=lambda: date(2026, 12, 10))
    closing(gw)
    names = listed(gw)
    assert "kasa.realtime" in names and "smartlife.device_states" in names
    assert not names & {"kasa.day", "smartlife.day"}
    error, data = call(gw, "get_day_full", {"day": DAY})
    assert not error and data["live"] == {}


def test_get_day_full_gives_each_part_its_own_timeout(tmp_path, closing, monkeypatch):
    monkeypatch.setattr(core, "PART_TIMEOUT_SECONDS", 0.5)                 # cap for the native parts
    gw = gateway(tmp_path, extra=smartlife_extra(tmp_path / "snap"), today=lambda: date(2026, 12, 10))
    closing(gw)
    assert gw.local_tools["get_day_full"].timeout == core.SMARTLIFE_TIMEOUT_SECONDS + 5   # the slowest part fits

    def slow_timeline(day):
        time.sleep(1.5)
        return {}

    gw.attach_native(slow_timeline, dict)
    error, data = call(gw, "get_day_full", {"day": DAY})
    assert not error and data["timeline"] == {"error": "source_unavailable"} and data["source_status"] == {}
    assert data["live"]["smartlife.day"]["status"] == "no_data"


def test_gateway_status_reports_without_secrets(tmp_path, closing):
    gw = gateway(tmp_path, stdio_stanza("fake", ["get_weather", "set_mode"]),
                 stdio_stanza("off", ["get_weather"], enabled=False), extra=kasa_extra(tmp_path / "x.sqlite3"))
    closing(gw)
    error, data = call(gw, "gateway_status")
    assert not error
    fake = next(r for r in data["remotes"] if r["namespace"] == "fake")
    assert fake["reachable"] is True and fake["verified_tools"] == ["get_weather"]
    assert fake["excluded"]["set_mode"] == "write_name"
    assert {"namespace": "off", "enabled": False, "transport": "stdio"} in data["remotes"]
    assert data["local"]["kasa"] == {"enabled": True, "tools": ["kasa.realtime", "kasa.day"]}


def test_stdio_spacing_applies_only_to_tool_calls():
    from diego_os.mcp_client import ReadOnlyMcpClient

    fake, now, sleeps = FakeHttp(), [0.0], []

    def sleep(seconds):
        sleeps.append(seconds)
        now[0] += seconds

    client = ReadOnlyMcpClient("", "", frozenset({"list_accounts"}), transport=fake, min_interval=6, strict=False,
                               sleep=sleep, clock=lambda: now[0], throttle_methods=frozenset({"tools/call"}))
    client.connect()
    assert sleeps == []                                   # initialize/tools/list do not wait
    client.call_raw("list_accounts", {})
    client.call_raw("list_accounts", {})
    assert sleeps == [6]
    assert "Authorization" not in fake.sent[-1][1]        # no token, no header


def test_tools_list_pages_until_the_allowlist_is_found():
    from diego_os.mcp_client import ReadOnlyMcpClient

    pages = {None: (["a_read"], "p2"), "p2": (["b_read"], "p3"), "p3": (["c_read"], None)}
    sent = []

    def transport(body, headers):
        sent.append(body["method"])
        if body["method"] == "notifications/initialized":
            return {}, ""
        result: dict = {"protocolVersion": "2025-11-25"} if body["method"] == "initialize" else {}
        if body["method"] == "tools/list":
            names, cursor = pages[body["params"].get("cursor")]
            result = {"tools": [{"name": n, "inputSchema": {"type": "object"},
                                 "annotations": {"readOnlyHint": True}} for n in names]}
            if cursor:
                result["nextCursor"] = cursor
        return {}, json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": result})

    client = ReadOnlyMcpClient("", "", frozenset({"b_read"}), transport=transport)
    assert set(client.connect()) == {"a_read", "b_read"} and client.verified == {"b_read"}
    assert sent.count("tools/list") == 2                  # does not ask for page 3
    sent.clear()
    client = ReadOnlyMcpClient("", "", frozenset({"c_read"}), transport=transport)
    client.connect()
    assert sent.count("tools/list") == 3


# --- adversarial review 2026-12-14 --------------------------------------------------------------------------------
# argument_rules (IMAP-2): argument limits checked in the gateway BEFORE forwarding.

RULED_STANZA = HTTP_STANZA.replace('bearer_op_ref = "op://Vault/item/password"\n', "") + (
    'argument_rules.list_accounts = { page = "uint32_pos", since = "iso_date_4y?", q = "imap_text?" }\n')


def _tool_calls(fake: FakeHttp) -> list[dict]:
    return [b["params"] for b, _ in fake.sent if b["method"] == "tools/call"]


@pytest.mark.parametrize("arguments, argument", [
    ({"page": 4294967296}, "page"), ({"page": 0}, "page"), ({"page": -1}, "page"), ({"page": True}, "page"),
    ({"page": 1.5}, "page"), ({"page": "012"}, "page"), ({"page": "4294967296"}, "page"), ({"page": None}, "page"),
    ({"page": "１２"}, "page"), ({"page": [1]}, "page"),
    ({"page": 1, "since": "0999-01-01"}, "since"), ({"page": 1, "since": "2026-02-30"}, "since"),
    ({"page": 1, "since": "20261201"}, "since"), ({"page": 1, "since": "2026-12-01\n"}, "since"),
    ({"page": 1, "since": "２０２６-12-01"}, "since"), ({"page": 1, "since": 20261201}, "since"),
    ({"page": 1, "q": 'a"b'}, "q"), ({"page": 1, "q": "a\\b"}, "q"), ({"page": 1, "q": "café"}, "q"),
    ({"page": 1, "q": "x" * 201}, "q"), ({"page": 1, "q": "tab\there"}, "q"), ({"page": 1, "q": 5}, "q"),
])
def test_out_of_range_arguments_never_reach_the_remote(tmp_path, closing, audit_keys, arguments, argument):
    fake = FakeHttp()
    gw = gateway(tmp_path, RULED_STANZA, transport_factory=lambda cfg: fake)
    closing(gw)
    error, data = call(gw, "money.list_accounts", arguments)
    assert error is True and data["error"] == "bad_arguments" and data["namespace"] == "money"
    assert data["argument"] == argument and data["message"].startswith(f"{argument} must be ")
    shown = json.dumps(data)
    assert all(str(v) not in shown for v in arguments.values() if v not in (None, True, 1, 0, -1, 5))
    assert _tool_calls(fake) == []                                   # never forwarded
    assert [r["outcome"] for r in audit_keys.records(tmp_path / AUDIT)] == ["bad_arguments"]


@pytest.mark.parametrize("arguments", [
    {"page": 1}, {"page": 4294967295}, {"page": "12"}, {"page": 3, "since": "2026-12-01"},
    {"page": 3, "since": "1000-01-01"}, {"page": 3, "since": "9999-12-31"}, {"page": 3, "since": None},
    {"page": 3, "q": "Factura de diciembre (2026) #12 {5}"}, {"page": 3, "q": ""}, {"page": 3, "q": None},
    {"page": 3, "q": "x" * 200}, {}, {"other": "has no rule"},
])
def test_arguments_within_their_rules_are_forwarded_untouched(tmp_path, closing, arguments):
    fake = FakeHttp()
    gw = gateway(tmp_path, RULED_STANZA, transport_factory=lambda cfg: fake)
    closing(gw)
    error, data = call(gw, "money.list_accounts", arguments)
    assert error is False and data["accounts"] == []
    assert _tool_calls(fake) == [{"name": "list_accounts", "arguments": arguments}]


def test_argument_rules_are_shown_in_gateway_status(tmp_path, closing):
    fake = FakeHttp()
    gw = gateway(tmp_path, RULED_STANZA, transport_factory=lambda cfg: fake)
    closing(gw)
    assert status(gw, "money")["argument_rules"] == {
        "list_accounts": {"page": "uint32_pos", "since": "iso_date_4y?", "q": "imap_text?"}}


@pytest.mark.parametrize("rules, needle", [
    ('argument_rules.create_thing = { uid = "uint32_pos" }', "not in tools"),
    ('argument_rules.list_accounts = { uid = "int" }', "must be one of"),
    ('argument_rules.list_accounts = { uid = "uint32_pos??" }', "must be one of"),
    ('argument_rules.list_accounts = { uid = 5 }', "must be one of"),
    ('argument_rules.list_accounts = { "bad-name" = "uint32_pos" }', "invalid argument name"),
    ("argument_rules.list_accounts = {}", "table of 1-"),
    ('argument_rules = "uint32_pos"', "non-empty table"),
])
def test_bad_argument_rules_are_refused(tmp_path, rules, needle):
    with pytest.raises(ConfigError, match=needle):
        load(write_config(tmp_path, HTTP_STANZA + rules + "\n"))


# The proton-mcp code that turns each argument into IMAP (mail.py / imap_ro.py), with the child's Python.
PROTON_MCP = Path("/home/user/proyectos/proton-mcp")
SYSTEM_PYTHON = "/usr/bin/python3"
PROTON_RENDER = r'''
import json, sys
sys.path.insert(0, sys.argv[1])
from proton_mcp.imap_ro import quote_mailbox
from proton_mcp.mail import _imap_date, _imap_string
out = []
for kind, value in json.loads(sys.stdin.read()):
    try:
        if kind == "since":
            out.append(_imap_date(value))
        elif kind in ("from", "subject"):
            out.append(_imap_string(value, kind) if value else None)        # mail.py: "if sender:"
        else:
            out.append(quote_mailbox(value))
    except Exception as exc:
        out.append({"error": type(exc).__name__})
print(json.dumps(out))
'''
CANDIDATES = {
    "since": ["2026-12-01", "1000-01-01", "9999-12-31", "0999-01-01", "0001-01-01", "2026-02-30", "20261201",
              "2026-W01-1", " 2026-12-01", "2026-12-01T00:00", "1999-1-1"],
    "from": ["remitente@example.invalid", "Factura de diciembre", "", "  ", 'a"b', "a\\b", "x" * 200, "x" * 201,
             "café", "tab\there", "{5}", " espacios ", "%*()[]<>"],
    "folder": ["INBOX", "Folders/Github", "Folders/Caja ficticia", 'IN"BOX', "", "Educación", "a\\b"],
}
UIDS = [1, 12, 4294967295, 4294967296, 0, -1, True, 1.5, "12", "012", "4294967296", "１２", 2**64]


def test_deploy_proton_bounds_every_argument_that_becomes_imap():
    """Every argument of the proton tools that proton-mcp turns into an IMAP command has its rule (limit
    does not reach IMAP: pydantic 1..20; list_folders has no arguments)."""
    proton = {s.namespace: s for s in load(DEPLOY).servers}["proton"]
    assert {tool: dict(rules) for tool, rules in proton.argument_rules} == {
        "read_message": {"folder": "imap_text", "uid": "uint32_pos"},
        "search_messages": {"folder": "imap_text", "from": "imap_text?", "subject": "imap_text?",
                            "since": "iso_date_4y?"}}
    from diego_os.gateway import argrules
    rules = dict(proton.argument_rules)
    # The review's two cases are cut off in the gateway.
    assert argrules.check(dict(rules["read_message"]), {"folder": "INBOX", "uid": 2**32}) is not None
    assert argrules.check(dict(rules["search_messages"]), {"folder": "INBOX", "since": "0999-01-01"}) is not None


@pytest.mark.skipif(not (Path(SYSTEM_PYTHON).exists() and (PROTON_MCP / "proton_mcp" / "mail.py").exists()),
                    reason="needs /usr/bin/python3 and a proton-mcp checkout")
def test_what_the_gateway_forwards_proton_renders_into_imap_the_proxy_accepts():
    """The IMAP-2 invariant: every value that passes the gateway's rule, converted by proton-mcp's REAL code,
    gives a line the proxy lets through (or proton rejects it before sending anything). Never a proxy refusal."""
    from diego_os.gateway import argrules, imap_proxy
    from diego_os.gateway.imap_proxy import ALLOW, SessionState, check_command

    pairs = [(kind, value) for kind, values in CANDIDATES.items() for value in values]
    out = subprocess.run([SYSTEM_PYTHON, "-I", "-B", "-c", PROTON_RENDER, str(PROTON_MCP)], input=json.dumps(pairs),
                         capture_output=True, text=True, timeout=60, check=True)
    rendered = json.loads(out.stdout)
    rule = {"since": "iso_date_4y?", "from": "imap_text?", "folder": "imap_text"}
    accepted = 0
    for (kind, value), imap in zip(pairs, rendered, strict=True):
        if argrules.check({kind: rule[kind]}, {kind: value}) is not None:
            continue                                               # the gateway cuts it off: it never reaches proton
        accepted += 1
        if imap is None or isinstance(imap, dict):
            continue                                               # proton rejects (or omits) it without sending anything
        if kind == "since":
            lines = [b"A1 UID SEARCH SINCE " + imap.encode()]
        elif kind == "from":
            lines = [b"A1 UID SEARCH FROM " + imap.encode() + b" SUBJECT " + imap.encode() + b" SINCE 01-Dec-2026"]
        else:
            lines = [b"A1 EXAMINE " + imap.encode(), b"A1 STATUS " + imap.encode() + b" (MESSAGES UNSEEN)"]
        for line in lines:
            assert check_command(line + b"\r\n", SessionState()).action == ALLOW, (kind, value)
    assert accepted >= 12
    for uid in UIDS:
        if argrules.check({"uid": "uint32_pos"}, {"uid": uid}) is None:
            line = b"A1 UID FETCH %d (UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID)])" % int(uid)
            assert check_command(line + b"\r\n", SessionState()).action == ALLOW, uid
            assert imap_proxy._forward_verb(line + b"\r\n", SessionState()) == "UID FETCH"


# --- ALEXA-2: a slow remote does not take the shared threads ---------------------------------------------------------

class GatedHttp(FakeHttp):
    """tools/call stays inside until release (and signals when the first one entered)."""

    def __init__(self):
        super().__init__()
        self.entered = threading.Event()
        self.released = threading.Event()

    def __call__(self, body, headers):
        if body["method"] == "tools/call":
            self.entered.set()
            self.released.wait(20)
        return super().__call__(body, headers)

    def close(self):
        self.released.set()


def test_a_slow_namespace_cannot_starve_others_audit_or_oauth(tmp_path, closing, audit_keys):
    """With anyio's shared thread pool REDUCED to 3 (the one used by the sealed log, the call_guard
    check and the remote's OAuth): 6 calls to a hung namespace take none of those threads (they wait on
    the namespace's own), another namespace and any to_thread go on at once, and past
    REMOTE_MAX_WAITING in the queue the next ones are "busy" without waiting."""
    slow, fast = GatedHttp(), FakeHttp()
    other = HTTP_STANZA.replace('namespace = "money"', 'namespace = "other"').replace("18881", "18882")
    stanzas = [HTTP_STANZA.replace('bearer_op_ref = "op://Vault/item/password"\n', "timeout_seconds = 15\n"),
               other.replace('bearer_op_ref = "op://Vault/item/password"\n', "")]
    gw = gateway(tmp_path, *stanzas, transport_factory=lambda cfg: slow if cfg.namespace == "money" else fast)
    closing(gw)
    assert {"money.list_accounts", "other.list_accounts"} <= listed(gw)
    total = core.REMOTE_CALL_THREADS + core.REMOTE_MAX_WAITING
    n = total + 2

    async def scenario() -> tuple[list[dict], dict]:
        shared = anyio.to_thread.current_default_thread_limiter()
        shared.total_tokens = 3
        results: list[dict] = []

        async def slow_call() -> None:
            res = await gw.call_tool("money.list_accounts", {})
            results.append(json.loads(res.content[0].text))

        async with anyio.create_task_group() as tg:
            for _ in range(n):
                tg.start_soon(slow_call)
            with anyio.fail_after(5):
                while not slow.entered.is_set() or len(results) < n - total:
                    await anyio.sleep(0.02)
            seen = {"shared_borrowed": shared.borrowed_tokens, "busy_now": list(results)}
            with anyio.fail_after(3):                              # before: stuck behind the slow ones
                res = await gw.call_tool("other.list_accounts", {})
                seen["other"] = json.loads(res.content[0].text)
                seen["thread"] = await anyio.to_thread.run_sync(lambda: "audit/oauth")
            slow.released.set()
        return results, seen

    results, seen = anyio.run(scenario)
    assert seen["thread"] == "audit/oauth" and seen["other"]["accounts"] == []
    assert seen["shared_borrowed"] == 0                            # no slow call in the shared pool
    assert seen["busy_now"] == [{"error": "source_unavailable", "namespace": "money", "reason": "busy"}] * (n - total)
    assert sum(r.get("accounts") == [] for r in results) == total
    assert len(_tool_calls(slow)) == total


def test_busy_is_also_a_gap_in_get_day_full(tmp_path, closing, monkeypatch):
    monkeypatch.setattr(core, "DAY_PARTS", {"money": ("list_accounts", lambda day: {})})
    fake = FakeHttp()
    gw = gateway(tmp_path, HTTP_STANZA.replace('bearer_op_ref = "op://Vault/item/password"\n', ""),
                 transport_factory=lambda cfg: fake)
    closing(gw)
    gw.attach_native(lambda day: {"date": day}, lambda: {"sources": []})
    gw._gates["money"].pending = core.REMOTE_CALL_THREADS + core.REMOTE_MAX_WAITING
    error, data = call(gw, "get_day_full", {"day": "2026-12-10"})
    assert not error and data["live"]["money.list_accounts"] == {"error": "source_unavailable"}
    assert _tool_calls(fake) == []


# --- IMAP-3: what the audit relay dropped shows up in gateway_status ------------------------------------------------

def test_gateway_status_shows_audit_relay_drops(tmp_path, closing):
    gw = gateway(tmp_path, stdio_stanza("fake", ["get_weather"]))
    closing(gw)
    assert "relay_dropped" not in anyio.run(gw.gateway_status)["audit"]
    gate = threading.Event()
    stuck = AuditRelay(lambda *args: gate.wait(10), maxsize=1)
    gw.audit_relay.close()
    gw.audit_relay = stuck
    for _ in range(6):
        stuck("proton.imap_refused:SELECT", "refused")
    try:
        audit = anyio.run(gw.gateway_status)["audit"]
        assert audit["relay_dropped"] == stuck.dropped >= 4 and audit["sealed"] is True
    finally:
        gate.set()
