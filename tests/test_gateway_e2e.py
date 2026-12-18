"""De punta a punta: el binario real `diego-os-mcp` por stdio con DIEGO_OS_GATEWAY_CONFIG apuntando a una config
de prueba (remotos = tests/fake_mcp_server.py). Una sola conexión lista nativas + namespaced, nunca escrituras,
y un remoto colgado o muerto no tumba al resto."""

from __future__ import annotations

import json
import os
import time

import pytest

from diego_os import mcp_server
from tests.seed import seed
from tests.test_gateway import AUDIT, kasa_db, kasa_extra, stdio_stanza, write_config
from tests.test_mcp import Session


@pytest.fixture()
def gateway_session(dsns, tmp_path):
    seed()
    pids = tmp_path / "pids"
    config = write_config(
        tmp_path,
        stdio_stanza("fake", pidfile=pids),
        stdio_stanza("dead", ["get_weather"], mode="die"),
        stdio_stanza("stuck", ["get_weather"], mode="hang", timeout=20),  # su timeout > tope de descubrimiento
        discovery=2, extra=kasa_extra(kasa_db(tmp_path)))
    env = {**os.environ, "DIEGO_OS_GATEWAY_CONFIG": str(config)}
    s = Session(env)
    init = s.send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "test", "version": "0"}})
    assert init["result"]["serverInfo"]["name"] == "diego-os"
    assert "<namespace>.<herramienta>" in init["result"]["instructions"]
    s.send("notifications/initialized", notify=True)
    yield s, tmp_path, pids
    s.close()


def test_one_connection_lists_native_and_namespaced_tools_but_never_writes(gateway_session):
    s, _, _ = gateway_session
    start = time.monotonic()
    tools = s.send("tools/list", {})["result"]["tools"]
    assert time.monotonic() - start < 6  # tope de 2 s; Hermes espera 30 s y un remoto colgado no lo bloquea
    names = {t["name"] for t in tools}
    assert set(mcp_server.TOOL_NAMES) <= names
    assert {"fake.get_weather", "fake.list_items", "kasa.realtime", "kasa.day", "gateway_status",
            "get_day_full"} <= names
    for write in ("fake.delete_item", "fake.quiet_mutation", "fake.set_mode", "fake.hidden_read",
                  "fake.bare_status", "fake.risky_read"):
        assert write not in names
    assert not any(n.startswith(("dead.", "stuck.")) for n in names)
    for t in tools:
        assert t["annotations"]["readOnlyHint"] is True and t["annotations"].get("destructiveHint") is False
        assert len("mcp__diego_os__" + t["name"].replace(".", "_")) <= 64
    weather = next(t for t in tools if t["name"] == "fake.get_weather")
    assert weather["inputSchema"]["required"] == ["city"]


def test_calls_through_the_binary_and_failures_stay_isolated(gateway_session, audit_keys):
    s, tmp_path, _ = gateway_session
    s.send("tools/list", {})
    _, data = s.call("fake.get_weather", {"city": "Zapopan"})
    assert data["arguments"] == {"city": "Zapopan"} and data["server"] == "fake"
    result, _ = s.call("fake.delete_item", {})                    # escritura: no existe para el gateway
    assert result["isError"] is True
    for name in ("fake.pay_rent_SENTINEL", "SENTINEL texto libre"):  # nombres inventados: fuera de la bitácora
        reply = s.send("tools/call", {"name": name, "arguments": {}})
        assert "error" in reply or reply["result"]["isError"] is True
    _, data = s.call("get_source_status", {})                      # nativas intactas
    assert data["sources"]
    _, data = s.call("kasa.day", {"day": "2026-12-10"})
    assert data["on_hours"]["Monitor"] == 0.75
    _, data = s.call("gateway_status", {})
    by_ns = {r["namespace"]: r for r in data["remotes"]}
    assert by_ns["fake"]["reachable"] is True and by_ns["dead"]["reachable"] is False
    assert by_ns["fake"]["excluded"]["delete_item"] == "write_name"
    assert data["audit"] == {"sealed": True}                       # el hijo heredó DIEGO_OS_AUDIT_RECIPIENTS
    _, data = s.call("get_day_full", {"day": "2026-11-15"})
    assert "salud" in data["timeline"]["domains"] and data["source_status"]["sources"]
    log = tmp_path / AUDIT
    raw = log.read_bytes()                                         # sellada: nada en claro
    assert b"Zapopan" not in raw and b"SENTINEL" not in raw and b"get_weather" not in raw
    records = audit_keys.records(log)
    assert "Zapopan" not in json.dumps(records) and "SENTINEL" not in json.dumps(records)
    assert {r["tool"] for r in records} >= {"fake.get_weather", "get_source_status", "fake:unknown", "unknown"}
    assert {r["via"] for r in records} == {"stdio"}                # nativas y del gateway, por stdio
    assert not list(tmp_path.rglob("*.jsonl"))


def test_children_die_with_the_gateway(gateway_session):
    s, _, pids = gateway_session
    s.send("tools/list", {})
    s.call("fake.list_items", {})
    child = int(pids.read_text().split()[0])
    s.close()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    pytest.fail("fake child outlived diego-os-mcp")
