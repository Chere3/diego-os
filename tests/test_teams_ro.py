"""Pruebas del proxy HTTP de solo lectura para Microsoft Teams (deploy/teams-ro/server.py)."""

from __future__ import annotations

import importlib.util
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from diego_os.gateway import policy
from diego_os.mcp_client import McpError, ReadOnlyMcpClient

ROOT = Path(__file__).resolve().parents[1]
SERVER_PATH = ROOT / "deploy" / "teams-ro" / "server.py"
MSTEAMS_ENTRY = Path("/home/user/proyectos/msteams-mcp/dist/index.js")


def _load_teams_ro():
    spec = importlib.util.spec_from_file_location("teams_ro_server", SERVER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_allowlist_passes_gateway_policy_and_excludes_all_writes():
    mod = _load_teams_ro()
    for name in mod.ALLOWED_TOOLS:
        assert policy.static_reason("teams", name) is None, name
        assert len(f"mcp__diego_os__teams_{name}") <= 64
    for forbidden in (
        "teams_send_message", "teams_edit_message", "teams_delete_message", "teams_mark_read",
        "teams_add_reaction", "teams_remove_reaction", "teams_add_favorite", "teams_remove_favorite",
        "teams_save_message", "teams_unsave_message", "teams_create_group_chat", "teams_update_section",
        "teams_download_file", "teams_submission_action", "teams_login", "teams_search_email", "teams_get_email",
    ):
        assert forbidden not in mod.ALLOWED_TOOLS


def test_get_thread_strips_and_forces_mark_read_false():
    mod = _load_teams_ro()
    raw = {
        "name": "teams_get_thread",
        "description": "Get thread",
        "inputSchema": {
            "type": "object",
            "properties": {
                "conversationId": {"type": "string"},
                "markRead": {"type": "boolean"},
            },
            "required": ["conversationId", "markRead"],
        },
    }
    sanitized = mod.sanitize_tool_definition(raw)
    assert "markRead" not in sanitized["inputSchema"]["properties"]
    assert "markRead" not in sanitized["inputSchema"]["required"]
    assert sanitized["annotations"]["readOnlyHint"] is True
    assert sanitized["annotations"]["destructiveHint"] is False

    args = mod.sanitize_call_arguments("teams_get_thread", {"conversationId": "19:abc", "markRead": True})
    assert args == {"conversationId": "19:abc", "markRead": False}


def test_child_env_strips_op_secrets_and_disables_events():
    mod = _load_teams_ro()
    env = mod.build_child_env({
        "HOME": "/home/user",
        "PATH": "/usr/bin",
        "OP_SERVICE_ACCOUNT_TOKEN": "secret-should-never-pass",
        "TEAMS_EVENTS": "1",
        "TEAMS_UPLOAD_ROOTS": "/",
    })
    assert "OP_SERVICE_ACCOUNT_TOKEN" not in env
    assert env["TEAMS_EVENTS"] == "0"
    assert env["TEAMS_UPLOAD_ROOTS"] == ""


@pytest.mark.skipif(not MSTEAMS_ENTRY.exists(), reason="msteams-mcp not built locally")
def test_live_proxy_over_real_msteams_mcp_with_landlock():
    mod = _load_teams_ro()
    token = "test-bearer-token-teams-ro"
    cmd = mod.build_child_command(use_landlock=True)
    bridge = mod.ChildBridge(cmd, timeout=20.0)
    httpd = mod.TeamsRoServer(("127.0.0.1", 0), bearer_token=token, bridge=bridge)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/mcp"
    try:
        # 1. Sin token → 401
        req = urllib.request.Request(
            url,
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=5)
        assert exc.value.code == 401

        # 2. Health check sin secretos
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
            health = json.loads(resp.read().decode())
            assert health["ok"] is True and health["tools"] == len(mod.ALLOWED_TOOLS)

        # 3. ReadOnlyMcpClient real conecta y verifica exactamente las 16 herramientas de solo lectura
        client = ReadOnlyMcpClient(url, token, mod.ALLOWED_TOOLS, strict=True, timeout=20)
        client.connect()
        assert client.verified == mod.ALLOWED_TOOLS
        assert set(client.offered) == mod.ALLOWED_TOOLS
        assert "markRead" not in client.offered["teams_get_thread"]["inputSchema"]["properties"]

        # 4. Llamada bloqueada a escritura → -32601 antes de tocar al hijo
        write_req = urllib.request.Request(
            url,
            data=json.dumps({
                "jsonrpc": "2.0", "id": 99, "method": "tools/call",
                "params": {"name": "teams_send_message", "arguments": {"content": "nope"}},
            }).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
            method="POST",
        )
        with urllib.request.urlopen(write_req, timeout=5) as resp:
            err = json.loads(resp.read().decode())
            assert err["error"]["code"] == -32601

        # 5. teams_status real responde (aun sin sesión iniciada)
        res = client.call("teams_status", {})
        assert isinstance(res, dict) and res.get("success") is True and "version" in res
        with pytest.raises(McpError):
            client.call("teams_send_message", {"content": "nope"})
    finally:
        httpd.shutdown()
        httpd.server_close()
        bridge.close()
        thread.join(timeout=5)
