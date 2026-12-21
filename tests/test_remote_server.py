"""Remote MCP (remote/server.py): both ASGI apps end to end, with no network or real services.

- Test gateway: tests/fake_mcp_server.py over stdio + local kasa on a temporary SQLite.
- Audit log sealed to the session's throwaway age identity (conftest.audit_keys), never Diego's key.
- Ephemeral Postgres (conftest) only where native tools are called.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import logging
import os
import re
import secrets
import signal
import time
from dataclasses import replace
from functools import partial
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import anyio
import pytest
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import MCPError
from starlette.testclient import TestClient

from diego_os import db, mcp_server, sealed_log
from diego_os.gateway import Gateway, load_gateway, policy
from diego_os.remote import cli, consent, server, settings
from diego_os.remote.oauth import SCOPE, h
from tests.seed import seed
from tests.test_gateway import kasa_db, kasa_extra, stdio_stanza, write_config

PUBLIC = "https://diego-os.example.ts.net"
RESOURCE = PUBLIC + "/mcp"
APPROVAL = "https://zephyr.example.ts.net:18798/"
CB = "https://claude.ai/api/mcp/auth_callback"
LOGIN = "Chere3@github"
TAILNET_PEER = ("100.101.102.103", 50123)
FAKE_TOOLS = ["get_weather", "list_items", "delete_item", "quiet_mutation", "set_mode", "error_read"]
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
CLAUDE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
NO_DB = "postgresql://invalid"
# Root's tailscaled, for the TestClient tests: the peer socket's owner "is root". The real check (/proc/net/tcp)
# has its own tests with real sockets in test_remote_consent.py.
ROOT_PEER = {"consent_peer_uid": lambda client, server: 0}


# ------------------------------------------------------------------------------------------------ armado

def toml_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(toml_value(v) for v in value) + "]"
    return json.dumps(str(value))


def key_pins(audit_keys) -> list[str]:
    """Fingerprint of the session's throwaway key (the tests' server.audit_recipient_sha256)."""
    return sealed_log.recipient_fingerprints(audit_keys.recipients) or ["0" * 64]


def write_remote(tmp_path: Path, audit_keys, **sections) -> Path:
    """Test remote.toml; sections={"server": {...}} replaces or adds keys (None removes them)."""
    gw = tmp_path / "gw" / "gateway.toml"
    if not gw.exists():
        gw = write_config(tmp_path / "gw", stdio_stanza("fake", FAKE_TOOLS), extra=kasa_extra(kasa_db(tmp_path)))
    base = {
        "server": {"public_url": PUBLIC, "host": "127.0.0.1", "port": 18799, "state_dir": str(tmp_path / "state"),
                   "cache_path": str(tmp_path / "cache" / "gateway-tools.json"),
                   "audit_recipients": str(audit_keys.recipients),
                   "audit_recipient_sha256": key_pins(audit_keys)},
        "consent": {"host": "127.0.0.1", "port": 18798, "tailnet_login": LOGIN, "approval_url": APPROVAL,
                    "allowed_peers": [TAILNET_PEER[0]]},
        "oauth": {"allowed_redirect_uris": [CB, "https://claude.com/api/mcp/auth_callback"]},
        "gateway": {"config": str(gw), "namespaces": ["fake", "kasa"]},
        "rate_limits": {"oauth_per_minute": 30, "pending_per_minute": 30, "tool_calls_per_minute": 60},
    }
    for name, values in sections.items():
        table = base.setdefault(name, {})
        for key, value in values.items():
            if value is None:
                table.pop(key, None)
            else:
                table[key] = value
    lines = []
    for name, table in base.items():
        lines.append(f"[{name}]")
        lines += [f"{key} = {toml_value(value)}" for key, value in table.items()]
        lines.append("")
    path = tmp_path / "remote.toml"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


@pytest.fixture()
def remote(tmp_path, audit_keys):
    """Test config + build(); closes the gateways at the end."""
    audit_keys.require()
    built: list[server.RemoteApps] = []

    class Remote:
        tmp = tmp_path
        keys = audit_keys

        @staticmethod
        def config(**sections) -> settings.RemoteConfig:
            return settings.load(write_remote(tmp_path, audit_keys, **sections))

        @staticmethod
        def build(cfg: settings.RemoteConfig | None = None, conninfo: str = NO_DB, monotonic=lambda: 0.0,
                  **sections) -> server.RemoteApps:
            apps = server.build(cfg or Remote.config(**sections), conninfo=conninfo, monotonic=monotonic,
                                **ROOT_PEER)
            built.append(apps)
            return apps

        @staticmethod
        def audit_path() -> Path:
            return tmp_path / "state" / "remote-audit.sealed"

    yield Remote
    for apps in built:
        if apps.app.gateway is not None:
            apps.app.gateway.close()


def public_client(apps: server.RemoteApps) -> TestClient:
    return TestClient(apps.app, base_url=PUBLIC, follow_redirects=False)


def consent_client(apps: server.RemoteApps, peer=TAILNET_PEER) -> TestClient:
    """As it arrives through `tailscale serve`: the TCP peer is loopback (root's tailscaled) and the tailnet IP
    travels in X-Forwarded-For."""
    return TestClient(apps.consent_app, base_url=APPROVAL.rstrip("/"), client=("127.0.0.1", 40000),
                      headers={"X-Forwarded-For": peer[0]}, follow_redirects=False)


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    return verifier, base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


def register(http: TestClient, **overrides) -> dict:
    body = {"redirect_uris": [CB], "client_name": "Claude", "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], **overrides}
    reg = http.post("/register", json=body)
    assert reg.status_code == 201, reg.text
    return reg.json()


def issue_token(provider, client_id: str = "client-" + "x" * 24, *, resource: str = RESOURCE) -> str:
    """Access token written straight into the store (only its hash), for tests that do not repeat the flow.
    Registers a minimal client with that id if missing (load_access_token requires the client to stay registered)."""
    token = secrets.token_urlsafe(32)
    with provider.store.edit() as d:
        d["clients"].setdefault(client_id, {"created_at": int(time.time()), "info": {
            "client_id": client_id, "client_secret": secrets.token_hex(32), "redirect_uris": [CB],
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], "scope": SCOPE,
            "token_endpoint_auth_method": "client_secret_post", "client_name": "test"}})
        d["access"][h(token)] = {"client_id": client_id, "scopes": [SCOPE], "resource": resource,
                                 "grant": secrets.token_hex(8), "expires_at": int(time.time()) + 3600}
    return token


def connect(http: TestClient, approvals: TestClient, creds: dict | None = None) -> tuple[dict, dict]:
    """The claude.ai flow end to end: register -> authorize (wait cookie) -> Diego types the code on the tailnet
    page -> /pending delivers the code -> /token. Returns (credentials, tokens)."""
    creds = creds or register(http)
    verifier, challenge = pkce()
    authorize = http.get("/authorize", params={
        "client_id": creds["client_id"], "redirect_uri": CB, "response_type": "code", "code_challenge": challenge,
        "code_challenge_method": "S256", "state": "st-1", "scope": SCOPE, "resource": RESOURCE})
    assert authorize.status_code == 302, authorize.text
    pending_path = authorize.headers["location"].removeprefix(PUBLIC)
    waiting = http.get(pending_path)
    ref = re.search(r"Pending request ([0-9A-F]{6})", waiting.text).group(1)
    index = approvals.get("/", headers={"Tailscale-User-Login": LOGIN})
    txn = re.search(r"name=txn value='([^']+)'", index.text).group(1)
    csrf = re.search(r"name=csrf value='([^']+)'", index.text).group(1)
    decided = approvals.post("/decide", data={"txn": txn, "csrf": csrf, "decision": "approve", "code": ref},
                             headers={"Tailscale-User-Login": LOGIN})
    assert decided.status_code == 200, decided.text
    done = http.get(pending_path)
    assert done.status_code == 302, done.text
    code = parse_qs(urlsplit(done.headers["location"]).query)["code"][0]
    token = http.post("/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": CB,
                                      "code_verifier": verifier, "client_id": creds["client_id"],
                                      "client_secret": creds["client_secret"], "resource": RESOURCE})
    assert token.status_code == 200, token.text
    return creds, token.json()


def sse_messages(response) -> list[dict]:
    if response.headers.get("content-type", "").startswith("application/json"):
        return [response.json()]
    return [json.loads(line[5:]) for line in response.text.splitlines() if line.startswith("data:")
            and line[5:].strip()]


class McpSession:
    """Minimal MCP client over streamable HTTP (what claude.ai does), with the OAuth bearer."""

    def __init__(self, http: TestClient, token: str):
        self.http, self.headers, self.next_id = http, {**MCP_HEADERS, "Authorization": f"Bearer {token}"}, 0

    def post(self, message: dict):
        return self.http.post("/mcp", json=message, headers=self.headers)

    def request(self, method: str, params: dict | None = None) -> dict:
        self.next_id += 1
        message = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            message["params"] = params
        response = self.post(message)
        assert response.status_code == 200, (response.status_code, response.text)
        replies = [m for m in sse_messages(response) if m.get("id") == self.next_id]
        assert replies, response.text
        return replies[0]

    def start(self) -> dict:
        """initialize + notifications/initialized; keeps the session id and version for what follows."""
        self.next_id += 1
        response = self.post({"jsonrpc": "2.0", "id": self.next_id, "method": "initialize",
                              "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                         "clientInfo": {"name": "claude-ai", "version": "0"}}})
        assert response.status_code == 200, (response.status_code, response.text)
        if response.headers.get("mcp-session-id"):
            self.headers["mcp-session-id"] = response.headers["mcp-session-id"]
        self.headers["mcp-protocol-version"] = "2025-06-18"
        reply = next(m for m in sse_messages(response) if m.get("id") == self.next_id)
        notified = self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        assert notified.status_code in (200, 202), notified.text
        return reply

    def tools(self) -> list[dict]:
        return self.request("tools/list", {})["result"]["tools"]

    def call(self, name: str, arguments: dict | None = None) -> dict:
        return self.request("tools/call", {"name": name, "arguments": arguments or {}})


# ------------------------------------------------------------------------------------------------ flujo completo

def test_full_oauth_flow_then_tools_over_streamable_http(dsns, remote):
    seed()
    apps = remote.build(conninfo=db.conninfo("dos_reader"))
    keys = remote.keys
    with public_client(apps) as http, consent_client(apps) as approvals:
        meta = http.get("/.well-known/oauth-authorization-server")
        assert meta.status_code == 200
        assert meta.json()["issuer"].rstrip("/") == PUBLIC
        assert meta.json()["registration_endpoint"] == PUBLIC + "/register"
        prm = http.get("/.well-known/oauth-protected-resource/mcp").json()
        assert prm["resource"] == RESOURCE and prm["scopes_supported"] == [SCOPE]

        anonymous = http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}, headers=MCP_HEADERS)
        assert anonymous.status_code == 401
        assert (f'resource_metadata="{PUBLIC}/.well-known/oauth-protected-resource/mcp"'
                in anonymous.headers["www-authenticate"])

        creds = register(http)
        verifier, challenge = pkce()
        query = {"client_id": creds["client_id"], "redirect_uri": CB, "response_type": "code",
                 "code_challenge": challenge, "code_challenge_method": "S256", "state": "st-1", "scope": SCOPE,
                 "resource": RESOURCE}
        authorize = http.get("/authorize", params=query)
        assert authorize.status_code == 302
        pending_path = authorize.headers["location"].removeprefix(PUBLIC)
        assert pending_path.startswith("/pending?") and "code=" not in pending_path and "w=" not in pending_path
        assert "httponly" in authorize.headers["set-cookie"].lower()     # the wait token goes in a cookie
        waiting = http.get(pending_path)
        assert waiting.status_code == 200 and "<form" not in waiting.text  # the public port approves nothing
        ref = re.search(r"Pending request ([0-9A-F]{6})", waiting.text).group(1)
        assert TestClient(apps.app, base_url=PUBLIC).get(pending_path).status_code == 410  # another browser: nothing

        # Diego approves on the tailnet page (tailscale serve sets Tailscale-User-Login) by typing the code.
        index = approvals.get("/", headers={"Tailscale-User-Login": LOGIN})
        assert index.status_code == 200
        txn = re.search(r"name=txn value='([^']+)'", index.text).group(1)
        csrf = re.search(r"name=csrf value='([^']+)'", index.text).group(1)
        assert approvals.get("/", headers={"Tailscale-User-Login": "intruso@github"}).status_code == 403
        # Another untagged node of Diego's (e.g. the Funnel one, cloned): same login, IP outside allowed_peers.
        assert consent_client(apps, ("100.100.10.4", 1)).get("/", headers={"Tailscale-User-Login": LOGIN}
                                                             ).status_code == 403
        assert approvals.get("/", headers={"Tailscale-User-Login": LOGIN, "Host": "attacker.example:18798"}
                             ).status_code == 403                     # DNS rebinding: foreign Host
        decided = approvals.post("/decide", data={"txn": txn, "csrf": csrf, "decision": "approve", "code": ref},
                                 headers={"Tailscale-User-Login": LOGIN})
        assert decided.status_code == 200 and "code=" not in decided.text

        done = http.get(pending_path)
        assert done.status_code == 302 and done.headers["location"].startswith(CB)
        code = parse_qs(urlsplit(done.headers["location"]).query)["code"][0]
        token = http.post("/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": CB,
                                          "code_verifier": verifier, "client_id": creds["client_id"],
                                          "client_secret": creds["client_secret"], "resource": RESOURCE})
        assert token.status_code == 200, token.text
        access = token.json()["access_token"]

        mcp = McpSession(http, access)
        init = mcp.start()["result"]
        assert init["serverInfo"]["name"] == "diego-os"
        assert "<namespace>__<tool>" in init["instructions"] and " kasa__*:" in init["instructions"]
        tools = mcp.tools()
        names = {t["name"] for t in tools}
        assert set(mcp_server.TOOL_NAMES) <= names
        assert "get_desk_energy" in names                                  # native: published the same as over stdio
        assert {"fake__get_weather", "fake__list_items", "kasa__realtime", "kasa__day", "gateway_status",
                "get_day_full"} <= names
        for name in names:
            assert CLAUDE_NAME.fullmatch(name) and "." not in name
            assert not policy.looks_like_write(name.partition("__")[2] or name), name
        assert not {"fake__delete_item", "fake__quiet_mutation", "fake__set_mode"} & names
        for t in tools:
            assert t["annotations"]["readOnlyHint"] is True and t["annotations"].get("destructiveHint") is False

        weather = mcp.call("fake__get_weather", {"city": "Zapopan"})["result"]
        payload = json.loads(weather["content"][0]["text"])
        assert payload["tool"] == "get_weather" and payload["arguments"] == {"city": "Zapopan"}  # translated
        dotted = mcp.call("fake.get_weather", {"city": "Zapopan"})                     # does not exist here
        assert dotted.get("error") or dotted["result"]["isError"] is True
        status = json.loads(mcp.call("get_source_status")["result"]["content"][0]["text"])
        assert status["sources"]                                                      # native (dos_reader)
        gstatus = json.loads(mcp.call("gateway_status")["result"]["content"][0]["text"])
        assert gstatus["audit"] == {"sealed": True}
        assert {r["namespace"] for r in gstatus["remotes"]} == {"fake"}               # namespace allowlist

        # A token for another resource (RFC 8707) does not work here, even if it is in the store.
        other = issue_token(apps.provider, creds["client_id"], resource="https://other.example.ts.net/mcp")
        assert McpSession(http, other).post({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}).status_code == 401
        # Revoking kills the grant.
        assert http.post("/revoke", data={"token": access, "client_id": creds["client_id"],
                                          "client_secret": creds["client_secret"]}).status_code == 200
        assert mcp.post({"jsonrpc": "2.0", "id": 99, "method": "tools/list"}).status_code == 401

    raw = remote.audit_path().read_bytes()
    prefix = creds["client_id"][:8]
    for plain in (b"get_weather", b"Zapopan", prefix.encode(), b"oauth.", LOGIN.encode(), b"get_source_status",
                  access.encode(), b"remote"):
        assert plain not in raw, plain
    assert all(line.startswith(b"dos-sealed-v1 ") for line in raw.splitlines())
    records = keys.records(remote.audit_path())
    events = [r["event"] for r in records if "event" in r]
    for event in ("oauth.register", "oauth.consent_pending", "oauth.consent_approved", "oauth.token_issued",
                  "oauth.revoke"):
        assert event in events
    approved = next(r for r in records if r.get("event") == "oauth.consent_approved")
    assert approved["by"] == LOGIN and approved["client"] == prefix
    calls = {r["tool"]: r for r in records if "tool" in r}
    assert calls["fake.get_weather"]["client"] == prefix and calls["fake.get_weather"]["via"] == "remote"
    assert calls["get_source_status"]["client"] == prefix
    assert "unknown" in calls                                     # the dotted name, no free text
    text = json.dumps(records)
    assert "Zapopan" not in text and access not in text and creds["client_secret"] not in text
    assert set().union(*(r.keys() for r in records)) <= {"ts", "event", "client", "ref", "by", "reason", "tool",
                                                          "outcome", "duration_ms", "via", "count"}


# ------------------------------------------------------------------------------------------------ public port

def test_only_expected_routes_exist(remote):
    apps = remote.build()
    paths = {r.path for r in apps.app.inner.routes}
    assert paths == {"/.well-known/oauth-authorization-server", "/authorize", "/token", "/register", "/revoke",
                     "/mcp", "/.well-known/oauth-protected-resource/mcp", "/pending", "/health"}
    with public_client(apps) as http:
        assert http.get("/health").text == "ok"
        assert http.get("/").status_code == 404
        assert http.get("/mcp").status_code == 401
        assert http.get("/pending", params={"w": "nope"}).status_code == 410


def test_security_headers_on_every_response(remote):
    apps = remote.build()
    with public_client(apps) as http:
        responses = [http.get("/health"), http.get("/nope"), http.post("/mcp", json={}),
                     http.get("/health", headers={"Host": "evil.example"}),
                     http.post("/register", content=b"x" * (300 * 1024), headers={"Content-Type": "application/json"})]
        assert [r.status_code for r in responses] == [200, 404, 401, 421, 413]
        for r in responses:
            assert r.headers["strict-transport-security"] == "max-age=31536000"
            assert r.headers["x-content-type-options"] == "nosniff"
            assert r.headers["cache-control"] == "no-store"
            assert r.headers["referrer-policy"] == "no-referrer"
            assert r.headers["x-frame-options"] == "DENY"
            assert "server" not in r.headers and "date" not in r.headers


def test_bad_host_and_origin_are_rejected(remote):
    apps = remote.build()
    token = issue_token(apps.provider)
    with public_client(apps) as http:
        for host in ("evil.example", "diego-os.example.ts.net.evil.example", "127.0.0.1:9999"):
            assert http.get("/health", headers={"Host": host}).status_code == 421
            assert http.post("/mcp", json={}, headers={**MCP_HEADERS, "Host": host,
                                                       "Authorization": f"Bearer {token}"}).status_code == 421
        for host in ("diego-os.example.ts.net:443", "127.0.0.1:18799", "localhost:18799"):
            assert http.get("/health", headers={"Host": host}).status_code == 200
        evil = http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                         headers={**MCP_HEADERS, "Authorization": f"Bearer {token}",
                                  "Origin": "https://evil.example"})
        assert evil.status_code == 403  # the SDK's DNS-rebinding protection


def test_body_cap_declared_and_chunked(remote):
    apps = remote.build()

    def chunks():
        for _ in range(40):
            yield b"x" * 8192  # 320 KiB without Content-Length (chunked)

    with public_client(apps) as http:
        assert http.post("/register", content=b"{" + b" " * (256 * 1024) + b"}",
                         headers={"Content-Type": "application/json"}).status_code == 413
        assert http.post("/register", content=chunks(), headers={"Content-Type": "application/json"}).status_code == 413
        assert http.post("/token", content=chunks(),
                         headers={"Content-Type": "application/x-www-form-urlencoded"}).status_code == 413
        small = http.post("/register", json={"redirect_uris": ["https://evil.example/cb"], "client_name": "x"})
        assert small.status_code == 400 and small.json()["error"] == "invalid_redirect_uri"


def test_registration_only_allows_claude_callbacks(remote):
    apps = remote.build()
    with public_client(apps) as http:
        for uris in (["https://evil.example/cb"], [CB, "https://evil.example/cb"], ["http://claude.ai/api/mcp/auth_callback"]):
            bad = http.post("/register", json={"redirect_uris": uris, "client_name": "x"})
            assert bad.status_code == 400, uris
        creds = register(http, logo_uri="https://evil.example/logo.png")
        assert creds["scope"] == SCOPE and "logo_uri" not in creds


def test_oauth_and_pending_rate_limits(remote):
    apps = remote.build(rate_limits={"oauth_per_minute": 3, "pending_per_minute": 2})
    with public_client(apps) as http:
        codes = [http.post("/register", json={"redirect_uris": ["https://evil.example/cb"]}).status_code
                 for _ in range(5)]
        assert codes == [400, 400, 400, 429, 429]
        limited = http.post("/register", json={})
        assert limited.headers["retry-after"] == "60" and limited.json()["error"] == "temporarily_unavailable"
        assert http.post("/token", data={"grant_type": "x"}).status_code != 429  # each endpoint with its own window
        pending = [http.get("/pending", params={"w": "x"}) for _ in range(3)]
        assert [r.status_code for r in pending] == [410, 410, 429]
        assert 'http-equiv=refresh' in pending[2].text  # the browser keeps waiting, it does not give up
    records = remote.keys.records(remote.audit_path())
    limited_events = [r for r in records if r.get("event") == "remote.rate_limited"]
    assert sorted(r["reason"] for r in limited_events) == ["pending", "register"]  # once per streak


def test_tool_call_limit_per_client_is_a_jsonrpc_error(remote):
    apps = remote.build(rate_limits={"tool_calls_per_minute": 2})
    first, second = issue_token(apps.provider, "client-aaaaaaaa1111"), issue_token(apps.provider, "client-bbbbbbbb2222")
    with public_client(apps) as http:
        a = McpSession(http, first)
        a.start()
        assert "result" in a.call("fake__list_items")
        assert "result" in a.call("fake__list_items")
        refused = a.call("fake__list_items")
        assert refused["error"]["code"] == mcp_server.RATE_LIMITED and "rate_limited" in refused["error"]["message"]
        b = McpSession(http, second)                                   # another client, another window
        b.start()
        assert "result" in b.call("fake__list_items")
        assert a.tools()                                               # the session is still alive
    records = remote.keys.records(remote.audit_path())
    assert [r.get("client") for r in records if r.get("event") == "remote.rate_limited"] == ["client-a"]
    assert sum(1 for r in records if r.get("tool") == "fake.list_items") == 3


def test_fails_closed_when_the_audit_stops_sealing(remote, tmp_path):
    """If the recipients disappear while the service is running: OAuth returns 500 without delivering anything and
    tools are refused (JSON-RPC error). Nothing is ever written in the clear."""
    recipients = tmp_path / "keys" / "recipients.txt"
    recipients.parent.mkdir(mode=0o700)
    recipients.write_bytes(remote.keys.recipients.read_bytes())
    recipients.chmod(0o600)
    apps = remote.build(server={"audit_recipients": str(recipients)})
    token = issue_token(apps.provider, "client-cccccccc3333")
    with TestClient(apps.app, base_url=PUBLIC, raise_server_exceptions=False) as http:
        mcp = McpSession(http, token)
        mcp.start()
        assert "result" in mcp.call("fake__list_items")
        recipients.unlink()
        refused = mcp.call("fake__list_items")
        assert refused["error"]["code"] == mcp_server.AUDIT_UNAVAILABLE
        reg = http.post("/register", json={"redirect_uris": [CB], "client_name": "x",
                                           "token_endpoint_auth_method": "client_secret_post"})
        assert reg.status_code == 500 and "client_secret" not in reg.text
    assert not list(tmp_path.rglob("*.jsonl"))
    assert all(line.startswith(b"dos-sealed-v1 ") for line in remote.audit_path().read_bytes().splitlines())


def test_token_refresh_survives_an_anonymous_flood(remote):
    """Nobody on the internet can exhaust the connected connector's /token: anonymous callers (unknown client_id,
    or known but without the secret) share ONE window; the authenticated client has its own."""
    apps = remote.build(rate_limits={"oauth_per_minute": 5})
    with public_client(apps) as http, consent_client(apps) as approvals:
        creds, tokens = connect(http, approvals)
        flood = [http.post("/token", data={"grant_type": "refresh_token", "refresh_token": "x",
                                           "client_id": cid, "client_secret": "0" * 64}).status_code
                 for cid in ("nope", creds["client_id"]) for _ in range(6)]
        assert 429 in flood and flood[-1] == 429
        refreshed = http.post("/token", data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
                                              "client_id": creds["client_id"], "client_secret": creds["client_secret"],
                                              "resource": RESOURCE})
        assert refreshed.status_code == 200, refreshed.text
        basic = base64.b64encode(f"{creds['client_id']}:{creds['client_secret']}".encode()).decode()
        assert http.post("/revoke", data={"token": "x"}, headers={"Authorization": f"Basic {basic}"}
                         ).status_code != 429
    limited = [r for r in remote.keys.records(remote.audit_path()) if r.get("event") == "remote.rate_limited"]
    assert [r["reason"] for r in limited] == ["token"] and "client" not in limited[0]   # once, anonymous


def test_pending_flood_does_not_starve_the_waiting_browser(remote):
    apps = remote.build(rate_limits={"pending_per_minute": 3})
    with public_client(apps) as http:
        creds = register(http)
        _, challenge = pkce()
        authorize = http.get("/authorize", params={
            "client_id": creds["client_id"], "redirect_uri": CB, "response_type": "code", "code_challenge": challenge,
            "code_challenge_method": "S256", "state": "s", "scope": SCOPE, "resource": RESOURCE})
        pending_path = authorize.headers["location"].removeprefix(PUBLIC)
        attacker = TestClient(apps.app, base_url=PUBLIC)              # without the wait cookie
        assert [attacker.get(pending_path).status_code for _ in range(5)][-1] == 429
        assert all(http.get(pending_path).status_code == 200 for _ in range(3))   # its own window


def test_authorize_is_limited_per_registered_client(remote):
    apps = remote.build(rate_limits={"oauth_per_minute": 2})
    with public_client(apps) as http:
        mine, theirs = register(http), register(http)

        def authorize(creds, client_id=None):
            return http.get("/authorize", params={
                "client_id": client_id or creds["client_id"], "redirect_uri": CB, "response_type": "code",
                "code_challenge": pkce()[1], "code_challenge_method": "S256", "scope": SCOPE,
                "resource": RESOURCE}).status_code

        assert [authorize(theirs) for _ in range(3)] == [302, 302, 429]
        assert [authorize(mine, "unknown") for _ in range(3)][-1] == 429   # anonymous: one shared window
        assert authorize(mine) == 302                                         # the other client: its own


def test_mcp_sessions_are_bounded(remote):
    """mcp 2.0.0 creates and registers a session BEFORE validating the request and never deletes it without
    session_idle_timeout. Only an initialize creates a session, there is a per-client cap and sessions expire."""
    apps = remote.build()
    manager = apps.app.server._lowlevel_server.session_manager
    assert manager.session_idle_timeout == server.SESSION_IDLE_SECONDS
    token = issue_token(apps.provider, "client-dddddddd4444")
    headers = {**MCP_HEADERS, "Authorization": f"Bearer {token}"}
    with public_client(apps) as http:
        for _ in range(5):
            r = http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=headers)
            assert r.status_code == 400
        for method in ("GET", "DELETE"):
            assert http.request(method, "/mcp", headers=headers).status_code == 400
        evil = http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                         headers={**headers, "Origin": "https://evil.example"})
        assert evil.status_code == 403
        assert len(manager._server_instances) == 0                     # none of the above left a session
        sessions = [McpSession(http, token) for _ in range(server.MAX_SESSIONS_PER_CLIENT + 4)]
        for mcp in sessions:
            mcp.start()
        assert len(manager._server_instances) == server.MAX_SESSIONS_PER_CLIENT
        assert sessions[-1].tools() and sessions[-1].call("fake__list_items")["result"]
        gone = sessions[0].post({"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
        assert gone.status_code == 404                                 # the oldest was closed: claude.ai reopens
        deleted = http.request("DELETE", "/mcp", headers=sessions[-1].headers)
        assert deleted.status_code == 200
        McpSession(http, issue_token(apps.provider, "client-eeeeeeee5555")).start()
        assert sessions[-1].headers["mcp-session-id"] not in manager._server_instances   # the deleted one was cleaned up


def test_bodies_only_on_known_posts(remote):
    apps = remote.build()
    with public_client(apps) as http:
        assert http.post("/health", content=b"x").status_code == 404
        assert http.post("/nope", content=b"x").status_code == 404
        assert http.put("/mcp", content=b"x").status_code == 405
        assert http.request("GET", "/health", content=b"x").status_code == 400
        assert http.get("/health").status_code == 200


def _serve_in_thread(app, port, **extra):
    import threading

    srv = server._uvicorn_server(app, "127.0.0.1", port, lifespan="off", **extra)
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not srv.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert srv.started
    return srv, thread


def _free_port() -> int:
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_slow_or_refused_bodies_close_the_connection():
    """With real uvicorn: a trickling body gets 408 and the connection is CLOSED (before it stayed open and held a
    limit_concurrency slot); a body on a bodyless route is refused without waiting for it."""
    import socket

    from starlette.responses import PlainTextResponse

    async def ok(scope, receive, send):
        await PlainTextResponse("ok")(scope, receive, send)

    port = _free_port()
    app = server.HostGuard(server.BodyLimit(ok, 1024, timeout=0.5), [f"127.0.0.1:{port}"])
    srv, thread = _serve_in_thread(app, port, limit_concurrency=server.PUBLIC_CONCURRENCY)
    try:
        def exchange(raw: bytes, trickle: bytes = b"") -> tuple[bytes, float]:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                started = time.monotonic()
                sock.sendall(raw)
                data = b""
                while True:
                    if trickle:
                        with contextlib.suppress(OSError):
                            sock.sendall(trickle)
                    try:
                        chunk = sock.recv(4096)
                    except ConnectionResetError:              # closed with unread bytes: RST, also closed
                        chunk = b""
                    if not chunk:
                        return data, time.monotonic() - started
                    data += chunk

        host = f"Host: 127.0.0.1:{port}\r\n".encode()
        slow, took = exchange(b"POST /mcp HTTP/1.1\r\n" + host + b"Content-Length: 1000\r\n\r\nx", trickle=b"y")
        assert slow.startswith(b"HTTP/1.1 408") and b"connection: close" in slow.lower()
        assert took < 3                       # 0.5 s cap; without Connection: close it would be +5 s of keep-alive
        early, took = exchange(b"POST /x HTTP/1.1\r\n" + host + b"Content-Length: 1000\r\n\r\n")
        assert early.startswith(b"HTTP/1.1 404") and took < 2           # without waiting for the body
        bad_host, _ = exchange(b"GET /health HTTP/1.1\r\nHost: evil\r\n\r\n")
        assert bad_host.startswith(b"HTTP/1.1 421") and b"connection: close" in bad_host.lower()
    finally:
        srv.should_exit = True
        thread.join(10)
    assert server.PUBLIC_CONCURRENCY >= 256


def test_recipients_that_age_rejects_stop_tool_calls_mid_run(remote, tmp_path):
    """A typo in the bech32 passes the format check, but age rejects it: the test seal catches it when revalidating
    (the file changed) and calls are refused; before, they were served with no record."""
    recipients = tmp_path / "keys" / "recipients.txt"
    recipients.parent.mkdir(mode=0o700)
    recipients.write_bytes(remote.keys.recipients.read_bytes())
    recipients.chmod(0o600)
    good = remote.keys.recipient
    broken = good[:-1] + ("q" if good[-1] != "q" else "p")                    # checksum roto
    # Both pinned: this way what stops it is age, not the fingerprint (the test below covers that).
    pins = [sealed_log.recipient_fingerprint(good), sealed_log.recipient_fingerprint(broken)]
    apps = remote.build(server={"audit_recipients": str(recipients), "audit_recipient_sha256": pins})
    token = issue_token(apps.provider, "client-ffffffff6666")
    with public_client(apps) as http:
        mcp = McpSession(http, token)
        mcp.start()
        assert "result" in mcp.call("fake__list_items")
        recipients.write_text(broken + "\n")
        recipients.chmod(0o600)
        for _ in range(2):
            refused = mcp.call("fake__list_items")
            assert refused["error"]["code"] == mcp_server.AUDIT_UNAVAILABLE and "result" not in refused
    assert apps.app.tool_audit.status()["reason"] == "recipients_rejected_by_age"
    assert len(remote.keys.records(remote.audit_path())) >= 1                # what came before stays sealed


def test_recipients_swapped_for_an_unpinned_key_stop_sealing_mid_run(remote, tmp_path):
    """Positive pinning (server.audit_recipient_sha256): if someone swaps the recipients file for THEIR public key
    (valid for age, unrelated to this server), they receive nothing: nothing is sealed and nothing is served."""
    import subprocess

    recipients = tmp_path / "keys" / "recipients.txt"
    recipients.parent.mkdir(mode=0o700)
    recipients.write_bytes(remote.keys.recipients.read_bytes())
    recipients.chmod(0o600)
    apps = remote.build(server={"audit_recipients": str(recipients)})
    token = issue_token(apps.provider, "client-pppppppp1111")
    attacker = subprocess.run(["/usr/bin/age-keygen"], capture_output=True, text=True, check=True).stdout
    attacker_pub = next(line.split(": ", 1)[1] for line in attacker.splitlines() if "public key" in line)
    before = remote.audit_path().read_bytes() if remote.audit_path().exists() else b""
    with TestClient(apps.app, base_url=PUBLIC, raise_server_exceptions=False) as http:
        mcp = McpSession(http, token)
        mcp.start()
        assert "result" in mcp.call("fake__list_items")
        sealed_so_far = remote.audit_path().read_bytes()
        recipients.write_text(attacker_pub + "\n")
        recipients.chmod(0o600)
        refused = mcp.call("fake__get_weather", {"city": "SENTINEL-CITY"})
        assert refused["error"]["code"] == mcp_server.AUDIT_UNAVAILABLE and "SENTINEL" not in json.dumps(refused)
        reg = http.post("/register", json={"redirect_uris": [CB], "client_name": "x"})
        assert reg.status_code == 500
    assert apps.app.tool_audit.status()["reason"] == sealed_log.RECIPIENTS_NOT_PINNED
    assert remote.audit_path().read_bytes() == sealed_so_far and sealed_so_far != before   # nothing to the attacker


def test_a_record_that_cannot_be_written_withholds_the_result(remote):
    """Fail closed on write: if a call's record is not sealed (here: the file replaced by a symlink, O_NOFOLLOW
    fails; same with a full disk or age down), the result does NOT go out."""
    apps = remote.build()
    token = issue_token(apps.provider, "client-gggggggg7777")
    audit_file = remote.audit_path()
    with public_client(apps) as http:
        mcp = McpSession(http, token)
        mcp.start()
        assert "result" in mcp.call("fake__list_items")
        saved = audit_file.read_bytes()
        audit_file.unlink()
        audit_file.symlink_to(remote.tmp / "elsewhere")
        withheld = mcp.call("fake__get_weather", {"city": "SENTINEL-CITY"})
        assert withheld["error"]["code"] == mcp_server.AUDIT_UNAVAILABLE and "SENTINEL" not in json.dumps(withheld)
        assert mcp.call("fake__list_items")["error"]["code"] == mcp_server.AUDIT_UNAVAILABLE   # nor the next one
        assert apps.app.tool_audit.status()["sealed"] is False
        audit_file.unlink()
        audit_file.write_bytes(saved)
        audit_file.chmod(0o600)
        apps.app.tool_audit._log._next_probe = 0                          # do not wait the 5 s of the test seal
        assert "result" in mcp.call("fake__list_items")                    # recovers by itself
    assert not (remote.tmp / "elsewhere").exists()


def test_native_tool_result_is_withheld_when_its_record_fails():
    class Broken:
        sealed = True

        def record(self, *a, **k):
            return False

    srv = mcp_server.DiegoOSServer(None, ("ping",), audit=Broken(), require_audit=True, name="t")
    srv.tool(name="ping")(lambda: "pong")
    with pytest.raises(MCPError) as exc:
        anyio.run(srv.call_tool, "ping", {})
    assert exc.value.error.code == mcp_server.AUDIT_UNAVAILABLE
    relaxed = mcp_server.DiegoOSServer(None, ("ping",), audit=Broken(), name="t")   # stdio: dropped and it carries on
    relaxed.tool(name="ping")(lambda: "pong")
    assert anyio.run(relaxed.call_tool, "ping", {})
    with pytest.raises(ValueError):
        mcp_server.DiegoOSServer(None, ("ping",), require_audit=True, name="t")


def test_serve_refuses_to_start_when_nothing_can_be_sealed(remote, monkeypatch, logging_state):
    cfg = remote.config()
    apps = remote.build(cfg)
    monkeypatch.setattr(server.settings, "load", lambda path=None: cfg)
    opened = fake_listeners(monkeypatch)
    monkeypatch.setattr(server, "confine", lambda cfg: frozenset())   # never 1Password or Landlock in pytest
    monkeypatch.setattr(server, "build", lambda cfg, **kw: apps)
    monkeypatch.setattr(apps.app.audit, "append", lambda record: False)
    monkeypatch.setattr(server, "_uvicorn_server", lambda *a, **k: pytest.fail("must not serve"))
    monkeypatch.delenv("INVOCATION_ID", raising=False)
    assert server.serve() == server.EXIT_CONFIG
    assert opened and all(sock.fileno() == -1 for sock in opened)      # the listeners are closed


def fake_listeners(monkeypatch) -> list:
    """serve() opens its two listeners before confine(): in pytest, on free ports (never 18798/18799, the real
    service's). Returns the ones it opened."""
    opened: list = []
    real = server.open_listener
    monkeypatch.setattr(server, "open_listener", lambda host, port: opened.append(real(host, 0)) or opened[-1])
    return opened


def test_serve_refuses_to_start_under_systemd_with_a_weak_sandbox(monkeypatch, logging_state):
    monkeypatch.setenv("INVOCATION_ID", "x")
    monkeypatch.setattr(server, "sandbox_problems", lambda: ["sandbox: /run/user/1000/bus is reachable"])
    monkeypatch.setattr(server.settings, "load", lambda path=None: pytest.fail("must not even load the config"))
    assert server.serve() == server.EXIT_CONFIG


# ------------------------------------------------------------------------------------------------ red (Landlock)

def test_confine_preloads_every_secret_then_layers_landlock_without_443(monkeypatch):
    """With the deploy config: ALL the op:// the process will use (dos_reader + the bearer of every published HTTP
    remote) are read BEFORE; afterwards, op_read without 1Password, op daemon gone, nobody else in the cgroup and a
    layer without 443/53, without bind() or listen() (the listeners are already open), without UDP, --scope and the
    token hidden."""
    cfg = settings.load(settings.DEFAULT_PATH)
    monkeypatch.delenv("DIEGO_OS_DSN_DOS_READER", raising=False)
    ll = server.landlock.impl()
    steps: list[object] = []
    monkeypatch.setattr(server, "prefetch", lambda refs: steps.append(("prefetch", list(refs))) or len(refs))
    monkeypatch.setattr(server, "go_offline", lambda: steps.append("offline"))
    monkeypatch.setattr(server, "stop_op_daemon", lambda: steps.append("stop_op_daemon"))
    monkeypatch.setattr(server, "ensure_alone", lambda: steps.append("alone") or 0)
    monkeypatch.setattr(ll, "restrict", lambda policy: steps.append(("restrict", policy)) or 7)
    monkeypatch.setattr(server, "_network_confined", lambda policy: steps.append("probe") or True)
    connect = server.confine(cfg, alone=True)
    gcfg = server.remote_gateway_config(cfg)                                  # the remote's view: tivra's OWN token
    bearers = [s.bearer_op_ref for s in gcfg.servers if s.enabled and s.transport == "http" and s.bearer_op_ref
               and s.namespace in cfg.namespaces]
    assert len(bearers) == 4                                    # money, alexa, teams and tivra (its OWN remote token)
    assert steps[:5] == [("prefetch", [server.dos_config.OP_REF_DB_PASSWORD["dos_reader"]]),
                         ("prefetch", [bearers[0]]), ("prefetch", [bearers[1]]), ("prefetch", [bearers[2]]),
                         ("prefetch", [bearers[3]])]
    assert steps[5:8] == ["offline", "stop_op_daemon", "alone"] and steps[9] == "probe"
    policy = steps[8][1]
    assert policy.connect == connect == {15432, 18882, 18883, 18787, 1143, 8642, 8644, 4251}
    assert not policy.connect & {443, 53} and policy.bind == frozenset() and policy.no_listen and policy.scope
    assert policy.no_udp and not policy.filesystem and not policy.no_dbus
    assert str(server.dos_config.OP_TOKEN_FILE) in policy.hide
    assert str(server.dos_config.HOME / ".config" / "op") in policy.hide


def test_a_bearer_that_fails_leaves_only_its_namespace_down(monkeypatch, caplog):
    """Y-PREFETCH-LOOP-3: before, a bearer that could not be read (item renamed, no vault access, a typo) made it
    exit with 1 and systemd retried forever every 15 s (every namespace down, and one `op read` after another against
    the service account quota that Hermes shares). Now only that namespace stays without a token; and after the
    layer op_read no longer launches `op` (go_offline): the remote fails instantly."""
    from diego_os import secrets as secrets_mod

    cfg = settings.load(settings.DEFAULT_PATH)
    monkeypatch.delenv("DIEGO_OS_DSN_DOS_READER", raising=False)
    gcfg = load_gateway_config(cfg.gateway_config)
    money = next(s.bearer_op_ref for s in gcfg.servers if s.namespace == "money")
    ll = server.landlock.impl()

    def prefetch(refs):
        if money in refs:
            raise server.SecretUnavailable("1Password read failed")
        return len(refs)

    monkeypatch.setattr(server, "prefetch", prefetch)
    monkeypatch.setattr(server, "stop_op_daemon", lambda: False)
    monkeypatch.setattr(ll, "restrict", lambda policy: 7)
    monkeypatch.setattr(server, "_network_confined", lambda policy: True)
    monkeypatch.setattr(secrets_mod.config, "OP_BIN", "/nonexistent/op")
    launched: list[object] = []
    monkeypatch.setattr(secrets_mod.subprocess, "run", lambda *a, **k: launched.append(a) or pytest.fail("op ran"))
    try:
        with caplog.at_level("INFO", logger="diego_os.remote"):
            server.confine(cfg, alone=False)
        assert "namespace(s) money" in caplog.text and "network confined: 4 secrets preloaded" in caplog.text
        with pytest.raises(server.SecretUnavailable):
            secrets_mod.op_read(money)                                     # without launching op
        assert not launched
    finally:
        secrets_mod.forget()

    def db_down(refs):
        raise server.SecretUnavailable("1Password read failed")

    monkeypatch.setattr(server, "prefetch", db_down)
    with pytest.raises(server.SecretUnavailable):                          # the database password: required
        server.confine(cfg, alone=False)


def load_gateway_config(path):
    from diego_os.gateway.config import load

    return load(path)


def test_runtime_ports_follow_the_config_and_never_include_startup_ports(tmp_path, monkeypatch):
    path = write_config(tmp_path, stdio_stanza("plain", ["get_weather"]), stdio_stanza("declared", ["get_weather"]),
                        """[[servers]]
namespace = "web"
enabled = true
transport = "http"
url = "https://example.invalid/mcp"
tools = ["x"]

[[servers]]
namespace = "local"
enabled = true
transport = "http"
url = "http://127.0.0.1:18881/mcp"
bearer_op_ref = "op://v/i/f"
tools = ["x"]

[[servers]]
namespace = "off"
enabled = false
transport = "http"
url = "http://127.0.0.1:4243/mcp"
tools = []
""")
    gcfg = load_gateway_config(path)
    declared = next(s for s in gcfg.servers if s.namespace == "declared")
    plain = next(s for s in gcfg.servers if s.namespace == "plain")
    launcher = str(server.landlock.LAUNCHER)
    readonly = str(server.landlock.READONLY_LAUNCHER)
    # A child like hermes: NO TCP of its own; the helper uses its --http-get ports and the unit must allow them.
    helper_cmd = ("/usr/bin/python3", "-B", readonly, "--connect-tcp", "none", "--bind-tcp", "none", "--scope",
                  "--read", "/usr", "--http-get", "http://127.0.0.1:8644/health", "--", "m")
    gcfg = replace(gcfg, servers=tuple(
        replace(s, command=("/usr/bin/python3", "-I", launcher, "--connect-tcp", "1143,8642", "--", "/bin/x"))
        if s is declared else replace(s, command=helper_cmd) if s is plain else s for s in gcfg.servers))
    monkeypatch.setenv("DIEGO_OS_DSN_DOS_READER", "host=127.0.0.1 port=25432 dbname=x user=y")
    # HTTPS (443) never enters the post-startup layer: that remote has no network (fails closed).
    assert server.runtime_tcp_ports(gcfg) == {25432, 18881, 1143, 8642, 8644}
    assert server.startup_secret_refs(gcfg) == ["op://v/i/f"]             # with an explicit DSN, no dos_reader
    monkeypatch.setenv("DIEGO_OS_DSN_DOS_READER", "host=/run/postgresql dbname=x user=y")
    assert server.runtime_tcp_ports(gcfg) == {18881, 1143, 8642, 8644}    # UNIX socket: no TCP port


@pytest.mark.parametrize(("failure", "code"), [("secret", 1), ("landlock", server.EXIT_CONFIG),
                                               ("probe", server.EXIT_CONFIG)])
def test_serve_fails_closed_when_secrets_or_landlock_fail(remote, monkeypatch, logging_state, failure, code):
    """Without all the secrets (1Password down): 1, systemd retries. Landlock not applied or not in effect: 78. In
    no case is the app built or a port opened."""
    cfg = remote.config()
    ll = server.landlock.impl()
    monkeypatch.setattr(server.settings, "load", lambda path=None: cfg)
    monkeypatch.setattr(server, "stop_op_daemon", lambda: False)

    def prefetch(refs):
        if failure == "secret":
            raise server.SecretUnavailable("1Password read failed")
        return 0

    def restrict(policy):
        if failure == "landlock":
            raise ll.LandlockError("Landlock no disponible")
        return 7

    monkeypatch.setattr(server, "prefetch", prefetch)
    monkeypatch.setattr(ll, "restrict", restrict)
    monkeypatch.setattr(server, "_network_confined", lambda policy: failure != "probe")
    monkeypatch.setattr(server, "build", lambda c, **kw: pytest.fail("must not build"))
    monkeypatch.setattr(server, "_uvicorn_server", lambda *a, **k: pytest.fail("must not serve"))
    monkeypatch.delenv("INVOCATION_ID", raising=False)
    opened = fake_listeners(monkeypatch)
    try:
        assert server.serve() == code
    finally:
        from diego_os import secrets as secrets_mod

        secrets_mod.forget()
    assert opened and all(sock.fileno() == -1 for sock in opened)


def test_serve_exits_1_when_a_listener_cannot_be_opened(remote, monkeypatch, logging_state):
    """A taken port (e.g. hermes-mcp still on 18798) is noticed BEFORE confine(): 1, systemd retries."""
    cfg = remote.config()
    monkeypatch.setattr(server.settings, "load", lambda path=None: cfg)
    monkeypatch.setattr(server, "confine", lambda c: pytest.fail("must not confine"))

    def busy(host, port):
        raise OSError(98, "Address already in use")

    monkeypatch.setattr(server, "open_listener", busy)
    monkeypatch.delenv("INVOCATION_ID", raising=False)
    assert server.serve() == 1


CONFINE_CHILD = """
import ctypes, errno, json, os, socket, sys, threading
from diego_os import config, secrets
def no_op_read(ref):
    raise AssertionError("op read after the layer")
secrets.op_read = no_op_read
from diego_os.remote import server, settings
cfg = settings.load(sys.argv[1])
connect = server.confine(cfg)
allowed, other = int(sys.argv[2]), int(sys.argv[3])
out = {"connect": sorted(connect)}
def err(make):
    try:
        made = make()
    except OSError as exc:
        return exc.errno
    if isinstance(made, socket.socket):
        made.close()
    return 0
for port in (allowed, other, 443):
    s = socket.socket(); s.settimeout(2)
    out[f"tcp:{port}"] = s.connect_ex(("127.0.0.1", port)); s.close()
for port in (cfg.port, other, 0):
    def bind(port=port):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", port))
        finally:
            s.close()
    out[f"bind:{port}"] = err(bind)
def listen():
    s = socket.socket()
    try:
        s.listen(1)
    finally:
        s.close()
out["listen"] = err(listen)
def tfo():
    s = socket.socket(); s.setblocking(False)
    try:
        s.sendto(b"x", socket.MSG_FASTOPEN, ("127.0.0.1", other))
    finally:
        s.close()
out["tfo"] = err(tfo)
out["mptcp"] = err(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM, 262))
out["udp"] = err(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
out["udp6"] = err(lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
def read(path):
    with open(path, "rb") as f:
        f.read(1)
out["token"] = err(lambda: read(config.OP_TOKEN_FILE))
out["state"] = err(lambda: read(sys.argv[4]))
res = {}
def later():
    s = socket.socket(); res["thread"] = s.connect_ex(("127.0.0.1", 443)); s.close()
t = threading.Thread(target=later); t.start(); t.join()
out.update(res)
print(json.dumps(out))
"""


@pytest.mark.skipif(server.landlock.impl().abi() < 6, reason="Landlock ABI >= 6 required")
def test_confine_really_confines_a_fresh_process(remote, tmp_path):
    """In a new process (like serve() under systemd): the layer stays in effect and later threads inherit it. No
    443, no bind() or listen() (not even on its own ports: the listeners open before), no TCP Fast Open, MPTCP or
    UDP, and the service account token can no longer be read (the rest of $HOME can)."""
    import socket as socket_mod
    import subprocess
    import sys

    socks = []
    for _ in range(4):
        s = socket_mod.socket()
        s.bind(("127.0.0.1", 0))
        socks.append(s)
    db_port, other, public, approvals = (s.getsockname()[1] for s in socks)
    socks[0].listen(4)
    socks[1].listen(4)
    for s in socks[2:]:
        s.close()
    home = tmp_path / "home"
    token = home / ".config" / "hermes" / "credentials" / "op-service-account-token"
    token.parent.mkdir(parents=True)
    token.write_text("ops_fake_token_for_tests")
    try:
        cfg = remote.config(server={"port": public}, consent={"port": approvals})
        state = tmp_path / "readable.txt"
        state.write_text("ok")
        env = {"PATH": "/usr/bin", "HOME": str(home), "DIEGO_OS_DSN_DOS_READER":
               f"host=127.0.0.1 port={db_port} dbname=x user=y",
               "DIEGO_OS_AUDIT_RECIPIENTS": str(remote.keys.recipients)}
        out = subprocess.run([sys.executable, "-I", "-c", CONFINE_CHILD, str(cfg.path), str(db_port), str(other),
                              str(state)], env=env, capture_output=True, text=True, timeout=60, check=False)
    finally:
        socks[0].close()
        socks[1].close()
    assert out.returncode == 0, out.stderr
    result = json.loads(out.stdout)
    assert result["connect"] == [db_port]                                    # the fake stdio child declares no ports
    assert result[f"tcp:{db_port}"] == 0 and result[f"tcp:{other}"] == 13 and result["tcp:443"] == 13
    assert result[f"bind:{public}"] == result[f"bind:{other}"] == result["bind:0"] == 13
    assert result["listen"] == 13 and result["tfo"] == 13 and result["mptcp"] == 13
    assert result["udp"] == result["udp6"] == 13
    assert result["token"] == 13 and result["state"] == 0
    assert result["thread"] == 13


@pytest.mark.skipif(server.landlock.impl().abi() < 6, reason="Landlock ABI >= 6 required")
def test_serve_runs_end_to_end_under_the_unit_layer_and_its_own(remote, tmp_path):
    """As in the unit: landlock_exec.py (connect/bind/scope) -> `python -m diego_os.remote serve` -> confine() (no
    443/53) -> uvicorn on its two ports, real age seal, gateway stdio child and a clean SIGTERM."""
    import signal as signal_mod
    import socket as socket_mod
    import subprocess
    import sys
    import urllib.request

    ports = []
    for _ in range(3):
        with socket_mod.socket() as probe_sock:
            probe_sock.bind(("127.0.0.1", 0))
            ports.append(probe_sock.getsockname()[1])
    public, approvals, db_port = ports
    cfg = remote.config(server={"port": public}, consent={"port": approvals})
    launcher = str(server.landlock.LAUNCHER)
    home = tmp_path / "home"
    home.mkdir()
    env = {"PATH": "/usr/bin", "HOME": str(home), "PYTHONDONTWRITEBYTECODE": "1",
           "DIEGO_OS_DSN_DOS_READER": f"host=127.0.0.1 port={db_port} dbname=x user=y",
           "DIEGO_OS_AUDIT_RECIPIENTS": str(remote.keys.recipients)}
    proc = subprocess.Popen(["/usr/bin/python3", "-I", launcher, "--connect-tcp", f"53,443,{db_port}",
                             "--bind-tcp", f"{public},{approvals}", "--scope", "--",
                             sys.executable, "-m", "diego_os.remote", "serve", "--config", str(cfg.path)],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 30
        body = None
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{public}/health", timeout=2) as r:
                    body = r.read()
                break
            except OSError:
                time.sleep(0.2)
        assert body == b"ok", proc.stderr.read() if proc.poll() is not None else "no /health"
        proc.send_signal(signal_mod.SIGTERM)
        assert proc.wait(30) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(10)
    log = proc.stderr.read()
    assert (f"network confined: 0 secrets preloaded; tcp connect {db_port}; no tcp bind/listen; no udp; scoped; "
            "1password token hidden") in log, log
    events = [r["event"] for r in remote.keys.records(remote.audit_path())]
    assert events[0] == "remote.start" and events[-1] == "remote.stop"


def test_strays_in_the_unit_cgroup_are_killed_before_the_layer(tmp_path, monkeypatch):
    """Y-OPDAEMON-4: stop_op_daemon() recognizes the `op daemon` by its exact pidfile and argv; if any of that
    changes (another op version, the pidfile not written yet) it returned False and confine() went on: the daemon
    stayed alive with the unit's layer (443/53) and its socket in $XDG_RUNTIME_DIR, reachable by the children. Now,
    under systemd, EVERY other process in the unit's cgroup gets SIGKILL before the layer, and if any remains it
    does not start."""
    import subprocess
    import sys

    stray = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        proc = tmp_path / "proc"
        (proc / "self").mkdir(parents=True)
        (proc / "self" / "cgroup").write_text("0::/user.slice/user@1000.service/app.slice/diego-os-remote.service\n")
        group = tmp_path / "cg" / "user.slice" / "user@1000.service" / "app.slice" / "diego-os-remote.service"
        group.mkdir(parents=True)
        (group / "cgroup.procs").write_text(f"{os.getpid()}\n{stray.pid}\n")
        real_proc = Path("/proc")
        for pid in (os.getpid(), stray.pid):                           # real /proc/<pid>/stat (alive or zombie)
            (proc / str(pid)).symlink_to(real_proc / str(pid))
        others = partial(server.cgroup_others, proc, tmp_path / "cg")
        assert others() == [stray.pid]
        # If /sys/fs/cgroup is not visible inside the unit: the same ones, by walking /proc/*/cgroup.
        scanned = tmp_path / "proc2"
        (scanned / "self").mkdir(parents=True)
        (scanned / "self" / "cgroup").write_text((real_proc / str(stray.pid) / "cgroup").read_text())
        (scanned / "not-a-pid").mkdir()
        for pid in (os.getpid(), stray.pid):
            (scanned / str(pid)).symlink_to(real_proc / str(pid))
        assert stray.pid in server.cgroup_others(scanned, tmp_path / "missing")
        assert server.ensure_alone(others=others) == 1
        assert stray.wait(5) == -signal.SIGKILL
        assert others() == []
    finally:
        if stray.poll() is None:
            stray.kill()
            stray.wait(5)
    with pytest.raises(server.NotAlone):                                 # one that does not go away: no start
        server.ensure_alone(others=lambda: [stray.pid + 10_000_000], wait=0.2)
    # Only a unit's main process (parent = the systemd manager) kills in its cgroup: a `serve` started by hand from
    # another service's shell (which inherits its INVOCATION_ID) never does.
    monkeypatch.setenv("INVOCATION_ID", "x")
    assert server._unit_main_process() is False                          # pytest's parent is not systemd
    monkeypatch.delenv("INVOCATION_ID")
    assert server._unit_main_process() is False


def test_confine_kills_strays_only_as_the_main_process_of_a_unit(monkeypatch):
    cfg = settings.load(settings.DEFAULT_PATH)
    ll = server.landlock.impl()
    monkeypatch.setattr(server, "prefetch", lambda refs: len(refs))
    monkeypatch.setattr(server, "go_offline", lambda: None)
    monkeypatch.setattr(server, "stop_op_daemon", lambda: False)
    monkeypatch.setattr(ll, "restrict", lambda policy: 7)
    monkeypatch.setattr(server, "_network_confined", lambda policy: True)
    called: list[bool] = []
    monkeypatch.setattr(server, "ensure_alone", lambda: called.append(True) or 0)
    monkeypatch.setattr(server, "_unit_main_process", lambda: False)
    server.confine(cfg)
    assert called == []
    monkeypatch.setattr(server, "_unit_main_process", lambda: True)
    server.confine(cfg)
    assert called == [True]

    def stuck():
        raise server.NotAlone("1 other process(es) still in this unit's cgroup")

    monkeypatch.setattr(server, "ensure_alone", stuck)
    monkeypatch.setattr(ll, "restrict", lambda policy: pytest.fail("must not layer"))
    with pytest.raises(server.NotAlone):
        server.confine(cfg)

    def unreadable():
        raise OSError(13, "denied")

    monkeypatch.setattr(server, "ensure_alone", unreadable)
    with pytest.raises(server.StartupError, match="cgroup"):
        server.confine(cfg)


def test_serve_startup_is_single_threaded_until_confine():
    """Landlock only restricts the calling thread: until confine() (imports, config, gateway.toml) there are no threads."""
    import subprocess
    import sys

    code = ("import os\nimport diego_os.remote.cli\nfrom diego_os.remote import server, settings\n"
            "cfg = settings.load(settings.DEFAULT_PATH)\nserver.runtime_tcp_ports(server.remote_gateway_config(cfg))\n"
            "print(len(os.listdir('/proc/self/task')))\n")
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60, check=False)
    assert out.returncode == 0 and out.stdout.strip() == "1", out.stderr


def test_sandbox_problems_detect_reachable_sockets_and_visible_secrets(tmp_path):
    import socket

    runtime, home, system = tmp_path / "run", tmp_path / "home", tmp_path / "sys"
    (runtime / "systemd").mkdir(parents=True)
    home.mkdir()
    system.mkdir()
    tailscale = str(system / "tailscaled.sock")
    assert server.sandbox_problems(runtime, home, (tailscale,)) == []
    with socket.socket(socket.AF_UNIX) as bus, socket.socket(socket.AF_UNIX) as local_api:
        bus.bind(str(runtime / "bus"))
        bus.listen(1)
        local_api.bind(tailscale)
        local_api.listen(1)
        (home / ".ssh").mkdir()
        (home / ".hermes").mkdir()
        (home / ".hermes" / ".env").write_text("X=1")
        (home / ".local" / "share" / "oralb-kpis").mkdir(parents=True)
        (home / ".local" / "share" / "oralb-kpis" / "session.json").write_text("{}")
        problems = server.sandbox_problems(runtime, home, (tailscale,))
    assert problems == [f"sandbox: {runtime / 'bus'} is reachable", f"sandbox: {tailscale} is reachable",
                        f"sandbox: {home / '.ssh'} is visible", f"sandbox: {home / '.hermes/.env'} is visible",
                        f"sandbox: {home / '.local/share/oralb-kpis/session.json'} is visible"]
    # Under systemd tailscaled's LocalAPI and the system bus are checked too (hidden with InaccessiblePaths=).
    assert server.SANDBOX_HIDDEN_SYSTEM_SOCKETS == ("/run/tailscale/tailscaled.sock", "/run/dbus/system_bus_socket")


def test_startup_refuses_recipients_decryptable_on_this_server(remote, tmp_path, monkeypatch):
    """The backups public key (the service account can read its private key) cannot seal the audit log."""
    backup = tmp_path / "backup-recipient.pub"
    backup.write_text(remote.keys.recipient + "\n")
    monkeypatch.setattr(server.dos_config, "BACKUP_RECIPIENT", backup)
    with pytest.raises(server.StartupError, match="recipient_decryptable_on_server"):
        server.build(remote.config(), conninfo=NO_DB)


# ------------------------------------------------------------------------------------------------ arranque

def test_startup_fails_closed(remote, tmp_path):
    cfg = remote.config()
    with pytest.raises(server.StartupError, match="recipients_missing"):
        server.build(replace(cfg, audit_recipients=tmp_path / "missing.txt"), conninfo=NO_DB)
    with pytest.raises(server.StartupError, match="127.0.0.1"):
        server.build(replace(cfg, host="0.0.0.0"), conninfo=NO_DB)
    with pytest.raises(server.StartupError, match="tailnet_login"):
        server.build(replace(cfg, tailnet_login=" "), conninfo=NO_DB)
    with pytest.raises(server.StartupError, match="https"):
        server.build(replace(cfg, public_url="http://diego-os.example.ts.net"), conninfo=NO_DB)
    cfg.path.chmod(0o666)
    with pytest.raises(server.StartupError, match="config: group_or_world_writable"):
        server.build(cfg, conninfo=NO_DB)
    cfg.path.chmod(0o644)
    cfg.state_dir.mkdir(mode=0o755)
    cfg.state_dir.chmod(0o755)
    with pytest.raises(server.StartupError, match="state_dir: not_private_0700"):
        server.build(cfg, conninfo=NO_DB)
    cfg.state_dir.chmod(0o700)
    apps = remote.build(cfg)
    assert apps.app.gateway is not None
    assert not list(tmp_path.rglob("*.jsonl"))


@pytest.mark.parametrize(("sections", "message"), [
    ({"server": {"host": "0.0.0.0"}}, "server.host must be 127.0.0.1"),
    ({"consent": {"host": "100.101.102.103"}}, "consent.host must be 127.0.0.1"),
    ({"server": {"public_url": "http://diego-os.example.ts.net"}}, "https"),
    ({"server": {"public_url": PUBLIC + "/mcp"}}, "base URL"),
    ({"server": {"public_url": PUBLIC + "?x=1"}}, "query"),
    ({"consent": {"tailnet_login": None}}, "tailnet_login is required"),
    ({"consent": {"approval_url": None}}, "approval_url is required"),
    ({"consent": {"approval_url": PUBLIC + "/approve"}}, "public host"),
    ({"gateway": {"namespaces": ["bad__ns"]}}, "namespaces"),
    ({"server": {"surprise": 1}}, "unknown keys"),
    ({"oauth": {"allowed_redirect_uris": ["http://claude.ai/cb"]}}, "https"),
    ({"server": {"port": 18798}}, "must differ"),
    ({"rate_limits": {"tool_calls_per_minute": 0}}, "tool_calls_per_minute"),
    ({"consent": {"allowed_peers": None}}, "allowed_peers is required"),
    ({"consent": {"allowed_peers": []}}, "allowed_peers must be a list"),
    ({"consent": {"allowed_peers": ["127.0.0.1"]}}, "only tailnet IPs"),
    ({"consent": {"allowed_peers": ["8.8.8.8"]}}, "only tailnet IPs"),
    ({"consent": {"allowed_peers": ["100.101.102.103", "::ffff:100.101.102.103"]}}, "duplicates"),
    ({"server": {"audit_recipient_sha256": None}}, "audit_recipient_sha256 is required"),
    ({"server": {"audit_recipient_sha256": []}}, "audit_recipient_sha256 must be a list"),
    ({"server": {"audit_recipient_sha256": ["ab" * 31]}}, "audit_recipient_sha256 must be a list"),
    ({"server": {"audit_recipient_sha256": ["AB" * 32]}}, "lowercase hex"),
    ({"server": {"audit_recipient_sha256": ["ab" * 32, "ab" * 32]}}, "audit_recipient_sha256 has duplicates"),
])
def test_config_loader_is_strict(tmp_path, audit_keys, sections, message):
    with pytest.raises(settings.RemoteConfigError, match=re.escape(message)):
        settings.load(write_remote(tmp_path, audit_keys, **sections))


def test_deploy_config_is_valid_and_matches_the_plan():
    cfg = settings.load(settings.DEFAULT_PATH)
    assert cfg.public_url == "https://diego-os.tailnet-example.ts.net" and cfg.resource_url == cfg.public_url + "/mcp"
    assert (cfg.host, cfg.port, cfg.consent_host, cfg.consent_port) == ("127.0.0.1", 18799, "127.0.0.1", 18798)
    assert cfg.tailnet_login == LOGIN and cfg.approval_url == "https://zephyr-vps.tailnet-example.ts.net:18798/"
    assert cfg.namespaces == ("money", "oralb", "proton", "alexa", "kasa", "hermes", "teams", "smartlife", "tivra",
                              "usage", "projects_lite")
    assert cfg.gateway_config.resolve() == (Path(settings.__file__).parents[3] / "deploy" / "gateway.toml")
    assert cfg.max_body_bytes == 256 * 1024 and cfg.limits == settings.RateLimits()
    # The "Diego OS Location" public key is pinned (~/.config/diego-os/location-recipient.pub), and only that one.
    assert cfg.audit_recipient_sha256 == ("e79215eba45e81b16ec5a4adcc2e9b02395a2c3ac5f033fac2498d44892737da",)
    unit = (Path(settings.__file__).parents[3] / "deploy" / "systemd-user" / "diego-os-remote.service").read_text()
    lines = unit_lines(unit)
    for line in (("ExecStart=/usr/bin/python3 -I /home/user/proyectos/diego-os/deploy/launchers/landlock_exec.py "
                  "--connect-tcp 53,443,1143,4251,8642,8644,15432,18787,18882,18883 --bind-tcp 18798,18799 --scope -- "
                  "/home/user/proyectos/diego-os/.venv/bin/python -m diego_os.remote serve --config "
                  "/home/user/proyectos/diego-os/deploy/remote.toml"), "ProtectSystem=strict", "ProtectHome=tmpfs",
                 "NoNewPrivileges=yes", "MemoryDenyWriteExecute=yes", "SystemCallFilter=@system-service",
                 "SystemCallFilter=landlock_create_ruleset landlock_add_rule landlock_restrict_self",
                 "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "UMask=0077", "RestartPreventExitStatus=78",
                 "StateDirectory=diego-os-remote", "CacheDirectory=diego-os-remote", "LimitCORE=0",
                 "Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=%t/diego-os-remote-dbus/bus",
                 "Requires=diego-os-remote-dbus.service", "InaccessiblePaths=-%h/.hermes/cron/deliveries.db",
                 "InaccessiblePaths=-%h/.config/diego-os/tenaz-sshd",
                 "InaccessiblePaths=-/run/tailscale -/run/dbus -/run/ssh-unix-local",
                 # X1: /proc/net/tcp{,6} opened by the manager, outside the user namespace (real uids: root = 0).
                 "OpenFile=/proc/net/tcp:tcp4:read-only", "OpenFile=/proc/net/tcp6:tcp6:read-only",
                 # Y-PREFETCH-LOOP-3: growing backoff, never every 15 s forever against 1Password.
                 "RestartSteps=5", "RestartMaxDelaySec=10min",
                 # money's "external-file" attestation: only the verifier's folder (optional), read-only.
                 "BindReadOnlyPaths=-%h/.local/state/diego-os/attest",
                 # LUKS volume: tmpfs on top and ONLY the smartlife snapshot folder (never Tenaz's inbox/).
                 "TemporaryFileSystem=/srv/diego-os:ro", "BindReadOnlyPaths=-/srv/diego-os/smartlife"):
        assert line in lines, line
    assert set(consent.HOST_TABLE_FDNAMES) == {line.rsplit(":", 2)[1] for line in lines
                                                      if line.startswith("OpenFile=")}
    assert cfg.allowed_peers and all(ip.startswith(("100.", "fd7a:")) for ip in cfg.allowed_peers)
    assert "100.100.10.1" not in cfg.allowed_peers                  # never zephyr-vps or the Funnel nodes
    # $HOME is an ALLOWLIST: nothing that holds other secrets is mounted.
    binds = " ".join(line for line in lines if line.startswith(("BindPaths=", "BindReadOnlyPaths=")))
    for secret in ("%h/.ssh", "%h/.gnupg", "%h/.hermes/.env", "%h/.hermes ", "%h/.config/hermes ", "%h/.config/gh",
                   "%h/.local/share/keyrings", "%h/.hermes/auth.json", "%t/bus", "%t/systemd",
                   "%h/.local/share/oralb-kpis ", "%h/.hermes/state ", "%h/.local/state/diego-os ",
                   "%h/.local/state "):
        assert secret not in binds + " ", secret
    # From oralb only the database: session.json/discovery.json are replaced by rename (an InaccessiblePaths= would not hold).
    assert "%h/.local/share/oralb-kpis/oralb-kpis.db" in binds.split()
    assert "ReadWritePaths=" not in unit and "ProtectHome=read-only" not in unit
    proxy = unit_lines((Path(settings.__file__).parents[3] / "deploy" / "systemd-user" /
                        "diego-os-remote-dbus.service").read_text())
    # Only the three read-only calls of `secret-tool lookup` (never --talk: create, change, delete…).
    secrets_rule = "--call=org.freedesktop.secrets=org.freedesktop.Secret.Service.{}@/org/freedesktop/secrets"
    assert ("ExecStart=/usr/bin/xdg-dbus-proxy unix:path=%t/bus %t/diego-os-remote-dbus/bus --filter "
            + " ".join(secrets_rule.format(m) for m in ("OpenSession", "SearchItems", "GetSecrets"))) in proxy
    assert not any("--talk" in line or "--see" in line or "--own" in line for line in proxy)


def unit_lines(text: str) -> list[str]:
    """Logical lines of a systemd unit (joins those continued with "\\" at the end), without extra spaces."""
    out: list[str] = []
    pending = ""
    for raw in text.splitlines():
        if raw.lstrip().startswith(("#", ";")) and not pending:
            out.append(raw)
            continue
        if raw.endswith("\\"):
            pending += raw[:-1].strip() + " "
            continue
        out.append((pending + raw.strip()) if pending else raw)
        pending = ""
    return out


def exec_start_args(unit: str) -> list[str]:
    line = next(line for line in unit_lines(unit) if line.startswith("ExecStart="))
    return line.removeprefix("ExecStart=").split()


def test_unit_network_layer_matches_what_serve_derives_from_the_config():
    """The ExecStart allows EXACTLY what serve() derives from remote.toml + gateway.toml (Postgres, HTTP remotes and
    what each stdio child declares) plus 443/53 for startup; bind only to its own two ports; --scope."""
    cfg = settings.load(settings.DEFAULT_PATH)
    args = exec_start_args((Path(settings.__file__).parents[3] / "deploy" / "systemd-user" /
                            "diego-os-remote.service").read_text())
    ll = server.landlock.impl()
    # The production path of the same launcher serve() loads (even if the tests run in another copy).
    assert args[:2] == ["/usr/bin/python3", "-I"] and args[2] == "/home/user/proyectos/diego-os/deploy/launchers/" \
        "landlock_exec.py" and Path(args[2]).name == Path(ll.__file__).name
    opts, cmd = ll.split(args[3:])
    policy = ll.parse_policy(opts)
    runtime = server.runtime_tcp_ports(server.remote_gateway_config(cfg))
    assert runtime == {15432, 18882, 18883, 18787, 1143, 8642, 8644, 4251}
    assert policy.connect == runtime | server.STARTUP_ONLY_TCP == runtime | {443, 53}
    assert policy.bind == {cfg.port, cfg.consent_port} and policy.scope and not policy.filesystem
    assert not policy.no_dbus               # proton's LAUNCHER reads the keyring (secret-tool) before its layer
    assert cmd[0] == "/home/user/proyectos/diego-os/.venv/bin/python" and cmd[1:4] == ["-m", "diego_os.remote", "serve"]


def test_every_attested_child_probes_each_port_the_unit_lets_the_tree_reach(tmp_path):
    """ATT-3/SBX-3: inside the unit the outer layers (ExecStart and confine()) only allow connect() to
    runtime_tcp_ports, so an attempt on port 1 would get EACCES even if the child had no layer of its own. The probe
    ports the gateway passes to each attested child cover EVERY runtime port its policy does not allow (and those of
    its --http-get helper, minus its own): a child without its network rule would not pass."""
    from diego_os.gateway import attest
    from diego_os.gateway.config import restrict

    cfg = settings.load(settings.DEFAULT_PATH)
    gcfg = restrict(server.remote_gateway_config(cfg), audit_path=tmp_path / "audit.sealed",
                    cache_path=tmp_path / "cache" / "tools.json")
    runtime = server.runtime_tcp_ports(gcfg)
    gw = Gateway(gcfg)                                            # launches no child
    try:
        seen = set()
        for namespace, remote in gw.remotes.items():
            for mechanism in remote.attestation.mechanisms:
                if mechanism.name != "launcher":
                    continue
                spec = attest.launcher_spec(remote.cfg.command)
                ports = mechanism.probe_ports
                assert len(ports) <= attest.MAX_PROBE_PORTS and not set(ports) & set(spec.policy.connect)
                assert runtime - set(spec.policy.connect) <= set(ports), namespace
                if spec.helper_policy is not None:
                    helper = set(attest.helper_ports(ports, spec.helper_policy))
                    assert runtime - set(spec.helper_policy.connect) <= helper, namespace
                seen.add(namespace)
        assert seen == {s.namespace for s in gcfg.servers if "launcher" in s.attestation} and seen
    finally:
        gw.close()


# ------------------------------------------------------------------------------------------------ nombres

def test_remote_names_map_back_and_stdio_keeps_dots(tmp_path, closing_gateways):
    path = write_config(tmp_path, stdio_stanza("fake", ["get_weather", "list_items"]),
                        extra=kasa_extra(kasa_db(tmp_path)))
    gw = closing_gateways(load_gateway(path, via="remote"))
    remote_server = mcp_server.DiegoOSServer(gw, mcp_server.TOOL_NAMES, name_separator="__", name="t")
    assert remote_server.published_name("fake.get_weather") == "fake__get_weather"
    assert remote_server.gateway_name("fake__get_weather") == "fake.get_weather"
    assert remote_server.gateway_name("kasa__day") == "kasa.day"
    assert remote_server.gateway_name("gateway_status") == "gateway_status"
    for name in ("fake.get_weather", "kasa.day", "nope__get_weather", "fake__", "query_events", "get_timeline"):
        assert remote_server.gateway_name(name) is None, name
    # The translation is names only: what exists is decided by the gateway (outside the allowlist -> Unknown tool).
    assert remote_server.gateway_name("fake__delete_item") == "fake.delete_item"
    with pytest.raises(ToolError, match="Unknown tool"):
        anyio.run(remote_server.call_tool, "fake__delete_item", {})
    stdio = mcp_server.DiegoOSServer(gw, mcp_server.TOOL_NAMES, name="t")
    assert stdio.published_name("fake.get_weather") == "fake.get_weather"
    assert stdio.gateway_name("fake.get_weather") == "fake.get_weather" and stdio.gateway_name("fake__x") is None
    tools = anyio.run(remote_server.list_tools)
    assert {"fake__get_weather", "fake__list_items", "kasa__day"} <= {t.name for t in tools}


def test_ambiguous_namespaces_are_refused_remotely(tmp_path, closing_gateways):
    for namespace in ("fake_", "a__b"):
        path = write_config(tmp_path / namespace, stdio_stanza(namespace, ["get_weather"]))
        gw = closing_gateways(load_gateway(path))
        with pytest.raises(ValueError, match="cannot be published"):
            mcp_server.DiegoOSServer(gw, mcp_server.TOOL_NAMES, name_separator="__", name="t")
        mcp_server.DiegoOSServer(gw, mcp_server.TOOL_NAMES, name="t")  # over stdio it stays the same


@pytest.fixture()
def closing_gateways():
    made: list[Gateway] = []

    def keep(gw):
        made.append(gw)
        return gw

    yield keep
    for gw in made:
        gw.close()


# ------------------------------------------------------------------------------------------------ logs and CLI

@pytest.fixture()
def logging_state():
    """configure_logging() changes global logging: it is restored so other tests are not affected."""
    names = ["", "mcp", "uvicorn", "uvicorn.error", "uvicorn.asgi", "uvicorn.access", "starlette", "httpx",
             "httpcore", "anyio", "asyncio", "py.warnings", server.LOG.name]
    saved = {n: (list(logging.getLogger(n).handlers), logging.getLogger(n).level, logging.getLogger(n).propagate,
                 logging.getLogger(n).disabled) for n in names}
    yield
    for n, (handlers, level, propagate, disabled) in saved.items():
        logger = logging.getLogger(n)
        logger.handlers, logger.propagate, logger.disabled = handlers, propagate, disabled
        logger.setLevel(level)
    logging.captureWarnings(False)


def test_logs_never_carry_third_party_messages(logging_state):
    stream = io.StringIO()
    handler = server.configure_logging(stream)
    try:
        try:
            raise ValueError("input_value='SECRET-ARGUMENT'")
        except ValueError:
            logging.getLogger("mcp.server.streamable_http").exception("Error with SECRET-RESULT %s", "SECRET-Q")
        logging.getLogger("uvicorn.error").error("GET /pending?w=SECRET-WAIT")
        logging.getLogger("uvicorn.access").warning("SECRET-ACCESS")
        logging.getLogger("mcp.server.lowlevel").info("Processing request SECRET-INFO")
        server.LOG.info("starting on %s:%d", "127.0.0.1", 18799)
        handler.flush()
        out = stream.getvalue()
    finally:
        logging.getLogger().removeHandler(handler)
    assert "SECRET" not in out
    assert "[ValueError]" in out and "starting on 127.0.0.1:18799" in out
    assert all(line.count("\n") == 0 for line in out.splitlines())


def test_check_config_and_cli_print_no_secrets(remote, capsys):
    cfg = remote.config()
    apps = remote.build(cfg)
    with public_client(apps) as http:
        creds = register(http)
    token = issue_token(apps.provider, creds["client_id"])
    secrets_seen = [creds["client_secret"], token, "op://"]

    assert cli.main(["check-config", "--config", str(cfg.path)]) == 0
    out = capsys.readouterr().out
    assert f"connector URL:   {RESOURCE}" in out and "problems: none" in out
    assert "fake (" in out and "fake__get_weather" in out and "fake__delete_item" not in out
    assert "kasa__realtime" in out and "smartlife" not in out
    assert cli.main(["clients", "--config", str(cfg.path)]) == 0
    listed = capsys.readouterr().out
    assert creds["client_id"][:8] in listed and creds["client_id"] not in listed
    assert cli.main(["revoke-all", "--config", str(cfg.path)]) == 0
    assert "revoked: 1 access tokens" in capsys.readouterr().out
    assert cli.main(["delete-client", "--config", str(cfg.path), creds["client_id"][:8]]) == 0
    assert cli.main(["delete-client", "--config", str(cfg.path), "nope-nope-nope"]) == 1
    everything = out + listed + capsys.readouterr().out
    for value in secrets_seen:
        assert value not in everything
    events = [r.get("event") for r in remote.keys.records(remote.audit_path())]
    assert "cli.revoke_all" in events and "cli.delete_client" in events

    missing = replace(cfg, audit_recipients=remote.tmp / "missing.txt")
    assert server.startup_problems(missing)
    bad = write_remote(remote.tmp, remote.keys, server={"audit_recipients": str(remote.tmp / "missing.txt")})
    assert cli.main(["check-config", "--config", str(bad)]) == 1
    assert "recipients_missing" in capsys.readouterr().out


def test_check_config_names_the_fingerprint_of_an_unpinned_recipient(remote, capsys):
    """To change keys you must pin the new one first: check-config says exactly which fingerprint is missing."""
    path = write_remote(remote.tmp, remote.keys, server={"audit_recipient_sha256": ["0" * 64]})
    assert cli.main(["check-config", "--config", str(path)]) == 1
    out = capsys.readouterr().out
    (fingerprint,) = sealed_log.recipient_fingerprints(remote.keys.recipients)
    assert "recipient_not_pinned" in out and fingerprint in out and remote.keys.recipient not in out
    with pytest.raises(server.StartupError, match="recipient_not_pinned"):
        server.build(settings.load(path), conninfo=NO_DB)


def test_check_config_runs_on_the_deploy_file(capsys):
    """The real file validates (the recipients may be missing until deployment: exits 0 or 1, never crashes)."""
    assert cli.main(["check-config", "--config", str(settings.DEFAULT_PATH)]) in (0, 1)
    out = capsys.readouterr().out
    assert "connector URL:   https://diego-os.tailnet-example.ts.net/mcp" in out
    for namespace in ("money", "oralb", "proton", "alexa", "kasa", "hermes", "smartlife"):
        assert f"  {namespace} (" in out
    assert "smartlife__device_states" in out and "smartlife__day" in out
    assert "op://" not in out and "proton__search_messages" in out


# ------------------------------------------------------------------------------------------------ second review

class FakeLog:
    """Fake SealedLog for the coalescing tests (no age)."""

    def __init__(self):
        self.records: list[dict] = []
        self.available = True

    def append(self, record: dict) -> bool:
        if not self.available:
            return False
        self.records.append(record)
        return True


def _events(log: FakeLog) -> list[str]:
    return [r["event"] for r in log.records]


def test_unauthenticated_events_are_coalesced_but_security_events_are_not(tmp_path):
    """F3: what anyone can trigger without authenticating (registration, pending, refusals…) comes out once per key
    and window, plus ONE summary with the count; issue, refresh, revoke, approve, deny and reuse, one by one."""
    from diego_os.remote.limits import AuditCoalescer
    from diego_os.remote.oauth import OAuthProvider, Store
    from tests.test_remote_oauth import PUBLIC as OAUTH_PUBLIC
    from tests.test_remote_oauth import client_info, params, pkce

    log, now = FakeLog(), [0.0]
    sink = server.AuditSink(log, AuditCoalescer(60, lambda: now[0]))
    provider = OAuthProvider(Store(tmp_path / "oauth.json"), OAUTH_PUBLIC, audit=sink.oauth_hook, max_clients=12,
                             max_pending=100)
    clients = []
    for _ in range(40):                                                 # 12 registrations and 28 refusals ("full")
        info = client_info()
        with contextlib.suppress(Exception):
            anyio.run(provider.register_client, info)
            clients.append(anyio.run(provider.get_client, info.client_id))
    for client in clients:
        for _ in range(3):                                              # 36 pendientes, 12 reemplazadas
            anyio.run(provider.authorize, client, params(pkce()[1]))
        with contextlib.suppress(Exception):
            anyio.run(provider.authorize, client, params(pkce()[1], resource=None))
    for _ in range(25):
        provider.audit_event("oauth.consent_refused", reason="not_tailnet")
    assert sorted(_events(log)) == sorted(["oauth.register", "oauth.register_rejected", "oauth.consent_pending",
                                           "oauth.consent_superseded", "oauth.authorize_rejected",
                                           "oauth.consent_refused"])       # one of each, nothing more
    # What changes an approved client's security: each one.
    approvals = []
    for txn, pend in provider.list_pending()[:3]:
        url = provider.complete_consent(txn, pend["csrf"], True, approved_by=LOGIN)
        approvals.append(parse_qs(urlsplit(url).query)["code"][0])
    txn, pend = provider.list_pending()[0]
    provider.complete_consent(txn, pend["csrf"], False, approved_by=LOGIN)
    by_id = {c.client_id: c for c in clients}
    with provider.store.edit() as d:
        owners = {}
        for code in approvals:
            owners[code] = d["codes"][h(code)]["client_id"]
    for code in approvals:
        client = by_id[owners[code]]
        tok = anyio.run(provider.exchange_authorization_code, client,
                        anyio.run(provider.load_authorization_code, client, code))
        rt = anyio.run(provider.load_refresh_token, client, tok.refresh_token)
        anyio.run(provider.exchange_refresh_token, client, rt, [])
        anyio.run(provider.load_refresh_token, client, tok.refresh_token)    # reuso → revoca
    events = _events(log)
    for event, n in (("oauth.consent_approved", 3), ("oauth.consent_denied", 1), ("oauth.token_issued", 3),
                     ("oauth.token_refreshed", 3), ("oauth.refresh_reuse", 3)):
        assert events.count(event) == n, event
    # The window closes: one summary per key with the count of what was not sealed.
    now[0] += 61
    assert sink.flush()
    counts = {r["reason"]: r["count"] for r in log.records if r["event"] == "audit.coalesced"}
    assert counts == {"oauth.register": 11, "oauth.register_rejected:full": 27, "oauth.consent_pending": 35,
                      "oauth.consent_superseded": 11, "oauth.authorize_rejected:resource": 11,
                      "oauth.consent_refused:not_tailnet": 24}
    assert sink.flush() and sum(1 for e in _events(log) if e == "audit.coalesced") == 6    # nothing twice
    # New window: the first one is sealed again.
    provider.audit_event("oauth.consent_refused", reason="not_tailnet")
    assert _events(log)[-1] == "oauth.consent_refused"


def test_a_coalesced_event_still_fails_closed_without_the_audit_log(tmp_path):
    from diego_os.remote.limits import AuditCoalescer
    from diego_os.remote.oauth import OAuthProvider, Store
    from tests.test_remote_oauth import client_info

    log = FakeLog()
    sink = server.AuditSink(log, AuditCoalescer(60, lambda: 0.0))
    provider = OAuthProvider(Store(tmp_path / "oauth.json"), PUBLIC, audit=sink.oauth_hook)
    anyio.run(provider.register_client, client_info())                   # the first in the window: sealed
    log.available = False
    info = client_info()
    with pytest.raises(server.AuditUnavailable):                         # counted, but without the audit log it does not pass
        anyio.run(provider.register_client, info)
    assert anyio.run(provider.get_client, info.client_id) is None
    assert sink.event("remote.rate_limited", reason="register") is False  # informational: never raises


def test_sustained_anonymous_traffic_seals_only_a_few_records(remote):
    """End to end with age: registrations, refusals, /authorize with a foreign resource, pending requests and
    requests refused on the approval page, 25 of each within a minute -> one sealed record per key; when the window
    closes, a summary with the count."""
    now = [0.0]
    apps = remote.build(monotonic=lambda: now[0], oauth={"max_clients": 5},
                        rate_limits={"oauth_per_minute": 1000})
    with public_client(apps) as http, consent_client(apps, ("8.8.8.8", 1)) as outsider:
        statuses = [http.post("/register", json={"redirect_uris": [CB], "client_name": "x",
                                                 "token_endpoint_auth_method": "client_secret_post"}).status_code
                    for _ in range(25)]
        assert statuses.count(201) == 5 and statuses.count(400) == 20
        client_id = next(iter(apps.provider.store.read()["clients"]))
        for resource in ["https://other.example/mcp"] * 25 + [RESOURCE] * 25:
            http.get("/authorize", params={"client_id": client_id, "redirect_uri": CB, "response_type": "code",
                                           "code_challenge": pkce()[1], "code_challenge_method": "S256",
                                           "scope": SCOPE, "resource": resource})
        for _ in range(25):
            assert outsider.get("/", headers={"Tailscale-User-Login": LOGIN}).status_code == 403
    sealed = remote.keys.records(remote.audit_path())
    assert len(sealed) == 6, [r["event"] for r in sealed]
    now[0] += 61
    assert apps.app.sink.flush()
    counts = {r["reason"]: r["count"] for r in remote.keys.records(remote.audit_path())
              if r["event"] == "audit.coalesced"}
    assert counts == {"oauth.register": 4, "oauth.register_rejected:full": 19,
                      "oauth.authorize_rejected:resource": 24, "oauth.consent_pending": 24,
                      "oauth.consent_superseded": 22, "oauth.consent_refused:not_tailnet": 24}


def test_no_age_ever_runs_on_the_event_loop(remote, tmp_path, monkeypatch):
    """SEAL-LOOP-7: across the whole flow (registration, /authorize, /pending, approval page and its refusals,
    /token, refresh, revocation, tools, limits, gateway_status and a live recipients change) every `age` runs in a
    worker thread, never on the loop thread."""
    recipients = tmp_path / "keys" / "recipients.txt"
    recipients.parent.mkdir(mode=0o700)
    recipients.write_bytes(remote.keys.recipients.read_bytes())
    recipients.chmod(0o600)
    on_loop: list[bool] = []
    real_run = sealed_log.subprocess.run

    def spy(*args, **kwargs):
        on_loop.append(sealed_log._on_event_loop())
        return real_run(*args, **kwargs)

    monkeypatch.setattr(sealed_log.subprocess, "run", spy)
    apps = remote.build(server={"audit_recipients": str(recipients)},
                        rate_limits={"oauth_per_minute": 3, "tool_calls_per_minute": 2})
    with public_client(apps) as http, consent_client(apps) as approvals:
        creds, tokens = connect(http, approvals)
        assert approvals.get("/", headers={"Tailscale-User-Login": "intruso@github"}).status_code == 403
        refreshed = http.post("/token", data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
                                              "client_id": creds["client_id"],
                                              "client_secret": creds["client_secret"], "resource": RESOURCE})
        assert refreshed.status_code == 200
        access = refreshed.json()["access_token"]
        mcp = McpSession(http, access)
        mcp.start()
        assert "result" in mcp.call("fake__list_items")
        recipients.write_bytes(recipients.read_bytes() + b"\n")          # changes: revalidates with a test seal
        recipients.chmod(0o600)
        assert "result" in mcp.call("gateway_status")
        assert mcp.call("fake__list_items")["error"]["code"] == mcp_server.RATE_LIMITED
        assert [http.post("/register", json={}).status_code for _ in range(4)][-1] == 429
        assert http.post("/revoke", data={"token": access, "client_id": creds["client_id"],
                                          "client_secret": creds["client_secret"]}).status_code == 200
    events = [r.get("event") for r in remote.keys.records(remote.audit_path())]
    assert "oauth.token_refreshed" in events and "oauth.revoke" in events and "remote.rate_limited" in events
    assert len(on_loop) > 10 and not any(on_loop)


def test_header_deadline_closes_slow_or_silent_connections():
    """F4: with real uvicorn. A connection that sends nothing, sends the headers byte by byte, or after a response
    (keep-alive) starts another request and does not finish it, is closed when the deadline expires (here 0.5 s).
    While the app is handling there is no deadline (a slow response still arrives)."""
    import socket

    from starlette.responses import PlainTextResponse

    async def app(scope, receive, send):
        if scope["path"] == "/slow":
            await anyio.sleep(1.0)
        await PlainTextResponse("ok")(scope, receive, send)

    port = _free_port()
    srv, thread = _serve_in_thread(app, port, http=server.header_deadline_protocol(0.5))
    request = f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode()

    def until_closed(sock: socket.socket, trickle: bytes = b"") -> tuple[bytes, float]:
        started, data = time.monotonic(), b""
        sock.settimeout(0.1)
        while time.monotonic() - started < 5:
            if trickle:
                with contextlib.suppress(OSError):
                    sock.sendall(trickle)
            try:
                chunk = sock.recv(4096)
            except TimeoutError:
                continue
            except ConnectionResetError:
                chunk = b""
            if not chunk:
                return data, time.monotonic() - started
            data += chunk
        return data, 99.0

    try:
        with socket.create_connection(("127.0.0.1", port)) as silent:
            _, took = until_closed(silent)
            assert 0.3 < took < 2                                          # without a deadline: open forever
        with socket.create_connection(("127.0.0.1", port)) as slowloris:
            slowloris.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: ")
            data, took = until_closed(slowloris, trickle=b"a")
            assert data == b"" and took < 2                                # trickling does not reset the deadline
        with socket.create_connection(("127.0.0.1", port)) as reused:
            reused.sendall(request)
            first = b""
            while b"ok" not in first:
                first += reused.recv(4096)
            assert first.startswith(b"HTTP/1.1 200")
            reused.sendall(b"GET / HTTP/1.1\r\nHost: ")                     # the next one, unfinished
            _, took = until_closed(reused, trickle=b"x")
            assert took < 2                                                # the keep-alive (5 s) did not close it
        with socket.create_connection(("127.0.0.1", port), timeout=5) as patient:
            patient.sendall(f"GET /slow HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode())
            reply, took = until_closed(patient)
            assert reply.startswith(b"HTTP/1.1 200") and b"ok" in reply and took >= 0.9
        with socket.create_connection(("127.0.0.1", port), timeout=5) as twice:   # re-armed on every reuse
            for _ in range(3):
                time.sleep(0.3)
                twice.sendall(request)
                got = b""
                while b"ok" not in got:
                    got += twice.recv(4096)
                assert got.startswith(b"HTTP/1.1 200")
    finally:
        srv.should_exit = True
        thread.join(10)


def test_serve_wiring_header_deadline_raw_peer_on_approvals_and_final_flush(remote, monkeypatch, logging_state):
    """Both ports with a header deadline; the approval one with proxy_headers=False (consent.py needs the real TCP
    peer and reads X-Forwarded-For only afterwards); the periodic sweep runs and, on shutdown, the counts of the
    open windows are sealed."""
    import uvicorn

    cfg = remote.config()
    apps = remote.build(cfg)
    made: list[tuple[int, dict]] = []
    real_uvicorn_server = server._uvicorn_server

    def capture(app, host, port, **kw):
        made.append((port, kw))
        return real_uvicorn_server(app, host, port, **kw)

    swept: list[bool] = []

    async def fake_run(servers, gateway, sweep=None):
        assert sweep is not None
        await anyio.to_thread.run_sync(sweep)
        swept.append(True)
        for srv in servers:
            srv.config.load()
            assert srv.config.http_protocol_class is server.header_deadline_protocol(server.HEADER_TIMEOUT_SECONDS)
        return True

    monkeypatch.setattr(server.settings, "load", lambda path=None: cfg)
    order: list[str] = []
    real_open = server.open_listener
    monkeypatch.setattr(server, "open_listener",
                        lambda host, port: order.append(f"listen:{port}") or real_open(host, 0))
    monkeypatch.setattr(server, "confine", lambda c: order.append("confine") or frozenset())
    built_with: dict = {}
    monkeypatch.setattr(server, "build", lambda c, **kw: order.append("build") or built_with.update(kw) or apps)
    monkeypatch.setattr(server, "_uvicorn_server", capture)
    monkeypatch.setattr(server, "_run", fake_run)
    monkeypatch.delenv("INVOCATION_ID", raising=False)
    for _ in range(3):                                                    # 1 sealed + 2 counted
        assert apps.app.sink.event("remote.rate_limited", reason="register")
    assert server.serve() == 0 and swept
    # Both listeners BEFORE the layer (which denies bind/listen); secrets + Landlock BEFORE build().
    assert order == [f"listen:{cfg.port}", f"listen:{cfg.consent_port}", "confine", "build"]
    assert built_with == {"consent_host_tables": None}                    # outside the unit there is no OpenFile=
    kwargs = dict(made)
    assert kwargs[cfg.consent_port]["proxy_headers"] is False and "forwarded_allow_ips" not in kwargs[cfg.consent_port]
    assert kwargs[cfg.port]["proxy_headers"] is False
    assert isinstance(kwargs[cfg.port]["sock"], server.ListeningSocket)  # uvicorn serves the already open ones
    assert isinstance(kwargs[cfg.consent_port]["sock"], server.ListeningSocket)
    assert isinstance(real_uvicorn_server(lambda *a: None, "127.0.0.1", 1), uvicorn.Server)
    records = remote.keys.records(remote.audit_path())
    events = [r["event"] for r in records]
    assert events[-2:] == ["audit.coalesced", "remote.stop"]
    assert records[-2]["count"] == 2 and records[-2]["reason"] == "remote.rate_limited:register"


def test_gateway_probe_ports_and_remote_confine_share_the_db_port_source(tmp_path, monkeypatch):
    """Review 2 (sandbox): the TCP ports confine() allows in diego-os-remote and the ones Gateway passes to
    attest.probe_ports come from the same helper db.tcp_port("dos_reader"), also with DIEGO_OS_DSN_DOS_READER."""
    from dataclasses import replace

    from diego_os import config as dos_config
    from diego_os import db
    from diego_os.gateway import attest
    from diego_os.gateway import config as gateway_config
    from diego_os.gateway.core import Gateway

    deploy_gw = Path(__file__).resolve().parents[1] / "deploy" / "gateway.toml"
    gcfg = replace(gateway_config.load(deploy_gw),
                   cache_path=tmp_path / "cache.json", audit_path=tmp_path / "audit.sealed")
    cases = [
        (None, dos_config.DB_PORT),
        ("host=127.0.0.1 port=25432 dbname=diego_os user=dos_reader", 25432),
        ("host=/run/postgresql dbname=diego_os user=dos_reader", None),
    ]
    for dsn, expected_port in cases:
        if dsn is None:
            monkeypatch.delenv("DIEGO_OS_DSN_DOS_READER", raising=False)
        else:
            monkeypatch.setenv("DIEGO_OS_DSN_DOS_READER", dsn)
        assert db.tcp_port("dos_reader") == expected_port
        runtime_ports = server.runtime_tcp_ports(gcfg)
        gw = Gateway(gcfg)
        try:
            launcher = next(m for m in gw.remotes["oralb"].attestation.mechanisms
                            if isinstance(m, attest.LauncherAttestation))
            assert launcher.probe_ports == attest.probe_ports(frozenset(), runtime_ports)
        finally:
            gw.close()
        if expected_port is not None:
            assert expected_port in runtime_ports and expected_port in launcher.probe_ports
        else:
            assert dos_config.DB_PORT not in runtime_ports and 25432 not in runtime_ports

