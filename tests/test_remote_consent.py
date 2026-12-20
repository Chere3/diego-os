"""The remote MCP's tailnet approval page and public wait page.

Peer socket owner (only root's tailscaled: /proc/net/tcp with real sockets), X-Forwarded-For read only afterwards
(the rightmost one), limits, Funnel, foreign Host, peers outside the tailnet (including loopback, 100.128.0.1 and an
IPv6 outside fd7a:115c:a1e0::/48), nodes of Diego's tailnet that are not in allowed_peers (e.g. a cloned Funnel
node), missing or different login, CSRF, typed code (the page does not show it), cross-site requests, form cap,
strict headers, escaping, approve/deny and the /pending states (cookie of the requesting browser, single use). With
TestClient the TCP peer is 127.0.0.1 and the owner lookup is injected (ROOT); the /proc tests use real sockets.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import secrets
import socket
import struct
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import anyio
import pytest
from mcp.server.auth.provider import AuthorizationParams
from mcp.shared.auth import OAuthClientInformationFull
from starlette.testclient import TestClient

from diego_os.remote import consent as consent_mod
from diego_os.remote.consent import (
    CONSENT_HEADERS,
    CONSENT_PER_MINUTE,
    CONSENT_PER_PEER_PER_MINUTE,
    CONSENT_REFUSED_PER_MINUTE,
    MAX_FORM_BYTES,
    PENDING_HEADERS,
    HostTables,
    WaitCookie,
    build_consent_app,
    check_request,
    forwarded_peer,
    host_tables_from_env,
    peer_allowed,
    pending_page,
    socket_peer_uid,
    trusted_proxy_uid,
    wait_from_headers,
)
from diego_os.remote.oauth import AUDIT_FIELDS, CLAUDE_REDIRECT_URIS, SCOPE, OAuthProvider, Store

PUBLIC = "https://diego-os.example.ts.net/diego-os"
RESOURCE = PUBLIC + "/mcp"
LOGIN = "Chere3@github"
OK_HEADERS = {"Tailscale-User-Login": LOGIN}
TAILNET_PEER = ("100.101.102.103", 50000)        # Diego's laptop (in allowed_peers)
IPV6_PEER = "fd7a:115c:a1e0::1"                   # the same laptop over IPv6
ALLOWED = (TAILNET_PEER[0], IPV6_PEER)
FUNNEL_NODE = "100.100.10.4"                      # untagged node of Diego's (Funnel): same login, NOT allowed
APPROVAL_URL = "https://zephyr-vps.example.ts.net:18799/"
# With TestClient there is no socket: "the peer socket's owner is root" (the `tailscale serve` tailscaled).
ROOT = {"peer_uid": lambda client, server: 0}


class Clock:
    def __init__(self):
        self.now = time.time()

    def __call__(self) -> float:
        return self.now


class Audit:
    def __init__(self):
        self.records: list[dict] = []

    def __call__(self, **fields) -> None:
        self.records.append(fields)


@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def audit():
    return Audit()


@pytest.fixture()
def provider(tmp_path, clock, audit):
    made = OAuthProvider(Store(tmp_path / "state" / "oauth.json", clock=clock), PUBLIC, audit=audit, clock=clock)
    PROVIDERS.append(made)
    return made


@pytest.fixture()
def app(provider):
    return build_consent_app(provider, LOGIN, allowed_peers=ALLOWED, **ROOT)


# The provider of the running test (the fixture registers it): post_decision uses it to "type" the code.
PROVIDERS: list = []


def client_for(app, host: str | None = TAILNET_PEER[0]) -> TestClient:
    """As it arrives through `tailscale serve`: TCP peer 127.0.0.1 (the tailscaled) and the tailnet IP in
    X-Forwarded-For (None: without that header)."""
    headers = {"X-Forwarded-For": host} if host is not None else {}
    http = TestClient(app, client=("127.0.0.1", 50000), headers=headers, follow_redirects=False)
    http.app_provider = PROVIDERS[-1]
    return http


def register(provider, name="Claude") -> OAuthClientInformationFull:
    info = OAuthClientInformationFull.model_validate({
        "client_id": str(uuid.uuid4()), "client_secret": secrets.token_hex(32), "redirect_uris": [CLAUDE_REDIRECT_URIS[0]],
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], "scope": SCOPE,
        "token_endpoint_auth_method": "client_secret_post", "client_name": name})
    anyio.run(provider.register_client, info)
    return anyio.run(provider.get_client, info.client_id)


def start(provider, name="Claude", state="st-1") -> tuple[str, str, dict]:
    """Registers and calls /authorize. Returns (wait, txn, pending)."""
    client = register(provider, name)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(b"v" * 50).digest()).decode().rstrip("=")
    params = AuthorizationParams(state=state, scopes=[SCOPE], code_challenge=challenge,
                                 redirect_uri=CLAUDE_REDIRECT_URIS[0], redirect_uri_provided_explicitly=True,
                                 resource=RESOURCE)
    url = anyio.run(provider.authorize, client, params)
    wait = parse_qs(urlsplit(url).query)["w"][0]
    txn = next(t for t, p in provider.pending.items() if p["client_id"] == client.client_id)
    return wait, txn, provider.pending[txn]


def post_decision(http: TestClient, txn: str, csrf: str, decision: str = "approve", headers=None, code=None,
                  **extra):
    data = {"txn": txn, "csrf": csrf, "decision": decision}
    if decision == "approve":  # Diego types the code he sees in his window (by default, the right one)
        p = http.app_provider.pending.get(txn)
        data["code"] = code if code is not None else (p["ref"] if p else "")
    return http.post("/decide", data=data, headers={**OK_HEADERS, **(headers or {})}, **extra)


def wait_page(provider, ref: str, wait: str):
    return pending_page(provider, ref, wait, APPROVAL_URL, "Diego OS MCP")


def assert_strict_headers(resp, expected=CONSENT_HEADERS):
    for key, value in expected.items():
        assert resp.headers.get(key) == value, key
    csp = resp.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "script-src" not in csp


def refusals(audit) -> list[str]:
    return [r["reason"] for r in audit.records if r["event"] == "oauth.consent_refused"]


# ---------------------------------------------------------------- peers and Tailscale headers


@pytest.mark.parametrize("host", ["100.64.0.1", "100.100.10.1", "100.127.255.254",
                                  "fd7a:115c:a1e0::1", "fd7a:115c:a1e0:ab12:4843:cd96:625b:1924",
                                  "::ffff:100.100.10.1"])
def test_peer_allowed(host):
    assert peer_allowed(host)


@pytest.mark.parametrize("host", ["192.168.1.10", "8.8.8.8", "100.63.255.255", "100.128.0.1", "10.0.0.1",
                                  "2001:db8::1", "fd7a:115c:a1e1::1", "fd7a:115c:a1df::1", "::ffff:8.8.8.8",
                                  "testclient", "", None, "100.100.10.1\n",
                                  "127.0.0.1", "::1", "::ffff:127.0.0.1"])   # not through tailscale serve
def test_peer_refused(host):
    assert not peer_allowed(host)


@pytest.mark.parametrize("host", ["100.128.0.1", "2001:db8::1", "fd7a:115c:a1e1::1", "192.168.1.10", "8.8.8.8",
                                  "::ffff:8.8.8.8", "127.0.0.1", "::1"])
def test_non_tailnet_peers_get_403(app, audit, host):
    resp = client_for(app, host).get("/", headers=OK_HEADERS)
    assert resp.status_code == 403
    assert_strict_headers(resp)
    assert refusals(audit) == ["not_tailnet"]


@pytest.mark.parametrize("host", [TAILNET_PEER[0], IPV6_PEER, "::ffff:" + TAILNET_PEER[0]])
def test_allowed_devices_with_login_see_page(app, host):
    resp = client_for(app, host).get("/", headers=OK_HEADERS)
    assert resp.status_code == 200 and "No pending requests" in resp.text


@pytest.mark.parametrize("host", [FUNNEL_NODE, "100.100.10.1", "fd7a:115c:a1e0::a4"])
def test_other_nodes_of_diego_cannot_approve_even_with_his_login(app, provider, audit, host):
    """`tailscale serve` puts Tailscale-User-Login = Chere3@github on EVERY untagged node of Diego's, including this
    server's Funnel nodes (their keys live in ~/.local/state) and zephyr-vps itself. Whoever copies the state of one
    of them cannot see or approve their own request."""
    _, txn, pend = start(provider)
    http = client_for(app, host)
    page = http.get("/", headers=OK_HEADERS)
    assert page.status_code == 403 and pend["ref"] not in page.text
    assert "consent.allowed_peers" in page.text                    # tells Diego which IP to add
    assert post_decision(http, txn, pend["csrf"]).status_code == 403
    assert txn in provider.pending and provider.store.read()["codes"] == {}
    assert refusals(audit) == ["peer_not_allowed", "peer_not_allowed"]
    assert host not in json.dumps(audit.records)                     # the IP never goes to the audit log


def test_bad_host_refused_even_from_an_allowed_device(provider, audit):
    """DNS rebinding: attacker.example pointing at a tailnet IP brings its own Host."""
    app = build_consent_app(provider, LOGIN, allowed_peers=ALLOWED,
                            allowed_hosts=("zephyr-vps.example.ts.net", "zephyr-vps.example.ts.net:18799"), **ROOT)
    http = client_for(app)
    assert http.get("/", headers={**OK_HEADERS, "Host": "zephyr-vps.example.ts.net:18799"}).status_code == 200
    for host in ("attacker.example:18798", "attacker.example", "zephyr-vps.example.ts.net.attacker.example"):
        assert http.get("/", headers={**OK_HEADERS, "Host": host}).status_code == 403
    assert refusals(audit) == ["bad_host"] * 3


def test_allowed_peers_are_required(provider):
    for bad in ((), ("127.0.0.1",), ("8.8.8.8",), ("100.101.102.103", "nope")):
        with pytest.raises(ValueError, match="allowed_peers"):
            build_consent_app(provider, LOGIN, allowed_peers=bad, **ROOT)


def test_funnel_header_always_refused(app, audit):
    http = client_for(app)
    for value in ("true", "", "0"):
        resp = http.get("/", headers={**OK_HEADERS, "Tailscale-Funnel-Request": value})
        assert resp.status_code == 403
    assert refusals(audit) == ["funnel"] * 3


@pytest.mark.parametrize("headers,reason", [
    ({}, "login_missing"),
    ({"Tailscale-User-Login": "   "}, "login_missing"),
    ({"Tailscale-User-Login": "attacker@github"}, "login_mismatch"),
    ({"Tailscale-User-Login": "Chere3@github.evil"}, "login_mismatch"),
    ({"Tailscale-User-Login": "Chere3"}, "login_mismatch"),
])
def test_login_required(app, audit, headers, reason):
    resp = client_for(app).get("/", headers=headers)
    assert resp.status_code == 403
    assert refusals(audit) == [reason]


def test_login_case_insensitive(app):
    assert client_for(app).get("/", headers={"Tailscale-User-Login": " chere3@GITHUB "}).status_code == 200


def test_empty_configured_login_refuses_to_build(provider):
    with pytest.raises(ValueError):
        build_consent_app(provider, "  ", allowed_peers=ALLOWED, **ROOT)


def test_check_request_reasons_order(app):
    """Funnel beats everything; then the peer; then the login."""
    from starlette.requests import Request

    def req(host, headers):
        headers = {**headers, "X-Forwarded-For": host}
        scope = {"type": "http", "method": "GET", "path": "/", "headers": [(k.lower().encode(), v.encode())
                                                                          for k, v in headers.items()],
                 "client": ("127.0.0.1", 1), "query_string": b""}
        return Request(scope)

    peers, hosts = frozenset(ALLOWED), frozenset({"zephyr"})
    assert check_request(req("8.8.8.8", {"Tailscale-Funnel-Request": "1"}), LOGIN, peers, hosts) == "funnel"
    assert check_request(req("100.64.0.1", {"Host": "evil"}), LOGIN, peers, hosts) == "bad_host"
    assert check_request(req("8.8.8.8", {"Host": "zephyr"}), LOGIN, peers, hosts) == "not_tailnet"
    assert check_request(req("127.0.0.1", {"Host": "zephyr", **OK_HEADERS}), LOGIN, peers, hosts) == "not_tailnet"
    assert check_request(req("100.64.0.1", {"Host": "zephyr"}), LOGIN, peers, hosts) == "login_missing"
    assert check_request(req("100.64.0.1", {"Host": "zephyr", **OK_HEADERS}), LOGIN, peers, hosts) == \
        "peer_not_allowed"
    assert check_request(req(TAILNET_PEER[0], {"Host": "zephyr", **OK_HEADERS}), LOGIN, peers, hosts) is None


# ---------------------------------------------------------------- page and decision


def test_index_lists_pending_escaped(app, provider):
    wait, txn, pend = start(provider, name='<script>alert("x")</script>&"\'')
    resp = client_for(app).get("/", headers=OK_HEADERS)
    assert resp.status_code == 200
    assert_strict_headers(resp)
    body = resp.text
    assert "https://claude.ai" in body and SCOPE in body and "expires in 10 min" in body
    assert "requested less than 1 min ago" in body and "name=code required" in body   # age + code typed by hand
    assert pend["ref"] not in body          # only the requesting window shows the code (/pending)
    assert "<script>" not in body and "&lt;script&gt;" in body
    assert "/api/mcp/auth_callback" not in body  # only the redirect host, not the path
    assert pend["params"].state not in body and pend["params"].code_challenge not in body
    assert wait not in body  # the wait token never comes out here
    assert f"value='{txn}'" in body and f"value='{pend['csrf']}'" in body


def test_approve_flow(app, provider, audit):
    wait, txn, pend = start(provider)
    http = client_for(app)
    resp = post_decision(http, txn, pend["csrf"], "approve")
    assert resp.status_code == 200
    assert_strict_headers(resp)
    assert "Request approved" in resp.text and pend["ref"] not in resp.text
    assert "code=" not in resp.text and "auth_callback" not in resp.text  # the code does not go to this browser
    assert provider.pending == {}
    approved = [r for r in audit.records if r["event"] == "oauth.consent_approved"]
    assert approved == [{"event": "oauth.consent_approved", "client": pend["client_id"][:8], "ref": pend["ref"],
                         "by": LOGIN}]
    # The window that called /authorize receives the redirect with the code, once.
    done = wait_page(provider, pend["ref"], wait)
    assert done.status_code == 302
    location = done.headers["location"]
    assert location.startswith(CLAUDE_REDIRECT_URIS[0] + "?")
    q = parse_qs(urlsplit(location).query)
    assert set(q) == {"code", "state"} and q["state"] == ["st-1"]
    assert_strict_headers(done, PENDING_HEADERS)
    assert "Max-Age=0" in done.headers["set-cookie"]                       # the wait cookie is deleted
    assert wait_page(provider, pend["ref"], wait).status_code == 410


@pytest.mark.parametrize("code", ["", "000000", "ABCDE", None])
def test_approving_requires_typing_the_code(app, provider, audit, code):
    _, txn, pend = start(provider)
    typed = (pend["ref"][:-1] + ("0" if pend["ref"][-1] != "0" else "1")) if code is None else code
    resp = post_decision(client_for(app), txn, pend["csrf"], code=typed)
    assert resp.status_code == 400 and "does not match" in resp.text
    assert txn in provider.pending and provider.store.read()["codes"] == {}   # still pending, nothing issued
    assert refusals(audit) == ["code_mismatch"]
    lower = post_decision(client_for(app), txn, pend["csrf"], code=" " + pend["ref"].lower() + " ")
    assert lower.status_code == 200                                         # case-insensitive


def test_deny_flow(app, provider, audit):
    wait, txn, pend = start(provider)
    resp = post_decision(client_for(app), txn, pend["csrf"], "deny")             # denying does not ask for a code
    assert resp.status_code == 200 and "denied" in resp.text
    done = wait_page(provider, pend["ref"], wait)
    q = parse_qs(urlsplit(done.headers["location"]).query)
    assert q == {"error": ["access_denied"], "state": ["st-1"]}
    assert "oauth.consent_denied" in [r["event"] for r in audit.records]
    assert provider.store.read()["codes"] == {}


@pytest.mark.parametrize("csrf", ["", "wrong", "ñ", None])
def test_csrf_mismatch(app, provider, audit, csrf):
    _, txn, pend = start(provider)
    bad = pend["csrf"][:-1] + ("A" if pend["csrf"][-1] != "A" else "B") if csrf is None else csrf
    resp = post_decision(client_for(app), txn, bad)
    assert resp.status_code == 400
    assert txn in provider.pending  # still pending
    assert provider.store.read()["codes"] == {}
    assert refusals(audit)[-1] in ("csrf_or_expired", "bad_form")
    rec = [r for r in audit.records if r["event"] == "oauth.consent_refused"][-1]
    assert set(rec) <= set(AUDIT_FIELDS)


def test_csrf_of_other_transaction_rejected(app, provider):
    _, txn_a, _ = start(provider, name="A")
    _, txn_b, pend_b = start(provider, name="B")
    assert post_decision(client_for(app), txn_a, pend_b["csrf"]).status_code == 400
    assert txn_a in provider.pending and txn_b in provider.pending


def test_unknown_txn_and_bad_decision(app, provider, audit):
    _, txn, pend = start(provider)
    http = client_for(app)
    assert post_decision(http, "nope", pend["csrf"]).status_code == 400
    assert post_decision(http, txn, pend["csrf"], decision="yes").status_code == 400
    dup = http.post("/decide", content=f"txn={txn}&csrf={pend['csrf']}&decision=deny&decision=approve&code=x",
                    headers={**OK_HEADERS, "Content-Type": "application/x-www-form-urlencoded"})
    assert dup.status_code == 400
    assert txn in provider.pending
    assert refusals(audit) == ["csrf_or_expired", "bad_form", "bad_form"]


def test_decide_refused_without_tailnet_checks(app, provider, audit):
    _, txn, pend = start(provider)
    assert post_decision(client_for(app, "8.8.8.8"), txn, pend["csrf"]).status_code == 403
    assert post_decision(client_for(app, "127.0.0.1"), txn, pend["csrf"]).status_code == 403
    assert post_decision(client_for(app, None), txn, pend["csrf"]).status_code == 403          # no XFF
    assert post_decision(client_for(app), txn, pend["csrf"], headers={"Tailscale-Funnel-Request": "1"}).status_code == 403
    resp = client_for(app).post("/decide", data={"txn": txn, "csrf": pend["csrf"], "decision": "approve"})
    assert resp.status_code == 403
    assert txn in provider.pending
    assert refusals(audit) == ["not_tailnet", "not_tailnet", "not_tailnet", "funnel", "login_missing"]


@pytest.mark.parametrize("headers,reason", [
    ({"Sec-Fetch-Site": "cross-site"}, "cross_site"),
    ({"Sec-Fetch-Site": "same-site"}, "cross_site"),
    ({"Origin": "https://evil.example"}, "cross_origin"),
    ({"Origin": "https://testserver.evil.example"}, "cross_origin"),
])
def test_cross_site_post_refused(app, provider, audit, headers, reason):
    _, txn, pend = start(provider)
    resp = post_decision(client_for(app), txn, pend["csrf"], headers=headers)
    assert resp.status_code == 403
    assert txn in provider.pending
    assert refusals(audit) == [reason]


@pytest.mark.parametrize("headers", [{"Origin": "null"}, {"Origin": "http://testserver"},
                                     {"Sec-Fetch-Site": "same-origin", "Origin": "null"}, {"Sec-Fetch-Site": "none"}])
def test_same_origin_post_accepted(app, provider, headers):
    _, txn, pend = start(provider)
    assert post_decision(client_for(app), txn, pend["csrf"], headers=headers).status_code == 200


def test_form_limits(app, provider, audit):
    _, txn, pend = start(provider)
    http = client_for(app)
    big = http.post("/decide", content=b"txn=" + b"a" * (MAX_FORM_BYTES + 1),
                    headers={**OK_HEADERS, "Content-Type": "application/x-www-form-urlencoded"})
    assert big.status_code == 413
    assert_strict_headers(big)

    def chunks():  # no Content-Length: cut off once past the cap
        for _ in range(64):
            yield b"a" * 64

    streamed = http.post("/decide", content=chunks(),
                         headers={**OK_HEADERS, "Content-Type": "application/x-www-form-urlencoded"})
    assert streamed.status_code == 413
    as_json = http.post("/decide", content=json.dumps({"txn": txn, "csrf": pend["csrf"], "decision": "approve"}),
                        headers={**OK_HEADERS, "Content-Type": "application/json"})
    assert as_json.status_code == 415
    multipart = http.post("/decide", files={"txn": (None, txn)}, data={"csrf": pend["csrf"], "decision": "approve"},
                          headers=OK_HEADERS)
    assert multipart.status_code == 415
    assert txn in provider.pending
    assert refusals(audit) == ["form_too_large", "form_too_large", "bad_content_type", "bad_content_type"]


def test_only_get_index_and_post_decide(app, provider):
    _, txn, pend = start(provider)
    http = client_for(app)
    assert http.get("/decide", params={"txn": txn, "csrf": pend["csrf"], "decision": "approve"},
                    headers=OK_HEADERS).status_code == 405
    assert http.post("/", data={"txn": txn}, headers=OK_HEADERS).status_code == 405
    missing = http.get("/consent", headers=OK_HEADERS)
    assert missing.status_code == 404
    assert_strict_headers(missing)
    assert txn in provider.pending


def test_expired_request_cannot_be_approved(app, provider, clock):
    wait, txn, pend = start(provider)
    clock.now += 601
    assert post_decision(client_for(app), txn, pend["csrf"], code=pend["ref"]).status_code == 400
    assert wait_page(provider, pend["ref"], wait).status_code == 410


def test_refusal_audit_fields_minimal(app, provider, audit):
    _, txn, pend = start(provider)
    client_for(app, "8.8.8.8").get("/", headers=OK_HEADERS)
    post_decision(client_for(app), txn, "wrong")
    blob = json.dumps(audit.records)
    for rec in audit.records:
        assert set(rec) <= set(AUDIT_FIELDS)
    for value in (txn, pend["csrf"], "wrong", "8.8.8.8", pend["params"].state, pend["client_id"]):
        assert value not in blob


# ---------------------------------------------------------------- public wait page


def test_pending_page_states(provider):
    wait, txn, pend = start(provider)
    ref = pend["ref"]
    resp = wait_page(provider, ref, wait)
    assert resp.status_code == 200
    assert_strict_headers(resp, PENDING_HEADERS)
    body = resp.body.decode()
    assert ref in body and APPROVAL_URL in body and "http-equiv=refresh" in body
    assert "<form" not in body and txn not in body and pend["csrf"] not in body and wait not in body
    assert "form-action 'none'" in resp.headers["content-security-policy"]

    for bad_ref, bad_wait in (("", wait), ("nope", wait), (ref, ""), (ref, "nope"), (ref, "x" * 200),
                              (ref, wait + "x"), ("ABCDEF" if ref != "ABCDEF" else "000000", wait)):
        gone = wait_page(provider, bad_ref, bad_wait)
        assert gone.status_code == 410 and ref not in gone.body.decode()
        assert_strict_headers(gone, PENDING_HEADERS)

    provider.complete_consent(txn, pend["csrf"], True)
    assert wait_page(provider, "ABCDEF" if ref != "ABCDEF" else "000000", wait).status_code == 410  # another ref
    assert wait_page(provider, ref, wait).status_code == 302                  # …did not consume the decision
    assert wait_page(provider, ref, wait).status_code == 410                  # single use


def test_pending_page_escapes(provider):
    wait, _, pend = start(provider)
    resp = pending_page(provider, pend["ref"], wait, "https://x.example/<script>", "<b>Product</b>")
    body = resp.body.decode()
    assert "<script>" not in body and "<b>Product</b>" not in body and "&lt;script&gt;" in body


def test_decision_expires_if_not_picked_up(provider, clock):
    wait, txn, pend = start(provider)
    provider.complete_consent(txn, pend["csrf"], True)
    clock.now += 301
    assert wait_page(provider, pend["ref"], wait).status_code == 410


# ---------------------------------------------------------------- wait token in a cookie, not in the URL


def _authorize_app(provider):
    """The /authorize redirect as the SDK builds it, behind WaitCookie, and /pending reading the cookie (the test
    provider publishes under /diego-os, so /pending lives at /diego-os/pending)."""
    from starlette.applications import Starlette
    from starlette.responses import RedirectResponse
    from starlette.routing import Route

    async def authorize(request):
        info = OAuthClientInformationFull.model_validate({
            "client_id": str(uuid.uuid4()), "client_secret": secrets.token_hex(32),
            "redirect_uris": [CLAUDE_REDIRECT_URIS[0]], "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"], "scope": SCOPE, "token_endpoint_auth_method": "client_secret_post",
            "client_name": "Claude"})
        await provider.register_client(info)
        client = await provider.get_client(info.client_id)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(b"v" * 50).digest()).decode().rstrip("=")
        url = await provider.authorize(client, AuthorizationParams(
            state="st-1", scopes=[SCOPE], code_challenge=challenge, redirect_uri=CLAUDE_REDIRECT_URIS[0],
            redirect_uri_provided_explicitly=True, resource=RESOURCE))
        return RedirectResponse(url, status_code=302)

    async def pending(request):
        ref, wait = wait_from_headers(request.headers, request.scope["query_string"])
        return pending_page(provider, ref, wait, APPROVAL_URL, "Diego OS MCP")

    inner = Starlette(routes=[Route("/authorize", authorize), Route("/diego-os/pending", pending)])
    return WaitCookie(inner, PUBLIC, 900)


def test_wait_token_lives_in_an_httponly_cookie_not_in_the_url(provider):
    browser = TestClient(_authorize_app(provider), base_url="https://diego-os.example.ts.net", follow_redirects=False)
    r = browser.get("/authorize")
    assert r.status_code == 302
    location = r.headers["location"]
    ref = next(iter(provider.pending.values()))["ref"]
    assert location == f"{PUBLIC}/pending?ref={ref}" and "w=" not in location
    cookie = r.headers["set-cookie"]
    for attr in (f"__Host-dos_wait_{ref}=", "Max-Age=900", "Path=/", "Secure", "HttpOnly", "SameSite=Lax"):
        assert attr in cookie, attr
    assert "Domain" not in cookie
    waiting = browser.get(location.removeprefix("https://diego-os.example.ts.net"))
    assert waiting.status_code == 200 and ref in waiting.text


def test_forwarded_pending_link_shows_nothing_in_another_browser(provider):
    """Phishing: the attacker starts /authorize and sends Diego their /pending link. In Diego's browser (without
    the attacker's cookie) no code shows up that could "match"; not even with the attacker's `w` in the URL. Only
    the browser that went through /authorize picks up the decision."""
    attacker = TestClient(_authorize_app(provider), base_url="https://diego-os.example.ts.net",
                          follow_redirects=False)
    r = attacker.get("/authorize")
    path = r.headers["location"].removeprefix("https://diego-os.example.ts.net")
    ref = next(iter(provider.pending.values()))["ref"]
    wait = r.headers["set-cookie"].split("=", 1)[1].split(";", 1)[0]
    diego = TestClient(_authorize_app(provider), base_url="https://diego-os.example.ts.net", follow_redirects=False)
    for link in (path, f"{path}&w={wait}", f"/diego-os/pending?w={wait}"):
        seen = diego.get(link)
        assert seen.status_code == 410 and ref not in seen.text, link
    assert attacker.get(path).status_code == 200                          # the cookie's owner does wait


# ---------------------------------------------------------------- only root's tailscaled (second review, F1)


@pytest.mark.parametrize("uid", [1000, None, 65534])
def test_only_root_owned_peer_sockets_are_heard(provider, audit, uid):
    """The peer socket's owner must be root (the system tailscaled, which runs `tailscale serve`). A diego process
    (an agent, a compromised child, the Funnel node's tailscaled) that connects straight to 127.0.0.1:18798 and
    forges X-Forwarded-For, Host and Tailscale-User-Login sees nothing and approves nothing; nor if the socket is not
    found (None)."""
    seen = []

    def lookup(client, server):
        seen.append(client)
        return uid

    app = build_consent_app(provider, LOGIN, allowed_peers=ALLOWED, peer_uid=lookup)
    _, txn, pend = start(provider)
    http = client_for(app)                                     # perfect headers, the laptop's IP in XFF
    page = http.get("/", headers=OK_HEADERS)
    assert page.status_code == 403 and page.headers["connection"] == "close"
    assert_strict_headers(page)
    assert post_decision(http, txn, pend["csrf"]).status_code == 403
    assert txn in provider.pending and provider.store.read()["codes"] == {}
    assert refusals(audit) == ["not_tailscale_serve"] * 2
    assert seen[0] == ("127.0.0.1", 50000)                     # the real TCP peer is looked up, never XFF's


def test_the_overflow_uid_is_never_trusted(provider, audit):
    """X1: inside the unit (uid_map "1000 1000 1") a /proc/net/tcp opened there shows root AND any other uid
    (another account, a diego subuid via newuidmap) as 65534. Before, 65534 was accepted as "root"; now only 0."""
    app = build_consent_app(provider, LOGIN, allowed_peers=ALLOWED, peer_uid=lambda c, s: 65534)
    assert client_for(app).get("/", headers=OK_HEADERS).status_code == 403
    assert refusals(audit) == ["not_tailscale_serve"]


def test_refuses_to_build_inside_a_user_namespace_without_the_host_view(provider, monkeypatch):
    """Without the system view (OpenFile=) and with root unmapped, /proc cannot tell root from anyone: not built."""
    monkeypatch.setattr(consent_mod, "trusted_proxy_uid", lambda proc=None: None)
    with pytest.raises(ValueError, match="host view"):
        build_consent_app(provider, LOGIN, allowed_peers=ALLOWED)
    tables = HostTables({"tcp": 0, "tcp6": 0})                       # with the system view it is (exactly uid 0)
    assert build_consent_app(provider, LOGIN, allowed_peers=ALLOWED, host_tables=tables) is not None


def test_refuses_to_build_when_it_cannot_tell_tailscaled_from_itself(provider, monkeypatch):
    monkeypatch.setattr(consent_mod.os, "getuid", lambda: 0)
    with pytest.raises(ValueError, match="same uid"):
        build_consent_app(provider, LOGIN, allowed_peers=ALLOWED, peer_uid=lambda c, s: 0)


def test_forwarded_for_rightmost_value_wins():
    from starlette.datastructures import Headers

    def headers(*values):
        return Headers(raw=[(b"x-forwarded-for", v.encode()) for v in values])

    assert forwarded_peer(headers(f"8.8.8.8, {TAILNET_PEER[0]}")) == TAILNET_PEER[0]
    assert forwarded_peer(headers(f"{TAILNET_PEER[0]}, 8.8.8.8")) is None      # what the client made up comes first
    assert forwarded_peer(headers(TAILNET_PEER[0], "8.8.8.8")) is None          # several headers: the last one
    assert forwarded_peer(headers("8.8.8.8", TAILNET_PEER[0])) == TAILNET_PEER[0]
    assert forwarded_peer(headers(f" {IPV6_PEER} ")) == IPV6_PEER
    assert forwarded_peer(headers(f"{TAILNET_PEER[0]},")) is None
    assert forwarded_peer(headers()) is None and forwarded_peer(headers("")) is None


def test_approval_port_is_rate_limited_per_tailnet_peer_and_overall(provider, audit, clock):
    """Per tailnet peer (30/min) and, once the request is checked, the global one for accepted requests (60/min). A
    cloned node flooding only exhausts ITS window (and the refused one): Diego's laptop and phone still get in."""
    app = build_consent_app(provider, LOGIN, allowed_peers=ALLOWED, clock=clock, **ROOT)
    laptop, phone, clone = client_for(app), client_for(app, IPV6_PEER), client_for(app, FUNNEL_NODE)
    flood = [clone.get("/", headers=OK_HEADERS) for _ in range(CONSENT_PER_PEER_PER_MINUTE + 5)]
    assert {r.status_code for r in flood[:CONSENT_PER_PEER_PER_MINUTE]} == {403}          # peer_not_allowed
    limited = flood[-1]
    assert limited.status_code == 429 and limited.headers["retry-after"] == "60"
    assert limited.headers["connection"] == "close"
    assert_strict_headers(limited)
    for _ in range(CONSENT_PER_PEER_PER_MINUTE):
        assert laptop.get("/", headers=OK_HEADERS).status_code == 200
    assert laptop.get("/", headers=OK_HEADERS).status_code == 429                         # its per-peer window
    for _ in range(CONSENT_PER_MINUTE - CONSENT_PER_PEER_PER_MINUTE):
        assert phone.get("/", headers=OK_HEADERS).status_code == 200
    assert phone.get("/", headers=OK_HEADERS).status_code == 429                          # the total filled up
    clock.now += 61
    assert phone.get("/", headers=OK_HEADERS).status_code == 200
    assert "rate_limited" in refusals(audit)


def test_refused_tailnet_traffic_never_uses_up_the_budget_of_diegos_devices(provider, audit, clock):
    """X2: before, whatever the peer sent was charged to the global window BEFORE checking it: an unauthorized node
    (with its IPv4 and IPv6, two 30/min keys) or a wrong login filled the 60/min and the laptop got 429. Now refused
    requests go to their own shared window."""
    app = build_consent_app(provider, LOGIN, allowed_peers=ALLOWED, clock=clock, **ROOT)
    laptop = client_for(app)
    intruders = [client_for(app, FUNNEL_NODE), client_for(app, "fd7a:115c:a1e0::a4"),
                 client_for(app, "100.100.10.1")]
    statuses = []
    for _ in range(CONSENT_PER_PEER_PER_MINUTE):                               # wrong login (the laptop's IPv6)
        statuses.append(client_for(app, IPV6_PEER).get("/", headers={"Tailscale-User-Login": "x@y"}).status_code)
    for intruder in intruders:
        for _ in range(CONSENT_PER_PEER_PER_MINUTE):
            statuses.append(intruder.get("/", headers=OK_HEADERS).status_code)
    assert statuses.count(403) == CONSENT_REFUSED_PER_MINUTE and set(statuses) == {403, 429}
    for _ in range(CONSENT_PER_PEER_PER_MINUTE):
        assert laptop.get("/", headers=OK_HEADERS).status_code == 200            # none of that was charged to Diego
    assert {"peer_not_allowed", "login_mismatch", "rate_limited"} <= set(refusals(audit))


# ---------------------------------------------------------------- /proc/net/tcp: peer socket owner


def _hex4(ip: str, port: int) -> str:
    return f"{struct.unpack('=I', socket.inet_aton(ip))[0]:08X}:{port:04X}"


def _hex6(ip: str, port: int) -> str:
    words = struct.unpack("=4I", socket.inet_pton(socket.AF_INET6, ip))
    return "".join(f"{w:08X}" for w in words) + f":{port:04X}"


def _tcp_line(n: int, local: str, remote: str, state: str = "01", uid: int = 1000, inode: int = 4242) -> str:
    return (f"{n:4d}: {local} {remote} {state} 00000000:00000000 00:00000000 00000000 {uid:5d}        0 {inode} 1 "
            "0000000000000000 20 4 30 10 -1")


def _fake_proc(tmp_path, tcp=(), tcp6=(), uid_map="         0          0 4294967295\n", overflow="65534\n"):
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True, exist_ok=True)
    (proc / "self").mkdir(exist_ok=True)
    (proc / "sys" / "kernel").mkdir(parents=True, exist_ok=True)
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    (proc / "net" / "tcp").write_text(header + "\n".join(tcp) + "\n")
    (proc / "net" / "tcp6").write_text(header + "\n".join(tcp6) + "\n")
    if uid_map is not None:
        (proc / "self" / "uid_map").write_text(uid_map)
    (proc / "sys" / "kernel" / "overflowuid").write_text(overflow)
    return proc


@pytest.mark.skipif(struct.pack("=I", 1) != struct.pack("<I", 1), reason="layout of x86 /proc/net/tcp")
def test_socket_peer_uid_reads_the_right_entry(tmp_path):
    client, server = ("127.0.0.1", 50000), ("127.0.0.1", 18798)
    assert _hex4(*server) == "0100007F:496E"                                     # as the kernel writes it
    ours = _tcp_line(1, _hex4(*server), _hex4(*client), uid=1000)              # our own end: does not count
    listen = _tcp_line(2, _hex4(*server), "00000000:0000", state="0A", uid=1000)
    theirs = _tcp_line(3, _hex4(*client), _hex4(*server), uid=0)
    proc = _fake_proc(tmp_path, [listen, ours, theirs])
    assert socket_peer_uid(client, server, proc=proc) == 0
    assert socket_peer_uid(("127.0.0.1", 50001), server, proc=proc) is None   # another connection: not there
    assert socket_peer_uid(client, ("127.0.0.1", 18799), proc=proc) is None
    assert socket_peer_uid(("testclient", 50000), server, proc=proc) is None   # no IP: fails closed
    assert socket_peer_uid(None, server, proc=proc) is None
    # TIME_WAIT (uid 0, inode 0) of the same tuple does not count: the live socket wins.
    tw = _tcp_line(4, _hex4(*client), _hex4(*server), state="06", uid=0, inode=0)
    mine = _tcp_line(5, _hex4(*client), _hex4(*server), uid=1000)
    assert socket_peer_uid(client, server, proc=_fake_proc(tmp_path / "a", [tw, mine])) == 1000
    assert socket_peer_uid(client, server, proc=_fake_proc(tmp_path / "b", [tw])) is None
    # Two different owners for the same tuple: ambiguous, fails closed.
    assert socket_peer_uid(client, server, proc=_fake_proc(tmp_path / "c", [theirs, mine])) is None
    # Through tcp6 (dual-stack socket): the IPv4 appears mapped.
    mapped = _tcp_line(1, _hex6("::ffff:127.0.0.1", 50000), _hex6("::ffff:127.0.0.1", 18798), uid=0)
    assert socket_peer_uid(client, server, proc=_fake_proc(tmp_path / "d", tcp6=[mapped])) == 0
    v6 = _tcp_line(1, _hex6("::1", 50000), _hex6("::1", 18798), uid=0)
    assert socket_peer_uid(("::1", 50000), ("::1", 18798), proc=_fake_proc(tmp_path / "e", tcp6=[v6])) == 0


def test_trusted_proxy_uid_follows_the_user_namespace(tmp_path):
    assert trusted_proxy_uid(_fake_proc(tmp_path / "a")) == 0                                   # no userns
    unit = _fake_proc(tmp_path / "b", uid_map="      1000       1000          1\n")              # the unit
    assert trusted_proxy_uid(unit) is None                       # root not mapped: the table cannot tell it apart (X1)
    rootless = _fake_proc(tmp_path / "c", uid_map="0 1000 1\n1 100000 65536\n", overflow="65000\n")
    assert trusted_proxy_uid(rootless) is None
    assert trusted_proxy_uid(_fake_proc(tmp_path / "d", uid_map="5 0 1\n")) == 5
    with pytest.raises(ValueError):
        trusted_proxy_uid(_fake_proc(tmp_path / "e", uid_map=None))
    assert trusted_proxy_uid() in (0, None)


def test_host_tables_come_from_openfile_descriptors_and_are_reread_each_time(tmp_path, monkeypatch):
    """The unit's OpenFile=: LISTEN_FDNAMES tcp4:tcp6 from fd 3 (here, any two consecutive fds). They are marked
    CLOEXEC, LISTEN_* leaves the environment and every read starts at 0 (the table changes: it is reread whole)."""
    client, srv = ("127.0.0.1", 50000), ("127.0.0.1", 18798)
    tcp, tcp6 = tmp_path / "tcp", tmp_path / "tcp6"
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    tcp.write_text(header + _tcp_line(1, _hex4(*client), _hex4(*srv), uid=1000) + "\n")
    tcp6.write_text(header)
    fds = [os.open(tcp, os.O_RDONLY), os.open(tcp6, os.O_RDONLY)]
    base = 200
    try:
        while any(_fd_open(base + i) for i in range(2)):
            base += 2
        for i, fd in enumerate(fds):
            os.dup2(fd, base + i)                                         # inheritable, as systemd leaves them
        env = {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "2", "LISTEN_FDNAMES": "tcp4:tcp6", "KEEP": "1"}
        tables = host_tables_from_env(env, first_fd=base)
        assert tables is not None and tables.fds == {"tcp": base, "tcp6": base + 1}
        assert env == {"KEEP": "1"} and not os.get_inheritable(base) and not os.get_inheritable(base + 1)
        assert socket_peer_uid(client, srv, tables=tables) == 1000 and not tables.sees_root()
        tcp.write_text(header + _tcp_line(1, _hex4(*client), _hex4(*srv), uid=0) + "\n" + "x" * 70000 + "\n")
        assert socket_peer_uid(client, srv, tables=tables) == 0                # reread from the start
        assert tables.sees_root()
        # Without our own LISTEN_* (another pid, or nothing), or without the full pair: no system view.
        assert host_tables_from_env({"LISTEN_PID": "1", "LISTEN_FDS": "2", "LISTEN_FDNAMES": "tcp4:tcp6"},
                                    first_fd=base) is None
        assert host_tables_from_env({}, first_fd=base) is None
        assert host_tables_from_env({"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1", "LISTEN_FDNAMES": "tcp4"},
                                    first_fd=base) is None
    finally:
        for fd in (*fds, base, base + 1):
            with contextlib.suppress(OSError):
                os.close(fd)


def _fd_open(fd: int) -> bool:
    try:
        os.fstat(fd)
    except OSError:
        return False
    return True


X1_LISTENER = r"""
import json, os, socket, sys
from diego_os.remote.consent import HostTables, socket_peer_uid, trusted_proxy_uid
host = HostTables({"tcp": int(sys.argv[2]), "tcp6": int(sys.argv[3])})
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(4)
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
conn, addr = s.accept()
print(json.dumps({"uid_map": open("/proc/self/uid_map").read().split(), "trusted": trusted_proxy_uid(),
                  "namespaced": socket_peer_uid(addr, s.getsockname()),
                  "host": socket_peer_uid(addr, s.getsockname(), tables=host)}))
"""


@pytest.mark.skipif(not all(Path(b).exists() for b in ("/usr/bin/unshare", "/usr/bin/setpriv", "/usr/bin/newuidmap",
                                                     "/usr/bin/python3")),
                    reason="unshare, setpriv, newuidmap and /usr/bin/python3 required")
def test_a_subuid_of_diego_is_not_root_through_the_host_view(tmp_path):
    """X1 end to end, without root: the listener runs as in the unit (user namespace "1000 1000 1") and the one
    connecting is a diego SUBUID (newuidmap + /etc/subuid: `unshare --map-auto` + `setpriv --reuid 1`). Through the
    namespace's /proc that socket shows the overflowuid (what used to be accepted as root); through descriptors
    opened OUTSIDE (like the OpenFile= ones) its real uid shows, which is not 0."""
    import subprocess
    import sys
    import time as time_mod

    probe = subprocess.run(["/usr/bin/unshare", "-U", "--map-root-user", "--map-auto", "--", "/usr/bin/setpriv",
                            "--reuid", "1", "--regid", "1", "--clear-groups", "/usr/bin/id", "-u"],
                           capture_output=True, text=True, timeout=30, check=False, cwd="/")
    if probe.returncode != 0 or probe.stdout.strip() != "1":
        pytest.skip(f"no subordinate uids for this user here ({probe.stderr.strip()[:80]})")
    port_file = tmp_path / "port"
    fds = [os.open("/proc/net/tcp", os.O_RDONLY), os.open("/proc/net/tcp6", os.O_RDONLY)]   # opened HERE
    try:
        env = {"PATH": "/usr/bin", "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
        listener = subprocess.Popen(
            ["/usr/bin/unshare", "-U", f"--map-user={os.getuid()}", f"--map-group={os.getgid()}", "--",
             sys.executable, "-c", X1_LISTENER, str(port_file), *map(str, fds)],
            env=env, pass_fds=fds, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time_mod.monotonic() + 20
            while not (port_file.exists() and port_file.read_text()) and time_mod.monotonic() < deadline:
                time_mod.sleep(0.05)
            port = int(port_file.read_text())
            connector = f"import socket, time\ns = socket.create_connection(('127.0.0.1', {port}))\ntime.sleep(1)"
            subprocess.run(["/usr/bin/unshare", "-U", "--map-root-user", "--map-auto", "--", "/usr/bin/setpriv",
                            "--reuid", "1", "--regid", "1", "--clear-groups", "/usr/bin/python3", "-I", "-c",
                            connector], capture_output=True, timeout=30, check=True, cwd="/")
            out, _ = listener.communicate(timeout=30)
        finally:
            if listener.poll() is None:
                listener.kill()
    finally:
        for fd in fds:
            os.close(fd)
    result = json.loads(out)
    assert result["uid_map"] == [str(os.getuid()), str(os.getuid()), "1"]            # as inside the unit
    overflow = int(Path("/proc/sys/kernel/overflowuid").read_text())
    assert result["trusted"] is None                       # there /proc is useless: build_consent_app is not built
    assert result["namespaced"] == overflow                # what used to pass as "root"
    assert result["host"] not in (None, 0, os.getuid(), overflow)                     # its real uid (a subuid)


def test_socket_peer_uid_on_a_real_connection():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        with socket.create_connection(listener.getsockname()) as client:
            conn, _ = listener.accept()
            with conn:
                assert socket_peer_uid(client.getsockname(), listener.getsockname()) == os.getuid()
                # reversed is the entry of our accepted end (also ours); a tuple that does not exist does not
                # show up (fails closed)
                assert socket_peer_uid(conn.getsockname(), client.getsockname()) == os.getuid()
                assert socket_peer_uid(("127.0.0.1", 1), listener.getsockname()) is None


def test_same_uid_client_is_refused_by_the_real_approval_port(provider, audit):
    """End to end with uvicorn and real sockets (proxy_headers=False, real /proc lookup): a client of this same user
    with ALL the right headers (the laptop's X-Forwarded-For, Host, login) gets 403."""
    from diego_os.remote import server
    from tests.test_remote_server import _free_port, _serve_in_thread

    found: list = []

    def real_lookup(client, srv):
        uid = socket_peer_uid(client, srv)
        found.append(uid)
        return uid

    app = build_consent_app(provider, LOGIN, allowed_peers=ALLOWED, peer_uid=real_lookup)
    _, txn, pend = start(provider)
    port = _free_port()
    srv, thread = _serve_in_thread(app, port, proxy_headers=False, limit_concurrency=server.CONSENT_CONCURRENCY)
    try:
        body = f"txn={txn}&csrf={pend['csrf']}&decision=approve&code={pend['ref']}".encode()
        for raw in (b"GET / HTTP/1.1\r\n", b"POST /decide HTTP/1.1\r\nContent-Type: application/x-www-form-"
                    b"urlencoded\r\nContent-Length: " + str(len(body)).encode() + b"\r\n"):
            request = (raw + f"Host: 127.0.0.1:{port}\r\nX-Forwarded-For: {TAILNET_PEER[0]}\r\n"
                       f"Tailscale-User-Login: {LOGIN}\r\n\r\n".encode() + (body if raw.startswith(b"POST") else b""))
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(request)
                reply = b""
                with contextlib.suppress(OSError):
                    while chunk := sock.recv(4096):
                        reply += chunk
            assert reply.startswith(b"HTTP/1.1 403"), reply[:80]
    finally:
        srv.should_exit = True
        thread.join(10)
    assert found and set(found) == {os.getuid()}             # found the real socket: it is diego's, not root's
    assert refusals(audit) == ["not_tailscale_serve"] * 2
    assert txn in provider.pending and provider.store.read()["codes"] == {}


# ---------------------------------------------------------------- the page does not show codes (F6)


def test_the_approval_page_never_shows_codes_and_a_code_from_another_row_is_refused(app, provider, audit):
    wait_a, txn_a, pend_a = start(provider, name="A")
    _, txn_b, pend_b = start(provider, name="B")
    http = client_for(app)
    page = http.get("/", headers=OK_HEADERS).text
    assert pend_a["ref"] not in page and pend_b["ref"] not in page and "does not show codes" in page
    wrong = post_decision(http, txn_a, pend_a["csrf"], code=pend_b["ref"])          # the code of ANOTHER row
    assert wrong.status_code == 400 and pend_a["ref"] not in wrong.text and pend_b["ref"] not in wrong.text
    assert txn_a in provider.pending and txn_b in provider.pending and provider.store.read()["codes"] == {}
    ok = post_decision(http, txn_b, pend_b["csrf"], code=pend_b["ref"])
    assert ok.status_code == 200 and pend_b["ref"] not in ok.text
    denied = post_decision(http, txn_a, pend_a["csrf"], "deny")
    assert denied.status_code == 200 and pend_a["ref"] not in denied.text
    assert refusals(audit) == ["code_mismatch"]
    # Only the requesting window shows the code, with the instruction to type it.
    waiting = wait_page(provider, pend_a["ref"], wait_a)
    assert waiting.status_code == 302                                               # (already denied)
    wait_c, _, pend_c = start(provider, name="C")
    shown = wait_page(provider, pend_c["ref"], wait_c).body.decode()
    assert pend_c["ref"] in shown and "does not show codes" in shown and "type" in shown
