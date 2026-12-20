"""Remote MCP OAuth 2.1: allowlisted registration, resource (RFC 8707), single-use codes, rotation with reuse
detection, per-grant revocation, hash-only store and permissions, pending cap, audit.

Everything is local: store in tmp_path, fake clock and, for the HTTP flow, the SDK routes with TestClient.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import stat
import time
import uuid
from urllib.parse import parse_qs, urlsplit

import anyio
import pytest
from mcp.server.auth.provider import AuthorizationParams, AuthorizeError, RegistrationError, TokenError
from mcp.server.auth.routes import create_auth_routes
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.routing import Route
from starlette.testclient import TestClient

from diego_os.remote import consent, oauth
from diego_os.remote.oauth import AUDIT_FIELDS, CLAUDE_REDIRECT_URIS, SCOPE, OAuthProvider, Store

PUBLIC = "https://diego-os.example.ts.net/diego-os"
RESOURCE = PUBLIC + "/mcp"
CB = CLAUDE_REDIRECT_URIS[0]


class Clock:
    def __init__(self):
        self.now = time.time()

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class Audit:
    def __init__(self):
        self.records: list[dict] = []

    def __call__(self, **fields) -> None:
        self.records.append(fields)

    def events(self) -> list[str]:
        return [r["event"] for r in self.records]


def run(fn, *args):
    return anyio.run(fn, *args)


@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def audit():
    return Audit()


@pytest.fixture()
def store_path(tmp_path):
    return tmp_path / "state" / "oauth.json"


@pytest.fixture()
def make(store_path, clock, audit):
    def factory(**kw) -> OAuthProvider:
        return OAuthProvider(Store(store_path, clock=clock), PUBLIC, audit=audit, clock=clock, **kw)
    return factory


@pytest.fixture()
def provider(make):
    return make()


def client_info(**overrides) -> OAuthClientInformationFull:
    """As the SDK's RegistrationHandler builds it before calling register_client."""
    data = {"client_id": str(uuid.uuid4()), "client_secret": secrets.token_hex(32), "client_id_issued_at": 1,
            "client_secret_expires_at": 0, "redirect_uris": [CB], "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"], "scope": SCOPE, "token_endpoint_auth_method": "client_secret_post",
            "client_name": "Claude"}
    data.update(overrides)
    return OAuthClientInformationFull.model_validate(data)


def register(provider, **overrides) -> OAuthClientInformationFull:
    info = client_info(**overrides)
    run(provider.register_client, info)
    return run(provider.get_client, info.client_id)


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


def params(challenge: str, **overrides) -> AuthorizationParams:
    data = {"state": "st-" + secrets.token_hex(8), "scopes": [SCOPE], "code_challenge": challenge, "redirect_uri": CB,
            "redirect_uri_provided_explicitly": True, "resource": RESOURCE}
    data.update(overrides)
    return AuthorizationParams.model_validate(data)


def wait_token(url: str) -> str:
    return parse_qs(urlsplit(url).query)["w"][0]


def approve(provider, client, challenge=None, **param_overrides) -> tuple[str, dict]:
    """authorize -> Diego's approval -> code. Returns (code, secrets seen) to look for them in the store."""
    challenge = challenge or pkce()[1]
    p = params(challenge, **param_overrides)
    url = run(provider.authorize, client, p)
    txn, pend = provider.list_pending()[-1]
    redirect = provider.complete_consent(txn, pend["csrf"], True, approved_by="Chere3@github")
    code = parse_qs(urlsplit(redirect).query)["code"][0]
    seen = {"code": code, "wait": wait_token(url), "csrf": pend["csrf"], "txn": txn, "state": p.state,
            "challenge": challenge}
    return code, seen


def tokens_for(provider, client):
    code, seen = approve(provider, client)
    ac = run(provider.load_authorization_code, client, code)
    tok = run(provider.exchange_authorization_code, client, ac)
    return tok, seen


# ---------------------------------------------------------------- registro


@pytest.mark.parametrize("overrides", [
    {},
    {"redirect_uris": [CLAUDE_REDIRECT_URIS[1]]},
    {"redirect_uris": list(CLAUDE_REDIRECT_URIS)},
    {"redirect_uris": ["HTTPS://Claude.AI:443/api/mcp/auth_callback"]},  # the SDK normalizes it to the same URL
    {"token_endpoint_auth_method": "client_secret_basic"},
    {"token_endpoint_auth_method": "none", "client_secret": None},
    {"grant_types": ["authorization_code"]},
    {"scope": None},
])
def test_registration_accepts_allowlisted(provider, overrides):
    client = register(provider, **overrides)
    assert client is not None
    assert client.scope == SCOPE
    assert all(str(u) in CLAUDE_REDIRECT_URIS for u in client.redirect_uris)


@pytest.mark.parametrize("overrides,error", [
    ({"redirect_uris": ["https://evil.example/api/mcp/auth_callback"]}, "invalid_redirect_uri"),
    ({"redirect_uris": [CB + "/"]}, "invalid_redirect_uri"),
    ({"redirect_uris": [CB + "?next=https://evil.example"]}, "invalid_redirect_uri"),
    ({"redirect_uris": ["http://claude.ai/api/mcp/auth_callback"]}, "invalid_redirect_uri"),
    ({"redirect_uris": ["https://claude.ai.evil.example/api/mcp/auth_callback"]}, "invalid_redirect_uri"),
    ({"redirect_uris": ["http://127.0.0.1:33418/callback"]}, "invalid_redirect_uri"),
    ({"redirect_uris": [CB, "https://evil.example/cb"]}, "invalid_redirect_uri"),
    ({"redirect_uris": []}, "invalid_redirect_uri"),
    ({"redirect_uris": None}, "invalid_redirect_uri"),
    ({"grant_types": ["authorization_code", "client_credentials"]}, "invalid_client_metadata"),
    ({"grant_types": ["authorization_code", "urn:ietf:params:oauth:grant-type:jwt-bearer"]}, "invalid_client_metadata"),
    ({"grant_types": ["refresh_token"]}, "invalid_client_metadata"),
    ({"response_types": ["code", "token"]}, "invalid_client_metadata"),
    ({"response_types": ["token"]}, "invalid_client_metadata"),
    ({"scope": "diego-os.read diego-os.write"}, "invalid_client_metadata"),
    ({"scope": "admin"}, "invalid_client_metadata"),
    ({"token_endpoint_auth_method": "private_key_jwt"}, "invalid_client_metadata"),
    ({"token_endpoint_auth_method": "tls_client_auth"}, "invalid_client_metadata"),
    ({"token_endpoint_auth_method": "none"}, "invalid_client_metadata"),  # "none" with a secret: inconsistent
    ({"client_secret": None}, "invalid_client_metadata"),  # client_secret_post without a secret
    ({"client_secret": "short"}, "invalid_client_metadata"),
])
def test_registration_rejects(provider, store_path, overrides, error):
    info = client_info(**overrides)
    with pytest.raises(RegistrationError) as exc:
        run(provider.register_client, info)
    assert exc.value.error == error
    assert run(provider.get_client, info.client_id) is None
    assert not store_path.exists() or json.loads(store_path.read_text())["clients"] == {}


def test_registration_keeps_only_needed_metadata(provider, store_path):
    info = client_info(client_name="  Claude\x00" + chr(0x202E) + "  <script>alert(1)</script>" + "x" * 200 + "\n",
                       logo_uri="https://evil.example/logo.png", client_uri="https://evil.example",
                       contacts=["SENTINEL-CONTACT@evil.example"], software_id="SENTINEL-SOFTWARE",
                       tos_uri="https://evil.example/tos", jwks={"keys": []})
    run(provider.register_client, info)
    stored = run(provider.get_client, info.client_id)
    assert len(stored.client_name) <= 60 and stored.client_name.isprintable()
    assert stored.client_name.startswith("Claude <script>")
    assert stored.logo_uri is None and stored.client_uri is None and stored.contacts is None
    assert stored.software_id is None and stored.jwks is None
    raw = store_path.read_text()
    assert "evil.example" not in raw and "SENTINEL" not in raw
    # The registration response (same object) reflects what was stored.
    assert info.logo_uri is None and info.contacts is None and info.client_name == stored.client_name


def test_registration_cap_and_idle_eviction(make, clock, audit):
    provider = make(max_clients=3)
    first = register(provider)
    clock.advance(1)  # created_at is in seconds: without this the tie-break would be by id
    register(provider)
    clock.advance(1)
    busy = register(provider)
    tokens_for(provider, busy)  # this one has a live grant: never evicted
    with pytest.raises(RegistrationError) as exc:
        run(provider.register_client, client_info())
    assert exc.value.error == "invalid_client_metadata"
    clock.advance(86400 + 1)  # client_idle_ttl has passed: the oldest without grants is evicted
    newcomer = register(provider)
    assert run(provider.get_client, first.client_id) is None
    assert run(provider.get_client, busy.client_id) is not None
    assert run(provider.get_client, newcomer.client_id) is not None
    assert {"event": "oauth.client_evicted", "client": first.client_id[:8], "reason": "idle"} in audit.records


# ---------------------------------------------------------------- authorize


@pytest.mark.parametrize("resource", [None, PUBLIC, RESOURCE + "/", "https://evil.example/mcp",
                                      "https://diego-os.example.ts.net/mcp", RESOURCE.upper()])
def test_authorize_requires_exact_resource(provider, audit, resource):
    client = register(provider)
    with pytest.raises(AuthorizeError) as exc:
        run(provider.authorize, client, params(pkce()[1], resource=resource))
    assert exc.value.error == "invalid_target"
    assert provider.pending == {}
    assert audit.records[-1] == {"event": "oauth.authorize_rejected", "client": client.client_id[:8],
                                 "reason": "resource"}


@pytest.mark.parametrize("overrides,error", [
    ({"scopes": ["diego-os.write"]}, "invalid_scope"),
    ({"scopes": [SCOPE, "admin"]}, "invalid_scope"),
    ({"code_challenge": "short"}, "invalid_request"),
    ({"code_challenge": "a" * 43 + "\n"}, "invalid_request"),
    ({"state": "s" * 600}, "invalid_request"),
])
def test_authorize_rejects_bad_params(provider, overrides, error):
    client = register(provider)
    with pytest.raises(AuthorizeError) as exc:
        run(provider.authorize, client, params(pkce()[1], **overrides))
    assert exc.value.error == error


def test_authorize_creates_pending_with_one_shot_wait(provider, clock):
    client = register(provider)
    url = run(provider.authorize, client, params(pkce()[1]))
    assert url.startswith(PUBLIC + "/pending?ref=")
    w = wait_token(url)
    state, info = provider.poll_decision(w)
    assert state == "pending" and len(info["ref"]) == 6
    assert provider.poll_decision("x" * 65) == ("gone", None)
    assert provider.poll_decision("") == ("gone", None)
    txn, pend = provider.list_pending()[0]
    provider.complete_consent(txn, pend["csrf"], True)
    state, info = provider.poll_decision(w)
    assert state == "done" and info["url"].startswith(CB + "?")
    assert provider.poll_decision(w) == ("gone", None)  # single use


def test_pending_cap(make, clock, audit):
    provider = make(max_pending=3)
    clients = [register(provider) for _ in range(3)]
    for client in clients:
        run(provider.authorize, client, params(pkce()[1]))
    with pytest.raises(AuthorizeError) as exc:
        run(provider.authorize, register(provider), params(pkce()[1]))
    assert exc.value.error == "temporarily_unavailable"
    assert audit.records[-1]["reason"] == "pending_full"
    clock.advance(601)  # the pending requests expire (and are audited)
    run(provider.authorize, clients[0], params(pkce()[1]))
    assert len(provider.pending) == 1
    assert audit.events().count("oauth.consent_expired") == 3


def test_pending_cap_per_client_replaces_the_oldest(provider, audit):
    """A single client (e.g. an attacker's) does not fill the global cap: its new request replaces the oldest.
    claude.ai retrying does not get blocked either."""
    client = register(provider)
    urls = []
    for _ in range(oauth.MAX_PENDING_PER_CLIENT + 3):
        urls.append(run(provider.authorize, client, params(pkce()[1])))
    assert len(provider.pending) == oauth.MAX_PENDING_PER_CLIENT
    assert provider.poll_decision(wait_token(urls[0]))[0] == "gone"
    assert provider.poll_decision(wait_token(urls[-1]))[0] == "pending"
    assert audit.events().count("oauth.consent_superseded") == 3


def test_pending_requests_do_not_protect_unproven_clients_from_eviction(make, clock, audit):
    """Ten clients with one pending request each no longer fill the cap forever: one that never received tokens is
    evicted after 15 min (with its pending requests); one with a grant, only after client_idle_ttl."""
    provider = make(max_clients=3)
    granted = register(provider)
    tokens_for(provider, granted)
    provider.store.revoke_all()                  # no live tokens any more, but it did receive some: not "new"
    squatters = []
    for _ in range(2):
        clock.advance(1)
        squatters.append(register(provider))
        run(provider.authorize, squatters[-1], params(pkce()[1]))
    with pytest.raises(RegistrationError):
        run(provider.register_client, client_info())                  # just registered: not yet
    clock.advance(oauth.UNPROVEN_CLIENT_TTL + 1)
    newcomer = register(provider)                                      # evicts the oldest squatter
    assert run(provider.get_client, squatters[0].client_id) is None
    assert all(p["client_id"] != squatters[0].client_id for p in provider.pending.values())
    assert run(provider.get_client, granted.client_id) is not None and newcomer is not None
    assert {"event": "oauth.client_evicted", "client": squatters[0].client_id[:8], "reason": "idle"} in audit.records


def test_consent_csrf_and_deny(provider):
    client = register(provider)
    url = run(provider.authorize, client, params(pkce()[1], state="xyz"))
    txn, pend = provider.list_pending()[0]
    for bad in ("", "nope", pend["csrf"] + "x", "ñ"):
        with pytest.raises(PermissionError):
            provider.complete_consent(txn, bad, True)
    with pytest.raises(PermissionError):
        provider.complete_consent("unknown", pend["csrf"], True)
    redirect = provider.complete_consent(txn, pend["csrf"], False)
    q = parse_qs(urlsplit(redirect).query)
    assert q == {"error": ["access_denied"], "state": ["xyz"]}
    assert provider.poll_decision(wait_token(url))[0] == "done"
    with pytest.raises(PermissionError):  # the transaction no longer exists
        provider.complete_consent(txn, pend["csrf"], True)


def test_consent_for_deleted_client_issues_nothing(provider, store_path):
    client = register(provider)
    run(provider.authorize, client, params(pkce()[1]))
    txn, pend = provider.list_pending()[0]
    assert provider.store.delete_client(client.client_id) == {"client": client.client_id[:8], "grants": 0}
    with pytest.raises(PermissionError, match="client_gone"):
        provider.complete_consent(txn, pend["csrf"], True)
    assert json.loads(store_path.read_text())["codes"] == {}


# ---------------------------------------------------------------- codes and tokens


def test_full_flow_refresh_rotation_and_reuse_detection(provider, audit):
    client = register(provider)
    tok, _ = tokens_for(provider, client)
    assert tok.expires_in == 3600 and tok.scope == SCOPE and tok.refresh_token
    access = run(provider.load_access_token, tok.access_token)
    assert access.resource == RESOURCE and access.client_id == client.client_id and access.subject == "diego"

    rt = run(provider.load_refresh_token, client, tok.refresh_token)
    assert rt is not None and rt.resource == RESOURCE
    tok2 = run(provider.exchange_refresh_token, client, rt, [])
    assert tok2.refresh_token != tok.refresh_token and tok2.access_token != tok.access_token
    assert run(provider.load_access_token, tok.access_token) is None  # the previous access token dies with the rotation
    assert run(provider.load_access_token, tok2.access_token) is not None

    # An attacker presents the old (already rotated) refresh: the WHOLE grant is revoked.
    assert run(provider.load_refresh_token, client, tok.refresh_token) is None
    assert run(provider.load_access_token, tok2.access_token) is None
    assert run(provider.load_refresh_token, client, tok2.refresh_token) is None
    assert {"event": "oauth.refresh_reuse", "client": client.client_id[:8], "reason": "grant_revoked"} in audit.records


def test_reuse_detected_at_exchange_too(provider, audit):
    """Race/theft: two exchanges with the same already-loaded RefreshToken. The second revokes the grant."""
    client = register(provider)
    tok, _ = tokens_for(provider, client)
    rt = run(provider.load_refresh_token, client, tok.refresh_token)
    tok2 = run(provider.exchange_refresh_token, client, rt, [SCOPE])
    with pytest.raises(TokenError) as exc:
        run(provider.exchange_refresh_token, client, rt, [SCOPE])
    assert exc.value.error == "invalid_grant"
    assert run(provider.load_access_token, tok2.access_token) is None
    assert "oauth.refresh_reuse" in audit.events()


def test_reuse_does_not_touch_other_grants(provider):
    client = register(provider)
    tok_a, _ = tokens_for(provider, client)
    tok_b, _ = tokens_for(provider, client)
    rt = run(provider.load_refresh_token, client, tok_a.refresh_token)
    run(provider.exchange_refresh_token, client, rt, [])
    run(provider.load_refresh_token, client, tok_a.refresh_token)  # reuse in grant A
    assert run(provider.load_access_token, tok_b.access_token) is not None
    assert run(provider.load_refresh_token, client, tok_b.refresh_token) is not None


def test_code_single_use_and_reuse_revokes(provider, audit):
    client = register(provider)
    code, _ = approve(provider, client)
    ac = run(provider.load_authorization_code, client, code)
    assert ac.resource == RESOURCE and str(ac.redirect_uri) == CB
    tok = run(provider.exchange_authorization_code, client, ac)
    assert run(provider.load_authorization_code, client, code) is None  # it no longer exists...
    assert run(provider.load_access_token, tok.access_token) is None  # ...and its reuse revokes what it issued
    assert {"event": "oauth.code_reuse", "client": client.client_id[:8], "reason": "grant_revoked"} in audit.records
    with pytest.raises(TokenError):
        run(provider.exchange_authorization_code, client, ac)


def test_code_bound_to_client_redirect_challenge_and_resource(provider, make):
    client = register(provider)
    other = register(provider)
    code, _ = approve(provider, client)
    assert run(provider.load_authorization_code, other, code) is None
    ac = run(provider.load_authorization_code, client, code)
    with pytest.raises(TokenError):  # another client presenting the code: it is burned
        run(provider.exchange_authorization_code, other, ac.model_copy(update={"client_id": other.client_id}))
    assert run(provider.load_authorization_code, client, code) is None

    for tamper in ({"redirect_uri": CLAUDE_REDIRECT_URIS[1]}, {"code_challenge": pkce()[1]}):
        code, _ = approve(provider, client)
        ac = run(provider.load_authorization_code, client, code)
        with pytest.raises(TokenError):
            run(provider.exchange_authorization_code, client, ac.model_copy(update=tamper))

    code, _ = approve(provider, client)
    moved = make(resource_url="https://diego-os.example.ts.net/other/mcp")
    ac = run(moved.load_authorization_code, client, code)
    with pytest.raises(TokenError):  # the code was issued for another resource
        run(moved.exchange_authorization_code, client, ac)


def test_expired_code_and_tokens_rejected(provider, clock):
    client = register(provider)
    code, _ = approve(provider, client)
    clock.advance(301)
    assert run(provider.load_authorization_code, client, code) is None

    tok, _ = tokens_for(provider, client)
    issued = clock()
    clock.advance(3599)
    assert run(provider.load_access_token, tok.access_token) is not None
    clock.advance(2)
    assert run(provider.load_access_token, tok.access_token) is None
    assert run(provider.load_refresh_token, client, tok.refresh_token) is not None
    clock.advance(30 * 86400 - 3601)                                   # 30 days after issuance: still alive…
    assert run(provider.load_refresh_token, client, tok.refresh_token) is not None
    clock.now = oauth._ceil(issued + 30 * 86400, 86400)                # …until the end of that day (coarse expiry)
    assert run(provider.load_refresh_token, client, tok.refresh_token) is None


def test_access_token_resource_mismatch(provider, make, store_path):
    client = register(provider)
    tok, _ = tokens_for(provider, client)
    moved = make(resource_url="https://diego-os.example.ts.net/other/mcp")
    assert run(moved.load_access_token, tok.access_token) is None
    assert run(moved.load_refresh_token, client, tok.refresh_token) is None
    # Record altered by hand in the store: does not pass either.
    data = json.loads(store_path.read_text())
    for rec in data["access"].values():
        rec["resource"] = "https://evil.example/mcp"
    store_path.write_text(json.dumps(data))
    assert run(provider.load_access_token, tok.access_token) is None


@pytest.mark.parametrize("which", ["access", "refresh"])
def test_revoke_kills_the_whole_grant(provider, audit, which):
    client = register(provider)
    tok, _ = tokens_for(provider, client)
    other, _ = tokens_for(provider, client)
    target = (run(provider.load_access_token, tok.access_token) if which == "access"
              else run(provider.load_refresh_token, client, tok.refresh_token))
    run(provider.revoke_token, target)
    assert run(provider.load_access_token, tok.access_token) is None
    assert run(provider.load_refresh_token, client, tok.refresh_token) is None
    assert run(provider.load_access_token, other.access_token) is not None
    assert audit.records[-1] == {"event": "oauth.revoke", "client": client.client_id[:8]}


def test_identity_assertion_unsupported(provider):
    with pytest.raises(TokenError) as exc:
        run(provider.exchange_identity_assertion, None, None)
    assert exc.value.error == "unsupported_grant_type"


# ---------------------------------------------------------------- store


def test_store_has_only_hashes(provider, store_path):
    client = register(provider)
    tok, seen = tokens_for(provider, client)
    rt = run(provider.load_refresh_token, client, tok.refresh_token)
    tok2 = run(provider.exchange_refresh_token, client, rt, [])
    pending_url = run(provider.authorize, client, params(pkce()[1], state="SENTINEL-STATE-123"))
    raw = store_path.read_bytes()
    secrets_seen = [tok.access_token, tok.refresh_token, tok2.access_token, tok2.refresh_token,
                    seen["code"], seen["wait"], seen["csrf"], seen["txn"], seen["state"], seen["challenge"],
                    wait_token(pending_url), "SENTINEL-STATE-123"]
    for value in secrets_seen:
        assert value.encode() not in raw, value
    assert oauth.h(tok2.access_token).encode() in raw  # what is there is the hash


def test_store_modes(store_path):
    Store(store_path)
    assert stat.S_IMODE(os.stat(store_path.parent).st_mode) == 0o700
    s = Store(store_path)
    with s.edit() as d:
        d["clients"]["x"] = {"info": {}, "created_at": 1}
    assert stat.S_IMODE(os.stat(store_path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(s.lock_path).st_mode) == 0o600
    os.chmod(store_path, 0o644)  # even if someone opens it up, the next write puts it back to 0600
    with s.edit():
        pass
    assert stat.S_IMODE(os.stat(store_path).st_mode) == 0o600


def test_store_does_not_chmod_existing_dir(tmp_path):
    existing = tmp_path / "shared"
    existing.mkdir(mode=0o750)
    os.chmod(existing, 0o750)
    Store(existing / "oauth.json")
    assert stat.S_IMODE(os.stat(existing).st_mode) == 0o750


def test_store_refuses_symlink(tmp_path):
    target = tmp_path / "elsewhere.json"
    target.write_text("{}")
    (tmp_path / "s").mkdir()
    link = tmp_path / "s" / "oauth.json"
    link.symlink_to(target)
    with pytest.raises(OSError):
        Store(link).read()


def test_store_prunes_expired_and_corrupt_is_empty(store_path, clock):
    s = Store(store_path, clock=clock)
    with s.edit() as d:
        d["access"]["a"] = {"expires_at": clock() + 10}
        d["access"]["b"] = {"expires_at": clock() - 1}
        d["access"]["c"] = {"no": "expiry"}
        d["rotated"]["r"] = {"expires_at": clock() - 1}
    data = json.loads(store_path.read_text())
    assert list(data["access"]) == ["a"] and data["rotated"] == {}
    store_path.write_text("{not json")
    assert s.read()["access"] == {}


def test_store_cli_helpers(provider, store_path):
    client = register(provider, client_name="Claude")
    other = register(provider, client_name="Other", redirect_uris=[CLAUDE_REDIRECT_URIS[1]])
    tok, _ = tokens_for(provider, client)
    tokens_for(provider, client)
    listed = provider.store.list_clients()
    assert [c["id"] for c in listed] == [client.client_id[:8], other.client_id[:8]]
    assert listed[0]["name"] == "Claude" and listed[0]["redirect_hosts"] == ["claude.ai"]
    assert listed[0]["active_grants"] == 2 and listed[1]["active_grants"] == 0
    assert listed[0]["created_at"].endswith("Z")
    dump = json.dumps(listed)
    assert client.client_secret not in dump and client.client_id not in dump

    assert provider.store.delete_client("short") is None
    assert provider.store.delete_client(client.client_id[:8]) == {"client": client.client_id[:8], "grants": 2}
    assert run(provider.get_client, client.client_id) is None
    assert run(provider.load_access_token, tok.access_token) is None

    tokens_for(provider, other)
    counts = provider.store.revoke_all()
    assert counts == {"codes": 0, "access": 1, "refresh": 1}
    assert run(provider.get_client, other.client_id) is not None  # revoke_all does not delete clients


# ---------------------------------------------------------------- audit


def test_audit_fields_are_minimal(provider, audit):
    client = register(provider)
    tok, seen = tokens_for(provider, client)
    rt = run(provider.load_refresh_token, client, tok.refresh_token)
    run(provider.exchange_refresh_token, client, rt, [])
    run(provider.load_refresh_token, client, tok.refresh_token)
    run(provider.authorize, client, params(pkce()[1]))
    with pytest.raises(AuthorizeError):
        run(provider.authorize, client, params(pkce()[1], resource=None))
    assert {"oauth.register", "oauth.consent_pending", "oauth.consent_approved", "oauth.token_issued",
            "oauth.token_refreshed", "oauth.refresh_reuse", "oauth.authorize_rejected"} <= set(audit.events())
    blob = json.dumps(audit.records)
    for rec in audit.records:
        assert set(rec) <= set(AUDIT_FIELDS)
        assert len(rec.get("client", "")) <= 8
    for value in (tok.access_token, tok.refresh_token, seen["code"], seen["wait"], seen["csrf"], seen["state"],
                  seen["challenge"], client.client_id, client.client_secret):
        assert value not in blob


def test_audit_failure_fails_closed(store_path, clock):
    def broken(**_):
        raise RuntimeError("sealed log unavailable")

    ok = OAuthProvider(Store(store_path, clock=clock), PUBLIC, clock=clock)
    client = register(ok)
    run(ok.authorize, client, params(pkce()[1]))
    txn, pend = ok.list_pending()[0]
    p = ok.pending[txn]
    bad = OAuthProvider(Store(store_path, clock=clock), PUBLIC, audit=broken, clock=clock)
    bad.pending[txn] = p
    with pytest.raises(RuntimeError):
        bad.complete_consent(txn, pend["csrf"], True)
    assert bad.results == {}  # the code is delivered to nobody


class FailingOnce:
    """Audit hook that fails (like AuditUnavailable with age down) on the requested events, once."""

    def __init__(self, *events):
        self.events, self.records = set(events), []

    def __call__(self, **fields):
        if fields.get("event") in self.events:
            self.events.discard(fields["event"])
            raise RuntimeError("oauth audit record could not be sealed")
        self.records.append(fields)


def test_seal_failure_during_refresh_keeps_the_old_refresh_usable(store_path, clock):
    """If the "token_refreshed" seal fails, NOTHING of the rotation is saved: claude.ai's retry with the same
    refresh works (before, the refresh was already in `rotated`, the retry looked like reuse and revoked
    everything)."""
    hook = FailingOnce("oauth.token_refreshed")
    provider = OAuthProvider(Store(store_path, clock=clock), PUBLIC, audit=hook, clock=clock)
    client = register(provider)
    tok, _ = tokens_for(provider, client)
    before = json.loads(store_path.read_text())
    rt = run(provider.load_refresh_token, client, tok.refresh_token)
    with pytest.raises(RuntimeError):
        run(provider.exchange_refresh_token, client, rt, [])
    assert json.loads(store_path.read_text()) == before                    # no rotation and no new tokens
    assert run(provider.load_access_token, tok.access_token) is not None   # the previous access token still works
    retry = run(provider.load_refresh_token, client, tok.refresh_token)
    tok2 = run(provider.exchange_refresh_token, client, retry, [])
    assert run(provider.load_access_token, tok2.access_token) is not None
    assert "oauth.refresh_reuse" not in [r["event"] for r in hook.records]


def test_seal_failure_during_code_exchange_keeps_the_code_usable(store_path, clock):
    hook = FailingOnce("oauth.token_issued")
    provider = OAuthProvider(Store(store_path, clock=clock), PUBLIC, audit=hook, clock=clock)
    client = register(provider)
    code, _ = approve(provider, client)
    ac = run(provider.load_authorization_code, client, code)
    with pytest.raises(RuntimeError):
        run(provider.exchange_authorization_code, client, ac)
    data = json.loads(store_path.read_text())
    assert data["access"] == {} and data["refresh"] == {} and data["spent_codes"] == {}
    tok = run(provider.exchange_authorization_code, client, run(provider.load_authorization_code, client, code))
    assert run(provider.load_access_token, tok.access_token) is not None
    assert "oauth.code_reuse" not in [r["event"] for r in hook.records]


def test_seal_failure_during_registration_and_approval_stores_nothing(store_path, clock):
    hook = FailingOnce("oauth.register", "oauth.consent_approved")
    provider = OAuthProvider(Store(store_path, clock=clock), PUBLIC, audit=hook, clock=clock)
    info = client_info()
    with pytest.raises(RuntimeError):
        run(provider.register_client, info)
    assert run(provider.get_client, info.client_id) is None
    client = register(provider)
    run(provider.authorize, client, params(pkce()[1]))
    txn, pend = provider.list_pending()[0]
    with pytest.raises(RuntimeError):
        provider.complete_consent(txn, pend["csrf"], True)
    assert json.loads(store_path.read_text())["codes"] == {} and provider.results == {}


def test_store_keeps_no_usage_timeline(provider, clock, store_path):
    """oauth.json must not reveal when the connector was used: refreshes at +1 h, +2 h, +5 h, +9 h and +26 h leave
    rotated hashes with ONE shared expiry (the grant's), a refresh expiring on a multiple of a day and the client's
    creation time per day."""
    client = register(provider)
    tok, _ = tokens_for(provider, client)
    refresh = tok.refresh_token
    start = clock()
    for hours in (1, 2, 5, 9, 26):
        clock.now = start + hours * 3600 + 17
        refresh = run(provider.exchange_refresh_token, client, run(provider.load_refresh_token, client, refresh),
                      []).refresh_token
    data = json.loads(store_path.read_text())
    rotated = [v["expires_at"] for v in data["rotated"].values()]
    assert len(rotated) == 5 and len(set(rotated)) == 1 and rotated[0] % 86400 == 0
    (live,) = data["refresh"].values()
    assert live["expires_at"] == rotated[0]                          # the same: the grant's
    assert data["clients"][client.client_id]["created_at"] % 86400 == 0
    assert data["clients"][client.client_id]["granted"] is True
    # Reuse detection still works with the grant's expiry.
    assert run(provider.load_refresh_token, client, tok.refresh_token) is None
    assert run(provider.load_refresh_token, client, refresh) is None


def test_planted_or_orphan_tokens_are_refused(provider, clock):
    """An entry written by hand into oauth.json (far expiry, or for a client that does not exist) does not work."""
    client = register(provider)
    tok, _ = tokens_for(provider, client)
    planted, orphan = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    with provider.store.edit() as d:
        base = {"scopes": [SCOPE], "resource": RESOURCE, "grant": "g"}
        d["access"][oauth.h(planted)] = {**base, "client_id": client.client_id, "expires_at": clock() + 10 * 86400}
        d["access"][oauth.h(orphan)] = {**base, "client_id": "nobody", "expires_at": clock() + 600}
        d["refresh"][oauth.h(planted)] = {**base, "client_id": client.client_id, "expires_at": clock() + 400 * 86400}
    assert run(provider.load_access_token, planted) is None
    assert run(provider.load_access_token, orphan) is None
    assert run(provider.load_refresh_token, client, planted) is None
    assert run(provider.load_access_token, tok.access_token) is not None
    provider.store.delete_client(client.client_id)
    assert run(provider.load_access_token, tok.access_token) is None


def test_wait_known_has_no_side_effects(provider, clock):
    client = register(provider)
    url = run(provider.authorize, client, params(pkce()[1]))
    wait = wait_token(url)
    assert provider.wait_known(wait) and not provider.wait_known("nope") and not provider.wait_known("")
    txn, pend = provider.list_pending()[0]
    provider.complete_consent(txn, pend["csrf"], True)
    assert provider.wait_known(wait) and provider.wait_known(wait)      # does not consume the decision
    assert provider.poll_decision(wait)[0] == "done" and not provider.wait_known(wait)


def test_constructor_validation(store_path):
    s = Store(store_path)
    with pytest.raises(ValueError):
        OAuthProvider(s, "http://diego-os.example.ts.net")
    with pytest.raises(ValueError):
        OAuthProvider(s, PUBLIC, allowed_redirect_uris=["http://127.0.0.1/cb"])
    with pytest.raises(ValueError):
        OAuthProvider(s, PUBLIC, allowed_redirect_uris=[])
    p = OAuthProvider(s, PUBLIC + "/")
    assert p.resource_url == RESOURCE and p.scope == "diego-os.read"


# ---------------------------------------------------------------- HTTP flow with the SDK routes


def http_app(provider: OAuthProvider) -> Starlette:
    routes = create_auth_routes(
        provider, AnyHttpUrl(PUBLIC),
        client_registration_options=ClientRegistrationOptions(enabled=True, valid_scopes=[SCOPE],
                                                              default_scopes=[SCOPE]),
        revocation_options=RevocationOptions(enabled=True))

    async def pending(request: Request):
        ref, wait = consent.wait_from_headers(request.headers, request.scope["query_string"])
        return consent.pending_page(provider, ref, wait, "https://approve.example/", "Diego OS MCP")

    # Like the public port: the wait token is taken out of the URL and kept in a cookie of this browser.
    return consent.WaitCookie(Starlette(routes=[*routes, Route("/pending", pending, methods=["GET"])]),
                              PUBLIC, 900)


def test_http_flow_through_sdk_routes(provider, audit):
    http = TestClient(http_app(provider), base_url="https://diego-os.example.ts.net", follow_redirects=False)
    bad = http.post("/register", json={"redirect_uris": ["https://evil.example/cb"], "client_name": "x"})
    assert bad.status_code == 400 and bad.json()["error"] == "invalid_redirect_uri"

    reg = http.post("/register", json={"redirect_uris": [CB], "client_name": "Claude",
                                       "token_endpoint_auth_method": "client_secret_post",
                                       "grant_types": ["authorization_code", "refresh_token"],
                                       "response_types": ["code"], "logo_uri": "https://evil.example/l.png"})
    assert reg.status_code == 201, reg.text
    creds = reg.json()
    assert creds["scope"] == SCOPE and "logo_uri" not in creds

    verifier, challenge = pkce()
    query = {"client_id": creds["client_id"], "redirect_uri": CB, "response_type": "code", "code_challenge": challenge,
             "code_challenge_method": "S256", "state": "abc", "scope": SCOPE}
    wrong = http.get("/authorize", params={**query, "resource": PUBLIC})
    assert wrong.status_code == 302 and "error=invalid_target" in wrong.headers["location"]

    r = http.get("/authorize", params={**query, "resource": RESOURCE})
    assert r.status_code == 302
    pending_path = r.headers["location"].removeprefix(PUBLIC)
    assert pending_path.startswith("/pending?") and "code=" not in pending_path and "w=" not in pending_path
    assert http.get(pending_path).status_code == 200
    txn, pend = provider.list_pending()[0]
    provider.complete_consent(txn, pend["csrf"], True, approved_by="Chere3@github")
    done = http.get(pending_path)
    assert done.status_code == 302
    q = parse_qs(urlsplit(done.headers["location"]).query)
    assert done.headers["location"].startswith(CB) and q["state"] == ["abc"]
    assert http.get(pending_path).status_code == 410

    form = {"grant_type": "authorization_code", "code": q["code"][0], "redirect_uri": CB, "code_verifier": verifier,
            "client_id": creds["client_id"], "client_secret": creds["client_secret"], "resource": RESOURCE}
    tok = http.post("/token", data=form)
    assert tok.status_code == 200, tok.text
    t1 = tok.json()
    assert http.post("/token", data=form).json()["error"] == "invalid_grant"  # single-use code
    # ...and that reuse revoked the grant it issued.
    assert run(provider.load_access_token, t1["access_token"]) is None

    # Another approval to test refresh + reuse over HTTP.
    verifier, challenge = pkce()
    r = http.get("/authorize", params={**query, "code_challenge": challenge, "resource": RESOURCE})
    pending_path = r.headers["location"].removeprefix(PUBLIC)
    txn, pend = provider.list_pending()[0]
    provider.complete_consent(txn, pend["csrf"], True)
    code = parse_qs(urlsplit(http.get(pending_path).headers["location"]).query)["code"][0]
    t1 = http.post("/token", data={**form, "code": code, "code_verifier": verifier}).json()
    refresh = {"grant_type": "refresh_token", "refresh_token": t1["refresh_token"], "client_id": creds["client_id"],
               "client_secret": creds["client_secret"], "resource": RESOURCE}
    t2 = http.post("/token", data=refresh)
    assert t2.status_code == 200, t2.text
    t2 = t2.json()
    again = http.post("/token", data=refresh)
    assert again.status_code == 400 and again.json()["error"] == "invalid_grant"
    assert run(provider.load_access_token, t2["access_token"]) is None
    assert http.post("/token", data={**refresh, "refresh_token": t2["refresh_token"]}).status_code == 400

    wrong_secret = http.post("/token", data={**refresh, "client_secret": "0" * 64})
    assert wrong_secret.status_code == 401
    assert "oauth.refresh_reuse" in audit.events() and "oauth.code_reuse" in audit.events()


# ---------------------------------------------------------------- second review


def test_rotated_refresh_hashes_are_bounded_per_grant(provider, store_path, audit):
    """F7: every rotation leaves the old refresh's hash to detect its reuse; without a cap, oauth.json grew without
    bound (one refresh per hour for 30 days -> 720 hashes per grant). The 32 most recent are kept."""
    client = register(provider)
    tok, _ = tokens_for(provider, client)
    other, _ = tokens_for(provider, client)                             # another grant: left alone
    other_rt = run(provider.load_refresh_token, client, other.refresh_token)
    run(provider.exchange_refresh_token, client, other_rt, [])
    history = [tok.refresh_token]
    for _ in range(oauth.MAX_ROTATED_PER_GRANT + 8):
        rt = run(provider.load_refresh_token, client, history[-1])
        history.append(run(provider.exchange_refresh_token, client, rt, []).refresh_token)
    data = json.loads(store_path.read_text())
    grant = data["refresh"][oauth.h(history[-1])]["grant"]
    mine = [k for k, v in data["rotated"].items() if v["grant"] == grant]
    assert len(mine) == oauth.MAX_ROTATED_PER_GRANT
    assert mine == [oauth.h(t) for t in history[-1 - oauth.MAX_ROTATED_PER_GRANT:-1]]   # the most recent
    assert len(data["rotated"]) == oauth.MAX_ROTATED_PER_GRANT + 1                       # + the other grant's
    # The oldest is no longer recognized as reuse (it is just invalid); a recent one does revoke the grant.
    assert run(provider.load_refresh_token, client, history[0]) is None
    assert "oauth.refresh_reuse" not in audit.events()
    assert run(provider.load_refresh_token, client, history[-2]) is None
    assert "oauth.refresh_reuse" in audit.events()
    assert run(provider.load_refresh_token, client, history[-1]) is None                # grant revoked


def test_store_and_seal_never_run_on_the_event_loop(store_path, clock):
    """SEAL-LOOP-7: every async provider method runs its body (store flock + seal) in a worker thread; before, age
    (ms, up to 10 s if it hangs) and the flock blocked ALL connections."""
    import asyncio

    on_loop: list[tuple[str, bool]] = []

    def hook(**fields):
        on_loop.append((fields["event"], _loop_here()))

    real_locked = Store._locked

    def locked(self, exclusive):
        on_loop.append(("flock", _loop_here()))
        return real_locked(self, exclusive)

    provider = OAuthProvider(Store(store_path, clock=clock), PUBLIC, audit=hook, clock=clock)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(Store, "_locked", locked)

        async def flow():
            info = client_info()
            await provider.register_client(info)
            client = await provider.get_client(info.client_id)
            await provider.authorize(client, params(pkce()[1]))
            with pytest.raises(AuthorizeError):
                await provider.authorize(client, params(pkce()[1], resource=None))
            # The sync parts, as the approval page calls them: in a thread.
            txn, pend = (await anyio.to_thread.run_sync(provider.list_pending))[-1]
            url = await anyio.to_thread.run_sync(provider.complete_consent, txn, pend["csrf"], True)
            code = parse_qs(urlsplit(url).query)["code"][0]
            ac = await provider.load_authorization_code(client, code)
            tok = await provider.exchange_authorization_code(client, ac)
            assert await provider.load_access_token(tok.access_token)
            rt = await provider.load_refresh_token(client, tok.refresh_token)
            tok2 = await provider.exchange_refresh_token(client, rt, [])
            await provider.revoke_token(await provider.load_access_token(tok2.access_token))
            assert await provider.load_refresh_token(client, tok.refresh_token) is None   # reuso

        asyncio.run(flow())
    events = {e for e, _ in on_loop}
    assert {"flock", "oauth.register", "oauth.consent_pending", "oauth.authorize_rejected", "oauth.consent_approved",
            "oauth.token_issued", "oauth.token_refreshed", "oauth.refresh_reuse", "oauth.revoke"} <= events
    assert [e for e, loop in on_loop if loop] == []


def _loop_here() -> bool:
    import asyncio

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def test_a_store_lock_held_by_the_cli_does_not_stall_the_event_loop(provider, store_path):
    """The CLI (another process) takes the store's exclusive flock: while it holds it, the provider waits in a
    thread and the loop keeps serving (before, load_access_token waited for the flock ON the loop). Once released,
    everything continues: no deadlock."""
    import fcntl

    client = register(provider)
    tok, _ = tokens_for(provider, client)
    lock_path = store_path.with_name(store_path.name + ".lock")

    async def main():
        ticks = 0
        result: list = []

        async def ticker():
            nonlocal ticks
            while True:
                ticks += 1
                await anyio.sleep(0.01)

        fd = os.open(lock_path, os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            async with anyio.create_task_group() as tg:
                tg.start_soon(ticker)

                async def load():
                    result.append(await provider.load_access_token(tok.access_token))

                tg.start_soon(load)
                await anyio.sleep(0.3)
                assert ticks >= 10 and result == []          # the loop runs; the read waits for the flock
                fcntl.flock(fd, fcntl.LOCK_UN)
                with anyio.fail_after(5):
                    while not result:
                        await anyio.sleep(0.01)
                tg.cancel_scope.cancel()
        finally:
            os.close(fd)
        return result

    assert anyio.run(main)[0] is not None
