"""Diego OS remote MCP for claude.ai: replaces the "Hermes MCP" and "Proton MCP" connectors.

Same shape as hermes-mcp/proton-mcp (one process, two ports, both on 127.0.0.1), hardened:

- Public port (server.port, 18799): MCP over streamable HTTP + OAuth 2.1 (remote/oauth.py) + /pending + /health.
  Published by Tailscale Funnel on its own node (TLS terminates on that node). Nothing else is reachable without a
  token.
- Approval port (consent.port, 18798): remote/consent.py, published ONLY with `tailscale serve` (tailnet).
  Pending requests live in memory: both ports must be in the same process.

Tools: the 8 native ones (dos_reader role, read-only) and the gateway filtered by the namespace allowlist in
deploy/remote.toml, published as <namespace>__<tool> (claude.ai does not accept dots). No write exists here: the
gateway's publication rule stays the same.

Records nobody else can read:
- One audit log SEALED with age (<state_dir>/remote-audit.sealed) to public keys whose private key is not on this
  server, PINNED by fingerprint (server.audit_recipient_sha256): OAuth events (registration, approval, issuance,
  reuse, revocation), every tool call (tool, result, duration, 8-character client_id prefix) and the limits hit.
  Never arguments, results, tokens, codes or query strings. Without valid, pinned recipients it does NOT start.
- AuditSink coalesces what unauthenticated traffic generates (COALESCED_EVENTS: the first per event, reason and,
  when it applies, authenticated client, per 60 s window, plus ONE audit.coalesced record with the count): nobody
  on the internet can multiply the seals. What changes the security of an approved or authenticated client (issue,
  refresh, revoke, approve, deny, reuse) is sealed one by one and inside the store transaction.
- No `age` runs on the event loop: the OAuth provider runs store + seal in threads, as do the approval page,
  /pending, the limits and the audit log check before every call.
- No clear-text log with data: access log off; nothing from mcp/uvicorn below WARNING; and from third parties only
  level, logger, function:line and the exception class come out (their messages and tracebacks could carry
  arguments, results or query strings). The OAuth store keeps only hashes of codes and tokens.

Public port, on top of the SDK:
- security headers on every response; exact Host (421);
- a body only on POST to the routes that use one (the rest is refused without reading it), at most 256 KiB, also
  when chunked (413), and complete within BODY_TIMEOUT_SECONDS (408). Every refusal closes the connection
  (Connection: close): a slow client does not hold a limit_concurrency slot;
- limits (429): /register global; /authorize, /token and /revoke per registered client (and authenticated on
  /token and /revoke) plus ONE shared window for anonymous or unknown callers; /pending per waiting browser (its
  cookie) plus a shared one. This way nobody on the internet can exhaust the refresh of the connected connector;
- per-OAuth-client call limit (JSON-RPC error);
- header deadline (HEADER_TIMEOUT_SECONDS) on both ports: a connection that does not complete its request headers
  in 10 s is closed (when opened and on every keep-alive reuse). Without this, uvicorn waited forever for anyone
  sending headers byte by byte (or nothing);
- bounded MCP sessions (SessionGuard): only an `initialize` creates a session, at most MAX_SESSIONS_PER_CLIENT per
  client and MAX_SESSIONS in total (the oldest is closed), and they expire after SESSION_IDLE_SECONDS unused;
- the SDK's DNS-rebinding protection with the public host and 127.0.0.1/localhost:<port>.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import functools
import json
import logging
import os
import secrets
import signal
import socket
import stat
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import parse_qsl, unquote, urlsplit

import anyio
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings
from mcp.shared.exceptions import MCPError
from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .. import config as dos_config
from .. import db, landlock
from ..gateway import ConfigError, Gateway, attest, load_gateway
from ..gateway.store import AuditLog
from ..mcp_server import AUDIT_UNAVAILABLE, RATE_LIMITED, TOOL_NAMES, DiegoOSServer, create_server
from ..sealed_log import (
    RECIPIENTS_NOT_PINNED,
    SealedLog,
    check_recipients,
    private_dir,
    recipient_fingerprints,
)
from ..secrets import SecretUnavailable, go_offline, prefetch, stop_op_daemon
from . import settings
from .consent import (
    PENDING_HEADERS,
    HostTables,
    PeerUid,
    SecurityHeaders,
    WaitCookie,
    build_consent_app,
    host_tables_from_env,
    pending_page,
    wait_from_headers,
)
from .limits import AuditCoalescer, CoalesceKey, SlidingWindow
from .oauth import AUDIT_FIELDS, CODE_TTL, SCOPE, OAuthProvider, Store, h
from .settings import RemoteConfig, RemoteConfigError

LOG = logging.getLogger("diego_os.remote")
PRODUCT = "Diego OS MCP"
EXIT_CONFIG = 78  # EX_CONFIG: the unit does not retry (RestartPreventExitStatus=78)
PUBLIC_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}
# Unauthenticated endpoints with their own limit (each its own window; inside, one key per client).
OAUTH_LIMITED = {"/register": "register", "/authorize": "authorize", "/token": "token", "/revoke": "revoke"}
PENDING_PATH = "/pending"
# The only public-port routes that accept a body (POST). Any other body is refused without reading it.
PUBLIC_BODY_PATHS = frozenset({"/register", "/authorize", "/token", "/revoke", "/mcp"})
CONSENT_BODY_PATHS = frozenset({"/decide"})
CONSENT_MAX_BODY = 8 * 1024
BODYLESS_METHODS = frozenset({"GET", "HEAD", "DELETE", "OPTIONS"})
# The whole body (<= 256 KiB) within 5 s: claude.ai sends a few KiB; a trickling client does not hold the connection.
BODY_TIMEOUT_SECONDS = 5.0
CLOSE = {"Connection": "close"}
# MCP sessions (stateful streamable HTTP, like hermes-mcp/proton-mcp with claude.ai).
SESSION_IDLE_SECONDS = 1800
MAX_SESSIONS_PER_CLIENT = 8
MAX_SESSIONS = 64
# Concurrent connections per port (uvicorn also counts those still sending a body). MemoryMax bounds the rest.
PUBLIC_CONCURRENCY = 512
CONSENT_CONCURRENCY = 32
PREWARM_DELAY_SECONDS = 1.0
# Each request's complete headers within 10 s (when the connection opens and on every keep-alive reuse).
HEADER_TIMEOUT_SECONDS = 10.0
# Unauthenticated events that get coalesced (see AuditSink). Everything else is sealed one by one.
COALESCED_EVENTS = frozenset({
    "oauth.consent_pending", "oauth.consent_superseded", "oauth.consent_expired", "oauth.register",
    "oauth.register_rejected", "oauth.client_evicted", "oauth.authorize_rejected", "oauth.consent_refused",
    "remote.rate_limited"})
# Of these, the ones that carry the client in the key (only registered or authenticated clients: tool_calls, /token
# and /revoke with a secret, /authorize from a registered client). The rest get one "anonymous" key per event and
# reason.
CLIENT_KEYED_EVENTS = frozenset({"remote.rate_limited"})
COALESCE_WINDOW_SECONDS = 60.0
AUDIT_SWEEP_SECONDS = 15.0


class StartupError(RuntimeError):
    """The service must not start. The message carries short reasons, never secrets."""


class AuditUnavailable(RuntimeError):
    """An OAuth event could not be sealed: the operation fails (fail closed)."""


# ------------------------------------------------------------------------------------------------ logging

class RedactingFormatter(logging.Formatter):
    """One line per record. From third parties (mcp, uvicorn, starlette…) NEVER the message or the traceback: they
    could carry arguments, results, headers or query strings. Only level, logger, function:line and the exception
    class. Own messages (diego_os.remote) are fixed texts with short reasons."""

    def format(self, record: logging.LogRecord) -> str:
        own = record.name == LOG.name or record.name.startswith(LOG.name + ".")
        text = record.getMessage() if own else "(message withheld)"
        text = " ".join(text.split())  # a single line in the journal
        exc = record.exc_info[0].__name__ if record.exc_info and record.exc_info[0] else ""
        return (f"{record.levelname} {record.name} {record.funcName}:{record.lineno} {text}"
                + (f" [{exc}]" if exc else ""))


def configure_logging(stream: Any = None) -> logging.Handler:
    """Root at WARNING with the formatter that withholds third-party messages; uvicorn access log off; Python
    warnings go through the same filter. Returns the handler (the tests use it)."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(RedactingFormatter())
    root.addHandler(handler)
    root.setLevel(logging.WARNING)
    for name in ("mcp", "uvicorn", "uvicorn.error", "uvicorn.asgi", "starlette", "httpx", "httpcore", "anyio",
                 "asyncio", "py.warnings"):
        logger = logging.getLogger(name)
        logger.handlers = []
        logger.propagate = True
        logger.setLevel(logging.WARNING)
    access = logging.getLogger("uvicorn.access")
    access.handlers, access.propagate, access.disabled = [], False, True
    LOG.setLevel(logging.INFO)
    logging.captureWarnings(True)
    return handler


# ------------------------------------------------------------------------------------------------ audit log

def _now() -> str:
    return datetime.now(dos_config.TZ).isoformat(timespec="milliseconds")


def remote_event(log: SealedLog, event: str, client_id: str | None = None, *, reason: str | None = None) -> bool:
    """The remote's own event, sealed without coalescing (start, stop, CLI actions). Never raises.
    Blocks (age): off the loop."""
    record: dict[str, Any] = {"ts": _now(), "event": event}
    if client_id:
        record["client"] = client_id[:8]
    if reason:
        record["reason"] = reason
    return log.append(record)


class AuditSink:
    """The service's output to the sealed audit log. Everything blocks (age): called from worker threads.

    - Events that change the security of an approved or authenticated client (issue, refresh, revoke, approve,
      deny, reuse…): one by one. From the OAuth provider, inside the store transaction (fail closed).
    - COALESCED_EVENTS (what anyone can trigger without authenticating): the first per key (event, reason and, for
      CLIENT_KEYED_EVENTS, client) and 60 s window is sealed; the rest are only counted and come out as ONE record
      {"event": "audit.coalesced", "reason": "<event>[:<reason>]", "count": n[, "client"]} when the window closes:
      when the key shows up again, in serve()'s periodic sweep, or on shutdown. A counted one also fails closed if
      the audit log is unavailable (a client registration does not go through without the audit log)."""

    def __init__(self, log: SealedLog, coalescer: AuditCoalescer | None = None):
        self.log = log
        self.coalescer = coalescer or AuditCoalescer(COALESCE_WINDOW_SECONDS)

    def oauth_hook(self, **fields: Any) -> None:
        """OAuthProvider hook: {ts, event, client, ref, by, reason}. If it is not sealed (or, when coalesced, if the
        audit log is unavailable), AuditUnavailable: the OAuth operation fails (registration, approval, issuance…)."""
        record: dict[str, Any] = {"ts": _now()}
        record.update({k: str(v) for k, v in fields.items() if k in AUDIT_FIELDS and v is not None})
        if not self._emit(record):
            raise AuditUnavailable("oauth audit record could not be sealed")

    def event(self, event: str, client_id: str | None = None, *, reason: str | None = None) -> bool:
        """Own event (limit hit…), coalesced when it applies. Never raises."""
        record: dict[str, Any] = {"ts": _now(), "event": event}
        if client_id:
            record["client"] = client_id[:8]
        if reason:
            record["reason"] = reason
        try:
            return self._emit(record)
        except Exception:  # noqa: BLE001 - an informational event never breaks the request
            return False

    def flush(self, *, everything: bool = False) -> bool:
        """Seals the summaries of closed windows (all of them, with everything=True, on shutdown)."""
        return self._summaries(self.coalescer.due(everything=everything))

    def _emit(self, record: dict[str, Any]) -> bool:
        event = str(record.get("event", ""))
        if event not in COALESCED_EVENTS:
            return self.log.append(record)
        client = str(record.get("client", "")) if event in CLIENT_KEYED_EVENTS else ""
        key: CoalesceKey = (event, str(record.get("reason", "")), client)
        first, closed = self.coalescer.note(key)
        self._summaries(closed)
        if first:
            return self.log.append(record)
        return self.log.available

    def _summaries(self, closed: list[tuple[CoalesceKey, int]]) -> bool:
        ok = True
        for (event, reason, client), count in closed:
            record: dict[str, Any] = {"ts": _now(), "event": "audit.coalesced",
                                      "reason": f"{event}:{reason}" if reason else event, "count": count}
            if client:
                record["client"] = client
            ok = self.log.append(record) and ok
        return ok


# ------------------------------------------------------------------------------------------------ middlewares

def _refuse(text: str, status: int, headers: Mapping[str, str] | None = None) -> Response:
    """Refusal that also closes the connection: the client does not keep a limit_concurrency slot."""
    return PlainTextResponse(text, status_code=status, headers={**CLOSE, **(headers or {})})


class HostGuard:
    """Only the expected Hosts (the public one and loopback:<port>); any other -> 421 without touching the app."""

    def __init__(self, app: ASGIApp, allowed: list[str]):
        self.app, self.allowed = app, frozenset(h.lower() for h in allowed)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and Headers(scope=scope).get("host", "").strip().lower() not in self.allowed:
            await _refuse("misdirected request", 421)(scope, receive, send)
            return
        await self.app(scope, receive, send)


class BodyLimit:
    """Before the app:
    - GET/HEAD/DELETE/OPTIONS pass without reading anything; if they declare a body -> 400;
    - only POST to one of `paths` may carry a body (another method -> 405, another route -> 404, without reading
      it);
    - the body is read in full: more than max_bytes (declared or chunked) -> 413; if it does not arrive whole
      within `timeout` -> 408. The app receives the body already read.
    Every refusal carries Connection: close (uvicorn closes the connection even if body is still pending)."""

    def __init__(self, app: ASGIApp, max_bytes: int, paths: frozenset[str] = PUBLIC_BODY_PATHS,
                 timeout: float = BODY_TIMEOUT_SECONDS):
        self.app, self.max_bytes, self.paths, self.timeout = app, max_bytes, paths, timeout

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        declared = headers.get("content-length")
        chunked = "chunked" in headers.get("transfer-encoding", "").lower()
        if declared is not None and not declared.strip().isdigit():
            await _refuse("bad request", 400)(scope, receive, send)
            return
        method = scope.get("method", "GET")
        if method in BODYLESS_METHODS:
            if chunked or (declared is not None and int(declared) > 0):
                await _refuse("bad request", 400)(scope, receive, send)
                return
            await self.app(scope, receive, send)
            return
        if method != "POST":
            await _refuse("method not allowed", 405)(scope, receive, send)
            return
        if scope.get("path") not in self.paths:
            await _refuse("not found", 404)(scope, receive, send)
            return
        if declared is not None and int(declared) > self.max_bytes:
            await _refuse("request body too large", 413)(scope, receive, send)
            return
        body = bytearray()
        try:
            with anyio.fail_after(self.timeout):
                while True:
                    message = await receive()
                    if message["type"] != "http.request":
                        return  # the client left before it finished sending
                    body += message.get("body", b"")
                    if len(body) > self.max_bytes:
                        await _refuse("request body too large", 413)(scope, receive, send)
                        return
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            await _refuse("request timeout", 408)(scope, receive, send)
            return
        await self.app(scope, _replay(bytes(body), receive), send)


def _replay(body: bytes, receive: Receive) -> Receive:
    """receive that first delivers the already-read body (once) and then falls through to the original (disconnect)."""
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


def _pending_limited() -> Response:
    """429 for /pending that retries by itself (without this the browser would stop waiting for the approval)."""
    body = ("<!doctype html><html lang=en><meta charset=utf-8><meta http-equiv=refresh content=10>"
            f"<title>{PRODUCT}</title><p>Too many requests; retrying in 10 s.")
    return HTMLResponse(body, status_code=429, headers={**PENDING_HEADERS, **CLOSE, "Retry-After": "10"})


# (window key, client_id if the key belongs to a client). The anonymous key is shared by everyone else.
Bucket = tuple[str, str | None]


class RateLimit:
    """One window per unauthenticated OAuth endpoint and another for /pending; inside, one key per client
    (`bucket(endpoint, scope, body)`). Past the limit -> 429 (and Connection: close). Runs AFTER BodyLimit: the body
    is already read and bounded, so the key can come from the form (client_id). bucket (reads the store, with
    flock) and on_refuse (seals) run in worker threads."""

    def __init__(self, app: ASGIApp, limits: Mapping[str, tuple[str, SlidingWindow]],
                 bucket: Callable[[str, Scope, bytes], Bucket], on_refuse: Callable[[str, str | None], Any]):
        self.app, self.limits, self.bucket, self.on_refuse = app, dict(limits), bucket, on_refuse

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        entry = self.limits.get(scope.get("path", "")) if scope["type"] == "http" else None
        if entry is None:
            await self.app(scope, receive, send)
            return
        endpoint, window = entry
        body = b""
        if scope.get("method") == "POST":
            message = await receive()
            body = message.get("body", b"") if message["type"] == "http.request" else b""
            receive = _replay(body, receive) if message["type"] == "http.request" else receive
        try:
            key, client_id = await anyio.to_thread.run_sync(self.bucket, endpoint, scope, body)
        except Exception:  # noqa: BLE001 - a key that could not be computed goes to the anonymous window
            key, client_id = f"{endpoint}:-", None
        allowed, first = window.hit(key)
        if not allowed:
            if first:
                await anyio.to_thread.run_sync(self.on_refuse, endpoint, client_id)
            response = _pending_limited() if endpoint == "pending" else JSONResponse(
                {"error": "temporarily_unavailable", "error_description": "rate limited, try again later"},
                status_code=429, headers={**CLOSE, "Retry-After": "60"})
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


def _form(scope: Scope, body: bytes) -> dict[str, str]:
    """Form fields (POST urlencoded) or query fields (GET). Repeated: the first one. Never raises."""
    text = body.decode("latin-1") if scope.get("method") == "POST" else scope.get("query_string", b"").decode(
        "latin-1")
    out: dict[str, str] = {}
    for key, value in parse_qsl(text, keep_blank_values=True, max_num_fields=32):
        out.setdefault(key, value)
    return out


def _basic_credentials(scope: Scope) -> tuple[str, str] | None:
    value = Headers(scope=scope).get("authorization", "")
    if not value.lower().startswith("basic "):
        return None
    try:
        decoded = base64.b64decode(value[6:].strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    client_id, sep, secret = decoded.partition(":")
    return (unquote(client_id), unquote(secret)) if sep else None


def rate_bucket(provider: OAuthProvider) -> Callable[[str, Scope, bytes], Bucket]:
    """Window key for each limited request:
    - /register: a single one (nothing identifies whoever arrives through Funnel);
    - /authorize: the client_id if registered; otherwise the anonymous one;
    - /token and /revoke: the client_id only if it also authenticates (correct secret, or method none); an attacker
      who knows the client_id but not the secret falls into the anonymous one and cannot exhaust the connector's;
    - /pending: the hash of its cookie's wait token if it is live; otherwise the anonymous one."""

    def bucket(endpoint: str, scope: Scope, body: bytes) -> Bucket:
        anonymous: Bucket = (f"{endpoint}:-", None)
        if endpoint == "register":
            return anonymous
        if endpoint == "pending":
            _, wait = wait_from_headers(Headers(scope=scope), scope.get("query_string", b""))
            return (f"pending:{h(wait)[:24]}", None) if provider.wait_known(wait) else anonymous
        form = _form(scope, body)
        client_id, secret = form.get("client_id", ""), form.get("client_secret")
        if endpoint in ("token", "revoke") and (basic := _basic_credentials(scope)) is not None:
            client_id, secret = basic
        if not client_id or len(client_id) > 64:
            return anonymous
        record = provider.store.read()["clients"].get(client_id)
        if record is None:
            return anonymous
        if endpoint in ("token", "revoke"):
            info = record.get("info") or {}
            expected = info.get("client_secret")
            if expected is not None and not (secret and secrets.compare_digest(expected.encode(), secret.encode())):
                return anonymous
        return f"{endpoint}:{client_id}", client_id

    return bucket


class SessionGuard:
    """In front of the SDK's session manager (mcp 2.0.0 creates and registers the session BEFORE validating the
    request and, without session_idle_timeout, never deletes it):
    - first the SDK's Host/Origin/Content-Type check (DNS rebinding): the SDK runs it AFTER creating the session, so
      a refused request also left a live session behind;
    - a request without Mcp-Session-Id only passes if it is a POST with an `initialize` (anything else -> 400
      without creating anything); those from the protocol's modern era (no sessions) pass as they are;
    - before creating a session: terminated ones (DELETE) that the SDK leaves registered are removed, and if the
      client already has MAX_SESSIONS_PER_CLIENT (or there are MAX_SESSIONS in total) the oldest is closed (the
      client gets 404 on it and, as the protocol says, opens another)."""

    def __init__(self, app: ASGIApp, manager: Any, *, per_client: int = MAX_SESSIONS_PER_CLIENT,
                 total: int = MAX_SESSIONS):
        self.app, self.manager, self.per_client, self.total = app, manager, per_client, total
        self.security = TransportSecurityMiddleware(manager.security_settings)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        refused = await self.security.validate_request(Request(scope), is_post=scope.get("method") == "POST")
        if refused is not None:
            await refused(scope, receive, send)
            return
        headers = Headers(scope=scope)
        version = headers.get("mcp-protocol-version")
        if headers.get("mcp-session-id") is not None or (version is not None
                                                         and version not in HANDSHAKE_PROTOCOL_VERSIONS):
            await self.app(scope, receive, send)
            return
        body = b""
        if scope.get("method") == "POST":
            message = await receive()
            body = message.get("body", b"") if message["type"] == "http.request" else b""
        if not _is_initialize(body):
            await JSONResponse({"jsonrpc": "2.0", "id": None,
                                "error": {"code": -32600, "message": "Bad Request: Missing session ID"}},
                               status_code=400)(scope, receive, send)
            return
        user = scope.get("user")
        client_id = getattr(getattr(user, "access_token", None), "client_id", None)
        await self._make_room(client_id)
        await self.app(scope, _replay(body, receive), send)

    async def _make_room(self, client_id: str | None) -> None:
        instances: dict[str, Any] = self.manager._server_instances
        owners: dict[str, Any] = self.manager._session_owners
        for sid in [sid for sid, t in instances.items() if t.is_terminated]:
            instances.pop(sid, None)
            owners.pop(sid, None)
        mine = [sid for sid in instances if (owners.get(sid) or {}).get("client_id") == client_id]
        victims = mine[:max(0, len(mine) - self.per_client + 1)]
        rest = [sid for sid in instances if sid not in victims]
        victims += rest[:max(0, len(rest) - self.total + 1)]
        for sid in victims:
            transport = instances.pop(sid, None)
            owners.pop(sid, None)
            if transport is not None:
                with contextlib.suppress(Exception):
                    await transport.terminate()


def _is_initialize(body: bytes) -> bool:
    try:
        message = json.loads(body)
    except (ValueError, RecursionError):
        return False
    return isinstance(message, dict) and message.get("method") == "initialize"


def public_hosts(cfg: RemoteConfig) -> list[str]:
    """Hosts accepted on the public port: public_url's (with and without port) and loopback:<port>."""
    parts = urlsplit(cfg.public_url)
    host = (parts.hostname or "").lower()
    return [host, f"{host}:{parts.port or 443}", f"127.0.0.1:{cfg.port}", f"localhost:{cfg.port}"]


def public_origins(cfg: RemoteConfig) -> list[str]:
    parts = urlsplit(cfg.public_url)
    host = (parts.hostname or "").lower()
    origins = [f"https://{host}"] + ([f"https://{host}:{parts.port}"] if parts.port not in (None, 443) else [])
    return origins + [f"http://127.0.0.1:{cfg.port}", f"http://localhost:{cfg.port}"]


class PublicApp:
    """Public port ASGI: SecurityHeaders -> HostGuard -> BodyLimit -> RateLimit -> WaitCookie -> SDK app
    (MCP + OAuth)."""

    def __init__(self, inner: ASGIApp, *, cfg: RemoteConfig, server: DiegoOSServer, gateway: Gateway | None,
                 audit: SealedLog, tool_audit: AuditLog, provider: OAuthProvider, monotonic: Callable[[], float],
                 sink: AuditSink):
        self.inner, self.server, self.gateway, self.audit, self.tool_audit = inner, server, gateway, audit, tool_audit
        self.sink = sink
        limits: dict[str, tuple[str, SlidingWindow]] = {
            path: (key, SlidingWindow(cfg.limits.oauth_per_minute, monotonic)) for path, key in OAUTH_LIMITED.items()}
        limits[PENDING_PATH] = ("pending", SlidingWindow(cfg.limits.pending_per_minute, monotonic))
        app: ASGIApp = WaitCookie(inner, cfg.public_url, cfg.pending_ttl + CODE_TTL)
        app = RateLimit(app, limits, rate_bucket(provider),
                        lambda key, client: sink.event("remote.rate_limited", client, reason=key))
        app = BodyLimit(app, cfg.max_body_bytes)
        app = HostGuard(app, public_hosts(cfg))
        self._app = SecurityHeaders(app, PUBLIC_HEADERS)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self._app(scope, receive, send)


# ------------------------------------------------------------------------------------------------ startup

def _owner_ok(st: os.stat_result) -> bool:
    return st.st_uid in (os.geteuid(), 0)


def path_problem(path: Path, *, private_dir: bool = False) -> str | None:
    """None if only diego (or root) can change `path` and its folder. private_dir: also, nobody else can read it."""
    try:
        st = os.lstat(path)
        parent = os.stat(path.parent)
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unreadable"
    if stat.S_ISLNK(st.st_mode):
        return "symlink"
    if not _owner_ok(st) or not _owner_ok(parent):
        return "foreign_owner"
    if st.st_mode & 0o022 or parent.st_mode & 0o022:
        return "group_or_world_writable"
    if private_dir and (not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o077):
        return "not_private_0700"
    return None


def _nearest_existing(path: Path) -> Path:
    while not path.exists() and path != path.parent:
        path = path.parent
    return path


def startup_problems(cfg: RemoteConfig) -> list[str]:
    """Everything that prevents startup (fail closed). Empty list = may start. No secrets in the reasons."""
    problems: list[str] = []
    if cfg.host != settings.LOOPBACK or cfg.consent_host != settings.LOOPBACK:
        problems.append("bind: host and consent.host must be 127.0.0.1")
    try:
        settings.https_url("public_url", cfg.public_url)
        settings.https_url("approval_url", cfg.approval_url)
    except RemoteConfigError as exc:
        problems.append(f"url: {exc}")
    if not cfg.tailnet_login.strip() or not cfg.approval_url.strip():
        problems.append("consent: tailnet_login and approval_url are required")
    if not cfg.allowed_peers:
        problems.append("consent: allowed_peers is empty (nobody could approve)")
    if not cfg.audit_recipient_sha256:
        problems.append("audit: server.audit_recipient_sha256 is empty (no recipient may be used)")
    reason = check_recipients(cfg.audit_recipients, pinned=cfg.audit_recipient_sha256)
    if reason == RECIPIENTS_NOT_PINNED:
        unpinned = [fp for fp in recipient_fingerprints(cfg.audit_recipients) if fp not in cfg.audit_recipient_sha256]
        problems.append(f"audit: {reason} ({cfg.audit_recipients}): sha256 {', '.join(unpinned)} is not in "
                        "server.audit_recipient_sha256; records could not be sealed")
    elif reason is not None:
        problems.append(f"audit: {reason} ({cfg.audit_recipients}); records could not be sealed")
    for label, path in (("config", cfg.path), ("gateway config", cfg.gateway_config)):
        if (problem := path_problem(path)) is not None:
            problems.append(f"{label}: {problem} ({path})")
    if cfg.state_dir.exists() or cfg.state_dir.is_symlink():
        if (problem := path_problem(cfg.state_dir, private_dir=True)) is not None:
            problems.append(f"state_dir: {problem} ({cfg.state_dir})")
    elif (problem := path_problem(_nearest_existing(cfg.state_dir))) not in (None, "missing"):
        problems.append(f"state_dir parent: {problem} ({cfg.state_dir})")
    cache_dir = cfg.cache_path.parent
    target = cache_dir if cache_dir.exists() else _nearest_existing(cache_dir)
    if (problem := path_problem(target)) not in (None, "missing"):
        problems.append(f"cache_path: {problem} ({cache_dir})")
    return problems


class RemoteApps(NamedTuple):
    app: PublicApp           # public port; .server, .gateway, .audit, .tool_audit and .sink for serve() and the CLI
    consent_app: ASGIApp     # approval port (tailnet)
    provider: OAuthProvider


def build(cfg: RemoteConfig, *, conninfo: str | None = None, clock: Callable[[], float] = time.time,
          monotonic: Callable[[], float] = time.monotonic, consent_peer_uid: PeerUid | None = None,
          consent_host_tables: HostTables | None = None) -> RemoteApps:
    """Builds both ASGI apps and the OAuth provider. StartupError if anything in startup_problems() fails;
    ConfigError if the gateway config is invalid; ValueError if the approval port cannot tell root apart (in the
    unit, without the system view of /proc/net/tcp). conninfo: dos_reader DSN (default: 1Password).
    consent_host_tables: the OpenFile= descriptors (serve()). consent_peer_uid: tests only."""
    problems = startup_problems(cfg)
    if problems:
        raise StartupError("; ".join(problems))
    # ONE instance for everything (OAuth, limits and every call): one lock, one cache and the same pinned fingerprints.
    audit = SealedLog(cfg.audit_path, cfg.audit_recipients, pinned=cfg.audit_recipient_sha256)
    sink = AuditSink(audit, AuditCoalescer(COALESCE_WINDOW_SECONDS, monotonic))
    provider = OAuthProvider(
        Store(cfg.oauth_store, clock=clock), cfg.public_url, resource_url=cfg.resource_url,
        allowed_redirect_uris=cfg.allowed_redirect_uris, access_ttl=cfg.access_ttl, refresh_ttl=cfg.refresh_ttl,
        pending_ttl=cfg.pending_ttl, max_clients=cfg.max_clients, max_pending=cfg.max_pending,
        client_idle_ttl=cfg.client_idle_ttl, audit=sink.oauth_hook, clock=clock)
    # Every tool call goes to the SAME sealed audit log (via=remote, client prefix), through the same (pinned)
    # SealedLog instance.
    tool_audit = AuditLog(cfg.audit_path, via="remote", recipients_path=cfg.audit_recipients)
    tool_audit._log = audit
    gateway = load_gateway(cfg.gateway_config, audit_path=cfg.audit_path, cache_path=cfg.cache_path, via="remote",
                           namespaces=cfg.namespaces)
    try:
        if gateway is not None:
            gateway.audit = tool_audit
        calls = SlidingWindow(cfg.limits.tool_calls_per_minute, monotonic)

        async def call_guard(client_id: str | None) -> None:
            # Fail closed: if the audit log can no longer be sealed (recipients deleted, unsafe or not pinned),
            # there are no unrecorded calls. The check (and its test seal) runs in a thread, never on the loop.
            if not await anyio.to_thread.run_sync(lambda: tool_audit.sealed):
                raise MCPError(AUDIT_UNAVAILABLE, "audit_unavailable: tool calls are refused until the sealed "
                                                  "audit log works again")
            allowed, first = calls.hit(client_id or "-")
            if not allowed:
                if first:
                    await anyio.to_thread.run_sync(partial(sink.event, "remote.rate_limited", client_id,
                                                           reason="tool_calls"))
                raise MCPError(RATE_LIMITED, "rate_limited: too many tool calls per minute; try again shortly")

        auth = AuthSettings(
            issuer_url=cfg.public_url, resource_server_url=cfg.resource_url, required_scopes=[SCOPE],
            validate_token_resource=True,
            client_registration_options=ClientRegistrationOptions(enabled=True, valid_scopes=[SCOPE],
                                                                  default_scopes=[SCOPE]),
            revocation_options=RevocationOptions(enabled=True))
        server = create_server(conninfo if conninfo is not None else db.conninfo("dos_reader"), gateway,
                               name_separator="__", audit=tool_audit, call_guard=call_guard, require_audit=True,
                               auth_server_provider=provider, auth=auth, log_level="WARNING")

        # Public port: the wait page approves NOTHING (it has no form). The wait token comes from this browser's
        # cookie, never from the URL.
        @server.custom_route(PENDING_PATH, methods=["GET"])
        async def pending(request: Request) -> Response:
            ref, wait = wait_from_headers(request.headers, request.scope.get("query_string", b""))
            return await anyio.to_thread.run_sync(pending_page, provider, ref, wait, cfg.approval_url, PRODUCT)

        @server.custom_route("/health", methods=["GET"])
        async def health(request: Request) -> Response:
            return PlainTextResponse("ok")

        inner = server.streamable_http_app(
            host=cfg.host, max_request_body_size=cfg.max_body_bytes,
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True,
                                                         allowed_hosts=public_hosts(cfg),
                                                         allowed_origins=public_origins(cfg)))
        # Bounded sessions: they expire when unused and only an initialize creates one (see SessionGuard).
        manager = server._lowlevel_server.session_manager
        manager.session_idle_timeout = SESSION_IDLE_SECONDS
        manager.max_sessions = MAX_SESSIONS
        manager.asgi_app = SessionGuard(manager.asgi_app, manager)
    except BaseException:
        if gateway is not None:
            gateway.close()
        raise
    peer_check: dict[str, Any] = {}
    if consent_peer_uid is not None:
        peer_check["peer_uid"] = consent_peer_uid
    try:
        consent_inner = build_consent_app(
            provider, cfg.tailnet_login, allowed_peers=cfg.allowed_peers, allowed_hosts=cfg.approval_hosts,
            title=f"{PRODUCT}: approvals",
            description="Read-only access to Diego OS from claude.ai: events, sources and the gateway tools "
                        "(Diego Money, Oral-B, Proton, Alexa, Kasa and Hermes).",
            host_tables=consent_host_tables, clock=monotonic, **peer_check)
    except BaseException:
        if gateway is not None:
            gateway.close()
        raise
    app = PublicApp(inner, cfg=cfg, server=server, gateway=gateway, audit=audit, tool_audit=tool_audit,
                    provider=provider, monotonic=monotonic, sink=sink)
    consent_app = BodyLimit(consent_inner, CONSENT_MAX_BODY, CONSENT_BODY_PATHS)
    return RemoteApps(app, consent_app, provider)


# ------------------------------------------------------------------------------------------------ service

@functools.cache
def header_deadline_protocol(seconds: float = HEADER_TIMEOUT_SECONDS) -> type[asyncio.Protocol]:
    """uvicorn h11 protocol (passed as `http=`) that closes the connection if a request's headers do not arrive
    complete within `seconds`. Armed when the connection opens and every time it waits for a request again
    (keep-alive reuse, or client leftovers after the response); disarmed while the app is handling (BodyLimit bounds
    the body). uvicorn only has timeout_keep_alive, which the first byte cancels: anyone sending headers byte by
    byte (or sending nothing) held the connection forever."""
    import h11
    from uvicorn.protocols.http.h11_impl import H11Protocol

    class HeaderDeadlineProtocol(H11Protocol):
        header_timeout = float(seconds)
        _deadline: asyncio.TimerHandle | None = None

        def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
            super().connection_made(transport)
            self._sync_deadline()

        def handle_events(self) -> None:
            super().handle_events()
            self._sync_deadline()

        def on_response_complete(self) -> None:
            super().on_response_complete()
            self._sync_deadline()

        def connection_lost(self, exc: Exception | None) -> None:
            self._cancel_deadline()
            super().connection_lost(exc)

        def _waiting(self) -> bool:
            """Waiting for headers (or leftovers after responding), with the app not handling anything?"""
            if self.transport is None or self.transport.is_closing():
                return False
            if self.conn.their_state is h11.IDLE:
                return True
            return self.cycle is not None and self.cycle.response_complete

        def _sync_deadline(self) -> None:
            if self._waiting():
                if self._deadline is None:  # not reset on every byte: the deadline is for ALL the headers
                    self._deadline = self.loop.call_later(self.header_timeout, self._on_deadline)
            else:
                self._cancel_deadline()

        def _cancel_deadline(self) -> None:
            if self._deadline is not None:
                self._deadline.cancel()
                self._deadline = None

        def _on_deadline(self) -> None:
            self._deadline = None
            if self._waiting():
                with contextlib.suppress(h11.LocalProtocolError):
                    self.conn.send(h11.ConnectionClosed())
                self.transport.close()

    return HeaderDeadlineProtocol


class ListeningSocket(socket.socket):
    """A listener opened (bind + listen) BEFORE confine(): confine()'s layer denies bind() and listen() to the whole
    tree. asyncio calls listen() again when it starts serving (Server._start_serving); on this socket, already
    listening, that call does nothing."""

    def listen(self, backlog: int = 0, /) -> None:
        return None


LISTEN_BACKLOG = 2048  # uvicorn's


def open_listener(host: str, port: int) -> ListeningSocket:
    """Real bind + listen (before confine()); OSError if the port is taken."""
    sock = ListeningSocket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        socket.socket.listen(sock, LISTEN_BACKLOG)
        sock.set_inheritable(False)
    except BaseException:
        sock.close()
        raise
    return sock


def _uvicorn_server(app: ASGIApp, host: str, port: int, *, sock: socket.socket | None = None, **extra: Any) -> Any:
    """uvicorn.Server without its own signal handling (_run does it for both), without request logs and with a
    header deadline (header_deadline_protocol). sock: an already open listener (open_listener): uvicorn serves there
    instead of doing bind/listen itself (after confine() it could not)."""
    import uvicorn

    extra.setdefault("http", header_deadline_protocol(HEADER_TIMEOUT_SECONDS))

    class Server(uvicorn.Server):
        @contextlib.contextmanager
        def capture_signals(self) -> Iterator[None]:
            # uvicorn installs its handlers and at the end RE-RAISES the signal with the default handler: the process
            # would die before closing the gateway (stdio children) and sealing remote.stop.
            yield

        async def serve(self, sockets: list[socket.socket] | None = None) -> None:
            await super().serve(sockets=sockets if sockets is not None else ([sock] if sock is not None else None))

    return Server(uvicorn.Config(app, host=host, port=port, log_config=None, log_level="warning", access_log=False,
                                 server_header=False, date_header=False, timeout_keep_alive=5,
                                 timeout_graceful_shutdown=5, ws="none", **extra))


async def _run(servers: list[Any], gateway: Gateway | None, sweep: Callable[[], Any] | None = None) -> bool:
    """Runs the servers until SIGTERM/SIGINT (True) or until one stops by itself (False: all of them stop and the
    process exits with an error so systemd restarts it). sweep: every AUDIT_SWEEP_SECONDS, in a thread (seals the
    coalesced audit summaries)."""
    loop = asyncio.get_running_loop()
    signalled = False

    def on_signal() -> None:
        nonlocal signalled
        force = signalled  # second signal: do not wait for open connections
        signalled = True
        for server in servers:
            server.should_exit = True
            server.force_exit = server.force_exit or force

    async def prewarm() -> None:
        # Discovers the remotes in the background: claude.ai's first tools/list no longer waits for
        # proton/hermes/oralb to start. Fails quietly (the listing retries).
        await asyncio.sleep(PREWARM_DELAY_SECONDS)
        try:
            await gateway.ensure_discovered()  # type: ignore[union-attr]
        except Exception as exc:  # noqa: BLE001
            LOG.warning("gateway prewarm failed (%s)", type(exc).__name__)

    async def sweeping() -> None:
        while True:
            await asyncio.sleep(AUDIT_SWEEP_SECONDS)
            try:
                await anyio.to_thread.run_sync(sweep)  # type: ignore[arg-type]
            except Exception as exc:  # noqa: BLE001
                LOG.warning("audit sweep failed (%s)", type(exc).__name__)

    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, on_signal)
    warm = asyncio.create_task(prewarm()) if gateway is not None else None
    swept = asyncio.create_task(sweeping()) if sweep is not None else None
    tasks = [asyncio.create_task(server.serve()) for server in servers]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for server in servers:  # if one stopped by itself, stop them all
            server.should_exit = True
        await asyncio.gather(*tasks)
    finally:
        for task in (warm, swept):
            if task is not None:
                task.cancel()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.remove_signal_handler(sig)
    return signalled


# What the unit's sandbox (ProtectHome=tmpfs + BindReadOnlyPaths list + InaccessiblePaths) must hide. If under
# systemd any of this is visible, the unit is not the hardened one (or something was removed from it): no start.
SANDBOX_HIDDEN_SOCKETS = ("bus", "systemd/private")
# Path sockets of root services (Landlock does not restrict connect() to path UNIX sockets): the main tailscaled's
# LocalAPI (serve/funnel) and the system bus.
SANDBOX_HIDDEN_SYSTEM_SOCKETS = ("/run/tailscale/tailscaled.sock", "/run/dbus/system_bus_socket")
SANDBOX_HIDDEN_PATHS = (".ssh", ".gnupg", ".hermes/.env", ".config/gh", ".local/share/keyrings",
                        ".config/diego-os/tenaz-sshd/ssh_host_ed25519_key", ".local/share/oralb-kpis/session.json",
                        ".local/share/oralb-kpis/discovery.json")


def _socket_reachable(path: Path) -> bool:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(1.0)
        try:
            sock.connect(str(path))
        except OSError:
            return False
    return True


def sandbox_problems(runtime_dir: Path | None = None, home: Path | None = None,
                     system_sockets: tuple[str, ...] = SANDBOX_HIDDEN_SYSTEM_SOCKETS) -> list[str]:
    """Under systemd: the real session bus and the user manager's private socket (StartTransientUnit = escaping the
    sandbox), tailscaled's LocalAPI and the system bus must not accept connections, and the $HOME secrets must not
    be visible."""
    runtime = runtime_dir or Path(f"/run/user/{os.getuid()}")
    problems = [f"sandbox: {runtime / name} is reachable" for name in SANDBOX_HIDDEN_SOCKETS
                if _socket_reachable(runtime / name)]
    problems += [f"sandbox: {path} is reachable" for path in system_sockets if _socket_reachable(Path(path))]
    base = home or dos_config.HOME
    problems += [f"sandbox: {base / rel} is visible" for rel in SANDBOX_HIDDEN_PATHS if os.path.lexists(base / rel)]
    return problems


# ------------------------------------------------------------------------------------------------ network (Landlock)

# TCP ports only `op read` uses, and only at startup: HTTPS to 1Password and DNS over TCP (op is static Go and resolves
# with the /etc/resolv.conf servers; it falls back to TCP if the UDP answer is truncated). The unit's ExecStart allows
# them; the layer confine() adds never does (even if a remote asks for them: that remote has no network, fails closed).
STARTUP_ONLY_TCP = frozenset({53, 443})
# 1Password Connect on loopback (op-connect-pod, since 2026-12-18). A unit that mounts its token (diego-os-api,
# diego-os-location) allows it in its outer layer, ONLY to read secrets at startup; no inner layer ever allows it
# (runtime_tcp_ports removes it, like 443/53).
OP_CONNECT_TCP = 18890
# After the layer: a connect() to 127.0.0.1:443 must fail with EACCES (Landlock), not ECONNREFUSED; and so must
# bind(), listen(), TCP Fast Open, MPTCP, io_uring, UDP and reading the service account token.
CONFINE_PROBE_PORT = 443
CGROUP_ROOT = Path("/sys/fs/cgroup")
STRAY_KILL_SECONDS = 3.0


def remote_gateway_config(cfg: RemoteConfig) -> Any:
    """The gateway config as build() will use it: only the remote.toml namespaces."""
    from ..gateway.config import load as load_gateway_config
    from ..gateway.config import restrict

    return restrict(load_gateway_config(cfg.gateway_config), namespaces=cfg.namespaces, audit_path=cfg.audit_path,
                    cache_path=cfg.cache_path)


def bearer_refs(gcfg: Any) -> dict[str, tuple[str, ...]]:
    """op:// of every enabled HTTP remote in the published namespaces -> the namespaces that use it."""
    out: dict[str, tuple[str, ...]] = {}
    for s in gcfg.servers:
        if s.enabled and s.transport == "http" and s.bearer_op_ref:
            out[s.bearer_op_ref] = (*out.get(s.bearer_op_ref, ()), s.namespace)
    return out


def startup_secret_refs(gcfg: Any) -> list[str]:
    """Every op:// reference this process will read: the dos_reader password (unless an explicit DSN is set, like
    db.conninfo) and the bearer of every enabled HTTP remote in the published namespaces."""
    refs = [] if os.environ.get("DIEGO_OS_DSN_DOS_READER") else [dos_config.OP_REF_DB_PASSWORD["dos_reader"]]
    refs += list(bearer_refs(gcfg))
    return list(dict.fromkeys(refs))


def runtime_tcp_ports(gcfg: Any) -> frozenset[int]:
    """TCP connect() the tree needs AFTER startup: Postgres (same function as gateway/core.py), every enabled HTTP
    remote (its URL's port), what each stdio child declares in its own --connect-tcp and --http-get
    (deploy/launchers; the --http-get ones are used by the readonly_stdio.py helper, not the child: hermes) and each
    imap_proxy's upstream (the Bridge: with "imap-proxy" the proton child has no TCP, the proxy connects, and it
    lives in THIS process). Never STARTUP_ONLY_TCP."""
    ports: set[int] = set(attest.known_tcp_ports(gcfg.servers, strict=True))   # the same one as the probe ports
    if (db_port := db.tcp_port("dos_reader")) is not None:
        ports.add(db_port)
    return frozenset(ports - STARTUP_ONLY_TCP - {OP_CONNECT_TCP})


def hidden_after_startup() -> tuple[str, ...]:
    """What the tree can no longer read after confine(): the 1Password service account token (every secret is
    already in memory; with it the whole vault can be read) and the op config."""
    hidden = [str(dos_config.OP_TOKEN_FILE), str(dos_config.HOME / ".config" / "op")]
    if dos_config.OP_CONNECT_TOKEN_FILE.exists():  # only if the unit mounts it (api, location): just as powerful
        hidden.append(str(dos_config.OP_CONNECT_TOKEN_FILE))
    return tuple(hidden)


def confine_policy(connect: frozenset[int]) -> Any:
    """confine()'s layer: TCP connect() only to `connect`, no bind() or listen() (both listeners are already open),
    no UDP, --scope and the token hidden."""
    ll = landlock.impl()
    return ll.Policy(connect=connect, bind=frozenset(), scope=True, no_udp=True, hide=hidden_after_startup())


def _network_confined(policy: Any) -> bool:
    """Is the layer in effect? Everything the policy denies must fail here, with connect() to 127.0.0.1:443."""
    ll = landlock.impl()
    try:
        ll.verify(policy, probe_port=CONFINE_PROBE_PORT)
    except ll.LandlockError as exc:
        LOG.error("confinement check failed: %s", exc)
        return False
    return True


class NotAlone(RuntimeError):
    """Another process remains in the unit's cgroup (e.g. an `op daemon`) and could not be stopped."""


def _unit_main_process() -> bool:
    """Are we the main process of a systemd unit (INVOCATION_ID and the parent is the manager)? Only then is the
    whole cgroup ours (and killing everything else correct). A `serve` started by hand from another service's shell
    inherits its INVOCATION_ID, but its parent is the shell."""
    if not os.environ.get("INVOCATION_ID"):
        return False
    try:
        return Path(f"/proc/{os.getppid()}/comm").read_text(encoding="ascii").strip() == "systemd"
    except OSError:
        return False


def cgroup_others(proc: Path = Path("/proc"), root: Path = CGROUP_ROOT) -> list[int]:
    """Live PIDs in OUR cgroup (v2) other than this process: from its cgroup.procs or, if /sys/fs/cgroup is not
    visible from here, by walking /proc/*/cgroup. OSError/ValueError/StopIteration if it cannot be determined."""
    mine = (proc / "self" / "cgroup").read_text()
    line = next(line for line in mine.splitlines() if line.startswith("0::"))
    me = os.getpid()
    try:
        pids = [int(p) for p in (root / line[3:].strip().lstrip("/") / "cgroup.procs").read_text().split()]
    except OSError:
        pids = []
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                if (entry / "cgroup").read_text() == mine:
                    pids.append(int(entry.name))
            except OSError:
                continue
    return [pid for pid in pids if pid != me and _alive(pid, proc)]


def _alive(pid: int, proc: Path = Path("/proc")) -> bool:
    try:
        stat_line = (proc / str(pid) / "stat").read_text(encoding="ascii", errors="replace")
    except OSError:
        return False
    return stat_line.rpartition(")")[2].split()[:1] != ["Z"]


def ensure_alone(*, others: Callable[[], list[int]] = cgroup_others, wait: float = STRAY_KILL_SECONDS) -> int:
    """Before the layer (afterwards, --scope does not allow sending signals): every other process in the unit's
    cgroup (the `op daemon` op leaves behind, with network to 1Password and a socket in $XDG_RUNTIME_DIR, even if
    stop_op_daemon did not recognize it) gets SIGKILL. NotAlone if any remains. Returns how many were killed."""
    killed = 0
    for pid in others():
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)
            killed += 1
    deadline = time.monotonic() + wait
    while (left := others()) and time.monotonic() < deadline:
        time.sleep(0.05)
    if left:
        raise NotAlone(f"{len(left)} other process(es) still in this unit's cgroup")
    return killed


def confine(cfg: RemoteConfig, *, alone: bool | None = None) -> frozenset[int]:
    """Before build(), before any thread or child, and with both listeners already open: reads from 1Password EVERY
    secret the process will use (secrets.py in-memory cache), cuts op_read off from 1Password (go_offline), stops
    the `op daemon` op leaves running and, under systemd, kills every other process in the unit's cgroup; then adds
    a Landlock + seccomp layer (confine_policy): TCP connect() only to runtime_tcp_ports (no 443/53), no bind() or
    listen(), no UDP, --scope and the service account token hidden. From here on nothing in the tree talks to
    1Password or the internet. Returns the connect ports.
    - The dos_reader password is required: SecretUnavailable (systemd retries, with growing backoff).
    - An HTTP remote's bearer is not: if it fails AFTER the password was read (the network to 1Password works, so
      the problem is that item), only that namespace stays without a token until the next start; the rest serve.
    - StartupError if the layer is not in effect; NotAlone if another process remains in the cgroup.
    alone: kill whatever remains in the cgroup (default: only if we are a unit's main process)."""
    gcfg = remote_gateway_config(cfg)
    bearers = bearer_refs(gcfg)
    refs = startup_secret_refs(gcfg)
    prefetch([ref for ref in refs if ref not in bearers])
    loaded, missing = len(refs) - len(bearers), []
    for ref, namespaces in bearers.items():
        try:
            prefetch([ref])
            loaded += 1
        except SecretUnavailable:
            missing += namespaces
    go_offline()
    stop_op_daemon()  # before the layer: afterwards, --scope no longer allows signalling it
    if alone is None:
        alone = _unit_main_process()
    if alone:
        try:
            ensure_alone()
        except (OSError, ValueError, StopIteration) as exc:
            raise StartupError(f"cannot read this unit's cgroup ({type(exc).__name__})") from None
    ll = landlock.impl()
    connect = runtime_tcp_ports(gcfg)
    policy = confine_policy(connect)
    try:
        ll.restrict(policy)
    except ll.LandlockError as exc:
        raise StartupError(f"landlock: {exc}") from None
    if not _network_confined(policy):
        raise StartupError("landlock: the layer is not in effect (127.0.0.1:443, bind, listen, fast open, mptcp, "
                           "io_uring, udp or the token did not answer EACCES)")
    if missing:
        LOG.warning("startup secret unavailable for namespace(s) %s: they stay down until the next start",
                    ",".join(sorted(set(missing))))
    LOG.info("network confined: %d secrets preloaded; tcp connect %s; no tcp bind/listen; no udp; scoped; "
             "1password token hidden", loaded, ",".join(map(str, sorted(connect))) or "-")
    return connect


def serve(config_path: Path | str | None = None) -> int:
    """Runs both ports in one process. 0 when stopped by a signal; EXIT_CONFIG if it must not start (config, cannot
    seal, incomplete sandbox under systemd, Landlock not applied, no system view of /proc/net/tcp for the approval
    port); 1 if the database password is missing (1Password down), if another process remains in the cgroup, or if
    a port could not open or went down: systemd retries."""
    configure_logging()
    # The OpenFile= descriptors (/proc/net/tcp{,6} opened OUTSIDE the unit's user namespace), before anything else.
    host_tables = host_tables_from_env()
    if host_tables is not None and not host_tables.sees_root():
        LOG.warning("the host view of /proc/net/tcp shows no root-owned socket: approvals will be refused")
    if os.environ.get("INVOCATION_ID") and (problems := sandbox_problems()):
        LOG.error("refusing to start: %s", "; ".join(problems))
        return EXIT_CONFIG
    try:
        cfg = settings.load(config_path)
        # The writable folders exist BEFORE the layer: whatever is created later in a folder that contains the
        # hidden token (here, $HOME) can no longer be read (see landlock_exec --hide). Under systemd they already exist.
        private_dir(cfg.state_dir)
        private_dir(cfg.cache_path.parent)
    except (RemoteConfigError, ValueError, OSError) as exc:
        LOG.error("refusing to start: %s", exc)
        return EXIT_CONFIG
    # Both listeners open BEFORE confine()'s layer, which denies bind() and listen() to the whole tree.
    listeners: list[socket.socket] = []
    try:
        for host, port in ((cfg.host, cfg.port), (cfg.consent_host, cfg.consent_port)):
            listeners.append(open_listener(host, port))
    except OSError as exc:
        LOG.error("a listener failed to start (%s)", type(exc).__name__)
        for sock in listeners:
            sock.close()
        return 1
    try:
        confine(cfg)
        apps = build(cfg, consent_host_tables=host_tables)
    except (RemoteConfigError, ConfigError, StartupError, ValueError) as exc:
        LOG.error("refusing to start: %s", exc)
        for sock in listeners:
            sock.close()
        return EXIT_CONFIG
    except (SecretUnavailable, NotAlone) as exc:
        LOG.error("refusing to start: %s", "startup secrets unavailable (1Password)"
                  if isinstance(exc, SecretUnavailable) else exc)
        for sock in listeners:
            sock.close()
        return 1
    gateway = apps.app.gateway
    # A REAL seal before serving: if age cannot seal here (sandbox, resources…), it does not start.
    if not remote_event(apps.app.audit, "remote.start"):
        LOG.error("refusing to start: the sealed audit log cannot be written")
        if gateway is not None:
            gateway.close()
        for sock in listeners:
            sock.close()
        return EXIT_CONFIG
    public = _uvicorn_server(apps.app, cfg.host, cfg.port, sock=listeners[0], proxy_headers=False,
                             limit_concurrency=PUBLIC_CONCURRENCY, lifespan="on")
    # Approvals: the scope's client must be the REAL TCP peer (consent.py looks up its socket's owner in /proc: only
    # root's tailscaled). consent.py reads X-Forwarded-For, and only after that check.
    consent = _uvicorn_server(apps.consent_app, cfg.consent_host, cfg.consent_port, sock=listeners[1],
                              proxy_headers=False, limit_concurrency=CONSENT_CONCURRENCY, lifespan="off")
    LOG.info("starting on %s:%d (public, via Funnel) and %s:%d (approvals, tailnet only; peer sockets via %s); "
             "namespaces: %s", cfg.host, cfg.port, cfg.consent_host, cfg.consent_port,
             "the host view (OpenFile=)" if host_tables is not None else "/proc", ",".join(cfg.namespaces) or "-")
    clean = False
    try:
        clean = asyncio.run(_run([public, consent], gateway, apps.app.sink.flush))
    except SystemExit:  # uvicorn exits this way if a port fails to start
        LOG.error("a listener failed to start or stopped")
    finally:
        if gateway is not None:
            gateway.close()
        for sock in listeners:
            sock.close()
        apps.app.sink.flush(everything=True)  # the counts of the open windows
        remote_event(apps.app.audit, "remote.stop", reason="signal" if clean else "error")
    if not clean:
        LOG.error("stopped without a signal; exiting with an error so systemd restarts it")
    return 0 if clean else 1


# ------------------------------------------------------------------------------------------------ check-config

def describe(cfg: RemoteConfig) -> dict[str, Any]:
    """What would be published, without starting anything or reading secrets: namespaces, published names (from
    the allowlist; live, only those the remote annotates as read-only get through), ports and URLs. Never op://
    refs, commands or tokens."""
    out: dict[str, Any] = {
        "config": str(cfg.path), "public_url": cfg.public_url, "connector_url": cfg.resource_url,
        "listen": f"{cfg.host}:{cfg.port}", "approvals_listen": f"{cfg.consent_host}:{cfg.consent_port}",
        "approval_url": cfg.approval_url, "tailnet_login": cfg.tailnet_login,
        "allowed_peers": list(cfg.allowed_peers),
        "state_dir": str(cfg.state_dir), "audit_log": str(cfg.audit_path),
        "audit_recipients": str(cfg.audit_recipients), "audit_recipient_sha256": list(cfg.audit_recipient_sha256),
        "gateway_config": str(cfg.gateway_config),
        "requested_namespaces": list(cfg.namespaces),
        "rate_limits": {"oauth_per_minute_per_client": cfg.limits.oauth_per_minute,
                        "pending_per_minute": cfg.limits.pending_per_minute,
                        "tool_calls_per_minute_per_client": cfg.limits.tool_calls_per_minute},
        "native_tools": list(TOOL_NAMES),
    }
    from ..gateway.config import load as load_gateway_config
    from ..gateway.config import restrict

    gcfg = restrict(load_gateway_config(cfg.gateway_config), namespaces=cfg.namespaces,
                    audit_path=cfg.audit_path, cache_path=cfg.cache_path)
    gateway = Gateway(gcfg, via="remote", secret_reader=lambda ref: "")  # nothing connects or is read here
    try:
        server = DiegoOSServer(gateway, TOOL_NAMES, name_separator="__", name="diego-os", log_level="WARNING")
        published: dict[str, list[str]] = {}
        for namespace, remote in sorted(gateway.remotes.items()):
            names = [server.published_name(f"{namespace}.{tool}") for tool in sorted(remote.allowed)]
            published[namespace] = [n for n in names if n]
        for name in gateway.local_tools:
            namespace = name.partition(".")[0] if "." in name else "cross"
            if (published_name := server.published_name(name)) is not None:
                published.setdefault(namespace, []).append(published_name)
    finally:
        gateway.close()
    present = {s.namespace: s.enabled for s in gcfg.servers}
    present.update({"kasa": bool(gcfg.kasa and gcfg.kasa.enabled), "smartlife": bool(gcfg.smartlife
                                                                                       and gcfg.smartlife.enabled)})
    out["gateway_tools"] = published
    out["namespaces_missing_or_disabled"] = [n for n in cfg.namespaces if not present.get(n)]
    return out
