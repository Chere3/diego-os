"""OAuth 2.1 authorization server for the Diego OS remote MCP (mcp 2.0.0 provider protocol).

Origin: ~/proyectos/mcp-common/mcp_common/oauth.py (2026-12-13). Copied, NOT imported: Diego OS stays
self-contained with pinned versions. Same as there:
- dynamic registration, authorization code + PKCE (S256, verified by the SDK), refresh token rotation;
- /authorize only creates a PENDING request (10 min). It is approved on the tailnet page (consent.py), never on the
  public port. The browser that called /authorize receives the decision with a single-use wait token.

Hardened for Diego OS:
- Registration: every redirect_uri must be in an exact list (production: the claude.ai and claude.com callbacks);
  grant_types ⊆ {authorization_code, refresh_token}, response_types ⊆ {code}, scope ⊆ {diego-os.read} and auth
  method ∈ {client_secret_post, client_secret_basic, none}. The name is cut to 60 printable characters and no other
  free-form metadata is stored (logo, URIs, contacts, software_*). Client cap; when full, the oldest client without
  live codes or tokens is evicted (a pending request does NOT protect it): one that never received tokens, after
  UNPROVEN_CLIENT_TTL (15 min); one that did, after client_idle_ttl (claude.ai registers a new client every time the
  connector is added).
- /authorize requires resource == resource_url (RFC 8707: the token only works for this MCP), a well-formed S256
  code_challenge, and caps pending requests: MAX_PENDING_PER_CLIENT per client (the new one replaces the oldest)
  and max_pending in total.
- Codes: single use, 300 s, bound to client_id, redirect_uri, code_challenge and resource. Presenting an already
  redeemed code again revokes the grant it issued (RFC 6749 §4.1.2) and "oauth.code_reuse" is audited.
- Tokens: access 1 h; refresh 30 days, rotated on every use with REUSE DETECTION: the hashes of the
  MAX_ROTATED_PER_GRANT (32) most recently rotated refresh tokens are kept while their grant lives (older ones are
  dropped: oauth.json does not grow without bound); if someone presents one again, the whole grant is revoked
  (all its access and refresh tokens) and "oauth.refresh_reuse" is audited. The resource lives in the store (in
  mcp 2.0.0 RefreshToken has no resource). load_access_token checks expiry (with a cap), resource, scope and that
  the client is still registered. Revoking any token revokes its whole grant.
- Store: JSON with flock, file 0600, directory 0700 (only if it creates it), only SHA-256 hashes of codes and
  tokens, prunes what expired on every access. No usage timeline: the refresh expires on a multiple of a day
  (refresh_bucket), all rotated hashes of a grant share ONE expiry (the grant's) and the creation time of a client
  that already received tokens is stored per day. The only thing stored to the second is the live access token
  (<= 1 h).
- Audit: only the fields event, client (8 characters of the id), ref, by and reason. Never tokens, codes, state,
  code_challenge or query strings. The hook (the age-sealed log) is required in production: if it fails, the
  operation fails (fail closed). Issuing, rotating, approving and registering are sealed INSIDE the store
  transaction: if the seal fails nothing is saved (the code or the refresh still work for a retry). A revocation
  already written is not undone. Which events get coalesced (those from unauthenticated traffic) is decided by the
  hook (remote/server.py, AuditSink), not by this module.
- None of this runs on the event loop: the SDK's async methods run their whole body (flock store + age seal, the
  entire transaction) in a worker thread. The sync methods (list_pending, get_pending, complete_consent,
  poll_decision, wait_known) block: callers from async code use anyio.to_thread. In-memory requests have their own
  lock. Lock order, always the same: memory -> store flock -> audit log (never the other way: no deadlocks, not
  even with the CLI, which only takes the store flock and then, once released, the audit log's).

The only thing the store keeps in the clear is the client_secret: mcp 2.0.0's ClientAuthenticator compares it
against the client record and there is no way to make it compare a hash. Without a valid refresh or an approval
from Diego, that secret gives access to nothing.
"""

from __future__ import annotations

import fcntl
import hashlib
import itertools
import json
import os
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import anyio.to_thread
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

SCOPE = "diego-os.read"
# The only production callbacks. claude.ai registers the client with this exact redirect_uri.
CLAUDE_REDIRECT_URIS = ("https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback")
GRANT_TYPES = frozenset({"authorization_code", "refresh_token"})
RESPONSE_TYPES = frozenset({"code"})
AUTH_METHODS = frozenset({"client_secret_post", "client_secret_basic", "none"})
AUDIT_FIELDS = ("event", "client", "ref", "by", "reason")
SUBJECT = "diego"
CODE_TTL = 300
NAME_MAX = 60
STATE_MAX = 512
WAIT_MAX = 64
DAY = 86400
MAX_PENDING_PER_CLIENT = 2
MAX_ROTATED_PER_GRANT = 32  # rotated refresh hashes kept per grant (the most recent ones)
UNPROVEN_CLIENT_TTL = 900  # a client that never received tokens can be evicted after 15 min
_REF = re.compile(r"[0-9A-F]{6}")
# Free-form registration metadata (RFC 7591) that is NOT stored or returned.
DROPPED_METADATA = ("client_uri", "logo_uri", "contacts", "tos_uri", "policy_uri", "jwks_uri", "jwks", "software_id",
                    "software_version", "application_type")
_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")  # base64url(SHA-256) without padding: always 43 characters
_SECTIONS = ("clients", "codes", "spent_codes", "access", "refresh", "rotated")
_EXPIRING = ("codes", "spent_codes", "access", "refresh", "rotated")


def h(value: str) -> str:
    """SHA-256 in hex. Tokens and codes have >=256 bits of randomness: the hash cannot be inverted."""
    return hashlib.sha256(value.encode()).hexdigest()


def clean_name(value: str | None, limit: int = NAME_MAX) -> str | None:
    """Client name for display: printable characters only, collapsed spaces, at most `limit`."""
    if not value:
        return None
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))
    text = " ".join(text.split())[:limit].strip()
    return text or None


def _ceil(value: float, bucket: int) -> int:
    """Up to the next multiple of bucket (coarse expiries: they do not reveal when something was issued)."""
    return int(-(-int(value) // bucket) * bucket)


def valid_ref(ref: str | None) -> bool:
    return bool(ref) and _REF.fullmatch(ref or "") is not None


async def off_loop[T](fn: Callable[..., T], *args: Any) -> T:
    """Runs fn in a worker thread: the store uses flock and events are sealed with age (a subprocess); none of
    that may block the loop. If the request is cancelled, the thread still finishes (the transaction stays whole)."""
    return await anyio.to_thread.run_sync(partial(fn, *args))


def _drop_grant(d: dict, grant: str | None) -> int:
    """Deletes every access and refresh token of a grant. Returns how many it deleted."""
    if not grant:
        return 0
    removed = 0
    for key in ("access", "refresh"):
        keep = {k: v for k, v in d[key].items() if v.get("grant") != grant}
        removed += len(d[key]) - len(keep)
        d[key] = keep
    return removed


class Store:
    """JSON store with flock. Re-read on every access so the CLI can revoke while the service is running.

    Sections: clients (sanitized registration), codes / access / refresh (by hash), spent_codes and rotated (hashes
    of redeemed codes and rotated refresh tokens, to detect reuse until their original expiry).
    """

    def __init__(self, path: Path | str, clock: Callable[[], float] = time.time):
        self.path = Path(path)
        self.clock = clock
        parent = self.path.parent
        try:
            parent.mkdir(mode=0o700, parents=True)
        except FileExistsError:
            pass  # existing directory: its permissions are left alone
        else:
            os.chmod(parent, 0o700)  # mkdir honors the umask; set explicitly only when creating it
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.tmp_path = self.path.with_name(self.path.name + ".tmp")

    @contextmanager
    def _locked(self, exclusive: bool) -> Iterator[None]:
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _load(self) -> dict:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            data: Any = {}
        else:
            with os.fdopen(fd, "rb") as f:
                raw = f.read()
            try:
                data = json.loads(raw)
            except ValueError:
                data = {}  # corrupt: treated as empty; every session dies (fails safe)
        return self._pruned(data if isinstance(data, dict) else {})

    def _pruned(self, data: dict) -> dict:
        for key in _SECTIONS:
            if not isinstance(data.get(key), dict):
                data[key] = {}
        now = self.clock()
        for key in _EXPIRING:  # entries without a valid expires_at are dropped too
            data[key] = {k: v for k, v in data[key].items()
                         if isinstance(v, dict) and isinstance(v.get("expires_at"), int | float)
                         and v["expires_at"] > now}
        data["v"] = 1
        return data

    def _save(self, data: dict) -> None:
        data = self._pruned(data)
        fd = os.open(self.tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(data, f, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(self.tmp_path, self.path)

    @contextmanager
    def edit(self) -> Iterator[dict]:
        """Read-modify-write under an exclusive lock. If the block raises, NOTHING is saved."""
        with self._locked(exclusive=True):
            data = self._load()
            yield data
            self._save(data)

    def read(self) -> dict:
        """Pruned copy under a shared lock; does not write (load_access_token runs on every MCP call)."""
        with self._locked(exclusive=False):
            return self._load()

    # ----- CLI helpers (they expose no secrets)
    def revoke_all(self) -> dict[str, int]:
        """Deletes every code and token (not the clients). Rotated hashes stay to detect reuse."""
        with self.edit() as d:
            counts = {k: len(d[k]) for k in ("codes", "access", "refresh")}
            d["codes"], d["spent_codes"], d["access"], d["refresh"] = {}, {}, {}, {}
        return counts

    def list_clients(self) -> list[dict]:
        """Registered clients: id prefix, name, redirect hosts, creation time (UTC) and live grants."""
        d = self.read()
        out = []
        for cid, rec in sorted(d["clients"].items(), key=lambda kv: kv[1].get("created_at", 0)):
            info = rec.get("info") or {}
            grants = {v.get("grant") for key in ("access", "refresh") for v in d[key].values()
                      if v.get("client_id") == cid}
            hosts = sorted({urlsplit(str(u)).netloc for u in info.get("redirect_uris") or []})
            created = datetime.fromtimestamp(int(rec.get("created_at", 0)), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            out.append({"id": cid[:8], "name": info.get("client_name") or "", "redirect_hosts": hosts,
                        "created_at": created, "active_grants": len(grants)})
        return out

    def delete_client(self, client_id: str) -> dict | None:
        """Deletes a client (full id or unique prefix of >=8 characters) and revokes its grants and codes.

        Returns {"client": prefix, "grants": n}, or None if it does not exist. ValueError if the prefix is ambiguous.
        """
        client_id = (client_id or "").strip()
        with self.edit() as d:
            if client_id in d["clients"]:
                matches = [client_id]
            elif len(client_id) >= 8:
                matches = [cid for cid in d["clients"] if cid.startswith(client_id)]
            else:
                matches = []
            if not matches:
                return None
            if len(matches) > 1:
                raise ValueError("ambiguous prefix: use more characters of the id")
            cid = matches[0]
            del d["clients"][cid]
            grants = {v.get("grant") for key in ("access", "refresh") for v in d[key].values()
                      if v.get("client_id") == cid}
            for key in ("codes", "spent_codes", "access", "refresh"):
                d[key] = {k: v for k, v in d[key].items() if v.get("client_id") != cid}
        return {"client": cid[:8], "grants": len(grants)}


class OAuthProvider:
    """Implements mcp 2.0.0's OAuthAuthorizationServerProvider for the claude.ai connector."""

    def __init__(self, store: Store, public_url: str, *, resource_url: str | None = None, scope: str = SCOPE,
                 allowed_redirect_uris: Iterable[str] = CLAUDE_REDIRECT_URIS, access_ttl: int = 3600,
                 refresh_ttl: int = 30 * 86400, pending_ttl: int = 600, max_clients: int = 10,
                 max_pending: int = 20, client_idle_ttl: int = 86400,
                 audit: Callable[..., None] | None = None, clock: Callable[[], float] = time.time):
        self.store = store
        self.public_url = public_url.rstrip("/")
        self.resource_url = resource_url or self.public_url + "/mcp"
        self.scope = scope
        self.allowed_redirect_uris = frozenset(str(u) for u in allowed_redirect_uris)
        for url in (self.public_url, self.resource_url, *self.allowed_redirect_uris):
            parts = urlsplit(url)
            if parts.scheme != "https" or not parts.netloc or parts.query or parts.fragment:
                raise ValueError("public_url, resource_url and redirect_uris must be https, without query or fragment")
        if not self.allowed_redirect_uris:
            raise ValueError("allowed_redirect_uris cannot be empty")
        if not scope or " " in scope:
            raise ValueError("scope must be a single value")
        self.access_ttl, self.refresh_ttl, self.pending_ttl = int(access_ttl), int(refresh_ttl), int(pending_ttl)
        self.max_clients, self.max_pending, self.client_idle_ttl = int(max_clients), int(max_pending), client_idle_ttl
        # Granularity of the refresh expiry (and of the rotated ones): one day with production's 30 days; with short
        # lifetimes (tests, unusual configs) one hour, so they are not stretched too much.
        self.refresh_bucket = DAY if self.refresh_ttl >= 7 * DAY else 3600
        self.clock = clock
        self._audit_hook = audit or (lambda **_: None)
        # In-memory consent transactions (expire after pending_ttl s).
        self.pending: dict[str, dict] = {}
        # Decisions waiting to be picked up by the /pending page of the requesting browser, by h(wait token).
        # Single use: removed on the first read; they expire with the code (300 s).
        self.results: dict[str, dict] = {}
        # pending and results are touched from several worker threads. Never taken while inside the store flock
        # (order: memory -> store -> audit log).
        self._mem = threading.RLock()
        self._seq = itertools.count()  # arrival order (with the test clock, expires_at ties)

    # ----- audit
    def audit_event(self, event: str, client_id: str | None = None, *, ref: str | None = None,
                    by: str | None = None, reason: str | None = None) -> None:
        """Single exit point to the audit log: only allowed fields and the client id cut to 8.
        Blocks (seals with age): call from a worker thread."""
        fields = {"event": event, "client": client_id[:8] if client_id else None, "ref": ref, "by": by,
                  "reason": reason}
        self._audit_hook(**{k: v for k, v in fields.items() if v is not None})

    # ----- pending requests (memory)
    def _prune(self) -> None:
        with self._mem:
            now = self.clock()
            for k in [k for k, v in self.pending.items() if v["expires_at"] <= now]:
                p = self.pending.pop(k)
                self.audit_event("oauth.consent_expired", p["client_id"], ref=p["ref"])
            for k in [k for k, v in self.results.items() if v["expires_at"] <= now]:
                self.results.pop(k)

    def _drop_pending_of(self, client_id: str) -> None:
        with self._mem:
            for k in [k for k, v in self.pending.items() if v["client_id"] == client_id]:
                self.pending.pop(k, None)

    def wait_known(self, wait: str) -> bool:
        """Is this a live wait token (pending, or with a decision to pick up)? No side effects (the /pending limit
        uses it to give every waiting browser its own window)."""
        if not wait or len(wait) > WAIT_MAX:
            return False
        key, now = h(wait), self.clock()
        with self._mem:
            r = self.results.get(key)
            if r is not None and r["expires_at"] > now:
                return True
            return any(secrets.compare_digest(p["wait_h"], key) and p["expires_at"] > now
                       for p in self.pending.values())

    def list_pending(self) -> list[tuple[str, dict]]:
        with self._mem:
            self._prune()
            return sorted(self.pending.items(), key=lambda kv: (kv[1]["expires_at"], kv[1].get("seq", 0)))

    def get_pending(self, txn: str) -> dict | None:
        with self._mem:
            self._prune()
            return self.pending.get(txn) if txn else None

    # ----- clients
    def _client_record(self, client_id: str) -> dict | None:
        return self.store.read()["clients"].get(client_id)

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        rec = await off_loop(self._client_record, client_id)
        return OAuthClientInformationFull.model_validate(rec["info"]) if rec else None

    def _vet_client(self, c: OAuthClientInformationFull) -> dict:
        """Validates the registration against the allowlists and returns only what gets stored."""
        uris = list(dict.fromkeys(str(u) for u in (c.redirect_uris or [])))
        if not uris or any(u not in self.allowed_redirect_uris for u in uris):
            raise RegistrationError("invalid_redirect_uri", "redirect_uri is not allowed by this server")
        grants = list(dict.fromkeys(c.grant_types or []))
        if "authorization_code" not in grants or not set(grants) <= GRANT_TYPES:
            raise RegistrationError("invalid_client_metadata",
                                    "grant_types must be authorization_code (+ refresh_token)")
        responses = list(dict.fromkeys(c.response_types or []))
        if responses != ["code"]:
            raise RegistrationError("invalid_client_metadata", "response_types must be ['code']")
        scopes = (c.scope or self.scope).split()
        if not scopes or not set(scopes) <= {self.scope}:
            raise RegistrationError("invalid_client_metadata", f"scope must be {self.scope}")
        method = c.token_endpoint_auth_method or "client_secret_post"
        if method not in AUTH_METHODS:
            raise RegistrationError("invalid_client_metadata", "unsupported token_endpoint_auth_method")
        if (method == "none") != (c.client_secret is None) or (c.client_secret is not None
                                                               and len(c.client_secret) < 32):
            raise RegistrationError("invalid_client_metadata", "client_secret does not match the auth method")
        if not c.client_id or len(c.client_id) > 64 or not c.client_id.isprintable():
            raise RegistrationError("invalid_client_metadata", "bad client_id")
        return {"client_id": c.client_id, "client_secret": c.client_secret,
                "client_id_issued_at": c.client_id_issued_at, "client_secret_expires_at": c.client_secret_expires_at,
                "redirect_uris": uris, "grant_types": grants, "response_types": ["code"], "scope": self.scope,
                "token_endpoint_auth_method": method, "client_name": clean_name(c.client_name)}

    def _evict_idle(self, d: dict, now: float) -> str | None:
        """With the cap full, evicts the oldest client without live codes or tokens. A pending request does not
        protect it (if it did, ten clients with one pending request each would fill the cap forever): a client that
        never received tokens can be evicted after UNPROVEN_CLIENT_TTL; one that did, after client_idle_ttl."""
        busy = {v.get("client_id") for key in ("codes", "access", "refresh") for v in d[key].values()}
        idle = []
        for cid, rec in d["clients"].items():
            # A granted client's creation time is stored per day (rounded down): one extra day of margin.
            ttl = (self.client_idle_ttl + DAY if rec.get("granted")
                   else min(self.client_idle_ttl, UNPROVEN_CLIENT_TTL))
            if cid not in busy and rec.get("created_at", 0) <= now - ttl:
                idle.append((rec.get("created_at", 0), cid))
        if not idle:
            return None
        cid = min(idle)[1]
        del d["clients"][cid]
        return cid

    def _register(self, info: dict) -> str | None:
        """Registration (in a thread). Returns the refusal reason or None."""
        now = self.clock()
        evicted, refusal = None, None
        # The SDK's errors are frozen dataclasses: raising them inside a @contextmanager blows up (contextlib
        # assigns __traceback__ to them). The decision is made here and raised in register_client.
        with self.store.edit() as d:
            if info["client_id"] in d["clients"]:
                refusal = "duplicate"
            else:
                if len(d["clients"]) >= self.max_clients:
                    evicted = self._evict_idle(d, now)
                if len(d["clients"]) >= self.max_clients:
                    refusal = "full"
                else:
                    d["clients"][info["client_id"]] = {"info": info, "created_at": int(now)}
                    # Sealed INSIDE the transaction: if it fails, neither the registration nor the eviction is saved.
                    if evicted:
                        self.audit_event("oauth.client_evicted", evicted, reason="idle")
                    self.audit_event("oauth.register", info["client_id"])
        if evicted and not refusal:
            self._drop_pending_of(evicted)
        if refusal:
            self.audit_event("oauth.register_rejected", info["client_id"], reason=refusal)
        return refusal

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        info = self._vet_client(client_info)
        refusal = await off_loop(self._register, info)
        if refusal:
            raise RegistrationError("invalid_client_metadata", "too many registered clients" if refusal == "full"
                                    else "client_id already registered")
        # The registration response (RFC 7591 §3.2.1) reflects what was actually stored.
        for field in DROPPED_METADATA:
            setattr(client_info, field, None)
        client_info.client_name = info["client_name"]
        client_info.scope = self.scope
        client_info.token_endpoint_auth_method = info["token_endpoint_auth_method"]

    # ----- authorization (redirects to the wait page; approval happens on the tailnet)
    def _authorize(self, client: OAuthClientInformationFull,
                   params: AuthorizationParams) -> tuple[str | None, tuple[str, str] | None]:
        """(url, None) or (None, (error, description)). In a thread: audits (seals)."""
        with self._mem:
            self._prune()
            if params.resource != self.resource_url:
                self.audit_event("oauth.authorize_rejected", client.client_id, reason="resource")
                return None, ("invalid_target", "resource must be this server's MCP endpoint")
            scopes = list(params.scopes or [self.scope])
            if not set(scopes) <= {self.scope}:
                self.audit_event("oauth.authorize_rejected", client.client_id, reason="scope")
                return None, ("invalid_scope", f"only {self.scope} is available")
            if str(params.redirect_uri) not in self.allowed_redirect_uris:
                self.audit_event("oauth.authorize_rejected", client.client_id, reason="redirect_uri")
                return None, ("invalid_request", "redirect_uri is not allowed by this server")
            if not _CHALLENGE.fullmatch(params.code_challenge or "") or len(params.state or "") > STATE_MAX:
                self.audit_event("oauth.authorize_rejected", client.client_id, reason="malformed")
                return None, ("invalid_request", "malformed code_challenge or state")
            # Per client: the new one replaces the oldest (claude.ai retries; an attacker cannot fill the global cap
            # with a single client).
            mine = sorted((v.get("seq", 0), k) for k, v in self.pending.items() if v["client_id"] == client.client_id)
            while len(mine) >= MAX_PENDING_PER_CLIENT:
                old = self.pending.pop(mine.pop(0)[1])
                self.audit_event("oauth.consent_superseded", old["client_id"], ref=old["ref"])
            if len(self.pending) >= self.max_pending:
                self.audit_event("oauth.authorize_rejected", client.client_id, reason="pending_full")
                return None, ("temporarily_unavailable", "too many pending requests, try again later")
            txn = secrets.token_urlsafe(24)
            # Short code: shown ONLY by the /pending page of the requesting browser; Diego types it on the approval
            # page (which does not show it).
            ref = secrets.token_hex(3).upper()
            # wait: unpredictable, only the browser that went through /authorize knows it. The public port takes it
            # out of the redirect and puts it in an HttpOnly cookie of that browser (consent.WaitCookie): a forwarded
            # /pending link does not carry it, so another browser shows nothing (410). It is the only place where the
            # decision is delivered (the redirect with the code).
            wait = secrets.token_urlsafe(24)
            now = self.clock()
            self.pending[txn] = {"client_id": client.client_id, "client_name": clean_name(client.client_name) or "",
                                 "ref": ref, "params": params.model_copy(update={"scopes": scopes}),
                                 "csrf": secrets.token_urlsafe(24), "wait_h": h(wait), "created_at": now,
                                 "expires_at": now + self.pending_ttl, "seq": next(self._seq)}
            self.audit_event("oauth.consent_pending", client.client_id, ref=ref)
        return f"{self.public_url}/pending?ref={ref}&w={wait}", None

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        """Creates ONLY a pending request. Approval happens on the separate tailnet port."""
        url, error = await off_loop(self._authorize, client, params)
        if error is not None:
            raise AuthorizeError(*error)  # type: ignore[arg-type]
        return url or ""

    def poll_decision(self, wait: str, ref: str | None = None) -> tuple[str, dict | None]:
        """For the public /pending page: ("done", {"url", "ref"}) once, ("pending", {"ref", "expires_at"}) while
        undecided, ("gone", None) if the token does not exist, expired, was already delivered or does not belong to
        request `ref` (when given)."""
        with self._mem:
            self._prune()
            if not wait or len(wait) > WAIT_MAX:
                return "gone", None
            key = h(wait)
            r = self.results.get(key)
            if r is not None:
                if ref is not None and r["ref"] != ref:
                    return "gone", None
                self.results.pop(key, None)
                return "done", {"url": r["url"], "ref": r["ref"]}
            for p in self.pending.values():
                if secrets.compare_digest(p["wait_h"], key):
                    if ref is not None and p["ref"] != ref:
                        return "gone", None
                    return "pending", {"ref": p["ref"], "expires_at": p["expires_at"]}
            return "gone", None

    def complete_consent(self, txn: str, csrf: str, approve: bool, approved_by: str | None = None) -> str:
        """Applies Diego's decision. PermissionError("invalid_or_expired" | "client_gone") if it cannot proceed.
        Blocks (store + seal): call from a worker thread."""
        with self._mem:
            self._prune()
            p = self.pending.get(txn) if txn else None
            if not p or not csrf or not secrets.compare_digest(p["csrf"].encode(), csrf.encode()):
                raise PermissionError("invalid_or_expired")
            self.pending.pop(txn, None)
        params: AuthorizationParams = p["params"]
        now = self.clock()
        if not approve:
            url = construct_redirect_uri(str(params.redirect_uri), error="access_denied", state=params.state)
            self.audit_event("oauth.consent_denied", p["client_id"], ref=p["ref"], by=approved_by)
            with self._mem:
                self.results[p["wait_h"]] = {"url": url, "ref": p["ref"], "expires_at": now + CODE_TTL}
            return url
        code = secrets.token_urlsafe(32)
        with self.store.edit() as d:
            gone = p["client_id"] not in d["clients"]
            if not gone:
                d["codes"][h(code)] = {
                    "client_id": p["client_id"], "scopes": list(params.scopes or [self.scope]),
                    "code_challenge": params.code_challenge, "redirect_uri": str(params.redirect_uri),
                    "explicit": params.redirect_uri_provided_explicitly, "resource": params.resource,
                    "expires_at": now + CODE_TTL,
                }
                # Fail closed and inside the transaction: if it is not sealed, the code is neither stored nor delivered.
                self.audit_event("oauth.consent_approved", p["client_id"], ref=p["ref"], by=approved_by)
        if gone:
            self.audit_event("oauth.consent_refused", p["client_id"], ref=p["ref"], reason="client_gone")
            raise PermissionError("client_gone")
        url = construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)
        with self._mem:
            self.results[p["wait_h"]] = {"url": url, "ref": p["ref"], "expires_at": now + CODE_TTL}
        return url

    # ----- codes
    def _load_code(self, client_id: str, authorization_code: str) -> dict | None:
        key = h(authorization_code)
        d = self.store.read()
        r = d["codes"].get(key)
        if r is None:
            if key in d["spent_codes"]:
                self._revoke_reused(key, "spent_codes", "oauth.code_reuse")
            return None
        if r["client_id"] != client_id or r["expires_at"] <= self.clock():
            return None
        return r

    async def load_authorization_code(self, client: OAuthClientInformationFull,
                                      authorization_code: str) -> AuthorizationCode | None:
        r = await off_loop(self._load_code, client.client_id, authorization_code)
        if r is None:
            return None
        return AuthorizationCode(code=authorization_code, scopes=r["scopes"], expires_at=r["expires_at"],
                                 client_id=r["client_id"], code_challenge=r["code_challenge"],
                                 redirect_uri=r["redirect_uri"], redirect_uri_provided_explicitly=r["explicit"],
                                 resource=r["resource"], subject=SUBJECT)

    def _issue(self, d: dict, client_id: str, scopes: list[str], grant: str, with_refresh: bool) -> OAuthToken:
        now = self.clock()
        access = secrets.token_urlsafe(32)
        base = {"client_id": client_id, "scopes": list(scopes), "resource": self.resource_url, "grant": grant}
        d["access"][h(access)] = {**base, "expires_at": int(now + self.access_ttl)}
        refresh = None
        if with_refresh:
            refresh = secrets.token_urlsafe(48)
            # Coarse expiry: the store does not keep the time of the refresh.
            d["refresh"][h(refresh)] = {**base, "expires_at": _ceil(now + self.refresh_ttl, self.refresh_bucket)}
        rec = d["clients"].get(client_id)
        if rec is not None and not rec.get("granted"):
            # It received tokens: its creation time is stored per day (no time of day) and it is no longer evictable at 15 min.
            rec["granted"] = True
            rec["created_at"] = int(rec.get("created_at", now)) // DAY * DAY
        return OAuthToken(access_token=access, expires_in=self.access_ttl, refresh_token=refresh,
                          scope=" ".join(scopes))

    def _exchange_code(self, client: OAuthClientInformationFull,
                       authorization_code: AuthorizationCode) -> OAuthToken | None:
        key = h(authorization_code.code)
        now = self.clock()
        tok = None
        with self.store.edit() as d:
            r = d["codes"].pop(key, None)  # single use: burned even if the rest does not match
            if (r is not None and r["client_id"] == client.client_id == authorization_code.client_id
                    and r["redirect_uri"] == str(authorization_code.redirect_uri)
                    and r["code_challenge"] == authorization_code.code_challenge
                    and r["resource"] == self.resource_url and r["expires_at"] > now):
                grant = secrets.token_hex(16)
                d["spent_codes"][key] = {"grant": grant, "client_id": r["client_id"], "expires_at": r["expires_at"]}
                tok = self._issue(d, r["client_id"], r["scopes"], grant,
                                  with_refresh="refresh_token" in (client.grant_types or []))
                # Sealed BEFORE saving: if it fails (AuditUnavailable), the transaction is not saved and the code
                # still works for the retry (otherwise the retry would look like reuse and revoke everything).
                self.audit_event("oauth.token_issued", client.client_id)
        return tok

    async def exchange_authorization_code(self, client: OAuthClientInformationFull,
                                          authorization_code: AuthorizationCode) -> OAuthToken:
        tok = await off_loop(self._exchange_code, client, authorization_code)
        if tok is None:
            raise TokenError("invalid_grant", "authorization code is invalid, expired or already used")
        return tok

    # ----- refresh with rotation and reuse detection
    def _revoke_reused(self, key: str, section: str, event: str) -> None:
        """A redeemed code or a rotated refresh showed up again: someone else has it. The grant dies."""
        with self.store.edit() as d:
            rec = d[section].get(key)
            if rec:
                _drop_grant(d, rec.get("grant"))
        if rec:
            self.audit_event(event, rec.get("client_id"), reason="grant_revoked")

    def _load_refresh(self, client_id: str, refresh_token: str) -> dict | None:
        key = h(refresh_token)
        d = self.store.read()
        r = d["refresh"].get(key)
        if r is None:
            if key in d["rotated"]:
                self._revoke_reused(key, "rotated", "oauth.refresh_reuse")
            return None
        now = self.clock()
        if (r["client_id"] != client_id or r["expires_at"] <= now
                or r["expires_at"] > now + self.refresh_ttl + self.refresh_bucket
                or r.get("resource") != self.resource_url or r["client_id"] not in d["clients"]):
            return None
        return r

    async def load_refresh_token(self, client: OAuthClientInformationFull,
                                 refresh_token: str) -> RefreshToken | None:
        r = await off_loop(self._load_refresh, client.client_id, refresh_token)
        if r is None:
            return None
        return RefreshToken(token=refresh_token, client_id=r["client_id"], scopes=r["scopes"],
                            expires_at=int(r["expires_at"]), resource=r["resource"], subject=SUBJECT)

    def _exchange_refresh(self, client: OAuthClientInformationFull, refresh_token: RefreshToken,
                          scopes: list[str]) -> tuple[OAuthToken | None, str]:
        key = h(refresh_token.token)
        now = self.clock()
        tok, reused, error = None, None, "invalid_grant"
        with self.store.edit() as d:
            old = d["refresh"].get(key)
            if old is None:
                reused = d["rotated"].get(key)  # race or theft: two uses of the same refresh
                if reused:
                    _drop_grant(d, reused.get("grant"))
            elif (old["client_id"] != client.client_id or old["expires_at"] <= now
                    or old.get("resource") != self.resource_url):
                pass
            elif not set(scopes or old["scopes"]) <= set(old["scopes"]):
                error = "invalid_scope"
            else:
                grant = old["grant"]
                del d["refresh"][key]
                # The grant's previous access tokens die with the rotation.
                d["access"] = {k: v for k, v in d["access"].items() if v.get("grant") != grant}
                tok = self._issue(d, old["client_id"], list(scopes or old["scopes"]), grant, with_refresh=True)
                # Rotated hashes live as long as the grant and share ONE expiry (the new refresh's): the store does
                # not keep the time of each rotation. Only the MAX_ROTATED_PER_GRANT most recent (the JSON insertion
                # order): oauth.json does not grow without bound.
                expires = d["refresh"][h(tok.refresh_token or "")]["expires_at"]
                d["rotated"][key] = {"grant": grant, "client_id": old["client_id"], "expires_at": expires}
                mine = [k for k, rec in d["rotated"].items() if rec.get("grant") == grant]
                for stale in mine[:-MAX_ROTATED_PER_GRANT]:
                    del d["rotated"][stale]
                for kept in mine[-MAX_ROTATED_PER_GRANT:]:
                    d["rotated"][kept]["expires_at"] = expires
                # Sealed BEFORE saving: if it fails, the rotation is not saved and the same refresh works for the
                # retry (otherwise the retry would look like reuse and revoke the grant).
                self.audit_event("oauth.token_refreshed", client.client_id)
        if reused:
            self.audit_event("oauth.refresh_reuse", reused.get("client_id"), reason="grant_revoked")
        return tok, error

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken,
                                     scopes: list[str]) -> OAuthToken:
        tok, error = await off_loop(self._exchange_refresh, client, refresh_token, scopes)
        if tok is None:
            raise TokenError(error, "refresh token is invalid, expired or already used")  # type: ignore[arg-type]
        return tok

    # ----- access
    def _load_access(self, token: str) -> dict | None:
        d = self.store.read()
        r = d["access"].get(h(token))
        now = self.clock()
        # Besides expiry, resource and scope: the client is still registered and the expiry is not beyond what this
        # server issues (a hand-planted entry with a far expiry does not work).
        if (not r or r["expires_at"] <= now or r["expires_at"] > now + self.access_ttl + 60
                or r.get("resource") != self.resource_url or self.scope not in r.get("scopes", [])
                or r.get("client_id") not in d["clients"]):
            return None
        return r

    async def load_access_token(self, token: str) -> AccessToken | None:
        r = await off_loop(self._load_access, token)
        if r is None:
            return None
        return AccessToken(token=token, client_id=r["client_id"], scopes=r["scopes"], expires_at=int(r["expires_at"]),
                           resource=r["resource"], subject=SUBJECT)

    def _revoke(self, token: str) -> None:
        key = h(token)
        with self.store.edit() as d:
            rec = d["access"].get(key) or d["refresh"].get(key)
            if rec:
                _drop_grant(d, rec.get("grant"))
        if rec:
            self.audit_event("oauth.revoke", rec.get("client_id"))

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        """Revokes the token's whole grant (all its access and refresh tokens)."""
        await off_loop(self._revoke, token.token)

    async def exchange_identity_assertion(self, client, params) -> OAuthToken:
        raise TokenError("unsupported_grant_type", "identity assertions are not supported")
