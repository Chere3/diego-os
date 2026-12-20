"""Approval page for the Diego OS remote MCP's OAuth requests (its own port, tailnet ONLY).

Origin: ~/proyectos/mcp-common/mcp_common/consent.py (2026-12-13). Copied, NOT imported, and hardened.

Published only with `tailscale serve` (never funnel) and the port listens on 127.0.0.1. The connection is made by
the SYSTEM tailscaled (root), which itself connects to 127.0.0.1:<port>. Each request must, in this order:
- come from a ROOT socket, exactly uid 0 in the initial user namespace: the owner of the socket at the other end
  (its entry in /proc/net/tcp{,6}) must be 0. The tables are read through descriptors that the service manager
  opened OUTSIDE the unit's user namespace (OpenFile=/proc/net/tcp and tcp6: the kernel translates uids according
  to whoever OPENED the file): inside the unit (uid_map "1000 1000 1") a /proc/net/tcp opened there shows root and
  ANY other uid (other accounts, and diego's 65536 subuids: newuidmap + /etc/subuid) as 65534, so it cannot tell
  root from a diego process inside its own user namespace. Without that view (in a user namespace without root
  mapped) the app is not built. If the socket is not found, the request is refused. This way no diego process
  (agents, a compromised child, the Funnel node's userspace tailscaled, or one with a subuid) can talk to this
  port and forge the headers below;
- only THEN is X-Forwarded-For read (the rightmost value: the one tailscale serve set, which drops any
  X-Forwarded-* the request carried). uvicorn does not interpret it (proxy_headers=False);
- pass the limits: SlidingWindow per tailnet peer (30/min); and, once the request is checked (below, no I/O), the
  global one for accepted requests (60/min) or a separate shared one for refused requests. What fails the socket
  owner check does not count, and what the tailnet sends from other nodes (or with another login) does not exhaust
  the window of Diego's devices;
- NOT carry the Tailscale-Funnel-Request header (Funnel traffic is always refused);
- carry a Host from the list (approval_url's, with and without port): a DNS rebinding (attacker.example pointing at
  a tailnet IP) brings its own Host and is refused;
- come from a tailnet IP (100.64.0.0/10, fd7a:115c:a1e0::/48; IPv4-mapped IPv6 included);
- carry a Tailscale-User-Login equal to the configured login, case-insensitive (tailscale serve sets it);
- come from one of the allowed_peers IPs (Diego's devices). `tailscale serve` puts the owner's login on EVERY
  untagged node of Diego's, including this same server's Funnel nodes (their keys live in ~/.local/state): without
  this list, whoever copies the state of one of those nodes could approve their own request.

On top of that, compared with mcp-common:
- the only action is POST /decide: urlencoded form of at most 1 KiB, no repeated fields, per-transaction CSRF, and
  it is refused if the browser says it comes from another site (Sec-Fetch-Site or Origin of another host;
  `Origin: null` is accepted because Referrer-Policy no-referrer makes the form itself send it that way);
- the page does NOT show each request's code: it shows client, age, return host, scope and expiry, and approving
  requires TYPING the code that Diego's claude.ai window shows (the /pending page in HIS browser). A code that is
  not that row's is refused and the request stays pending;
- strict headers on ALL responses (also 403/404/405/413/429), including CSP default-src 'none' with inline styles
  as the only exception;
- everything shown is escaped; every refusal is audited with its reason (no path, headers, body or IPs), and the
  service hook coalesces them (the first per reason and window, plus a count): never one sealed record per
  request;
- nothing blocking runs on the loop: the /proc lookup, the provider (memory, store) and the seals run in worker
  threads.

pending_page() is for the PUBLIC port: the browser that started /authorize waits there with no form; when Diego
decides, it is redirected (302) to the redirect_uri with the code or the error; 410 if it no longer exists. The wait
token does NOT travel in the URL: WaitCookie takes it out of the /authorize redirect and puts it in an HttpOnly
cookie `__Host-dos_wait_<ref>` in THAT browser. A /pending link forwarded to another browser does not carry the
cookie: 410, without showing any code (so nobody can make Diego see, on his domain, a code that matches someone
else's request). pending_page() blocks (provider memory and, when pruning, a seal): the service calls it in a
thread.
"""

from __future__ import annotations

import contextlib
import html
import ipaddress
import os
import secrets
import struct
import threading
import time
from collections.abc import Callable, MutableMapping
from functools import partial
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, parse_qsl, urlsplit

import anyio.to_thread
from starlette.applications import Starlette
from starlette.datastructures import Headers, MutableHeaders
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .limits import SlidingWindow
from .oauth import OAuthProvider, valid_ref

_BASE_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
CONSENT_HEADERS = {**_BASE_HEADERS, "Content-Security-Policy": (
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")}
PENDING_HEADERS = {**_BASE_HEADERS, "Content-Security-Policy": (
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")}
MAX_FORM_BYTES = 1024
WAIT_COOKIE_PREFIX = "__Host-dos_wait_"
# Approval port limits (60 s windows): per tailnet peer, total accepted and, separately, total refused (other
# tailnet nodes, wrong login…): they never share a window with the accepted ones.
CONSENT_PER_PEER_PER_MINUTE = 30
CONSENT_PER_MINUTE = 60
CONSENT_REFUSED_PER_MINUTE = 60
# OpenFile= descriptor names (deploy/systemd-user/diego-os-remote.service): /proc/net/tcp and tcp6 opened by the
# service manager, outside the unit's user namespace.
HOST_TABLE_FDNAMES = {"tcp4": "tcp", "tcp6": "tcp6"}
SD_LISTEN_FDS_START = 3
PROC = Path("/proc")
_TAILNET = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))
_STYLE = "font-family:system-ui,sans-serif;max-width:42rem;margin:3rem auto;padding:0 1rem;line-height:1.45"
# /proc/net/tcp states that are not a live owned socket: TIME_WAIT (uid 0, no inode) and LISTEN.
_NOT_LIVE = frozenset({"06", "0A"})
CLOSE = {"Connection": "close"}

# (client, server) from the ASGI scope -> uid of the client socket's owner (as seen from here) or None.
PeerUid = Callable[[Any, Any], int | None]


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def tailnet_ip(host: str | None) -> str | None:
    """The normalized IP if it is in the tailnet (100.64.0.0/10 or fd7a:115c:a1e0::/48; an IPv4-mapped IPv6 is
    evaluated as IPv4); None if it is not, or is not an IP. Loopback is not tailnet."""
    try:
        ip = ipaddress.ip_address(host or "")
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip) if any(ip.version == net.version and ip in net for net in _TAILNET) else None


def peer_allowed(host: str | None) -> bool:
    """Tailnet peer? (not loopback: a request that did not go through tailscale serve lacks its X-Forwarded-For)."""
    return tailnet_ip(host) is not None


def forwarded_peer(headers: Headers) -> str | None:
    """The tailnet IP that tailscale serve puts in X-Forwarded-For: the rightmost value (added by the last hop,
    the only one trusted; serve also drops whatever the request carried). None if missing or not in the tailnet.
    Only meaningful AFTER checking that the socket belongs to root's tailscaled."""
    values = headers.getlist("x-forwarded-for")
    if not values:
        return None
    return tailnet_ip(values[-1].rsplit(",", 1)[-1].strip())


# ------------------------------------------------------------------------------------------------ socket owner

def _endpoint(addr: Any) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int] | None:
    try:
        host, port = addr[0], int(addr[1])
        ip = ipaddress.ip_address(str(host))
    except (TypeError, ValueError, IndexError):
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip, port


def _proc_forms(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int) -> frozenset[str]:
    """How the kernel writes that address in /proc/net/tcp (IPv4: the u32 in host order) and in tcp6 (the four
    u32 of the IPv6; an IPv4 appears there as ::ffff:a.b.c.d)."""
    forms = set()
    if ip.version == 4:
        forms.add(f"{struct.unpack('=I', ip.packed)[0]:08X}:{port:04X}")
        ip = ipaddress.IPv6Address(b"\0" * 10 + b"\xff\xff" + ip.packed)
    forms.add("".join(f"{w:08X}" for w in struct.unpack("=4I", ip.packed)) + f":{port:04X}")
    return frozenset(forms)


class HostTables:
    """/proc/net/tcp and tcp6 through descriptors already opened OUTSIDE our user namespace (the unit's OpenFile=).
    The kernel translates each socket's uid into the user namespace of whoever opened the file: through these the
    real system uids are visible (root = 0; a diego subuid, its own), even though this process lives in a user
    namespace where all of them are 65534. Each read starts at 0 (pread) under a lock: several threads share it."""

    def __init__(self, fds: dict[str, int]):
        if set(fds) != {"tcp", "tcp6"}:
            raise ValueError("host tables need both tcp and tcp6")
        self.fds = dict(fds)
        self._lock = threading.Lock()

    def read(self, name: str) -> str:
        fd = self.fds[name]
        chunks: list[bytes] = []
        with self._lock:
            offset = 0
            while True:
                chunk = os.pread(fd, 65536, offset)
                if not chunk:
                    break
                chunks.append(chunk)
                offset += len(chunk)
        return b"".join(chunks).decode("ascii", errors="replace")

    def sees_root(self) -> bool:
        """Does any socket with uid 0 show up (e.g. root's sshd or tailscaled listening)? In the system view there
        always is one; if none shows up, the descriptors were opened inside the user namespace (root would look like
        65534) and the approval port would refuse everything (fails closed). Only used for a warning."""
        for name in ("tcp", "tcp6"):
            try:
                lines = self.read(name).splitlines()[1:]
            except OSError:
                continue
            if any(len(f) > 7 and f[7] == "0" for f in (line.split() for line in lines)):
                return True
        return False

    def close(self) -> None:
        for fd in self.fds.values():
            with contextlib.suppress(OSError):
                os.close(fd)


def host_tables_from_env(environ: MutableMapping[str, str] | None = None, *, first_fd: int = SD_LISTEN_FDS_START,
                         pid: int | None = None) -> HostTables | None:
    """The tcp4/tcp6 descriptors that systemd passes with OpenFile= (sd_listen_fds protocol: LISTEN_PID, LISTEN_FDS,
    LISTEN_FDNAMES, starting at 3). None if absent (outside the unit). They are marked CLOEXEC (no child inherits
    them) and the LISTEN_* variables are removed from the environment (not inherited either)."""
    env = os.environ if environ is None else environ
    try:
        if int(env.get("LISTEN_PID", "-1")) != (os.getpid() if pid is None else pid):
            return None
        count = int(env.get("LISTEN_FDS", "0"))
    except ValueError:
        return None
    names = env.get("LISTEN_FDNAMES", "").split(":") if count else []
    found: dict[str, int] = {}
    for index, name in enumerate(names[:count]):
        fd = first_fd + index
        try:
            os.set_inheritable(fd, False)
        except OSError:
            continue
        if name in HOST_TABLE_FDNAMES:
            found[HOST_TABLE_FDNAMES[name]] = fd
    for key in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        env.pop(key, None)
    return HostTables(found) if set(found) == {"tcp", "tcp6"} else None


def socket_peer_uid(client: Any, server: Any, *, proc: Path = PROC, tables: HostTables | None = None) -> int | None:
    """uid of the owner of the socket at the OTHER end of this connection: the /proc/net/tcp{,6} entry whose local
    address is the client's (the scope's `client`, the real TCP peer) and whose remote address is ours (`server`).
    Both ends live on this machine (the port listens on loopback). With `tables` (HostTables) the system view is
    read (real uids); otherwise `proc` (uids as seen from our user namespace). None if it does not show up or is
    ambiguous: refused (fails closed)."""
    local, remote = _endpoint(client), _endpoint(server)
    if local is None or remote is None:
        return None
    want_local, want_remote = _proc_forms(*local), _proc_forms(*remote)
    uids: set[int] = set()
    for name in ("tcp", "tcp6"):
        try:
            if tables is not None:
                text = tables.read(name)
            else:
                text = (proc / "net" / name).read_text(encoding="ascii", errors="replace")
        except OSError:
            continue
        for line in text.splitlines()[1:]:
            fields = line.split()
            if (len(fields) < 10 or fields[1] not in want_local or fields[2] not in want_remote
                    or fields[3] in _NOT_LIVE or fields[9] == "0"):
                continue
            try:
                uids.add(int(fields[7]))
            except ValueError:
                return None
    return uids.pop() if len(uids) == 1 else None


def trusted_proxy_uid(proc: Path = PROC) -> int | None:
    """uid under which root's sockets, i.e. the system tailscaled's, show up in /proc/net/tcp (opened from this user
    namespace): 0 without a user namespace; the inside uid if root is mapped; None if root is NOT mapped (inside the
    unit, uid_map "1000 1000 1"): there root and any other uid (another account, a diego subuid) look the same
    (overflowuid) and the table cannot tell them apart. ValueError if it cannot be determined."""
    try:
        for line in (proc / "self" / "uid_map").read_text().splitlines():
            inside, outside, count = (int(x) for x in line.split())
            if outside <= 0 < outside + count:
                return inside - outside
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot tell how root-owned sockets look from here ({type(exc).__name__})") from None
    return None


# ------------------------------------------------------------------------------------------------ checks

def check_request(request: Request, tailnet_login: str, allowed_peers: frozenset[str] | set[str] | None = None,
                  allowed_hosts: frozenset[str] | set[str] | None = None) -> str | None:
    """Refusal reason, or None if the request may view or decide pending requests. The peer comes from
    X-Forwarded-For: call ONLY after checking the socket owner (build_consent_app does). allowed_peers and
    allowed_hosts: None = skip that check (tests only); build_consent_app always passes both."""
    if "tailscale-funnel-request" in request.headers:
        return "funnel"
    if allowed_hosts is not None and request.headers.get("host", "").strip().lower() not in allowed_hosts:
        return "bad_host"
    peer = forwarded_peer(request.headers)
    if peer is None:
        return "not_tailnet"
    login = request.headers.get("tailscale-user-login", "").strip()
    if not login:
        return "login_missing"
    if not tailnet_login.strip() or login.casefold() != tailnet_login.strip().casefold():
        return "login_mismatch"
    if allowed_peers is not None and peer not in allowed_peers:
        return "peer_not_allowed"
    return None


def cross_site_reason(request: Request) -> str | None:
    """For the POST: refuses what the browser marks as coming from another site (CSRF, on top of the token)."""
    site = request.headers.get("sec-fetch-site")
    if site is not None and site.strip().lower() not in ("same-origin", "none"):
        return "cross_site"
    origin = (request.headers.get("origin") or "null").strip()
    if origin != "null" and urlsplit(origin).netloc.lower() != request.headers.get("host", "").strip().lower():
        return "cross_origin"
    return None


async def _read_body(request: Request, limit: int) -> bytes | None:
    """Full body, or None if it exceeds `limit` bytes (cut off without reading the rest)."""
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > limit:
                return None
        except ValueError:
            return None
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_form(body: bytes) -> dict[str, str] | None:
    try:
        pairs = parse_qsl(body.decode("ascii"), keep_blank_values=True, max_num_fields=8)
    except (UnicodeDecodeError, ValueError):
        return None
    form: dict[str, str] = {}
    for key, value in pairs:
        if key in form:  # repeated fields: ambiguous, refused
            return None
        form[key] = value
    return form


def _ago(seconds: float) -> str:
    minutes = int(max(0, seconds) // 60)
    return "less than 1 min ago" if minutes < 1 else f"{minutes} min ago"


class SecurityHeaders:
    """ASGI middleware: sets the security headers on every HTTP response, including the router's error responses."""

    def __init__(self, app: ASGIApp, headers: dict[str, str]):
        self.app, self.headers = app, headers

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for key, value in self.headers.items():
                    headers[key] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


def build_consent_app(provider: OAuthProvider, tailnet_login: str, *, allowed_peers: tuple[str, ...] | list[str],
                      allowed_hosts: tuple[str, ...] | list[str] | None = None,
                      title: str = "Diego OS MCP: approvals",
                      description: str = "Read-only access to Diego OS (events, sources and tools published by the "
                                         "gateway).",
                      peer_uid: PeerUid | None = None, host_tables: HostTables | None = None,
                      per_minute: int = CONSENT_PER_MINUTE, per_peer_per_minute: int = CONSENT_PER_PEER_PER_MINUTE,
                      refused_per_minute: int = CONSENT_REFUSED_PER_MINUTE,
                      clock: Callable[[], float] = time.monotonic) -> Starlette:
    """App for the approval port (tailnet). Audits with provider.audit_event (in a thread). allowed_peers
    (required): tailnet IPs of Diego's devices. allowed_hosts: accepted Hosts (approval_url's); None = any (tests
    only). Socket owner: host_tables (the unit's OpenFile=: real uids, 0 is accepted); without them, this process's
    /proc, which only works if root is mapped here (otherwise ValueError). peer_uid: tests only (the injected
    lookup; 0 is accepted)."""
    if not (tailnet_login or "").strip():
        raise ValueError("tailnet_login is required (e.g. Chere3@github)")
    peers = frozenset(ip for ip in (tailnet_ip(p) for p in allowed_peers or ()) if ip)
    if not peers or len(peers) != len(set(allowed_peers)):
        raise ValueError("allowed_peers: one or more tailnet IPs of the approving devices")
    hosts = frozenset(h.lower() for h in allowed_hosts) if allowed_hosts is not None else None
    trusted = 0
    if peer_uid is None and host_tables is not None:
        peer_uid = partial(socket_peer_uid, tables=host_tables)
    elif peer_uid is None:
        mapped = trusted_proxy_uid()
        if mapped is None:
            raise ValueError("the approval port needs the host view of /proc/net/tcp{,6} (OpenFile= in the unit): "
                             "inside this user namespace root and every other uid (subuids included) look the same")
        trusted, peer_uid = mapped, socket_peer_uid
    if trusted == os.getuid():
        raise ValueError("the approval port cannot tell tailscaled from this service (same uid): do not run as root")
    by_peer = SlidingWindow(per_peer_per_minute, clock)
    overall = SlidingWindow(per_minute, clock)
    refused = SlidingWindow(refused_per_minute, clock)

    async def refuse(reason: str, status: int = 403, text: str = "forbidden", client_id: str | None = None,
                     ref: str | None = None, headers: dict[str, str] | None = None) -> Response:
        await anyio.to_thread.run_sync(partial(provider.audit_event, "oauth.consent_refused", client_id, ref=ref,
                                               reason=reason))
        return PlainTextResponse(text, status_code=status, headers=headers)

    async def limited() -> Response:
        return await refuse("rate_limited", 429, "too many requests", headers={**CLOSE, "Retry-After": "60"})

    async def guard(request: Request) -> Response | None:
        scope = request.scope
        uid = await anyio.to_thread.run_sync(peer_uid, scope.get("client"), scope.get("server"))
        if uid is None or uid != trusted:
            # A local process (diego's or anyone else's that is not root) talking straight to the port: the
            # Tailscale headers it carries are worthless.
            return await refuse("not_tailscale_serve", headers=CLOSE)
        peer = forwarded_peer(request.headers)
        if not by_peer.hit(peer or "-")[0]:
            return await limited()
        # Pure check (no I/O) BEFORE the global window: what is refused (another tailnet node, another login,
        # another Host…) goes to its own shared window and never exhausts the one for Diego's devices.
        reason = check_request(request, tailnet_login, peers, hosts)
        if reason is not None:
            if not refused.hit("all")[0]:
                return await limited()
            if reason == "peer_not_allowed":
                # Only someone already carrying Diego's login gets here: they are told which IP to add (their own;
                # it does not go to the log).
                return await refuse(reason, text=f"this device ({peer}) is not in consent.allowed_peers")
            return await refuse(reason)
        if not overall.hit("all")[0]:
            return await limited()
        return None

    def page(heading: str, body: str, status: int = 200) -> HTMLResponse:
        doc = (f"<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'>"
               f"<title>{_e(title)}</title><body style='{_STYLE}'><h1>{_e(heading)}</h1>{body}</body></html>")
        return HTMLResponse(doc, status_code=status)

    async def index(request: Request) -> Response:
        if (r := await guard(request)) is not None:
            return r
        pending = await anyio.to_thread.run_sync(provider.list_pending)
        now = provider.clock()
        rows = []
        for txn, p in pending:
            params = p["params"]
            redirect = urlsplit(str(params.redirect_uri))
            mins = max(1, int((p["expires_at"] - now + 59) // 60))
            name = p["client_name"] or p["client_id"][:8]
            scope = " ".join(params.scopes or [provider.scope])
            hidden = f"<input type=hidden name=txn value='{_e(txn)}'><input type=hidden name=csrf value='{_e(p['csrf'])}'>"
            # No code: Diego types the one he sees in HIS window. If the page showed it, copying it from here would be
            # enough to approve someone else's request.
            rows.append(
                f"<li style='margin-bottom:1.2rem'><b style='font-size:1.15rem'>{_e(name)}</b><br>"
                f"requested {_ago(now - p.get('created_at', now))} · returns to "
                f"<code>{_e(redirect.scheme)}://{_e(redirect.netloc)}</code> · scope <code>{_e(scope)}</code> · "
                f"expires in {mins} min"
                f"<form method=post action=decide style='margin:.4rem 0'>{hidden}"
                "<label>Code shown in your claude.ai window: <input name=code required autocomplete=off "
                "maxlength=6 size=7 pattern='[0-9A-Fa-f]{6}' style='font-family:monospace;text-transform:uppercase'>"
                "</label> <button name=decision value=approve>Approve</button></form>"
                f"<form method=post action=decide style='margin:.2rem 0'>{hidden}"
                "<button name=decision value=deny>Deny</button></form></li>")
        body = (f"<p>{_e(description)}</p><p>Approve only a connection you just started yourself from claude.ai: "
                "type the 6-character code that <b>your</b> window shows. This page does not show codes; if someone "
                "dictates one to you, do not type it. If you do not see your window, deny.</p>"
                + (f"<ul style='padding-left:1rem'>{''.join(rows)}</ul>" if rows
                   else "<p>No pending requests.</p>"))
        return page("Pending requests", body)

    async def decide(request: Request) -> Response:
        if (r := await guard(request)) is not None:
            return r
        if (reason := cross_site_reason(request)) is not None:
            return await refuse(reason)
        ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if ctype != "application/x-www-form-urlencoded":
            return await refuse("bad_content_type", 415, "unsupported media type")
        raw = await _read_body(request, MAX_FORM_BYTES)
        if raw is None:
            return await refuse("form_too_large", 413, "form too large")
        form = _parse_form(raw)
        if form is None or form.get("decision") not in ("approve", "deny"):
            return await refuse("bad_form", 400, "bad request")
        txn, csrf, approve = form.get("txn", ""), form.get("csrf", ""), form["decision"] == "approve"
        p = await anyio.to_thread.run_sync(provider.get_pending, txn)
        if p is None or not csrf or not secrets.compare_digest(p["csrf"].encode(), csrf.encode()):
            return await refuse("csrf_or_expired", 400, "invalid or expired request",
                                client_id=p["client_id"] if p else None, ref=p["ref"] if p else None)
        if approve:
            typed = form.get("code", "").strip().upper()
            if not secrets.compare_digest(typed.encode(), p["ref"].encode()):
                # Still pending: Diego can fix the code (or find the row that is really his) or deny it.
                return await refuse("code_mismatch", 400, "the code does not match this request's code; not "
                                    "approved", client_id=p["client_id"], ref=p["ref"])
        login = request.headers.get("tailscale-user-login", "").strip()
        try:
            await anyio.to_thread.run_sync(partial(provider.complete_consent, txn, csrf, approve,
                                                   approved_by=login))
        except PermissionError as exc:
            if str(exc) == "client_gone":  # complete_consent already audited it
                return PlainTextResponse("the client is no longer registered", status_code=400)
            return await refuse("csrf_or_expired", 400, "invalid or expired request",
                                client_id=p["client_id"], ref=p["ref"])
        # The code is NOT sent to this browser: the /pending page of the window that asked for it picks it up.
        verb = "approved" if approve else "denied"
        return page(f"Request {verb}",
                    "<p>The window that asked for it will continue on its own in a few seconds. You can close this "
                    "tab.</p><p><a href='./'>View pending</a></p>")

    return Starlette(routes=[Route("/", index, methods=["GET"]), Route("/decide", decide, methods=["POST"])],
                     middleware=[Middleware(SecurityHeaders, headers=CONSENT_HEADERS)])


# ------------------------------------------------------------------------------------------------ public wait

def wait_cookie_name(ref: str) -> str:
    return WAIT_COOKIE_PREFIX + ref


def _cookie_header(ref: str, value: str, max_age: int) -> str:
    return (f"{wait_cookie_name(ref)}={value}; Max-Age={max(0, int(max_age))}; Path=/; Secure; HttpOnly; "
            "SameSite=Lax")


def wait_from_headers(headers: Headers, query_string: bytes | str) -> tuple[str, str]:
    """(ref, wait token) of a /pending request: ref from the query (?ref=XXXXXX), token ONLY from that ref's
    cookie. A `w` in the query is ignored (so a forwarded link does not work in another browser)."""
    qs = query_string.decode("latin-1") if isinstance(query_string, bytes) else query_string
    ref = (parse_qs(qs).get("ref") or [""])[0].strip().upper()
    if not valid_ref(ref):
        return "", ""
    cookie = SimpleCookie()
    try:
        cookie.load(headers.get("cookie", ""))
    except Exception:  # noqa: BLE001 - malformed cookie: treated as absent
        return ref, ""
    morsel = cookie.get(wait_cookie_name(ref))
    return ref, (morsel.value if morsel is not None else "")


class WaitCookie:
    """Public port: on the 302 redirect from /authorize to /pending?ref=…&w=…, takes `w` out of the URL and puts it
    in THAT browser's `__Host-dos_wait_<ref>` cookie (Secure, HttpOnly, SameSite=Lax, Path=/). It is a top-level
    navigation from claude.ai: the cookie is stored and travels with the /pending reloads (same origin)."""

    def __init__(self, app: ASGIApp, public_url: str, max_age: int):
        self.app, self.max_age = app, int(max_age)
        self.public = public_url.rstrip("/")
        self.prefix = self.public + "/pending?"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("path") != "/authorize":
            await self.app(scope, receive, send)
            return

        async def send_bound(message: Message) -> None:
            if message["type"] == "http.response.start" and message.get("status") in (302, 303):
                headers = MutableHeaders(scope=message)
                location = headers.get("location", "")
                if location.startswith(self.prefix):
                    query = parse_qs(location[len(self.prefix):])
                    ref = (query.get("ref") or [""])[0]
                    wait = (query.get("w") or [""])[0]
                    if valid_ref(ref) and wait and all(c.isalnum() or c in "-_" for c in wait):
                        headers["location"] = f"{self.public}/pending?ref={ref}"
                        headers.append("set-cookie", _cookie_header(ref, wait, self.max_age))
                    else:  # a wait token is never left in the URL
                        headers["location"] = f"{self.public}/pending"
            await send(message)

        await self.app(scope, receive, send_bound)


def pending_page(provider: OAuthProvider, ref: str, wait: str, approval_url: str, product: str) -> Response:
    """PUBLIC port page for the browser that started /authorize. No form, no transaction id, no CSRF. It reloads
    itself (meta refresh, no JS) and, when Diego decides on the tailnet page, redirects THIS browser (identified by
    its single-use wait cookie) to the redirect_uri with the code or the error. It is the ONLY place that shows the
    request's code. Blocks: call from a worker thread."""
    state, info = provider.poll_decision((wait or "")[:128], ref) if valid_ref(ref) else ("gone", None)
    clear = {"Set-Cookie": _cookie_header(ref, "", 0)} if valid_ref(ref) else {}
    if state == "done" and info is not None:
        return RedirectResponse(info["url"], status_code=302, headers={**PENDING_HEADERS, **clear})
    title = _e(product)
    if state == "gone" or info is None:
        body = (f"<!doctype html><html lang=en><meta charset=utf-8><title>{title}</title><body style='{_STYLE}'>"
                "<h1>Request not available</h1><p>This request expired, was denied, was already used or was opened "
                "in another browser. Connect again from claude.ai.</p></body></html>")
        return HTMLResponse(body, status_code=410, headers={**PENDING_HEADERS, **clear})
    shown, url = _e(info["ref"]), _e(approval_url)
    mins = max(1, int((info["expires_at"] - provider.clock() + 59) // 60))
    body = (f"<!doctype html><html lang=en><meta charset=utf-8><meta http-equiv=refresh content=3>"
            f"<title>{title}</title><body style='{_STYLE}'><h1>Pending request {shown}</h1>"
            f"<p>Open <b>{url}</b> from your laptop or phone (Tailscale network), find this request and type "
            f"this code: <b style='font-family:monospace;font-size:1.2rem'>{shown}</b>. The approval page "
            f"does not show codes: a request is only approved by typing the one you see here. Expires in {mins} "
            "min.</p>"
            "<p>If you did not start this connection from claude.ai yourself, do not approve it.</p>"
            "<p>This page cannot approve anything; it refreshes itself and continues as soon as you approve.</p>"
            "</body></html>")
    return HTMLResponse(body, headers=PENDING_HEADERS)
