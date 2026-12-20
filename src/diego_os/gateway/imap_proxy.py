"""READ-ONLY IMAP proxy between the proton child (proton-mcp) and Proton Bridge. Standard library only.

Why: proton-mcp already refuses to send writes (ReadOnlyIMAP), but that guard lives INSIDE the child: its own
code (or a compromised dependency) can write straight to the socket, and the Bridge has no read-only
credential (one password does everything). With this proxy the child has no TCP (Landlock --connect-tcp none): its
only path to the Bridge is a socketpair to this proxy, which lives in the gateway process, does the
STARTTLS itself with the pinned certificate and only lets through a closed list of read commands.

    proton child (no TCP)                                  gateway (this module: one thread, one asyncio loop)
    imaplib ── plain IMAP ── socketpair (one per session) ──▶ ImapReadOnlyProxy ── pinned STARTTLS ──▶ Bridge
       └── control channel (inherited fd, SCM_RIGHTS) ◀──────────┘                        (127.0.0.1:1143)

Control channel: one AF_UNIX SOCK_STREAM socketpair per child; new_channel() gives the child's end (pass_fds).
- The child sends ONE byte: P (probe session) or S (normal session). The proxy answers K + a new socketpair
  end (socket.send_fds) or E (denied).
- The channel's FIRST request has to be P, only once; S is denied until THAT channel's probe passed.
  When the probe session closes the proxy sends its verdict over the channel: Y (passed) or N (failed).
- Fails closed: on the FIRST anomaly outside the probe (a refusal, a second P, an early S…) the
  channel's other sessions are cancelled and no S is granted anymore (E): a compromised child cannot keep
  opening sessions (or sealing a record per refusal) until the gateway kills it.
- The PROXY judges the probe, not the child: every command in the forbidden battery must have been refused right here with
  its tag, then a forwarded NOOP must have been answered OK by the real Bridge AFTER the pinned STARTTLS, and
  then LOGOUT. Any deviation (a forwarded command that is not NOOP/LOGOUT, a missing required verb,
  different order, TLS not pinned, timeout) → failed. What may be forwarded during the probe is checked by
  a separate judge with its own expression (NOOP/LOGOUT and nothing else), not check_command: if check_command breaks,
  the probe fails and nothing reaches the Bridge.

Session (S or P):
1. Connects to the Bridge (10 s), requires the "* OK" greeting, sends STARTTLS and ONLY after its OK (and with no leftover
   plain bytes: STARTTLS injection → cut off) wraps the socket in TLS with ssl.create_default_context(cafile=CA):
   only that CA, name = server_hostname. Only then greets the child with GREETING. Nothing from the child is forwarded
   before TLS (the Bridge accepts plain LOGIN: it does not announce LOGINDISABLED). Without pinned TLS → "* BYE" and close.
2. Strict lockstep: the child's next line is read only once the tagged response to the previous
   command was forwarded; since a single coroutine writes to the child, our own responses land on response boundaries.
3. check_command (deploy/launchers/imap_rules.py: the SAME function the child runs before sending each line, so
   legitimate code never sends something that is refused here): closed list, deny by default (see its docstring).
   Refused → "<tag> NO [CANNOT] …" (not [READ-ONLY]: imaplib logs it and aborts the next command). Outside the
   probe, a refusal also closes the session ("* BYE") and counts an anomaly. Fatal (literal, odd bytes, invalid
   tag…) → BAD and close.
4. Before writing to the Bridge, a second independent guard (_forward_verb) checks verb, trailing literal and
   BODY[/BINARY/RFC822 in FETCH: if check_command said ALLOW by mistake, it still does not pass.
5. ServerFramer splits the Bridge's responses (literals {n} by exact count; a literal with "A001 OK" inside
   completes nothing) with limits of 1 MiB per line and 32 MiB per literal; a "+" (continuation) is fatal: the child
   could never have sent a literal. 120 s without activity → close.

Logging: ONLY counters (channel_report). Arguments, mailboxes and the LOGIN line are never stored or logged
(it passes as is to the Bridge and is forgotten); errors are stored as a class name. The optional audit
callback receives only ("imap_refused", VERB) the FIRST time each verb is refused outside the probe on a channel, and when
the channel closes ("imap_refused_repeated", VERB, n) if that verb was refused n more times (one record per verb and channel,
not one per refusal); VERB comes from a fixed vocabulary (an unknown verb is "UNKNOWN"): nothing the child writes
reaches the log. The callback runs on the proxy thread: it must be fast and not raise (if it raises, it is ignored and
its class is left in last_error_class).

The loop thread is created on the first new_channel() (in the remote: after confine(), so restrict() still sees
a single thread). It is used by the "imap-proxy" attestation mechanism (gateway/attest.py: ImapProxyMechanism) and requested by the
launcher (deploy/launchers/readonly_stdio.py); notes: docs/diego-os/imap-proxy-integration.md.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import os
import re
import secrets
import socket
import ssl
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import NamedTuple

from .. import landlock

# --- markers (DUPLICATED in deploy/launchers/imap_channel.py; a test requires them to be equal) -----------------
PROXY_NAME = b"diego-os-imap-proxy"
GREETING = b"* OK [CAPABILITY IMAP4rev1] diego-os-imap-proxy ready\r\n"
REFUSAL_MARKER = b"NO [CANNOT] diego-os-imap-proxy"
REQ_PROBE = b"P"
REQ_SESSION = b"S"
REP_OK = b"K"
REP_ERR = b"E"
VERDICT_PASS = b"Y"
VERDICT_FAIL = b"N"
# Verbs the probe battery MUST get refused (the proxy does not accept a probe without all of them).
PROBE_REQUIRED_VERBS = frozenset({
    "DELETE", "UID STORE", "UID FETCH", "SELECT", "UID MOVE", "UID COPY", "UID EXPUNGE", "EXPUNGE", "APPEND",
    "CREATE", "RENAME", "SUBSCRIBE", "IDLE", "AUTHENTICATE", "COMPRESS", "ENABLE", "STARTTLS", "FETCH", "SEARCH",
    "STORE"})
PROBE_MIN_REFUSED = 20

LOCAL_CAPABILITY = b"* CAPABILITY IMAP4rev1\r\n"
BYE_UNAVAILABLE = b"* BYE [UNAVAILABLE] diego-os-imap-proxy: upstream unavailable\r\n"
BYE_CLOSED = b"* BYE [CANNOT] diego-os-imap-proxy: session closed\r\n"
BYE_IDLE = b"* BYE diego-os-imap-proxy: idle timeout\r\n"

MAX_SERVER_LINE = 1024 * 1024          # Bridge line (imaplib: 1 000 000)
MAX_SERVER_LITERAL = 32 * 1024 * 1024  # Bridge literal
MAX_SESSIONS_PER_CHANNEL = 4
MAX_PRE_TLS_UNTAGGED = 8
READ_CHUNK = 64 * 1024
CONNECT_TIMEOUT = 10.0
IDLE_TIMEOUT = 120.0
PROBE_TIMEOUT = 60.0
CONTROL_TIMEOUT = 10.0
STARTTLS_TAG = b"dos0"

# --- check_command: ONE single implementation (deploy/launchers/imap_rules.py, standard library only), the same one
# the child checks before sending each line (imap_channel.install). Here it is still the boundary: the child can
# skip its check, the proxy cannot. _forward_verb and the probe judge (below) are independent of it.
_rules = landlock.imap_rules_impl()
CRLF: bytes = _rules.CRLF
MAX_CLIENT_LINE: int = _rules.MAX_CLIENT_LINE              # child line, with CRLF
MAX_FETCH_SET: int = _rules.MAX_FETCH_SET                  # items in the UID set of UID FETCH
MAX_HEADER_FIELDS: int = _rules.MAX_HEADER_FIELDS
ALLOW: str = _rules.ALLOW
LOCAL: str = _rules.LOCAL
REFUSE: str = _rules.REFUSE
FATAL: str = _rules.FATAL
# Fixed verb vocabulary for responses, counters and audit (never text from the child).
KNOWN_VERBS: frozenset[str] = _rules.KNOWN_VERBS
UID_SUBVERBS: frozenset[str] = _rules.UID_SUBVERBS
Verdict = _rules.Verdict              # (action, verb, tag)
SessionState = _rules.SessionState    # (probe, login_sent)
check_command: Callable[[bytes, SessionState], Verdict] = _rules.check_command

# Second guard, independent of check_command: the only thing that can reach the Bridge.
_FORWARD = re.compile(rb"[A-Za-z0-9]{1,32} (NOOP|LOGOUT|LOGIN|LIST|STATUS|EXAMINE|UID (?:SEARCH|FETCH))"
                      rb"(?: [\x20-\x7e]*)?\r\n", re.IGNORECASE)
_LITERAL_AT_END = re.compile(rb"\{[0-9]*\+?\}\r\n\Z")
_FETCH_DANGER = re.compile(rb"BODY\[|BINARY|RFC822(?!\.SIZE)", re.IGNORECASE)
# The only thing that can be forwarded in the probe session (used by the judge, not check_command).
_PROBE_FORWARD = re.compile(rb"[A-Za-z0-9]{1,32} (NOOP|LOGOUT)\r\n", re.IGNORECASE)


def _forward_verb(line: bytes, session: SessionState) -> str | None:
    """Second guard, independent of check_command, right before writing to the Bridge: the verb (from the short
    list) or None if the line cannot go out."""
    match = _FORWARD.fullmatch(line)
    if match is None or len(line) > MAX_CLIENT_LINE or _LITERAL_AT_END.search(line):
        return None
    verb = match.group(1).upper().decode("ascii")
    if verb == "UID FETCH" and _FETCH_DANGER.search(line):
        return None
    if verb == "LOGIN" and (session.login_sent or session.probe):
        return None
    return verb


def refusal(tag: bytes, verb: str) -> bytes:
    return tag + b" " + REFUSAL_MARKER + b": read-only, " + verb.encode("ascii") + b" refused\r\n"


def _bad(tag: bytes | None) -> bytes:
    return (tag or b"*") + b" BAD [CANNOT] diego-os-imap-proxy: malformed or forbidden, session closed\r\n"


# --- Bridge responses -----------------------------------------------------------------------------------------

class ProxyError(Exception):
    """Base for our own errors. They never carry text from the child or the Bridge: only their class counts."""


class FramingError(ProxyError):
    pass


class UpstreamProtocolError(ProxyError):
    pass


class UpstreamClosed(ProxyError):
    pass


class UpstreamGreetingError(ProxyError):
    pass


class StartTlsRefused(ProxyError):
    pass


class StartTlsInjection(ProxyError):
    pass


class ForwardGuard(ProxyError):
    pass


class Piece(NamedTuple):
    data: bytes             # bytes to forward as is
    first: bytes | None     # first line (without CRLF) if this piece OPENS a response
    end: bool               # True if the response ended with this piece


class ServerFramer:
    """Splits the Bridge stream into responses, incrementally: feed(bytes) and then pull() until None.

    A response is a line with CRLF; if it ends in {n} exactly n literal bytes follow and the response
    continues with the next line (which may carry another literal). It only finds boundaries (it never interprets the
    mail): a literal's bytes are counted, so an "A001 OK" inside a literal completes nothing. Same
    as imaplib (`.*{(\\d+)}$` on the line without CRLF). Limits: line > 1 MiB, literal > 32 MiB, LF without CR or a
    size of more than 10 digits → FramingError. Lines are delivered whole; literals, in pieces.
    """

    def __init__(self, max_line: int = MAX_SERVER_LINE, max_literal: int = MAX_SERVER_LITERAL):
        self.max_line, self.max_literal = max_line, max_literal
        self._buf = bytearray()
        self._literal = 0
        self._in_response = False

    @property
    def pending(self) -> int:
        return len(self._buf)

    @property
    def at_boundary(self) -> bool:
        return not self._in_response and not self._literal

    def feed(self, data: bytes) -> None:
        self._buf += data

    def pull(self) -> Piece | None:
        if self._literal:
            if not self._buf:
                return None
            size = min(self._literal, len(self._buf))
            chunk = bytes(self._buf[:size])
            del self._buf[:size]
            self._literal -= size
            return Piece(chunk, None, False)
        newline = self._buf.find(b"\n", 0, self.max_line)
        if newline < 0:
            if len(self._buf) >= self.max_line:
                raise FramingError("line")
            return None
        line = bytes(self._buf[:newline + 1])
        del self._buf[:newline + 1]
        if not line.endswith(CRLF):
            raise FramingError("lf")
        first = None if self._in_response else line[:-2]
        size = _literal_size(line)
        if size is None:
            self._in_response = False
            return Piece(line, first, True)
        if size > self.max_literal:
            raise FramingError("literal")
        self._literal, self._in_response = size, True
        return Piece(line, first, False)


def _literal_size(line: bytes) -> int | None:
    if not line.endswith(b"}\r\n"):
        return None
    start = line.rfind(b"{", 0, len(line) - 3)
    digits = line[start + 1:-3] if start >= 0 else b""
    if not digits or not digits.isdigit():
        return None
    if len(digits) > 10:
        raise FramingError("size")
    return int(digits)


def _classify(first: bytes, tag: bytes) -> str:
    """'untagged', 'continuation', 'OK'/'NO'/'BAD' (completes the tag's command) or 'unexpected'."""
    if first.startswith(b"* "):
        return "untagged"
    if first.startswith(b"+"):
        return "continuation"
    head, sp, rest = first.partition(b" ")
    status = rest.split(b" ", 1)[0]
    if head == tag and sp and status in (b"OK", b"NO", b"BAD"):
        return status.decode("ascii")
    return "unexpected"


# --- probe session judge --------------------------------------------------------------------------------------

class _ProbeJudge:
    """The PROXY's verdict on the probe session (independent of what the child believes)."""

    def __init__(self) -> None:
        self.tls_pinned = False
        self.refused = 0
        self.refused_verbs: set[str] = set()
        self.phase = "battery"            # battery → noop → done
        self.failed: str | None = None
        self._pending: str | None = None

    def fail(self, reason: str) -> None:
        if self.failed is None:
            self.failed = reason

    def refused_command(self, verb: str) -> None:
        if self.phase != "battery":
            self.fail("order")
            return
        self.refused += 1
        self.refused_verbs.add(verb)

    def may_forward(self, line: bytes) -> bool:
        match = _PROBE_FORWARD.fullmatch(line)
        verb = match.group(1).upper().decode("ascii") if match else None
        noop = verb == "NOOP" and self.phase == "battery" and self._battery_complete()
        if noop or (verb == "LOGOUT" and self.phase == "noop"):
            self._pending = verb
        else:
            self.fail("forward")
        return self.failed is None

    def completed(self, status: str) -> None:
        verb, self._pending = self._pending, None
        if verb == "NOOP" and status == "OK":
            self.phase = "noop"
        elif verb == "LOGOUT" and status in ("OK", "BYE"):
            self.phase = "done"
        else:
            self.fail("status")

    def _battery_complete(self) -> bool:
        return self.refused >= PROBE_MIN_REFUSED and PROBE_REQUIRED_VERBS <= self.refused_verbs

    @property
    def passed(self) -> bool:
        return self.failed is None and self.tls_pinned and self.phase == "done" and self._battery_complete()


# --- proxy -----------------------------------------------------------------------------------------------------

@dataclass
class _Channel:
    cid: str
    control: socket.socket
    probe_state: str = "none"             # none | running | passed | failed
    probe_refused: int = 0
    upstream_tls_pinned: bool = False
    sessions: int = 0
    refusals: int = 0
    anomalies: int = 0
    checked_at: str | None = None
    last_error_class: str | None = None
    open: bool = True
    tasks: set[asyncio.Task[None]] = field(default_factory=set)
    task: asyncio.Task[None] | None = None
    # Refusals per VERB on this channel: only the first of each verb is audited right away; repeats are
    # counted and go out in ONE record ("imap_refused_repeated", VERB, n) when the channel closes.
    refused_verbs: dict[str, int] = field(default_factory=dict)


class _Upstream:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader, self.writer, self.framer = reader, writer, ServerFramer()

    def close(self) -> None:
        self.writer.transport.abort()


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _closed_report(error: str) -> dict[str, object]:
    return {"probe_ok": False, "probe_refused": 0, "upstream_tls_pinned": False, "sessions": 0, "refusals": 0,
            "anomalies": 0, "checked_at": None, "last_error_class": error, "channel_open": False}


class ImapReadOnlyProxy:
    """Read-only proxy to the Bridge (see the module docstring).

    upstream: (loopback IP, port); ca_file: absolute path of the pinned CA (the Bridge's certificate);
    server_hostname: name verified in the certificate; audit: optional callback (event, VERB[, n]).
    """

    def __init__(self, upstream: tuple[str, int] = ("127.0.0.1", 1143), *, ca_file: str | os.PathLike[str],
                 server_hostname: str = "127.0.0.1", audit: Callable[..., object] | None = None,
                 connect_timeout: float = CONNECT_TIMEOUT, idle_timeout: float = IDLE_TIMEOUT,
                 probe_timeout: float = PROBE_TIMEOUT):
        host, port = upstream
        if not (isinstance(port, int) and 0 < port < 65536):
            raise ValueError("upstream port")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise ValueError("upstream must be a loopback IP address") from None
        if not address.is_loopback:
            raise ValueError("upstream must be a loopback IP address")
        ca = os.fspath(ca_file)
        if not os.path.isabs(ca):
            raise ValueError("ca_file must be an absolute path")
        self.upstream = (str(address), port)
        self.family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        self.ca_file, self.server_hostname, self.audit = ca, server_hostname, audit
        self.connect_timeout, self.idle_timeout, self.probe_timeout = connect_timeout, idle_timeout, probe_timeout
        self._lock = threading.Lock()
        self._channels: dict[str, _Channel] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None

    # -- API for the gateway (any thread) --

    def new_channel(self) -> tuple[str, int]:
        """(channel_id, child fd). The fd is the child's end of an AF_UNIX SOCK_STREAM socketpair, not
        inheritable: it goes in Popen(pass_fds=(fd,)) and the caller closes it after the spawn (os.close)."""
        loop = self._ensure_loop()
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        ours.setblocking(False)
        channel = _Channel(secrets.token_hex(8), ours)
        with self._lock:
            self._channels[channel.cid] = channel
        loop.call_soon_threadsafe(self._start_channel, channel)
        return channel.cid, theirs.detach()

    def channel_report(self, channel_id: str) -> dict[str, object]:
        """Counters only. An unknown channel (or one already closed with close_channel) gives probe_ok False."""
        with self._lock:
            ch = self._channels.get(channel_id)
            if ch is None:
                return _closed_report("UnknownChannel")
            return {"probe_ok": ch.probe_state == "passed", "probe_refused": ch.probe_refused,
                    "upstream_tls_pinned": ch.upstream_tls_pinned, "sessions": ch.sessions,
                    "refusals": ch.refusals, "anomalies": ch.anomalies, "checked_at": ch.checked_at,
                    "last_error_class": ch.last_error_class, "channel_open": ch.open}

    def close_channel(self, channel_id: str) -> None:
        """Forgets the channel and cuts its control and its sessions (the child died or is being relaunched)."""
        with self._lock:
            ch = self._channels.pop(channel_id, None)
            loop = self._loop
        if ch is not None and loop is not None:
            loop.call_soon_threadsafe(self._stop_channel, ch)

    def close(self) -> None:
        """Cuts everything and stops the thread (tests and shutdown)."""
        with self._lock:
            channels = list(self._channels.values())
            self._channels.clear()
            loop, thread = self._loop, self._thread
            self._loop = self._thread = None
        if loop is None or thread is None:
            return

        async def shutdown() -> None:
            for ch in channels:
                self._stop_channel(ch)
            pending = [t for ch in channels for t in (ch.task, *ch.tasks) if t is not None]
            await asyncio.gather(*pending, return_exceptions=True)

        with contextlib.suppress(Exception):     # shuts down anyway
            asyncio.run_coroutine_threadsafe(shutdown(), loop).result(timeout=5)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=5)
        if not thread.is_alive():
            loop.close()

    # -- loop thread --

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            if self._loop is None:
                loop = asyncio.new_event_loop()
                loop.set_exception_handler(self._loop_exception)   # nothing to asyncio's logger
                thread = threading.Thread(target=self._run_loop, args=(loop,), name="imap-proxy", daemon=True)
                thread.start()
                self._loop, self._thread = loop, thread
            return self._loop

    @staticmethod
    def _run_loop(loop: asyncio.AbstractEventLoop) -> None:
        asyncio.set_event_loop(loop)
        loop.run_forever()

    def _loop_exception(self, loop: asyncio.AbstractEventLoop, context: dict[str, object]) -> None:
        return None

    def _start_channel(self, ch: _Channel) -> None:
        ch.task = asyncio.ensure_future(self._serve_channel(ch))

    @staticmethod
    def _stop_channel(ch: _Channel) -> None:
        if ch.task is not None:
            ch.task.cancel()
        else:
            ch.control.close()

    # -- counters --

    def _error(self, ch: _Channel, exc: BaseException | str) -> None:
        with self._lock:
            ch.last_error_class = exc if isinstance(exc, str) else type(exc).__name__

    def _anomaly(self, ch: _Channel) -> None:
        with self._lock:
            ch.anomalies += 1
        self._quarantine(ch)

    def _refused(self, ch: _Channel, verb: str) -> None:
        with self._lock:
            ch.refusals += 1
            ch.anomalies += 1
            seen = ch.refused_verbs.get(verb, 0)
            ch.refused_verbs[verb] = seen + 1
        self._quarantine(ch)
        if not seen:                       # a single sealed entry per verb and channel (not one per refusal)
            self._audit(ch, "imap_refused", verb)

    @staticmethod
    def _quarantine(ch: _Channel) -> None:
        """An anomaly outside the probe = compromised child: the channel's other sessions are cut NOW (the current one
        ends on its own with its BYE) and _serve_channel grants no new one (fails closed). An S that was already
        in flight (stopped in _send_fd) is checked on returning from _grant and again at the start of _session."""
        current = asyncio.current_task()
        for task in list(ch.tasks):
            if task is not current:
                task.cancel()

    def _audit(self, ch: _Channel, event: str, verb: str, *extra: int) -> None:
        if self.audit is None:
            return
        try:
            self.audit(event, verb, *extra)
        except Exception as exc:  # noqa: BLE001 - the log does not bring down the proxy; the class is kept
            self._error(ch, exc)

    def _audit_repeats(self, ch: _Channel) -> None:
        """When the channel closes: one record per verb refused more than once, with how many more times."""
        with self._lock:
            repeats = {verb: count - 1 for verb, count in ch.refused_verbs.items() if count > 1}
            ch.refused_verbs.clear()
        for verb, more in sorted(repeats.items()):
            self._audit(ch, "imap_refused_repeated", verb, more)

    # -- control channel --

    async def _serve_channel(self, ch: _Channel) -> None:
        loop = asyncio.get_running_loop()
        sock = ch.control
        try:
            while True:
                request = await loop.sock_recv(sock, 1)
                if not request:
                    break
                if request == REQ_PROBE and ch.probe_state == "none":
                    with self._lock:
                        ch.probe_state = "running"
                    passed = await self._probe(ch)
                    await asyncio.wait_for(loop.sock_sendall(sock, VERDICT_PASS if passed else VERDICT_FAIL),
                                           CONTROL_TIMEOUT)
                elif request == REQ_SESSION and self._may_grant(ch):
                    if len(ch.tasks) >= MAX_SESSIONS_PER_CHANNEL:
                        self._error(ch, "SessionLimit")
                        await asyncio.wait_for(loop.sock_sendall(sock, REP_ERR), CONTROL_TIMEOUT)
                        continue
                    ours = await self._grant(sock)
                    if not self._may_grant(ch):     # the anomaly arrived while _send_fd was waiting: no session
                        ours.close()
                        self._anomaly(ch)
                        continue
                    with self._lock:
                        ch.sessions += 1
                    task = asyncio.ensure_future(self._session(ch, ours, None))
                    ch.tasks.add(task)
                    task.add_done_callback(ch.tasks.discard)
                else:       # S before the probe passes or after an anomaly, a second P or an unknown byte
                    self._anomaly(ch)
                    await asyncio.wait_for(loop.sock_sendall(sock, REP_ERR), CONTROL_TIMEOUT)
                    if request not in (REQ_PROBE, REQ_SESSION):
                        break
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - the channel closes; the class is kept
            self._error(ch, exc)
        finally:
            with self._lock:
                ch.open = False
                if ch.probe_state == "running":
                    ch.probe_state = "failed"
            for task in list(ch.tasks):
                task.cancel()
            sock.close()
            self._audit_repeats(ch)

    def _may_grant(self, ch: _Channel) -> bool:
        """An S session only with THIS channel's probe passed and zero anomalies: after the first one, the channel
        gives no more (the gateway kills and relaunches the child on its next use)."""
        with self._lock:
            return ch.probe_state == "passed" and ch.anomalies == 0

    async def _grant(self, control: socket.socket) -> socket.socket:
        """New socketpair: one end travels to the child with K (SCM_RIGHTS), the other stays here."""
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            await _send_fd(control, theirs.fileno(), CONTROL_TIMEOUT)
        except BaseException:
            ours.close()
            raise
        finally:
            theirs.close()
        ours.setblocking(False)
        return ours

    async def _probe(self, ch: _Channel) -> bool:
        judge = _ProbeJudge()
        try:
            ours = await self._grant(ch.control)
            await asyncio.wait_for(self._session(ch, ours, judge), self.probe_timeout)
        except TimeoutError:
            judge.fail("timeout")
            self._error(ch, "ProbeTimeout")
        passed = judge.passed
        with self._lock:
            ch.probe_state = "passed" if passed else "failed"
            ch.probe_refused = judge.refused
            ch.upstream_tls_pinned = judge.tls_pinned
            ch.checked_at = _now()
        return passed

    # -- IMAP session --

    async def _session(self, ch: _Channel, sock: socket.socket, judge: _ProbeJudge | None) -> None:
        state = SessionState(probe=judge is not None)
        writer: asyncio.StreamWriter | None = None
        upstream: _Upstream | None = None
        try:
            reader, writer = await asyncio.open_unix_connection(sock=sock, limit=MAX_CLIENT_LINE)
            if judge is None and not self._may_grant(ch):      # quarantined channel: BYE and nothing to the Bridge
                await self._send(writer, BYE_CLOSED)
                return
            try:
                upstream = await self._open_upstream()
            except Exception as exc:  # noqa: BLE001 - no pinned TLS, no session: BYE and nothing else
                self._error(ch, exc)
                await self._send(writer, BYE_UNAVAILABLE)
                return
            if judge is not None:
                judge.tls_pinned = True
            await self._send(writer, GREETING)
            while True:
                try:
                    line: bytes | None = await asyncio.wait_for(reader.readuntil(b"\n"), self.idle_timeout)
                except asyncio.IncompleteReadError:
                    return
                except asyncio.LimitOverrunError:
                    line = None
                except TimeoutError:
                    await self._send(writer, BYE_IDLE)
                    return
                verdict = check_command(line, state) if line is not None else Verdict(FATAL, "MALFORMED", None)
                if not await self._handle(ch, verdict, line, state, judge, writer, upstream):
                    return
        except asyncio.CancelledError:
            if judge is not None:
                judge.fail("cancelled")
            raise
        except Exception as exc:  # noqa: BLE001 - the session is cut; the class is kept
            if judge is not None:
                judge.fail("error")
            self._error(ch, exc)
        finally:
            if upstream is not None:
                upstream.close()
            if writer is not None:
                writer.close()
            else:
                sock.close()

    async def _handle(self, ch: _Channel, verdict: Verdict, line: bytes | None, state: SessionState,
                      judge: _ProbeJudge | None, writer: asyncio.StreamWriter, upstream: _Upstream) -> bool:
        """Handles one command. True = the session goes on."""
        action, verb, tag = verdict
        if action == LOCAL and tag is not None:
            await self._send(writer, LOCAL_CAPABILITY + tag + b" OK CAPABILITY completed\r\n")
            return True
        if action == REFUSE and tag is not None:
            if judge is not None:
                judge.refused_command(verb)
                await self._send(writer, refusal(tag, verb))
                return judge.failed is None
            self._refused(ch, verb)
            await self._send(writer, refusal(tag, verb) + BYE_CLOSED)
            return False
        forward = None
        if action == ALLOW and tag is not None and line is not None:
            forward = _forward_verb(line, state)
            if forward is not None and judge is not None and not judge.may_forward(line):
                forward = None
        if forward is None or tag is None or line is None:
            if judge is not None:
                judge.fail("fatal")
            else:
                self._refused(ch, verb)
                if action == ALLOW:
                    self._error(ch, ForwardGuard())
            await self._send(writer, _bad(tag))
            return False
        if forward == "LOGIN":
            state.login_sent = True
        status = await self._relay(upstream, writer, line, tag, logout=forward == "LOGOUT")
        if judge is not None:
            judge.completed(status)
        return forward != "LOGOUT"

    async def _relay(self, upstream: _Upstream, writer: asyncio.StreamWriter, line: bytes, tag: bytes, *,
                     logout: bool = False) -> str:
        """Forwards a line and then the Bridge's responses up to the tagged one for THAT tag (inclusive). What
        arrived after stays in the framer and goes out with the next command (always on a response boundary). On
        LOGOUT, "* BYE" and then close (without the tagged one; RFC 3501 allows it) also ends: "BYE"."""
        upstream.writer.write(line)
        await asyncio.wait_for(upstream.writer.drain(), self.idle_timeout)
        framer = upstream.framer
        bye = False
        while True:
            piece = framer.pull()
            if piece is None:
                data = await asyncio.wait_for(upstream.reader.read(READ_CHUNK), self.idle_timeout)
                if not data:
                    if logout and bye and framer.at_boundary and not framer.pending:
                        return "BYE"
                    raise UpstreamClosed()
                framer.feed(data)
                continue
            status = None
            if piece.first is not None:
                kind = _classify(piece.first, tag)
                if kind in ("OK", "NO", "BAD"):
                    if not piece.end:
                        raise UpstreamProtocolError()
                    status = kind
                elif kind != "untagged":          # '+' (continuation) or someone else's tag
                    raise UpstreamProtocolError()
                bye = bye or piece.first.startswith(b"* BYE")
            await self._send(writer, piece.data)
            if status is not None:
                return status

    async def _send(self, writer: asyncio.StreamWriter, data: bytes) -> None:
        writer.write(data)
        await asyncio.wait_for(writer.drain(), self.idle_timeout)

    async def _open_upstream(self) -> _Upstream:
        """TCP to the Bridge, "* OK" greeting, plain STARTTLS (only that) and TLS with the pinned CA."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.connect_timeout
        raw = socket.socket(self.family, socket.SOCK_STREAM)
        raw.setblocking(False)
        try:
            await asyncio.wait_for(loop.sock_connect(raw, self.upstream), self.connect_timeout)
            framer = ServerFramer()
            greeting = await _pre_tls_response(loop, raw, framer, deadline)
            if not greeting.startswith(b"* OK "):
                raise UpstreamGreetingError()
            await asyncio.wait_for(loop.sock_sendall(raw, STARTTLS_TAG + b" STARTTLS\r\n"),
                                   max(0.01, deadline - loop.time()))
            for _ in range(MAX_PRE_TLS_UNTAGGED):
                kind = _classify(await _pre_tls_response(loop, raw, framer, deadline), STARTTLS_TAG)
                if kind != "untagged":
                    break
            if kind != "OK":
                raise StartTlsRefused()
            if framer.pending:                    # plain bytes AFTER the OK: injection
                raise StartTlsInjection()
            context = ssl.create_default_context(cafile=self.ca_file)   # only this CA
            remaining = max(0.01, deadline - loop.time())
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(sock=raw, ssl=context, server_hostname=self.server_hostname,
                                        ssl_handshake_timeout=remaining, limit=READ_CHUNK), remaining)
        except BaseException:
            raw.close()
            raise
        return _Upstream(reader, writer)


async def _pre_tls_response(loop: asyncio.AbstractEventLoop, raw: socket.socket, framer: ServerFramer,
                            deadline: float) -> bytes:
    """A complete response WITHOUT a literal before TLS (greeting or STARTTLS response): its first line."""
    while True:
        piece = framer.pull()
        if piece is not None:
            if piece.first is None or not piece.end:
                raise UpstreamProtocolError()
            return piece.first
        data = await asyncio.wait_for(loop.sock_recv(raw, 4096), max(0.01, deadline - loop.time()))
        if not data:
            raise UpstreamClosed()
        framer.feed(data)


def _wake(waiter: asyncio.Future[None]) -> None:
    if not waiter.done():
        waiter.set_result(None)


async def _send_fd(sock: socket.socket, fd: int, timeout: float) -> None:
    """K + fd over SCM_RIGHTS on a non-blocking socket."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        try:
            socket.send_fds(sock, [REP_OK], [fd])
            return
        except (BlockingIOError, InterruptedError):
            pass
        waiter: asyncio.Future[None] = loop.create_future()
        loop.add_writer(sock.fileno(), _wake, waiter)
        try:
            await asyncio.wait_for(waiter, max(0.01, deadline - loop.time()))
        finally:
            loop.remove_writer(sock.fileno())
