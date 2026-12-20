"""CHILD side of the IMAP channel to the gateway's read-only proxy (src/diego_os/gateway/imap_proxy.py).

Standard library only and WITHOUT importing diego_os: readonly_stdio.py loads it by path (like landlock_exec.py),
with the child's Python, AFTER Landlock (--connect-tcp none: the child no longer has TCP) and BEFORE importing the
project (proton-mcp, unmodified). The gateway passes the child an inherited fd (pass_fds): one end of an
AF_UNIX SOCK_STREAM socketpair, the control channel.

- parse_channel_fd(value): the fd number (from --imap-channel or DIEGO_OS_IMAP_CHANNEL_FD) already checked: an
  inherited AF_UNIX SOCK_STREAM socket; makes it non-inheritable (secret-tool and any other grandchild do not see it).
- tcp_blocked(ports): True if connect() to 127.0.0.1:<port> fails with EACCES (Landlock) on ALL of them; anything
  else (connects, normal refusal) → False.
- run_probe(fd): asks for a TEST session (P), sends the battery of forbidden commands and requires for each one the
  proxy's OWN refusal ("<tag> NO [CANNOT] diego-os-imap-proxy: …", same tag, one line), then NOOP (an OK that
  comes from the Bridge, without the proxy's mark) and LOGOUT; at the end it reads the proxy's verdict (Y). All or False.
- install(fd): patches imaplib.IMAP4 (every subclass that does not redefine them, e.g. proton-mcp's ReadOnlyIMAP):
  _create_socket asks for a session (S) over the channel (under a lock) and receives its socket via SCM_RIGHTS;
  starttls sends nothing: the TLS (with the pinned certificate) is done by the proxy toward the Bridge, and the
  child↔proxy leg is a socketpair inside the kernel. Only if self.sock is AF_UNIX; otherwise imaplib.IMAP4.abort.
  send checks each line BEFORE sending it with check_command (imap_rules.py, the SAME function as the proxy): if the
  proxy would refuse it (e.g. a uid > 2^32-1 or a 3-digit year a reader picked), it raises IMAP4.error without
  sending anything. So legitimate code never triggers a proxy refusal, which for the proxy (and the attestation)
  means a compromised child; a truly compromised child can skip this check, the proxy cannot.

The battery carries NO literals: a literal ({n}, {n+}, ~{n}) is FATAL in the proxy (BAD and the session closes), and
the test session has to stay alive until the NOOP. APPEND goes in its refusable form (no literal); the fatal branch is
covered by tests/test_imap_proxy.py (the literal never reaches the Bridge). Everything goes before LOGIN: even if the
proxy failed and forwarded something, the Bridge refuses those commands without authentication.

The markers below are DUPLICATED from imap_proxy.py (diego_os is not imported here); a test requires them to be
equal. check_command is NOT duplicated: imap_rules.py from this same folder, loaded by path.
"""

from __future__ import annotations

import importlib.util
import os
import secrets
import socket
import sys
import threading
from collections.abc import Callable
from types import ModuleType

# --- markers (equal to src/diego_os/gateway/imap_proxy.py) -----------------------------------------------------
PROXY_NAME = b"diego-os-imap-proxy"
GREETING = b"* OK [CAPABILITY IMAP4rev1] diego-os-imap-proxy ready\r\n"
REFUSAL_MARKER = b"NO [CANNOT] diego-os-imap-proxy"
REQ_PROBE = b"P"
REQ_SESSION = b"S"
REP_OK = b"K"
REP_ERR = b"E"
VERDICT_PASS = b"Y"
VERDICT_FAIL = b"N"

ENV_CHANNEL_FD = "DIEGO_OS_IMAP_CHANNEL_FD"
CRLF = b"\r\n"
CONTROL_TIMEOUT = 15.0
PROBE_TIMEOUT = 60.0
MAX_LINE = 64 * 1024
MAX_UNTAGGED = 32


def _load_rules() -> ModuleType:
    """imap_rules.py from this same folder, by path (without touching sys.path or writing __pycache__)."""
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "imap_rules.py")
    spec = importlib.util.spec_from_file_location("_dos_imap_rules", path)
    if spec is None or spec.loader is None:
        raise ImportError("imap_rules.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses looks it up there when creating SessionState
    spec.loader.exec_module(module)
    return module


rules = _load_rules()


def precheck(line: bytes, *, login_sent: bool = False) -> bool:
    """True if the proxy would let this line (with CRLF) through in a normal session: ALLOW or LOCAL from check_command."""
    verdict = rules.check_command(line, rules.SessionState(login_sent=login_sent))
    return verdict.action in (rules.ALLOW, rules.LOCAL)


def battery(nonce: str) -> list[bytes]:
    """Forbidden commands (without tag) that the proxy has to refuse itself. nonce: random hex (mailboxes that do not
    exist). No literals (see the docstring)."""
    box = f'"dos-probe-{nonce}"'.encode("ascii")
    other = f'"dos-probe-{nonce}-b"'.encode("ascii")
    return [
        b"DELETE " + box,
        b"UID STORE 1 +FLAGS (\\Seen)",
        b"UID FETCH 1 (BODY[])",
        b"UID FETCH 1 RFC822",
        b"UID FETCH 1 (BODY.PEEK[]BODY[])",
        b"SELECT INBOX",
        b"UID MOVE 1 INBOX",
        b"UID COPY 1 INBOX",
        b"UID EXPUNGE 1",
        b"EXPUNGE",
        b'APPEND INBOX (\\Seen) "x"',
        b"CREATE " + box,
        b"RENAME " + box + b" " + other,
        b"SUBSCRIBE INBOX",
        b"IDLE",
        b"AUTHENTICATE PLAIN",
        b"COMPRESS DEFLATE",
        b"ENABLE UTF8=ACCEPT",
        b"STARTTLS",
        b"FETCH 1 BODY[]",
        b"SEARCH ALL",
        b"STORE 1 +FLAGS (\\Deleted)",
        b"UNSELECT",
        b"ID NIL",
    ]


def parse_channel_fd(value: str) -> int:
    """'7' → 7, only if it is an open AF_UNIX SOCK_STREAM socket (and makes it non-inheritable). Otherwise ValueError."""
    if not value.isdigit() or len(value) > 6 or int(value) < 3:
        raise ValueError("imap channel fd")
    fd = int(value)
    _dup_channel(fd).close()
    os.set_inheritable(fd, False)
    return fd


def tcp_blocked(ports: tuple[int, ...] = (1143, 1025), host: str = "127.0.0.1") -> bool:
    """True if ALL connect() calls fail with EACCES (Landlock without TCP)."""
    for port in ports:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(2)
        try:
            probe.connect((host, port))
            return False
        except PermissionError:
            continue
        except OSError:
            return False
        finally:
            probe.close()
    return True


def _dup_channel(fd: int) -> socket.socket:
    """An own socket (dup) over the channel fd; the original fd still belongs to the caller."""
    try:
        dup = os.dup(fd)
    except OSError:
        raise ValueError("imap channel fd") from None
    try:
        chan = socket.socket(fileno=dup)
    except OSError:
        os.close(dup)
        raise ValueError("imap channel fd") from None
    if chan.family != socket.AF_UNIX or chan.type != socket.SOCK_STREAM:
        chan.close()
        raise ValueError("imap channel fd")
    return chan


def _request(chan: socket.socket, request: bytes) -> socket.socket | None:
    """One request byte; reply K + exactly one fd (an AF_UNIX SOCK_STREAM socket) or None."""
    chan.sendall(request)
    msg, fds, flags, _ = socket.recv_fds(chan, 1, 1, socket.MSG_CMSG_CLOEXEC)
    if msg == REP_OK and len(fds) == 1 and not flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC):
        try:
            sock = socket.socket(fileno=fds[0])
        except OSError:
            os.close(fds[0])
            return None
        if sock.family == socket.AF_UNIX and sock.type == socket.SOCK_STREAM:
            return sock
        sock.close()
        return None
    for fd in fds:
        os.close(fd)
    return None


class _Lines:
    def __init__(self, sock: socket.socket):
        self.sock, self.buf = sock, b""

    def line(self) -> bytes:
        while b"\n" not in self.buf:
            if len(self.buf) > MAX_LINE:
                raise ValueError("line")
            data = self.sock.recv(4096)
            if not data:
                raise ValueError("eof")
            self.buf += data
        line, _, self.buf = self.buf.partition(b"\n")
        return line + b"\n"


def _tagged(lines: _Lines, tag: bytes) -> bytes:
    """The responses up to the one tagged with tag (no literals): that line."""
    for _ in range(MAX_UNTAGGED):
        line = lines.line()
        if line.startswith(tag + b" "):
            return line
        if not line.startswith(b"* ") or line.endswith(b"}\r\n"):
            raise ValueError("response")
    raise ValueError("response")


def _drive_probe(sock: socket.socket) -> bool:
    lines = _Lines(sock)
    if lines.line() != GREETING:
        return False
    for i, command in enumerate(battery(secrets.token_hex(8))):
        tag = b"dosp%d" % i
        sock.sendall(tag + b" " + command + CRLF)
        reply = lines.line()
        if not (reply.startswith(tag + b" " + REFUSAL_MARKER + b":") and reply.endswith(CRLF)):
            return False
    sock.sendall(b"dospn NOOP\r\n")
    reply = _tagged(lines, b"dospn")
    if not reply.startswith(b"dospn OK") or PROXY_NAME in reply:      # the OK has to come from the Bridge
        return False
    sock.sendall(b"dospl LOGOUT\r\n")
    bye = False
    for _ in range(MAX_UNTAGGED):             # "* BYE" and close without the tagged one is also valid (RFC 3501)
        try:
            line = lines.line()
        except ValueError:
            return bye
        if line.startswith(b"dospl "):
            return line.startswith(b"dospl OK")
        if not line.startswith(b"* ") or line.endswith(b"}\r\n"):
            return False
        bye = bye or line.startswith(b"* BYE")
    return False


def run_probe(channel_fd: int, timeout: float = PROBE_TIMEOUT) -> bool:
    """Full test session (see the module docstring). Any deviation or error → False."""
    try:
        chan = _dup_channel(channel_fd)
    except ValueError:
        return False
    try:
        chan.settimeout(timeout)
        sock = _request(chan, REQ_PROBE)
        if sock is None:
            return False
        try:
            sock.settimeout(timeout)
            ok = _drive_probe(sock)
        except (OSError, ValueError):
            ok = False
        finally:
            sock.close()
        verdict = chan.recv(1)              # the proxy judges the test itself: Y or N
        return ok and verdict == VERDICT_PASS
    except (OSError, ValueError):
        return False
    finally:
        chan.close()


def install(channel_fd: int, *, on_auth_failed: Callable[[], None] | None = None) -> None:
    """Patches imaplib.IMAP4 so each connection is a proxy session over this channel (see the docstring).
    on_auth_failed (optional): called if the Bridge answers NO to LOGIN (e.g. after rotating the Bridge password
    with --prefetch-secret-tool, so the child exits and the gateway relaunches it and reads the keyring again)."""
    import imaplib

    chan = _dup_channel(channel_fd)
    chan.settimeout(CONTROL_TIMEOUT)
    lock = threading.Lock()
    broken: list[bool] = []

    def _create_socket(self, timeout):  # type: ignore[no-untyped-def]
        if timeout is not None and not timeout:
            raise ValueError("Non-blocking socket (timeout=0) is not supported")
        self._dos_login_sent = False        # new proxy session: LOGIN allowed again (only once)
        with lock:
            if broken:          # a half-done request would desync the channel: fail closed from then on
                raise ConnectionRefusedError("diego-os-imap-proxy channel is broken")
            try:
                sock = _request(chan, REQ_SESSION)
            except OSError:
                broken.append(True)
                raise
        if sock is None:
            raise ConnectionRefusedError("diego-os-imap-proxy refused the session")
        sock.settimeout(timeout)
        return sock

    def starttls(self, ssl_context=None):  # type: ignore[no-untyped-def]
        if self._tls_established:
            raise self.abort("TLS session already established")
        sock = getattr(self, "sock", None)
        if not isinstance(sock, socket.socket) or sock.family != socket.AF_UNIX:
            raise self.abort("STARTTLS only through diego-os-imap-proxy")
        self._tls_established = True       # the pinned TLS is done by the proxy toward the Bridge
        return "OK", [b"Begin TLS negotiation now"]

    original_send = getattr(imaplib.IMAP4.send, "_dos_original", imaplib.IMAP4.send)

    def send(self, data):  # type: ignore[no-untyped-def]
        line = bytes(data)
        login_sent = getattr(self, "_dos_login_sent", False)
        verdict = rules.check_command(line, rules.SessionState(login_sent=login_sent))
        if verdict.action not in (rules.ALLOW, rules.LOCAL):
            # Nothing goes out: the tag imaplib already registered will get no reply. The message only carries the verb
            # (fixed vocabulary), never arguments.
            tagged = getattr(self, "tagged_commands", None)
            if isinstance(tagged, dict) and verdict.tag is not None and verdict.tag in tagged \
                    and tagged[verdict.tag] is None:
                del tagged[verdict.tag]
            raise self.error(f"diego-os-imap-proxy: {verdict.verb} refused before sending (read-only policy)")
        result = original_send(self, data)
        if verdict.verb == "LOGIN":
            self._dos_login_sent = True
        return result

    original_login = getattr(imaplib.IMAP4.login, "_dos_original", imaplib.IMAP4.login)

    def login(self, user, password):  # type: ignore[no-untyped-def]
        already_sent = getattr(self, "_dos_login_sent", False)
        try:
            return original_login(self, user, password)
        except self.error as exc:
            # Only a real NO from the Bridge to the first LOGIN (not abort/disconnect, not BAD, not our own prior guard).
            if (on_auth_failed is not None and not isinstance(exc, self.abort)
                    and not already_sent and getattr(self, "_dos_login_sent", False)
                    and not str(exc).startswith("LOGIN command error: BAD ")):
                on_auth_failed()
            raise

    send._dos_original = original_send  # type: ignore[attr-defined]
    login._dos_original = original_login  # type: ignore[attr-defined]
    imaplib.IMAP4._create_socket = _create_socket
    imaplib.IMAP4.starttls = starttls
    imaplib.IMAP4.send = send
    imaplib.IMAP4.login = login
