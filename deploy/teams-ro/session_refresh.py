#!/usr/bin/env python3
"""teams-session-refresh: keeps the read-only proxy's Microsoft Teams (UAG) session alive.

Runs as a oneshot (teams-session-refresh.timer, every 30 min), OUTSIDE the long-lived proxy: the proxy's child has
no writes (only /dev/null) and no refresh token. Why and what it does: docs/diego-os/14-teams-session.md.

Steps of a run:
1. Lock (flock) on ~/.local/state/diego-os/teams-session/refresh.lock: one run at a time.
2. Working copy of ~/.teams-mcp-server/session-state.json (the canonical one: written by `msteams login` and by this
   run) in a 0700 folder in the unit's private /tmp.
3. CONNECT egress proxy on a UNIX socket (0600, inside that folder): only login.microsoftonline.com:443 and
   authsvc.teams.microsoft.com:443, and only to public IPs (no loopback, LAN or tailnet), resolved BEFORE
   step 4 (after that there is no UDP or DNS). No listening TCP socket.
4. This process restricts itself with Landlock + seccomp while it still has ONE thread (TCP connect() only to 443,
   no bind() or listen(), no UDP, isolated with --scope); the UNIX socket is already listening from before.
5. The Node helper (session_refresh.mjs) runs under landlock_exec.py with NO TCP, NO UDP and NO listen(), reading
   only /usr, /etc, Node, msteams-mcp and the working copy, and writing ONLY the two working files. Its
   only way out to the network is the UNIX socket from step 3.
6. If the helper finished fine: the full copy is installed as the canonical one and the copy WITHOUT the refresh
   token or login cookies is published to ~/.local/state/diego-os/teams-ro/home/.teams-mcp-server/ (the only thing
   the proxy sees); both with an atomic 0600 replace. If the canonical one changed during the run (a login), nothing
   is touched.
7. Status in ~/.local/state/diego-os/teams-session/status.json (teams_session.record_attempt): only times, classes
   and short codes.

It never prints, logs or stores tokens, cookies or Microsoft error messages: only classes (ERROR_CLASSES) and
short codes (AADSTS…, interaction_required…). The helper's output goes to a pipe and its stderr to /dev/null.
"""

from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from diego_os import landlock, teams_session

ROOT = Path(__file__).resolve().parents[2]
HELPER = Path(__file__).resolve().with_name("session_refresh.mjs")
LANDLOCK_EXEC = ROOT / "deploy" / "launchers" / "landlock_exec.py"
DEFAULT_NODE = "/home/user/.local/share/fnm/node-versions/v20.19.6/installation/bin/node"
DEFAULT_MSTEAMS = "/home/user/proyectos/msteams-mcp"

ALLOWED_HOSTS: frozenset[str] = frozenset({"login.microsoftonline.com", "authsvc.teams.microsoft.com"})
EGRESS_PORT = 443
HELPER_TIMEOUT = 120.0
TRANSIENT_RETRY_DELAY = 20.0
MAX_HEADER = 8192
MAX_HELPER_OUTPUT = 8192
CONNECT_TIMEOUT = 10.0
IDLE_TIMEOUT = 60.0
NEEDS_RELOGIN = frozenset({"ReloginRequired", "SessionMissing", "SessionUnreadable"})
TRANSIENT = frozenset({"NetworkError", "Timeout"})

Resolver = Callable[[str, int], tuple[str, int]]


# ── egress proxy (CONNECT over a UNIX socket, closed host list) ─────────────────────────────────────────────────

def resolve_public(host: str, port: int) -> tuple[str, int]:
    """A public IP (is_global) of `host`, IPv4 first. Never loopback, LAN, CGNAT/tailnet or link-local."""
    found: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for family, _, _, _, addr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        ip = ipaddress.ip_address(addr[0])
        if ip.is_global:
            found.append(ip)
    if not found:
        raise OSError("no public address")
    best = min(found, key=lambda ip: ip.version)
    return str(best), port


def preresolve(resolve: Resolver, hosts: frozenset[str] = ALLOWED_HOSTS,
               port: int = EGRESS_PORT) -> Resolver:
    """Resolves the closed list BEFORE restricting itself: afterwards the launcher has no UDP (and no DNS). A run lasts
    under 2 min; the TTL does not matter. A host outside the list never gets here (the proxy refuses it first)."""
    table = {host: resolve(host, port) for host in sorted(hosts)}

    def lookup(host: str, _port: int) -> tuple[str, int]:
        return table[host]

    return lookup


class EgressProxy:
    """Single-use CONNECT proxy listening on a UNIX socket. `start_listening()` before restricting the
    process (listen() is denied afterwards); `serve()` starts the accepting thread."""

    def __init__(self, path: Path, *, allowed: frozenset[str] = ALLOWED_HOSTS, port: int = EGRESS_PORT,
                 resolve: Resolver = resolve_public) -> None:
        self.path = path
        self.allowed = allowed
        self.port = port
        self.resolve = resolve
        self.counts = {"allowed": 0, "refused": 0}
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._threads: list[threading.Thread] = []
        self._closed = threading.Event()

    def start_listening(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o177)
        try:
            sock.bind(str(self.path))
        finally:
            os.umask(old)
        os.chmod(self.path, 0o600)
        sock.listen(8)
        self._sock = sock

    def serve(self) -> None:
        thread = threading.Thread(target=self._accept_loop, name="egress", daemon=True)
        thread.start()
        self._threads.append(thread)

    def close(self) -> None:
        self._closed.set()
        if self._sock is not None:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self._sock.close()

    def _count(self, key: str) -> None:
        with self._lock:
            self.counts[key] += 1

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._closed.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            t.start()

    def _handle(self, conn: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            conn.settimeout(CONNECT_TIMEOUT)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(1024)
                if not chunk:
                    return
                buf += chunk
                if len(buf) > MAX_HEADER:
                    return
            head, _, rest = buf.partition(b"\r\n\r\n")
            target = self._parse_connect(head)
            if target is None:
                self._count("refused")
                conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            host, port = target
            try:
                addr = self.resolve(host, port)
                upstream = socket.create_connection(addr, timeout=CONNECT_TIMEOUT)
            except OSError:
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return
            self._count("allowed")
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest:
                upstream.sendall(rest)
            self._pump(conn, upstream)
        except OSError:
            return
        finally:
            for s in (conn, upstream):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    def _parse_connect(self, head: bytes) -> tuple[str, int] | None:
        try:
            line = head.split(b"\r\n", 1)[0].decode("ascii")
        except UnicodeDecodeError:
            return None
        parts = line.split(" ")
        if len(parts) != 3 or parts[0] != "CONNECT" or not parts[2].startswith("HTTP/1."):
            return None
        host, sep, port_s = parts[1].rpartition(":")
        host = host.lower()
        if not sep or not port_s.isdigit() or int(port_s) != self.port or host not in self.allowed:
            return None
        return host, int(port_s)

    @staticmethod
    def _pump(a: socket.socket, b: socket.socket) -> None:
        a.settimeout(None)
        b.settimeout(None)
        peers = {a: b, b: a}
        open_ = [a, b]
        while open_:
            ready, _, _ = select.select(open_, [], [], IDLE_TIMEOUT)
            if not ready:
                return
            for s in ready:
                try:
                    data = s.recv(65536)
                except OSError:
                    return
                if not data:
                    open_.remove(s)
                    try:
                        peers[s].shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    continue
                peers[s].sendall(data)


# ── sandbox ──────────────────────────────────────────────────────────────────────────────────────────────────────

def self_policy(upstream_ports: frozenset[int] = frozenset({EGRESS_PORT})) -> Any:
    """This launcher, after opening its UNIX socket: TCP only to 443, no bind()/listen(), no UDP, isolated."""
    impl = landlock.impl()
    return impl.Policy(connect=frozenset(upstream_ports), bind=frozenset(), scope=True, no_udp=True)


def build_helper_command(*, node_bin: str, msteams_dir: str, work_home: Path, helper: Path = HELPER,
                         extra_read: tuple[str, ...] = ()) -> list[str]:
    """The helper: no TCP, no UDP, no listen(), minimal reads and writes ONLY to its two files."""
    session_dir = work_home / ".teams-mcp-server"
    node_root = str(Path(node_bin).resolve().parents[1])
    return [
        "/usr/bin/python3", "-I", "-S", str(LANDLOCK_EXEC),
        "--connect-tcp", "none", "--bind-tcp", "none", "--scope", "--no-udp", "--no-dbus",
        "--read", "/usr", "--read", "/etc", "--read", "/proc/self", "--read", "/dev/urandom",
        "--write", "/dev/null",
        "--read", node_root, "--read", msteams_dir, "--read", str(helper), "--read", str(work_home),
        "--write", str(session_dir / teams_session.SESSION_FILE),
        "--write", str(session_dir / PROXY_COPY),
        *[arg for path in extra_read for arg in ("--read", path)],
        "--", node_bin, str(helper),
    ]


PROXY_COPY = "proxy-session-state.json"


def helper_env(*, work_home: Path, egress: Path, msteams_dir: str,
               extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {
        "HOME": str(work_home),
        "PATH": "/usr/bin",
        "LANG": "C.UTF-8",
        "TEAMS_REFRESH_EGRESS": str(egress),
        "TEAMS_REFRESH_MSTEAMS_DIST": str(Path(msteams_dir) / "dist"),
        "TEAMS_REFRESH_PROXY_COPY": str(work_home / ".teams-mcp-server" / PROXY_COPY),
        "TEAMS_EVENTS": "0",
        "TEAMS_UPLOAD_ROOTS": "",
    }
    if extra:
        env.update(extra)
    return env


# ── run ──────────────────────────────────────────────────────────────────────────────────────────────────────────

def _signature(path: Path) -> tuple[int, int, int] | None:
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    return st.st_ino, st.st_size, st.st_mtime_ns


def _envelope_ok(data: bytes) -> bool:
    """msteams-mcp's encrypted format ({iv, content, tag, version}); it is not decrypted here."""
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False
    return (isinstance(doc, dict) and doc.get("version") == 1
            and all(isinstance(doc.get(k), str) and doc[k] for k in ("iv", "content", "tag")))


def ensure_published_home(published_home: Path) -> Path:
    """Folder the proxy sees: .teams-mcp-server/ 0700 and token-cache.json → /dev/null (msteams-mcp always writes
    its token cache; this way the child does not need to write anywhere)."""
    session_dir = published_home / ".teams-mcp-server"
    session_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(published_home, 0o700)
    os.chmod(session_dir, 0o700)
    cache = session_dir / teams_session.TOKEN_CACHE_FILE
    if not (cache.is_symlink() and os.readlink(cache) == "/dev/null"):
        tmp = session_dir / f".{teams_session.TOKEN_CACHE_FILE}.{os.getpid()}.tmp"
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        os.symlink("/dev/null", tmp)
        os.replace(tmp, cache)
    return session_dir / teams_session.SESSION_FILE


def _parse_helper(stdout: bytes) -> dict[str, Any] | None:
    lines = [ln for ln in stdout[-MAX_HELPER_OUTPUT:].splitlines() if ln.strip()]
    if not lines:
        return None
    try:
        doc = json.loads(lines[-1].decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        ts = datetime.fromisoformat(value)
    except ValueError:
        return None
    return ts if ts.tzinfo else None


def run_helper(cmd: list[str], env: dict[str, str], timeout: float) -> dict[str, Any]:
    try:
        proc = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=timeout, close_fds=True, check=False)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error_class": "Timeout", "error_code": "helper_timeout", "_completed": False}
    doc = _parse_helper(proc.stdout)
    if doc is None:
        code = "landlock" if proc.returncode == 78 else f"exit_{proc.returncode}"
        return {"ok": False, "error_class": "SandboxError" if proc.returncode == 78 else "HelperFailed",
                "error_code": code, "_completed": False}
    doc["_completed"] = proc.returncode == 0
    return doc


def refresh_once(
    *,
    canonical_dir: Path = teams_session.CANONICAL_DIR,
    published_home: Path = teams_session.PUBLISHED_HOME,
    status: Path | None = None,
    work_root: Path | None = None,
    node_bin: str = DEFAULT_NODE,
    msteams_dir: str = DEFAULT_MSTEAMS,
    sandbox: bool = True,
    resolve: Resolver = resolve_public,
    egress_port: int = EGRESS_PORT,
    upstream_ports: frozenset[int] = frozenset({EGRESS_PORT}),
    helper_extra_env: Mapping[str, str] | None = None,
    helper_extra_read: tuple[str, ...] = (),
    helper_timeout: float = HELPER_TIMEOUT,
    retry_delay: float = TRANSIENT_RETRY_DELAY,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> dict[str, Any]:
    """One full run. Returns the status written (or {"error_class": "Busy"} without writing anything)."""
    status = status or teams_session.status_path()
    status.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_fd = os.open(status.parent / "refresh.lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"error_class": "Busy"}
        return _refresh_locked(canonical_dir=canonical_dir, published_home=published_home, status=status,
                               work_root=work_root, node_bin=node_bin, msteams_dir=msteams_dir, sandbox=sandbox,
                               resolve=resolve, egress_port=egress_port, upstream_ports=upstream_ports,
                               helper_extra_env=helper_extra_env, helper_extra_read=helper_extra_read,
                               helper_timeout=helper_timeout, retry_delay=retry_delay, now=now)
    finally:
        os.close(lock_fd)


def _refresh_locked(*, canonical_dir: Path, published_home: Path, status: Path, work_root: Path | None,
                    node_bin: str, msteams_dir: str, sandbox: bool, resolve: Resolver, egress_port: int,
                    upstream_ports: frozenset[int], helper_extra_env: Mapping[str, str] | None,
                    helper_extra_read: tuple[str, ...], helper_timeout: float, retry_delay: float,
                    now: Callable[[], datetime]) -> dict[str, Any]:
    canonical = canonical_dir / teams_session.SESSION_FILE
    published = ensure_published_home(published_home)

    def record(**kw: Any) -> dict[str, Any]:
        cls = kw.get("error_class")
        return teams_session.record_attempt(now=now(), path=status, needs_relogin=cls in NEEDS_RELOGIN, **kw)

    before = _signature(canonical)
    if before is None:
        return record(ok=False, error_class="SessionMissing", error_code="no_session")
    try:
        original = canonical.read_bytes()
    except OSError:
        return record(ok=False, error_class="SessionUnreadable")
    if not _envelope_ok(original):
        return record(ok=False, error_class="SessionUnreadable", error_code="bad_envelope")

    work = Path(tempfile.mkdtemp(prefix="teams-refresh-", dir=str(work_root) if work_root else None))
    proxy = EgressProxy(work / "egress.sock", port=egress_port, resolve=resolve)
    try:
        os.chmod(work, 0o700)
        work_home = work / "home"
        session_dir = work_home / ".teams-mcp-server"
        session_dir.mkdir(mode=0o700, parents=True)
        work_session = session_dir / teams_session.SESSION_FILE
        work_proxy = session_dir / PROXY_COPY
        teams_session.install_atomic(original, work_session)
        teams_session.install_atomic(b"", work_proxy)      # Landlock --write requires the file to exist

        try:
            proxy.resolve = preresolve(resolve)
        except OSError:
            return record(ok=False, error_class="NetworkError", error_code="dns")
        proxy.start_listening()
        if sandbox:
            try:
                landlock.impl().restrict(self_policy(upstream_ports))
            except Exception:  # noqa: BLE001 - fail closed: no sandbox, no network
                return record(ok=False, error_class="SandboxError", error_code="self_restrict")
        proxy.serve()

        cmd = build_helper_command(node_bin=node_bin, msteams_dir=msteams_dir, work_home=work_home,
                                   extra_read=helper_extra_read)
        if not sandbox:
            cmd = cmd[cmd.index("--") + 1:]
        env = helper_env(work_home=work_home, egress=proxy.path, msteams_dir=msteams_dir, extra=helper_extra_env)
        result = run_helper(cmd, env, helper_timeout)
        if not result.get("ok") and result.get("error_class") in TRANSIENT and retry_delay >= 0:
            time.sleep(retry_delay)
            result = run_helper(cmd, env, helper_timeout)

        ok = result.get("ok") is True
        error_class = None if ok else teams_session.safe_class(result.get("error_class")) or "HelperFailed"
        error_code = teams_session.safe_code(result.get("error_code"))
        if result.get("_completed"):
            try:
                new_full = work_session.read_bytes()
                new_proxy = work_proxy.read_bytes()
            except OSError:
                new_full = new_proxy = b""
            changed = new_full != original and _envelope_ok(new_full)
            if changed or (ok and _envelope_ok(new_proxy)):
                if _signature(canonical) != before:
                    return record(ok=False, error_class="ConcurrentLogin", egress=proxy.counts)
                try:
                    if changed:
                        teams_session.install_atomic(new_full, canonical)
                    if _envelope_ok(new_proxy):
                        teams_session.install_atomic(new_proxy, published)
                except OSError:
                    return record(ok=False, error_class="InstallError", egress=proxy.counts)
        if proxy.counts["refused"] and not ok and error_class == "HelperFailed":
            error_class = "EgressRefused"
        return record(ok=ok, error_class=error_class, error_code=error_code,
                      refresh_token_expires_at=_ts(result.get("rt_expires_at")),
                      session_expires_at=_ts(result.get("session_expires_at")),
                      rt_renewed=result.get("rt_renewed") is True, egress=proxy.counts)
    finally:
        proxy.close()
        shutil.rmtree(work, ignore_errors=True)


def _summary(doc: Mapping[str, Any]) -> str:
    if doc.get("error_class") == "Busy" and "v" not in doc:
        return "teams-session-refresh: another run in progress"
    if doc.get("last_attempt_ok"):
        return (f"teams-session-refresh: ok (session until {doc.get('session_expires_at')}, "
                f"refresh token until {doc.get('refresh_token_expires_at')}"
                + (", refresh token renewed" if doc.get("rt_renewed_at") == doc.get("last_attempt_at") else "") + ")")
    code = doc.get("last_refresh_error_code")
    return (f"teams-session-refresh: failed {doc.get('last_refresh_error_class')}" + (f" ({code})" if code else "")
            + ("; a new login is needed" if doc.get("needs_relogin") else ""))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Renews the read-only proxy's Teams (UAG) session")
    parser.add_argument("--status", action="store_true", help="only print the status (teams_session.report)")
    parser.add_argument("--work-root", default=None, help="folder for the working copy (default $TMPDIR)")
    args = parser.parse_args(argv)
    if args.status:
        print(json.dumps(teams_session.report(), ensure_ascii=False, indent=1, sort_keys=True))
        return 0
    try:
        doc = refresh_once(work_root=Path(args.work_root) if args.work_root else None)
    except Exception as exc:  # noqa: BLE001 - only the class: never a message that could carry data
        print(f"teams-session-refresh: failed ({type(exc).__name__})", file=sys.stderr)
        return 1
    print(_summary(doc))
    if doc.get("error_class") == "Busy" or doc.get("last_refresh_error_class") == "ConcurrentLogin":
        return 0
    return 0 if doc.get("last_attempt_ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
