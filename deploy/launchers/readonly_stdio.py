"""READ-ONLY stdio launcher for the gateway's Python children (proton-mcp, hermes-mcp), with its own Landlock.

Usage (deploy/gateway.toml):

    /usr/bin/python3.14 -I -S -B -W ignore /home/user/proyectos/diego-os/deploy/launchers/readonly_stdio.py \
        --connect-tcp P|none --bind-tcp none --scope [--no-udp] [--no-dbus] [--no-unix-socket] --read PATH... \
        --write /dev/null [--venv VENV] [--prefetch-secret-tool ATTRIBUTE=VALUE,…] [--http-get URL]... \
        [--restart-on-replace SECONDS] [--attest] -- <module>

with cwd = the project folder. Runs with root's BASE Python (the same one as the child's venv) with -I -S: nothing from
the venv (not its .pth, not sitecustomize, not the project's pyvenv.cfg) runs before this launcher, so the first
non-root code in the process is this file. It imports nothing from diego_os. The options are those of landlock_exec.py
(same module, same semantics; see there) and here they are REQUIRED: --connect-tcp, --bind-tcp, --scope and at least
one --read (without --write, the child writes to no file). The old form (`<venv python> -B -W ignore
readonly_stdio.py …`, without --venv) still works the same, but the gateway no longer attests it (see gateway/attest.py).

0. --venv VENV (absolute path of the project's venv; it goes into the policy the gateway compares): its
   lib/pythonX.Y/site-packages is added with site.addsitedir() AFTER restricting itself, after delivering the
   --attest report (descriptor closed, variables removed) and after the IMAP channel test, just before importing the
   project: its .pth files and its sitecustomize already run UNDER Landlock. If that folder does not exist (another
   Python), 78.
1. sys.path like `python -c`, also just before importing the project (never before restricting itself: a project
   module named like a standard library module must not run without the layer): removes this file's folder and
   puts the cwd first (the projects are not installed in their venv; they are imported from their folder).
2. sqlite3.connect: to a `file:…?mode=ro` URI whose `-wal` does NOT exist it adds `immutable=1`. Without write access
   (the service's ProtectHome, Landlock), SQLite cannot create the `-shm` of a WAL-mode database and fails with
   "unable to open database file" (e.g. ~/.hermes/cron/executions.db from estado_hermes). Without `-wal` there is
   nothing pending to read outside the database, and immutable opens it without `-shm` or locks. With `-wal` present
   it opens normally: SQLite uses the existing `-shm` read-only.
3. --no-dbus: removes DBUS_SESSION_BUS_ADDRESS, DBUS_SYSTEM_BUS_ADDRESS and XDG_RUNTIME_DIR (hermes never uses D-Bus).
   --prefetch-secret-tool ATTRIBUTE=VALUE,… (proton; requires --no-dbus and --no-unix-socket): BEFORE restricting
   itself and before removing those variables, the launcher runs `/usr/bin/secret-tool lookup ATTRIBUTE VALUE …`
   (fixed path, literal attributes: [a-z][a-z0-9_.-]{0,31} = [A-Za-z0-9_.@+-]{1,64}, 1-4 pairs without repeats)
   with stdin and stderr to /dev/null and 15 s; the password stays ONLY in memory (never in the environment, argv or
   a file). If it fails: 78 (with --attest, a SecretPrefetchError error report). Afterwards, the project's
   subprocess.run([secret-tool|/usr/bin/secret-tool, "lookup", <the same attributes in the same order>], …) returns
   it without running anything (that is what proton_mcp/imap_ro.BridgeConnection._open does, unmodified); any other
   secret-tool → exit code 1. So the child does not need D-Bus: no session bus (and no StartTransientUnit) and with
   --no-unix-socket.
4. Landlock + seccomp (landlock_exec.restrict, which also CHECKS that it took effect) BEFORE importing the
   project: from here on the child only reads its list, only connects over TCP to its ports (not via TCP Fast Open,
   MPTCP, SCTP, AF_SMC or io_uring either), opens no listeners (no bind() or listen()), with --no-udp sends no
   datagrams, does not talk to abstract sockets and sends no signals outside.
   --restart-on-replace S: a FILE rule sticks to its inode; if every S seconds one of those files
   is now a different one (replaced by rename, e.g. hermes' whisper-money-finance-freshness.json, every day) or
   appeared/disappeared, the child exits (0) and the gateway relaunches it on the next call with new rules, instead
   of failing with EACCES until someone restarts it. It never widens anything: it only recycles.
   --http-get URL (repeatable; ONLY http://127.0.0.1:<port>/<path>, and requires --connect-tcp none): the child has no
   TCP. BEFORE restricting itself, the launcher creates a socketpair and a HELPER (fork, no exec) that restricts
   itself: TCP connect() only to the ports of those URLs, no files (only /dev/null), no bind/listen, no UDP, no
   UNIX sockets, --scope; stdin/stdout/stderr to /dev/null and no other inherited descriptor. Protocol: 1 byte (the
   URL index) → one JSON line {"status": int} or {"error": "<Class>"}; GET only, no body, 5 s, reads at most
   1 KiB and only interprets the status line. It exits when the socketpair closes (it dies with the child). In the
   child, urllib.request.urlopen is replaced: EXACTLY those URLs with GET go to the helper (response with .status,
   usable with `with`; >= 400 → HTTPError, like urllib); anything else → URLError("blocked"). So hermes-mcp
   (unmodified) keeps doing GET /health and cannot open any TCP of its own (not to another host either).
   --attest: attestation report for the gateway (see landlock_exec.py, "Attestation"), with the helper's inside.
5. IMAP channel (proton, the gateway's "imap-proxy" mechanism): if the environment carries DIEGO_OS_IMAP_CHANNEL_FD
   (set ONLY by the gateway, with the fd via pass_fds; argv does not change), requires --connect-tcp none (otherwise 2),
   loads imap_channel.py from this folder by path (like landlock_exec.py), validates the fd (an AF_UNIX SOCK_STREAM
   socket; otherwise 2), makes it non-inheritable and removes the variable. AFTER restricting itself and delivering
   the --attest report, and BEFORE importing the project: connect() to 127.0.0.1:1143/1025 must give EACCES
   (otherwise 78), the test session the proxy judges must pass (otherwise 78) and then imaplib.IMAP4 goes through the
   channel (imap_channel.install): the child's only path to the Bridge is the gateway's read-only proxy.
6. Turns off the child's PLAIN TEXT log and OAuth store (`audit`, `Store`) BEFORE build(): those
   calls are recorded in the gateway's sealed log.
7. build()[0].run("stdio").

Exits: 2 = invalid usage (also: IMAP channel without --connect-tcp none or with an unusable fd); 78 = Landlock/seccomp
could not be fully applied, something stayed open, the helper was not restricted, --attest without the gateway's
channel, the --prefetch-secret-tool secret could not be read, the --venv site-packages does not exist, or the IMAP
channel: TCP to the Bridge not denied or the proxy test did not pass (fails closed, nothing is imported).
"""

from __future__ import annotations

import importlib
import importlib.util
import io
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from types import ModuleType
from typing import Any, NamedTuple, Self
from urllib.parse import parse_qsl, unquote

_MODULE = re.compile(r"^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)*$")
USAGE = ("usage: readonly_stdio.py --connect-tcp P|none --bind-tcp none --scope [--no-udp] [--no-dbus] "
         "[--no-unix-socket] --read PATH... [--write FILE]... [--venv VENV] [--prefetch-secret-tool A=V,...] "
         "[--http-get URL]... [--restart-on-replace SECONDS] [--attest] -- <module>")
EX_USAGE = 2
EX_CONFIG = 78
RESTART_FLAG = "--restart-on-replace"
IMAP_CHANNEL_ENV = "DIEGO_OS_IMAP_CHANNEL_FD"   # = imap_channel.ENV_CHANNEL_FD = the gateway's attest.IMAP_CHANNEL_ENV
IMAP_BRIDGE_PORTS = (1143, 1025)              # the Bridge's IMAP and SMTP: a child with a channel must reach neither
HELPER_TIMEOUT = 5.0                  # each helper GET
HELPER_MAX_RESPONSE = 1024            # the most the helper reads of an HTTP response
HELPER_REPLY_MAX = 512                # one helper line (reply to an index)
HELPER_HELLO_MAX = 16 * 1024          # its startup report
HELPER_HELLO_TIMEOUT = 15.0
_STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9][0-9])(?: [\x20-\x7e]*)?")
_ERROR_CLASS = re.compile(r"[A-Za-z][A-Za-z0-9]{0,39}")
VENV_FLAG = "--venv"
PREFETCH_FLAG = "--prefetch-secret-tool"
# FIXED path (never from config or the environment). Only a test changes it, by loading this module and assigning it.
SECRET_TOOL = "/usr/bin/secret-tool"
SECRET_TOOL_TIMEOUT = 15.0
SECRET_MAX_BYTES = 4096
MAX_SECRET_ATTRS = 4
# Name and value never start with "-": secret-tool would pass them to its option parser (e.g. "--help" prints usage
# to stdout with exit code 0 and that would be taken as the password).
_SECRET_ATTR = re.compile(r"[a-z][a-z0-9_.-]{0,31}")
_SECRET_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@+-]{0,63}")


def readonly_uri(database: object) -> object:
    """`file:<path>?mode=ro…` without `<path>-wal` → the same URI with `&immutable=1`. Everything else, as is."""
    if not isinstance(database, str) or not database.startswith("file:"):
        return database
    path, _, query = database[len("file:"):].partition("?")
    params = dict(parse_qsl(query, keep_blank_values=True))
    if params.get("mode") != "ro" or "immutable" in params:
        return database
    if path.startswith("//"):  # file://<authority>/path: only an empty authority or localhost
        authority, _, rest = path[2:].partition("/")
        if authority not in ("", "localhost"):
            return database
        path = "/" + rest
    real = unquote(path)
    if not real or os.path.exists(real + "-wal"):
        return database
    return database + "&immutable=1"


def install_sqlite_readonly() -> None:
    original = sqlite3.connect
    if getattr(original, "_dos_readonly", False):
        return

    def connect(database, *args, **kwargs):  # type: ignore[no-untyped-def]
        if kwargs.get("uri"):
            database = readonly_uri(database)
        return original(database, *args, **kwargs)

    connect._dos_readonly = True  # type: ignore[attr-defined]
    sqlite3.connect = connect  # type: ignore[assignment]


def landlock_module(here: str) -> ModuleType:
    """landlock_exec.py from this same folder, loaded by path (without touching sys.path or writing __pycache__)."""
    spec = importlib.util.spec_from_file_location("_dos_landlock_exec", os.path.join(here, "landlock_exec.py"))
    if spec is None or spec.loader is None:
        raise ImportError("landlock_exec.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses looks it up there when creating Policy
    spec.loader.exec_module(module)
    return module


def imap_channel_module(here: str) -> ModuleType:
    """imap_channel.py from this same folder, loaded by path (without touching sys.path or writing __pycache__)."""
    spec = importlib.util.spec_from_file_location("_dos_imap_channel", os.path.join(here, "imap_channel.py"))
    if spec is None or spec.loader is None:
        raise ImportError("imap_channel.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _identity(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_dev, st.st_ino


def file_rules(read: tuple[str, ...]) -> dict[str, tuple[int, int] | None]:
    """The --read rules that are NOT folders (or do not exist yet): their current inode."""
    paths = (value.removeprefix("-") for value in read)
    return {path: _identity(path) for path in paths if not os.path.isdir(path)}


def restart_on_replace(watched: dict[str, tuple[int, int] | None], every: float) -> threading.Thread:
    """Thread (created AFTER Landlock: it inherits the layer) that ends the process if a watched file changed
    inode. os._exit: the gateway sees the child dead and relaunches it once on the next call."""
    def watch() -> None:
        while True:
            time.sleep(every)
            if any(_identity(path) != ident for path, ident in watched.items()):
                os._exit(0)

    thread = threading.Thread(target=watch, name="restart-on-replace", daemon=True)
    thread.start()
    return thread


class LaunchArgs(NamedTuple):         # NamedTuple: can be loaded by path without registering in sys.modules
    policy: Any                   # landlock_exec.Policy
    module: str
    every: float | None           # --restart-on-replace
    http_get: tuple[str, ...]     # --http-get, in order (the index is the helper protocol byte)
    attest: bool
    venv: str | None = None       # --venv
    secret: tuple[tuple[str, str], ...] = ()   # --prefetch-secret-tool, in order


def parse_secret_attrs(values: list[str]) -> tuple[tuple[str, str], ...]:
    """--prefetch-secret-tool A=V,B=W (only once): strict literal pairs, 1-4, no repeated attribute."""
    if not values:
        return ()
    if len(values) != 1 or len(values[0]) > 512:
        raise ValueError(PREFETCH_FLAG)
    pairs: list[tuple[str, str]] = []
    for item in values[0].split(","):
        attr, sep, value = item.partition("=")
        if not sep or not _SECRET_ATTR.fullmatch(attr) or not _SECRET_VALUE.fullmatch(value):
            raise ValueError(PREFETCH_FLAG)
        pairs.append((attr, value))
    if not 0 < len(pairs) <= MAX_SECRET_ATTRS or len({attr for attr, _ in pairs}) != len(pairs):
        raise ValueError(PREFETCH_FLAG)
    return tuple(pairs)


def parse_venv(values: list[str]) -> str | None:
    """--venv PATH (only once): absolute and normalized, never "/"."""
    if not values:
        return None
    venv = values[0]
    if len(values) != 1 or not os.path.isabs(venv) or os.path.normpath(venv) != venv or venv == "/":
        raise ValueError(VENV_FLAG)
    return venv


def parse_args(ll: ModuleType, argv: list[str]) -> LaunchArgs:
    """This launcher's options (what comes after the script). PolicyError/ValueError = invalid usage. The gateway
    uses this SAME parser to know which policy to expect (gateway/attest.py)."""
    opts, rest = ll.split(argv)
    opts, every_values = ll.take_values(opts, RESTART_FLAG)
    opts, urls = ll.take_values(opts, ll.HTTP_GET_FLAG)
    opts, venv_values = ll.take_values(opts, VENV_FLAG)
    opts, secret_values = ll.take_values(opts, PREFETCH_FLAG)
    opts, attest = ll.take_flag(opts, ll.ATTEST_FLAG)
    policy = ll.parse_policy(opts)
    every = None
    if every_values:
        every = float(every_values[0]) if len(every_values) == 1 else float("nan")
        if not 0.05 <= every <= 3600:
            raise ValueError(RESTART_FLAG)
    http_get = tuple(ll.parse_http_gets(urls))
    complete = (policy.connect is not None and policy.bind is not None and policy.scope and policy.read
                and not policy.hide)
    if len(rest) != 1 or not _MODULE.fullmatch(rest[0]) or not complete:
        raise ValueError("usage")
    if http_get and policy.connect != frozenset():
        raise ValueError("--http-get needs --connect-tcp none")      # the child has no TCP of its own
    secret = parse_secret_attrs(secret_values)
    if secret and not (policy.no_dbus and policy.no_unix):
        raise ValueError(f"{PREFETCH_FLAG} needs --no-dbus and --no-unix-socket")   # otherwise it makes no sense
    return LaunchArgs(policy, rest[0], every, http_get, attest, parse_venv(venv_values), secret)


def launcher_json(args: LaunchArgs) -> dict[str, object]:
    """What the gateway compares from this launcher along with the policy (it goes inside the report's "policy"). Only
    what is present: without --venv or --prefetch-secret-tool, the usual policy."""
    out: dict[str, object] = {}
    if args.venv is not None:
        out["venv"] = args.venv
    if args.secret:
        out["prefetch_secret_tool"] = [list(pair) for pair in args.secret]
    return out


def venv_site_packages(venv: str) -> str:
    """The venv's site-packages for THIS Python (lib/pythonX.Y/site-packages)."""
    return os.path.join(venv, "lib", f"python{sys.version_info[0]}.{sys.version_info[1]}", "site-packages")


# ------------------------------------------------------------------------------------------------ secreto

class SecretPrefetchError(RuntimeError):
    """secret-tool did not return the secret (no useful message: nothing from its output is ever shown)."""


class VenvError(RuntimeError):
    """The --venv site-packages does not exist for this Python."""


def _secret_argv(attrs: tuple[tuple[str, str], ...]) -> list[str]:
    return ["lookup", *(part for pair in attrs for part in pair)]


def prefetch_secret(attrs: tuple[tuple[str, str], ...], environ: dict[str, str]) -> str:
    """`SECRET_TOOL lookup A V …` BEFORE the layer (with the environment's D-Bus). Only the password, in memory: without
    the final newline, never empty and never over 4 KiB. SecretPrefetchError otherwise."""
    try:
        result = subprocess.run([SECRET_TOOL, *_secret_argv(attrs)], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=environ, close_fds=True,
                                timeout=SECRET_TOOL_TIMEOUT, check=False)
    except (OSError, subprocess.SubprocessError, ValueError):
        raise SecretPrefetchError("secret-tool") from None
    out = result.stdout
    if result.returncode != 0 or not out or len(out) > SECRET_MAX_BYTES:
        raise SecretPrefetchError("secret-tool")
    try:
        secret = out.decode("utf-8").removesuffix("\n")
    except UnicodeDecodeError:
        raise SecretPrefetchError("secret-tool") from None
    if not secret:
        raise SecretPrefetchError("secret-tool")
    return secret


def install_secret_shim(attrs: tuple[tuple[str, str], ...], secret: str) -> None:
    """subprocess.run([secret-tool|/usr/bin/secret-tool, "lookup", <attrs in order>], …) → the secret already read,
    without running anything (stdout as text if text was asked for). Any other secret-tool → exit code 1 without
    running anything (without D-Bus it would fail anyway). Any other command, as is."""
    original = subprocess.run
    expected = _secret_argv(attrs)

    def run(args: Any, *rest: Any, **kwargs: Any) -> Any:
        argv = list(args) if isinstance(args, (list, tuple)) else None
        if not argv or not isinstance(argv[0], str) or os.path.basename(argv[0]) != "secret-tool":
            return original(args, *rest, **kwargs)
        text = any(kwargs.get(k) for k in ("text", "universal_newlines", "encoding", "errors"))
        found = argv[0] in ("secret-tool", SECRET_TOOL) and argv[1:] == expected and not rest
        out = secret + "\n" if found else ""
        empty = "" if text else b""
        return subprocess.CompletedProcess(argv, 0 if found else 1, out if text else out.encode("utf-8"), empty)

    subprocess.run = run  # type: ignore[assignment]


# ------------------------------------------------------------------------------------------------ ayudante HTTP

class HelperError(RuntimeError):
    """The --http-get helper was not restricted or did not answer as it should."""


def _send_line(sock: socket.socket, payload: dict[str, Any]) -> None:
    sock.sendall((json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii"))


def _http_status(port: int, path: str) -> dict[str, Any]:
    """GET http://127.0.0.1:<port><path>, no body; only the status line, from whatever arrives within 1 KiB and 5 s."""
    deadline = time.monotonic() + HELPER_TIMEOUT
    data = b""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
            conn.settimeout(HELPER_TIMEOUT)
            conn.connect(("127.0.0.1", port))                # numeric IPv4: no getaddrinfo, no files
            conn.sendall((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                          "User-Agent: diego-os-readonly-stdio\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                          ).encode("ascii"))
            while b"\r\n" not in data and len(data) < HELPER_MAX_RESPONSE:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("helper deadline")
                conn.settimeout(remaining)
                chunk = conn.recv(HELPER_MAX_RESPONSE - len(data))
                if not chunk:
                    break
                data += chunk
    except OSError as exc:
        return {"error": type(exc).__name__}
    line, sep, _ = data.partition(b"\r\n")
    match = _STATUS_LINE.fullmatch(line) if sep else None
    if match is None:
        return {"error": "BadStatusLine"}
    return {"status": int(match.group(1))}


def _helper_main(ll: ModuleType, sock: socket.socket, targets: list[tuple[int, str]], canary: str | None,
                 probe_ports: tuple[int, ...] | None = None) -> None:
    """The helper (child process of the launcher, no exec): restricts itself, reports and serves indexes until EOF.
    probe_ports: the gateway's minus the helper's (None: v1 report, older gateway)."""
    policy = ll.http_helper_policy(port for port, _ in targets)
    ports = ll.helper_probe_ports(probe_ports, policy)
    try:
        abi = ll.restrict(policy, probe_ports=ports or ())
    except ll.LandlockError as exc:
        _send_line(sock, {"ok": False, "error": type(exc).__name__})
        return
    probes = ll.attest_probes(policy, canary, ports)
    _send_line(sock, {"abi": abi, "policy": ll.policy_json(policy), "probes": probes, "ok": ll.probes_ok(probes)})
    while True:
        try:
            request = sock.recv(1)
        except OSError:
            return
        if not request:
            return
        index = request[0]
        _send_line(sock, _http_status(*targets[index]) if index < len(targets) else {"error": "BadIndex"})


class HttpHelper:
    """Child side: the socketpair with the helper. One GET at a time; if the protocol breaks, it stays broken (fails
    closed: URLError until the child is relaunched)."""

    def __init__(self, pid: int, sock: socket.socket):
        self.pid, self._sock = pid, sock
        self._lock = threading.Lock()
        self._broken = False

    def _read_line(self, limit: int, timeout: float) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        data = b""
        while not data.endswith(b"\n"):
            remaining = deadline - time.monotonic()
            if remaining <= 0 or len(data) >= limit:
                raise HelperError("helper reply")
            self._sock.settimeout(remaining)
            chunk = self._sock.recv(limit - len(data))
            if not chunk:
                raise HelperError("helper closed")
            data += chunk
        if data.count(b"\n") != 1:
            raise HelperError("helper reply")
        reply = json.loads(data)
        if not isinstance(reply, dict):
            raise HelperError("helper reply")
        return reply

    def hello(self) -> dict[str, Any]:
        """The helper's startup report (for the attestation). HelperError if it was not restricted."""
        try:
            reply = self._read_line(HELPER_HELLO_MAX, HELPER_HELLO_TIMEOUT)
        except (OSError, ValueError) as exc:
            raise HelperError("helper hello") from exc
        if "policy" not in reply or "error" in reply:
            raise HelperError("helper not restricted")
        return {**reply, "pid": self.pid}

    def get(self, index: int) -> dict[str, Any]:
        with self._lock:
            if self._broken:
                return {"error": "HelperUnavailable"}
            try:
                self._sock.sendall(bytes((index,)))
                return self._read_line(HELPER_REPLY_MAX, HELPER_TIMEOUT + 3)
            except (OSError, ValueError, HelperError):
                self._broken = True
                self._sock.close()
                return {"error": "HelperUnavailable"}

    def stop(self) -> None:
        self._sock.close()
        try:
            os.waitpid(self.pid, 0)
        except ChildProcessError:
            pass


def start_http_helper(ll: ModuleType, urls: tuple[str, ...], canary: str | None,
                      probe_ports: tuple[int, ...] | None = None) -> HttpHelper:
    """fork() BEFORE restricting the child (the helper puts on its own layer: the ports the child will not have)."""
    targets = [ll.parse_http_get(url) for url in urls]
    mine, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    devnull = os.open(os.devnull, os.O_RDWR)
    pid = os.fork()
    if pid == 0:                                             # the helper
        try:
            mine.close()
            for target in (0, 1, 2):                         # never touches the gateway's MCP channel
                os.dup2(devnull, target)
            keep = theirs.fileno()
            os.closerange(3, keep)                           # nor the attestation descriptor nor anything inherited
            os.closerange(keep + 1, os.sysconf("SC_OPEN_MAX"))
            _helper_main(ll, theirs, targets, canary, probe_ports)
        finally:
            os._exit(0)
    os.close(devnull)
    theirs.close()
    return HttpHelper(pid, mine)


class HelperResponse:
    """What urlopen returns for an allowed URL: only the status (hermes-mcp only reads .status)."""

    def __init__(self, url: str, status: int, headers: Any):
        self.url, self.status, self.code, self.reason, self.headers = url, status, status, "", headers

    def getcode(self) -> int:
        return self.status

    def geturl(self) -> str:
        return self.url

    def info(self) -> Any:
        return self.headers

    def read(self, *args: Any) -> bytes:
        return b""

    def close(self) -> None:
        return None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def install_urlopen_shim(helper: HttpHelper, urls: tuple[str, ...]) -> None:
    """urllib.request.urlopen: EXACTLY the --http-get URLs with GET (no body, no options) go to the helper;
    anything else → URLError("blocked"). The child has no TCP: a path that does not go through here fails anyway."""
    import email.message
    import urllib.error
    import urllib.request

    index = {url: i for i, url in enumerate(urls)}

    def urlopen(url: Any, data: Any = None, timeout: Any = None, *args: Any, **kwargs: Any) -> HelperResponse:
        if isinstance(url, urllib.request.Request):
            full, method, body = url.full_url, url.get_method(), url.data
        else:
            full, method, body = url, "GET", None
        if (not isinstance(full, str) or full not in index or method != "GET" or data is not None
                or body is not None or args or kwargs):
            raise urllib.error.URLError("blocked")
        reply = helper.get(index[full])
        status = reply.get("status")
        if type(status) is int and 100 <= status <= 599:
            if status >= 400:
                raise urllib.error.HTTPError(full, status, "helper", email.message.Message(), io.BytesIO())
            return HelperResponse(full, status, email.message.Message())
        error = reply.get("error")
        raise urllib.error.URLError(error if isinstance(error, str) and _ERROR_CLASS.fullmatch(error) else "helper")

    urllib.request.urlopen = urlopen  # type: ignore[assignment]


# ------------------------------------------------------------------------------------------------ main

def _fail(channel: Any, helper: HttpHelper | None, exc: BaseException, message: str) -> int:
    """Before importing the project: the error (only its class) to the gateway, the helper stopped and 78."""
    if channel is not None:
        channel.fail(exc)
    if helper is not None:
        helper.stop()
    print(f"readonly_stdio: {message}", file=sys.stderr)
    return EX_CONFIG


def main(argv: list[str]) -> int:
    here = os.path.dirname(os.path.realpath(__file__))
    ll = landlock_module(here)
    try:
        args = parse_args(ll, argv[1:])
    except (ll.PolicyError, ValueError):
        print(USAGE, file=sys.stderr)
        return EX_USAGE
    policy = args.policy
    # IMAP channel (before anything else: neither the --http-get helper nor the project sees the variable).
    imap_value = os.environ.pop(IMAP_CHANNEL_ENV, None)
    imap = imap_fd = None
    if imap_value is not None:
        if policy.connect != frozenset():
            print(f"readonly_stdio: {IMAP_CHANNEL_ENV} needs --connect-tcp none", file=sys.stderr)
            return EX_USAGE
        try:
            imap = imap_channel_module(here)
            imap_fd = imap.parse_channel_fd(imap_value)
        except (ImportError, OSError, ValueError):
            print(f"readonly_stdio: {IMAP_CHANNEL_ENV}: invalid channel", file=sys.stderr)
            return EX_USAGE
    channel = None
    if args.attest:
        try:
            channel = ll.AttestChannel.from_environ(os.environ, policy)
        except ll.PolicyError as exc:
            print(f"readonly_stdio: {exc}", file=sys.stderr)
            return EX_CONFIG
    for name in ll.ATTEST_ENV:                               # never reach the project
        os.environ.pop(name, None)
    probe_ports = channel.probe_ports if channel is not None else None
    install_sqlite_readonly()
    site_packages = venv_site_packages(args.venv) if args.venv is not None else None
    if site_packages is not None and not os.path.isdir(site_packages):
        return _fail(channel, None, VenvError("venv"), "--venv: no site-packages for this Python")
    helper = None
    if args.http_get:
        # The shim: loaded here, before the layer and with sys.path still without the cwd (standard library only).
        for name in ("email.message", "urllib.error", "urllib.request"):
            importlib.import_module(name)
        helper = start_http_helper(ll, args.http_get, channel.canary if channel is not None else None, probe_ports)
    secret = None
    if args.secret:                   # with the environment's D-Bus, before removing it and before the layer; after the fork
        try:
            secret = prefetch_secret(args.secret, dict(os.environ))
        except SecretPrefetchError as exc:
            return _fail(channel, helper, exc, f"{PREFETCH_FLAG}: the keyring lookup failed")
    if policy.no_dbus:
        for name in ll.DBUS_ENV:
            os.environ.pop(name, None)
    watched = file_rules(policy.read) if args.every is not None else {}
    try:
        version = ll.restrict(policy, probe_ports=probe_ports or ())
        helper_report = helper.hello() if helper is not None else None
    except (ll.LandlockError, HelperError) as exc:
        return _fail(channel, helper, exc, str(exc))
    if channel is not None:
        try:
            channel.report(version, policy, ll.attest_probes(policy, channel.canary, probe_ports), helper_report,
                           launcher_json(args))
        except OSError:
            print("readonly_stdio: --attest: the report could not be delivered", file=sys.stderr)
            return EX_CONFIG
    if imap is not None and imap_fd is not None:
        # Already restricted and with the report delivered; nothing from the project imported yet.
        if not imap.tcp_blocked(IMAP_BRIDGE_PORTS):
            print("readonly_stdio: imap channel: tcp to the bridge is not denied", file=sys.stderr)
            return EX_CONFIG
        if not imap.run_probe(imap_fd):
            print("readonly_stdio: imap channel: the proxy probe did not pass", file=sys.stderr)
            return EX_CONFIG
        # With a prefetched password: if the Bridge denies LOGIN (e.g. after rotating it), the child exits so the
        # gateway relaunches it and reads the keyring again (without giving D-Bus back to the child).
        imap.install(imap_fd, on_auth_failed=(lambda: os._exit(1)) if secret is not None else None)
    if helper is not None:
        install_urlopen_shim(helper, args.http_get)
    if secret is not None:
        install_secret_shim(args.secret, secret)
    if watched and args.every is not None:
        restart_on_replace(watched, args.every)
    # Only here, already under the layer and with the report delivered: the venv (its .pth and sitecustomize run now)
    # and the cwd first in sys.path. Nothing from the project or its venv ran before.
    if site_packages is not None and site_packages not in sys.path:     # with -S it is never there (without -S, it already ran)
        import site

        site.addsitedir(site_packages)
    sys.path[:] = [p for p in sys.path if os.path.realpath(p or os.curdir) != here]
    sys.path.insert(0, os.getcwd())
    server = importlib.import_module(args.module)
    server.audit = lambda *a, **k: None      # the child's plain text log: off
    server.Store = lambda *a, **k: None      # its OAuth store (only used by its HTTP): off
    server.build()[0].run("stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
