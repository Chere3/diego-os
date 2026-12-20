"""OUT-OF-BAND verifier of the Microsoft Teams read-only boundary behind the gateway's "teams" namespace
(`deploy/teams-ro/server.py`, service `teams-mcp-ro.service`). Writes
~/.local/state/diego-os/attest/teams.json (folder 0700, file 0600, atomic write; env
DIEGO_OS_ATTEST_TEAMS_PATH or --output change it). It is read, with no side effects, by
gateway/attest_file.py:load_external_attestation.

It never calls an MCP tool (not even a read) and never sends the bearer over HTTP: it only queries systemd
(`systemctl --user show`), `/proc/<pid>` of the proxy and of its child `msteams-mcp`, `/proc/net/tcp*`, `GET /health` +
`POST /mcp` without authentication (expects 401), the invariants of `deploy/teams-ro/server.py`, the hash of
`msteams-mcp/dist/index.js` and the in-memory SHA-256 of the gateway bearer (`token_sha256`).

Layers (all fail closed; a layer is fine only if all of its checks passed):
- binding: `teams` in gateway.toml points to `http://127.0.0.1:<port>/mcp`; `teams-mcp-ro.service` is active/running;
  the proxy process runs `deploy/teams-ro/server.py` without `--no-landlock` or `--bearer-env` and with `NoNewPrivs=1`;
  it listens on a single TCP socket `127.0.0.1:<port>`; `GET /health` gives 200 and `POST /mcp` without a bearer gives
  401; the 1Password bearer is read and its `token_sha256` is pinned.
- proxy_policy: `deploy/teams-ro/server.py` (with `source_sha256`) keeps its allowlist free of write names and a
  superset of `gateway.toml`, marks readOnlyHint=true/destructiveHint=false, removes `markRead` from the
  `teams_get_thread` schema and forces it to False in calls, builds the child with `landlock_exec.py` (`--bind-tcp none`,
  `--scope`, `--no-dbus`, `--no-unix-socket`, `--connect-tcp 443`, `--write` ONLY /dev/null and a `--read` list that
  does not cover ~/.teams-mcp-server or 1Password and includes the published copy), forces `TEAMS_EVENTS=0` /
  `TEAMS_UPLOAD_ROOTS=""` and HOME = published copy, no `OP_*` or D-Bus; and `msteams-mcp/dist/index.js` exists
  (`dist_sha256`). Session HEALTH (whether the tokens work) is NOT part of the attestation: teams_session.py.
- child_sandbox: the proxy has EXACTLY one direct child (`PPid == proxy_pid`), its `/proc/<pid>/exe` and `cmdline`
  are exactly Node + `msteams-mcp/dist/index.js`, it runs with `NoNewPrivs=1`, `Seccomp=2`, `Seccomp_filters >= 1`,
  has no listening TCP sockets and its `/proc/<pid>/environ` sets `TEAMS_EVENTS=0`, `TEAMS_UPLOAD_ROOTS=""`, HOME in
  ~/.local/state/diego-os/teams-ro and zero `OP_*`, `DBUS_SESSION_BUS_ADDRESS` or `XDG_RUNTIME_DIR` variables.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import importlib.util
import json
import os
import re
import socket
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import attest_money, config
from .attest_php import CheckFailed
from .gateway import attest, attest_file, policy

VERIFIER_VERSION = attest_file.TEAMS_RO_V1
LAYERS = attest_file.TEAMS_LAYERS
NAMESPACE = "teams"
SERVICE_NAME = "teams-mcp-ro.service"
SYSTEMCTL = "/usr/bin/systemctl"
DEFAULT_PROXY_SCRIPT = Path(__file__).resolve().parents[2] / "deploy" / "teams-ro" / "server.py"
DEFAULT_NODE = Path("/home/user/.local/share/fnm/node-versions/v20.19.6/installation/bin/node")
DEFAULT_ENTRY = Path("/home/user/proyectos/msteams-mcp/dist/index.js")
OUTPUT_ENV = "DIEGO_OS_ATTEST_TEAMS_PATH"
DEFAULT_OUTPUT = config.HOME / ".local" / "state" / "diego-os" / "attest" / "teams.json"
COMMAND_TIMEOUT = 20.0
HTTP_TIMEOUT = 5.0
DEADLINE_SECONDS = 60.0
SECRET_READ_TIMEOUT = 30.0
DEADLINE_REASON = "verification deadline reached"
_SERVICE_RE = re.compile(r"[A-Za-z0-9_.@-]{1,120}")
_SOCKET_LINK_RE = re.compile(r"socket:\[(\d+)\]")

Runner = attest_money.Runner
Proc = attest_money.Proc
SecretReader = attest_money.SecretReader
HttpProbe = Callable[[str, int, str, str, bytes | None, float], tuple[int, bytes]]


@dataclass(frozen=True)
class Target:
    service_name: str = SERVICE_NAME
    proxy_script: Path = DEFAULT_PROXY_SCRIPT
    node_bin: Path = DEFAULT_NODE
    entry_script: Path = DEFAULT_ENTRY
    gateway_config: Path | None = None
    proc_root: Path = Path("/proc")


def default_output(environ: Mapping[str, str] = os.environ) -> Path:
    value = environ.get(OUTPUT_ENV)
    return Path(value).expanduser() if value else DEFAULT_OUTPUT


def _http_probe(host: str, port: int, method: str, path: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read(65536)
    except (OSError, http.client.HTTPException) as exc:
        raise CheckFailed(f"http {method} {path} failed ({type(exc).__name__})") from None
    finally:
        conn.close()


def _endpoint_port(url: str | None) -> int:
    if not url:
        raise CheckFailed("gateway has no teams endpoint")
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        port = None
    if (
        parts.scheme != "http"
        or parts.hostname != "127.0.0.1"
        or port is None
        or parts.path != "/mcp"
        or parts.query
        or parts.fragment
        or parts.username
        or parts.password
    ):
        raise CheckFailed("gateway teams url must be http://127.0.0.1:<port>/mcp")
    return port


def _gateway_teams(target: Target) -> tuple[str | None, str | None, tuple[str, ...]]:
    from .gateway.config import ConfigError, load, resolve_path

    path = target.gateway_config if target.gateway_config is not None else resolve_path()
    if path is None:
        raise CheckFailed("gateway is off (no config)")
    try:
        cfg = load(Path(path))
    except ConfigError:
        raise CheckFailed("gateway config is invalid") from None
    servers = [s for s in cfg.servers if s.namespace == NAMESPACE]
    if len(servers) != 1 or servers[0].transport != "http":
        raise CheckFailed("gateway has no http teams server")
    return servers[0].url, servers[0].bearer_op_ref, servers[0].tools


def _read_status(proc_root: Path, pid: int) -> dict[str, str]:
    try:
        raw = (proc_root / str(pid) / "status").read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise CheckFailed(f"cannot read /proc/{pid}/status ({type(exc).__name__})") from None
    out: dict[str, str] = {}
    for line in raw.splitlines():
        k, sep, v = line.partition(":")
        if sep:
            out[k.strip()] = v.strip()
    return out


def _read_cmdline(proc_root: Path, pid: int) -> list[str]:
    try:
        raw = (proc_root / str(pid) / "cmdline").read_bytes()
    except OSError as exc:
        raise CheckFailed(f"cannot read /proc/{pid}/cmdline ({type(exc).__name__})") from None
    return [part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part]


def _read_environ_map(proc_root: Path, pid: int) -> dict[str, str]:
    try:
        raw = (proc_root / str(pid) / "environ").read_bytes()
    except OSError as exc:
        raise CheckFailed(f"cannot read /proc/{pid}/environ ({type(exc).__name__})") from None
    env: dict[str, str] = {}
    for entry in raw.split(b"\x00"):
        if not entry:
            continue
        text = entry.decode("utf-8", "replace")
        k, sep, v = text.partition("=")
        if sep:
            env[k] = v
    return env


def _socket_inodes(proc_root: Path, pid: int) -> set[str]:
    fd_dir = proc_root / str(pid) / "fd"
    try:
        entries = list(fd_dir.iterdir())
    except OSError as exc:
        raise CheckFailed(f"cannot inspect /proc/{pid}/fd ({type(exc).__name__})") from None
    inodes: set[str] = set()
    for entry in entries:
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        m = _SOCKET_LINK_RE.fullmatch(target)
        if m:
            inodes.add(m.group(1))
    return inodes


def _decode_ipv4(hex_addr: str) -> str:
    raw = bytes.fromhex(hex_addr)
    return socket.inet_ntop(socket.AF_INET, raw[::-1])


def _decode_ipv6(hex_addr: str) -> str:
    raw = bytes.fromhex(hex_addr)
    words = [raw[i : i + 4][::-1] for i in range(0, 16, 4)]
    return socket.inet_ntop(socket.AF_INET6, b"".join(words))


def _listening_sockets(proc_root: Path, inodes: set[str]) -> list[tuple[str, int]]:
    """Returns [(ip, port)] for every TCP socket (v4 and v6) in LISTEN state (0A) with an inode in `inodes`."""
    if not inodes:
        return []
    found: list[tuple[str, int]] = []
    for name, decoder in (("tcp", _decode_ipv4), ("tcp6", _decode_ipv6)):
        path = proc_root / "net" / name
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 10 or parts[3] != "0A":
                continue
            inode = parts[9]
            if inode not in inodes:
                continue
            addr_hex, sep, port_hex = parts[1].partition(":")
            if not sep:
                continue
            try:
                ip = decoder(addr_hex)
                port = int(port_hex, 16)
            except (ValueError, OSError):
                continue
            found.append((ip, port))
    return found


def _direct_children(proc_root: Path, parent_pid: int) -> list[int]:
    children: list[int] = []
    try:
        entries = list(proc_root.iterdir())
    except OSError as exc:
        raise CheckFailed(f"cannot scan {proc_root} ({type(exc).__name__})") from None
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == parent_pid:
            continue
        try:
            text = (entry / "status").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if line.startswith("PPid:"):
                val = line.partition(":")[2].strip()
                if val.isdigit() and int(val) == parent_pid:
                    children.append(pid)
                break
    return sorted(children)


def _sha256_file(path: Path) -> str:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise CheckFailed(f"cannot stat {path.name} ({type(exc).__name__})") from None
    if not path.is_file() or st.st_size <= 0:
        raise CheckFailed(f"{path.name} is not a non-empty file")
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _load_proxy_module(path: Path) -> Any:
    spec = importlib.util.spec_from_file_location("_diego_os_attest_teams_proxy", path)
    if spec is None or spec.loader is None:
        raise CheckFailed("cannot load teams-ro proxy module")
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:  # noqa: BLE001
        raise CheckFailed(f"proxy module import failed ({type(exc).__name__})") from None
    return mod


def _check_proxy_invariants(mod: Any, gateway_tools: Sequence[str], target: Target) -> str:
    allowed = getattr(mod, "ALLOWED_TOOLS", None)
    if not isinstance(allowed, frozenset) or not allowed or not all(isinstance(t, str) for t in allowed):
        raise CheckFailed("proxy ALLOWED_TOOLS must be a non-empty frozenset[str]")
    write_like = sorted(t for t in allowed if policy.looks_like_write(t))
    if write_like:
        raise CheckFailed(f"proxy ALLOWED_TOOLS contains write-like tools: {', '.join(write_like[:5])}")
    missing_gw = sorted(set(gateway_tools) - allowed)
    if missing_gw:
        raise CheckFailed(f"gateway tools outside proxy allowlist: {', '.join(missing_gw[:5])}")

    annotations = getattr(mod, "READ_ONLY_ANNOTATIONS", None)
    if not isinstance(annotations, dict) or annotations.get("readOnlyHint") is not True or annotations.get("destructiveHint") is not False:
        raise CheckFailed("proxy READ_ONLY_ANNOTATIONS must enforce readOnlyHint=True and destructiveHint=False")

    sanitize_def = getattr(mod, "sanitize_tool_definition", None)
    sanitize_args = getattr(mod, "sanitize_call_arguments", None)
    if not callable(sanitize_def) or not callable(sanitize_args):
        raise CheckFailed("proxy missing sanitize_tool_definition or sanitize_call_arguments")

    probe_tool = {
        "name": "teams_get_thread",
        "inputSchema": {
            "type": "object",
            "properties": {"chatId": {"type": "string"}, "markRead": {"type": "boolean"}},
            "required": ["chatId", "markRead"],
        },
    }
    sanitized_tool = sanitize_def(probe_tool)
    schema = sanitized_tool.get("inputSchema") if isinstance(sanitized_tool, dict) else None
    props = schema.get("properties") if isinstance(schema, dict) else None
    req = schema.get("required") if isinstance(schema, dict) else None
    ann = sanitized_tool.get("annotations") if isinstance(sanitized_tool, dict) else None
    if not isinstance(props, dict) or "markRead" in props or (isinstance(req, list) and "markRead" in req):
        raise CheckFailed("proxy failed to strip markRead from teams_get_thread schema")
    if not isinstance(ann, dict) or ann.get("readOnlyHint") is not True or ann.get("destructiveHint") is not False:
        raise CheckFailed("proxy sanitize_tool_definition failed to attach read-only annotations")

    sanitized_args = sanitize_args("teams_get_thread", {"chatId": "19:abc", "markRead": True})
    if not isinstance(sanitized_args, dict) or sanitized_args.get("markRead") is not False:
        raise CheckFailed("proxy failed to force markRead=False on teams_get_thread calls")

    build_cmd = getattr(mod, "build_child_command", None)
    build_env = getattr(mod, "build_child_env", None)
    if not callable(build_cmd) or not callable(build_env):
        raise CheckFailed("proxy missing build_child_command or build_child_env")

    cmd = build_cmd(node_bin=str(target.node_bin), entry_script=str(target.entry_script), use_landlock=True)
    if not isinstance(cmd, list) or len(cmd) < 8:
        raise CheckFailed("proxy build_child_command returned invalid argv")
    if cmd[:3] != ["/usr/bin/python3", "-I", "-S"] or not cmd[3].endswith("landlock_exec.py"):
        raise CheckFailed("proxy child command does not invoke landlock_exec.py via /usr/bin/python3 -I -S")
    if "--scope" not in cmd or "--no-dbus" not in cmd:
        raise CheckFailed("proxy child command missing --scope or --no-dbus")
    try:
        bind_idx = cmd.index("--bind-tcp")
    except ValueError:
        raise CheckFailed("proxy child command missing --bind-tcp none") from None
    if bind_idx + 1 >= len(cmd) or cmd[bind_idx + 1] != "none":
        raise CheckFailed("proxy child command does not disable TCP bind")
    _check_child_filesystem(cmd)

    env = build_env({
        "HOME": "/home/user",
        "PATH": "/usr/bin",
        "OP_SERVICE_ACCOUNT_TOKEN": "secret-probe",
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/bus",
        "XDG_RUNTIME_DIR": "/run/user/1000",
    })
    if not isinstance(env, dict):
        raise CheckFailed("proxy build_child_env did not return a dict")
    if env.get("TEAMS_EVENTS") != "0" or env.get("TEAMS_UPLOAD_ROOTS") != "":
        raise CheckFailed("proxy build_child_env does not force TEAMS_EVENTS=0 and TEAMS_UPLOAD_ROOTS=''")
    if any(k.startswith("OP_") or k in {"DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"} for k in env):
        raise CheckFailed("proxy build_child_env leaked forbidden environment keys")
    published = getattr(mod, "PUBLISHED_HOME", None)
    if not isinstance(published, str) or env.get("HOME") != published or not _is_published_home(published):
        raise CheckFailed("proxy build_child_env HOME is not the published session copy")

    return (f"allowlist={len(allowed)} tools (0 write-like), markRead stripped+forced False, "
            "child write-less (/dev/null), TCP 443 only, no UNIX sockets, HOME=published copy")


# The proxy's child: NO writes (only /dev/null), no UNIX sockets, TCP only to 443 and reads that never cover the
# canonical session (~/.teams-mcp-server: refresh token and browser profile with the SSO cookie), nor 1Password.
_CHILD_FORBIDDEN_READS = (
    Path("/home/user/.teams-mcp-server"),
    Path("/home/user/.config/hermes"),
    Path("/home/user/.config/op"),
)
_PUBLISHED_ROOT = Path("/home/user/.local/state/diego-os/teams-ro")


def _is_published_home(value: str) -> bool:
    path = Path(value)
    return path.is_absolute() and ".." not in path.parts and (path == _PUBLISHED_ROOT or _PUBLISHED_ROOT in path.parents)


def _flag_values(cmd: Sequence[str], flag: str) -> list[str]:
    return [cmd[i + 1] for i, arg in enumerate(cmd[:-1]) if arg == flag]


def _check_child_filesystem(cmd: Sequence[str]) -> None:
    opts = list(cmd[:cmd.index("--")]) if "--" in cmd else list(cmd)
    if "--hide" in opts:
        raise CheckFailed("proxy child must use a --read allowlist, not --hide")
    if "--no-unix-socket" not in opts:
        raise CheckFailed("proxy child command missing --no-unix-socket")
    if _flag_values(opts, "--connect-tcp") != ["443"]:
        raise CheckFailed("proxy child command must allow TCP connect to 443 only")
    if _flag_values(opts, "--write") != ["/dev/null"]:
        raise CheckFailed("proxy child may only write /dev/null")
    reads = [v.removeprefix("-") for v in _flag_values(opts, "--read")]
    if not reads:
        raise CheckFailed("proxy child command has no --read allowlist")
    for value in reads:
        path = Path(value)
        if not path.is_absolute() or ".." in path.parts or path == Path("/") or path == Path("/home"):
            raise CheckFailed("proxy child --read entry is too broad or not absolute")
        for forbidden in _CHILD_FORBIDDEN_READS:
            if path == forbidden or forbidden in path.parents or path in forbidden.parents:
                raise CheckFailed("proxy child can read the canonical Teams session or 1Password material")
    if not any(_is_published_home(v) for v in reads):
        raise CheckFailed("proxy child cannot read the published session copy")


def verify(
    target: Target | None = None,
    *,
    runner: Runner | None = None,
    secret_reader: SecretReader | None = None,
    http_probe: HttpProbe | None = None,
    now: Callable[[], datetime] | None = None,
    clock: Callable[[], float] | None = None,
    deadline: float = DEADLINE_SECONDS,
) -> dict[str, Any]:
    """Runs the three layers (binding, proxy_policy, child_sandbox) and returns the teams_ro/1 document."""
    target = target or Target()
    budget = attest_money._Budget(deadline, clock or time.monotonic)
    run = runner or attest_money.run_command
    probe = http_probe or _http_probe

    def call(argv: Sequence[str], stdin: bytes = b"") -> Proc:
        return run(argv, stdin, budget.timeout(COMMAND_TIMEOUT))

    if secret_reader is None:
        from .secrets import op_read
        secret_reader = op_read

    checks = attest_money._Checks()
    gw: dict[str, Any] = {"url": None, "port": None, "ref": None, "tools": ()}
    state: dict[str, Any] = {
        "proxy_pid": None,
        "child_pid": None,
        "token_sha256": None,
        "source_sha256": None,
        "dist_sha256": None,
    }

    # --- Layer 1: binding ---
    def gateway_cfg() -> str:
        url, ref, tools = _gateway_teams(target)
        port = _endpoint_port(url)
        gw["url"], gw["port"], gw["ref"], gw["tools"] = url, port, ref, tools
        return f"teams -> {url} ({len(tools)} gateway tools)"

    def service_active() -> str:
        if not _SERVICE_RE.fullmatch(target.service_name):
            raise CheckFailed("invalid service name")
        proc = call([
            SYSTEMCTL, "--user", "show",
            "-p", "ActiveState", "-p", "SubState", "-p", "MainPID",
            "--value", target.service_name,
        ])
        if proc.returncode != 0:
            raise CheckFailed(f"systemctl show failed (exit {proc.returncode})")
        lines = [ln.strip() for ln in proc.stdout.decode("utf-8", "strict").splitlines()]
        if len(lines) < 3:
            raise CheckFailed("unexpected systemctl show output")
        active, sub, pid_s = lines[0], lines[1], lines[2]
        if active != "active" or sub != "running":
            raise CheckFailed(f"{target.service_name} is {active}/{sub}, expected active/running")
        if not pid_s.isdigit() or int(pid_s) <= 0:
            raise CheckFailed(f"{target.service_name} has invalid MainPID")
        state["proxy_pid"] = int(pid_s)
        return f"{target.service_name} active/running (MainPID {state['proxy_pid']})"

    def proxy_process() -> str:
        pid = state["proxy_pid"]
        if not isinstance(pid, int):
            raise CheckFailed("no proxy pid")
        argv = _read_cmdline(target.proc_root, pid)
        if not argv:
            raise CheckFailed("empty proxy cmdline")
        expected_script = str(target.proxy_script.resolve())
        if not any(Path(arg).resolve() == Path(expected_script) for arg in argv if arg.endswith("server.py")):
            raise CheckFailed("proxy process is not running deploy/teams-ro/server.py")
        forbidden_flags = [f for f in ("--no-landlock", "--bearer-env") if f in argv]
        if forbidden_flags:
            raise CheckFailed(f"proxy running with forbidden flags: {', '.join(forbidden_flags)}")
        status = _read_status(target.proc_root, pid)
        if status.get("NoNewPrivs") != "1":
            raise CheckFailed(f"proxy NoNewPrivs={status.get('NoNewPrivs')!r}, expected 1")
        return f"pid {pid} running {target.proxy_script.name} with NoNewPrivs=1 and Landlock enabled"

    def listening_socket() -> str:
        pid = state["proxy_pid"]
        port = gw["port"]
        if not isinstance(pid, int) or not isinstance(port, int):
            raise CheckFailed("missing proxy pid or gateway port")
        inodes = _socket_inodes(target.proc_root, pid)
        listeners = _listening_sockets(target.proc_root, inodes)
        if listeners != [("127.0.0.1", port)]:
            shown = ", ".join(f"{ip}:{p}" for ip, p in listeners) or "none"
            raise CheckFailed(f"proxy listeners [{shown}] != [127.0.0.1:{port}]")
        return f"only 127.0.0.1:{port}"

    def http_auth_gate() -> str:
        port = gw["port"]
        if not isinstance(port, int):
            raise CheckFailed("no gateway port")
        t = min(HTTP_TIMEOUT, budget.timeout(HTTP_TIMEOUT))
        status_h, body_h = probe("127.0.0.1", port, "GET", "/health", None, t)
        if status_h != 200:
            raise CheckFailed(f"GET /health returned HTTP {status_h}")
        try:
            payload = json.loads(body_h.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise CheckFailed("GET /health returned invalid JSON") from None
        if not isinstance(payload, dict) or payload.get("ok") is not True or payload.get("service") != "teams-mcp-ro":
            raise CheckFailed("GET /health payload mismatch")
        status_m, _ = probe("127.0.0.1", port, "POST", "/mcp", b'{"jsonrpc":"2.0","id":1,"method":"ping"}', t)
        if status_m != 401:
            raise CheckFailed(f"unauthenticated POST /mcp returned HTTP {status_m}, expected 401")
        return f"GET /health 200 (tools={payload.get('tools')}); unauthenticated POST /mcp 401"

    def bearer_hash() -> str:
        if not gw["ref"]:
            raise CheckFailed("gateway teams server has no bearer_op_ref")
        needed = SECRET_READ_TIMEOUT if deadline > SECRET_READ_TIMEOUT else attest_money.MIN_CALL_SECONDS
        if budget.remaining() < needed:
            raise CheckFailed(DEADLINE_REASON)
        try:
            bearer = secret_reader(gw["ref"])
        except Exception as exc:  # noqa: BLE001
            raise CheckFailed(f"bearer unavailable ({type(exc).__name__})") from None
        try:
            digest = attest.bearer_token_sha256(bearer)
        finally:
            bearer = ""
        if digest is None:
            raise CheckFailed("empty bearer token")
        state["token_sha256"] = digest
        return f"bearer sha256 {digest[:16]}…"

    checks.run("binding", "gateway_config", gateway_cfg)
    checks.run("binding", "service_active", service_active)
    checks.run("binding", "proxy_process", proxy_process)
    checks.run("binding", "listening_socket", listening_socket)
    checks.run("binding", "http_auth_gate", http_auth_gate)
    checks.run("binding", "bearer_hash", bearer_hash)

    # --- Layer 2: proxy_policy ---
    def proxy_source() -> str:
        sha = _sha256_file(target.proxy_script)
        state["source_sha256"] = sha
        mod = _load_proxy_module(target.proxy_script)
        summary = _check_proxy_invariants(mod, gw["tools"], target)
        return f"sha256 {sha[:16]}…; {summary}"

    def dist_entry() -> str:
        sha = _sha256_file(target.entry_script)
        state["dist_sha256"] = sha
        return f"{target.entry_script.name} sha256 {sha[:16]}…"

    checks.run("proxy_policy", "proxy_source", proxy_source)
    checks.run("proxy_policy", "dist_entry", dist_entry)

    # --- Layer 3: child_sandbox ---
    def child_process() -> str:
        pid = state["proxy_pid"]
        if not isinstance(pid, int):
            raise CheckFailed("no proxy pid")
        children = _direct_children(target.proc_root, pid)
        if len(children) != 1:
            raise CheckFailed(f"expected 1 child process under proxy pid {pid}, found {len(children)}")
        state["child_pid"] = children[0]
        return f"child pid {children[0]} (PPid {pid})"

    def child_exe_cmdline() -> str:
        cpid = state["child_pid"]
        if not isinstance(cpid, int):
            raise CheckFailed("no child pid")
        try:
            exe = os.path.realpath(os.readlink(target.proc_root / str(cpid) / "exe"))
        except OSError as exc:
            raise CheckFailed(f"cannot read child exe ({type(exc).__name__})") from None
        expected_node = os.path.realpath(str(target.node_bin))
        if exe != expected_node:
            raise CheckFailed("child executable is not the pinned node binary")
        argv = _read_cmdline(target.proc_root, cpid)
        expected_entry = os.path.realpath(str(target.entry_script))
        if len(argv) != 2 or os.path.realpath(argv[0]) != expected_node or os.path.realpath(argv[1]) != expected_entry:
            raise CheckFailed("child cmdline does not match [node, msteams-mcp/dist/index.js]")
        return "child runs pinned node + msteams-mcp/dist/index.js"

    def child_seccomp_nnp() -> str:
        cpid = state["child_pid"]
        if not isinstance(cpid, int):
            raise CheckFailed("no child pid")
        status = _read_status(target.proc_root, cpid)
        nnp = status.get("NoNewPrivs")
        seccomp = status.get("Seccomp")
        filters = status.get("Seccomp_filters", "0")
        if nnp != "1":
            raise CheckFailed(f"child NoNewPrivs={nnp!r}, expected 1")
        if seccomp != "2":
            raise CheckFailed(f"child Seccomp={seccomp!r}, expected 2 (filter mode)")
        if not filters.isdigit() or int(filters) < 1:
            raise CheckFailed(f"child Seccomp_filters={filters!r}, expected >= 1")
        return f"NoNewPrivs=1, Seccomp=2, Seccomp_filters={filters}"

    def child_no_listening_sockets() -> str:
        cpid = state["child_pid"]
        if not isinstance(cpid, int):
            raise CheckFailed("no child pid")
        inodes = _socket_inodes(target.proc_root, cpid)
        listeners = _listening_sockets(target.proc_root, inodes)
        if listeners:
            raise CheckFailed(f"child has {len(listeners)} listening TCP socket(s)")
        return "0 listening TCP sockets"

    def child_environ() -> str:
        cpid = state["child_pid"]
        if not isinstance(cpid, int):
            raise CheckFailed("no child pid")
        env = _read_environ_map(target.proc_root, cpid)
        if env.get("TEAMS_EVENTS") != "0":
            raise CheckFailed("child missing TEAMS_EVENTS=0")
        if env.get("TEAMS_UPLOAD_ROOTS") != "":
            raise CheckFailed("child missing empty TEAMS_UPLOAD_ROOTS")
        bad_keys = sorted(k for k in env if k.startswith("OP_") or k in {"DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"})
        if bad_keys:
            raise CheckFailed(f"child inherited forbidden env keys: {', '.join(bad_keys)}")
        if not _is_published_home(env.get("HOME", "")):
            raise CheckFailed("child HOME is not the published session copy")
        return "TEAMS_EVENTS=0, TEAMS_UPLOAD_ROOTS='', HOME=published copy, 0 OP_*/D-Bus keys"

    checks.run("child_sandbox", "child_process", child_process)
    checks.run("child_sandbox", "child_exe_cmdline", child_exe_cmdline)
    checks.run("child_sandbox", "child_seccomp_nnp", child_seccomp_nnp)
    checks.run("child_sandbox", "child_no_listening_sockets", child_no_listening_sockets)
    checks.run("child_sandbox", "child_environ", child_environ)

    when = (now or (lambda: datetime.now(UTC)))()
    return {
        "verifier_version": VERIFIER_VERSION,
        "checked_at": when.astimezone(UTC).isoformat(timespec="seconds"),
        "endpoint": gw["url"],
        "token_sha256": state["token_sha256"],
        "service_name": target.service_name,
        "proxy_pid": state["proxy_pid"],
        "child_pid": state["child_pid"],
        "source_sha256": state["source_sha256"],
        "dist_sha256": state["dist_sha256"],
        "layers": {layer: checks.summary(layer) for layer in LAYERS},
        "checks": checks.items,
    }


def run_cli(args: argparse.Namespace) -> int:
    """`diego-os attest teams`: writes teams.json (0 even if a layer fails: the file IS the result). If the 1Password
    bearer could not be read and there is already a verdict, it keeps it and exits with 1
    (attest_money.write_unless_inconclusive)."""
    target = Target(
        service_name=args.service or SERVICE_NAME,
        proxy_script=Path(args.proxy_script).expanduser() if args.proxy_script else DEFAULT_PROXY_SCRIPT,
        node_bin=Path(args.node).expanduser() if args.node else DEFAULT_NODE,
        entry_script=Path(args.entry).expanduser() if args.entry else DEFAULT_ENTRY,
        gateway_config=Path(args.gateway_config).expanduser() if args.gateway_config else None,
    )
    doc = verify(target)
    attest_money.write_unless_inconclusive(doc, Path(args.output).expanduser() if args.output else default_output())
    if args.print:
        print(json.dumps(doc, ensure_ascii=False, indent=1, sort_keys=True))
    return 0
