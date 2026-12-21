"""Landlock (deploy/launchers/landlock_exec.py and readonly_stdio.py) and the D-Bus proxy of the remote service.

Everything runs in child processes (Landlock cannot be removed: it is never applied to the pytest process), with
their own sockets and temporary files. The D-Bus proxy is tested against a THROWAWAY dbus-daemon and gnome-keyring
(private bus without activation, temporary HOME and XDG_RUNTIME_DIR): never the real keyring. The opt-in tests
(DIEGO_OS_TEST_LAUNCHERS=1) launch the deploy policies with this machine's real paths and only report whether each
file could be opened, never its contents.
"""

from __future__ import annotations

import contextlib
import ctypes
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from diego_os import landlock
from diego_os.gateway.config import load

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "deploy" / "launchers" / "landlock_exec.py"
READONLY = ROOT / "deploy" / "launchers" / "readonly_stdio.py"
# Production path of the launchers (the one deploy/gateway.toml writes), even if the tests run in another copy.
DEPLOY_LAUNCHERS = "/home/user/proyectos/diego-os/deploy/launchers"
GATEWAY = ROOT / "deploy" / "gateway.toml"
DBUS_UNIT = ROOT / "deploy" / "systemd-user" / "diego-os-remote-dbus.service"
SYSTEM_PYTHON = "/usr/bin/python3"
ll = landlock.impl()
ABI = ll.abi()
needs_landlock = pytest.mark.skipif(ABI < 6 or not Path(SYSTEM_PYTHON).exists(),
                                    reason=f"Landlock ABI >= 6 and {SYSTEM_PYTHON} required (abi={ABI})")
opt_in = pytest.mark.skipif(os.environ.get("DIEGO_OS_TEST_LAUNCHERS") != "1",
                            reason="opt-in (DIEGO_OS_TEST_LAUNCHERS=1): real paths of this machine")


def run_launcher(opts: list[str], code: str, *args: str, env: dict[str, str] | None = None,
                 cwd: Path | str = "/") -> subprocess.CompletedProcess[str]:
    """`landlock_exec.py OPCIONES -- /usr/bin/python3 -I -c CODE args` (stdout: what the code prints)."""
    return subprocess.run([SYSTEM_PYTHON, "-I", str(LAUNCHER), *opts, "--", SYSTEM_PYTHON, "-I", "-c", code, *args],
                          capture_output=True, text=True, timeout=60, cwd=cwd,
                          env=env if env is not None else {"PATH": "/usr/bin"}, check=False)


@pytest.fixture()
def listeners():
    """Two TCP listeners of our own on 127.0.0.1 (free ports): (allowed, forbidden)."""
    socks = []
    for _ in range(2):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(8)
        socks.append(s)
    yield tuple(s.getsockname()[1] for s in socks)
    for s in socks:
        s.close()


PROBE = r"""
import json, os, signal, socket, sys
out = {}
def tcp(port):
    s = socket.socket(); s.settimeout(2)
    try:
        s.connect(("127.0.0.1", port)); return "ok"
    except OSError as exc:
        return type(exc).__name__
    finally:
        s.close()
def bind(port):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", port)); return "ok"
    except OSError as exc:
        return type(exc).__name__
    finally:
        s.close()
def read(path):
    try:
        with open(path, "rb") as f:
            f.read(1)
        return "ok"
    except OSError as exc:
        return type(exc).__name__
def write(path):
    try:
        with open(path, "w") as f:
            f.write("x")
        return "ok"
    except OSError as exc:
        return type(exc).__name__
spec = json.loads(sys.argv[1])
for port in spec.get("tcp", []):
    out[f"tcp:{port}"] = tcp(port)
for port in spec.get("bind", []):
    out[f"bind:{port}"] = bind(port)
for path in spec.get("read", []):
    out[f"read:{path}"] = read(path)
for path in spec.get("write", []):
    out[f"write:{path}"] = write(path)
if "kill" in spec:
    try:
        os.kill(spec["kill"], 0); out["kill"] = "ok"
    except OSError as exc:
        out["kill"] = type(exc).__name__
if spec.get("udp"):
    try:
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).close(); out["udp"] = "ok"
    except OSError as exc:
        out["udp"] = type(exc).__name__
if "abstract" in spec:
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect("\0" + spec["abstract"]); out["abstract"] = "ok"
    except OSError as exc:
        out["abstract"] = type(exc).__name__
    finally:
        s.close()
out["env"] = sorted(k for k in os.environ if k in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "KEEP"))
print(json.dumps(out))
"""


def probe(opts: list[str], spec: dict, **kw) -> dict:
    result = run_launcher(opts, PROBE, json.dumps(spec), **kw)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


# ------------------------------------------------------------------------------------------------ options

def test_cli_parsing_is_strict_and_backward_compatible():
    opts, cmd = ll.split(["--connect-tcp", "53,80,443,18799", "--", "/usr/bin/tailscaled", "--port=0"])
    policy = ll.parse_policy(opts)
    # tailscaled of the Funnel node: exactly what it had before (TCP connect only).
    assert policy == ll.Policy(connect=frozenset({53, 80, 443, 18799}))
    assert cmd == ["/usr/bin/tailscaled", "--port=0"] and not policy.filesystem and not policy.empty
    full = ll.parse_policy(["--connect-tcp", "none", "--bind-tcp", "18798,18799", "--scope", "--no-dbus",
                            "--read", "/usr", "--read", "-/nope", "--write", "/dev/null"])
    assert full.connect == frozenset() and full.bind == {18798, 18799} and full.scope and full.no_dbus
    assert full.read == ("/usr", "-/nope") and full.write == ("/dev/null",) and full.filesystem
    for bad in (["--connect-tcp", ""], ["--connect-tcp", "0"], ["--connect-tcp", "70000"], ["--connect-tcp", "x"],
                ["--connect-tcp", "1", "--connect-tcp", "2"], ["--scope", "--scope"], ["--read", "rel/path"],
                ["--read", "/usr/../etc"], ["--write", "-/dev/null"], ["--bogus"], ["--read"]):
        with pytest.raises(ll.PolicyError):
            ll.parse_policy(bad)
    with pytest.raises(ll.PolicyError):
        ll.split(["--connect-tcp", "1", "/bin/true"])                     # no "--"
    assert ll.declared_connect_ports(["-B", "x.py", "--connect-tcp", "8642,8644", "--", "m"]) == {8642, 8644}
    assert ll.declared_connect_ports(["-I", "x.py", "--connect-tcp", "none", "--", "/bin/x"]) == frozenset()
    assert ll.declared_connect_ports(["/bin/x", "--", "--connect-tcp", "1"]) is None   # after "--" does not count
    # --http-get: the child has no TCP, but the helper does use those ports (the unit has to allow them).
    assert ll.declared_connect_ports(["-B", "x.py", "--connect-tcp", "none", "--http-get", "http://127.0.0.1:8642/health",
                                      "--http-get", "http://127.0.0.1:8644/health", "--", "m"]) == {8642, 8644}
    assert ll.declared_connect_ports(["/bin/x", "--", "--http-get", "http://127.0.0.1:1/h"]) is None
    no_unix = ll.parse_policy(["--connect-tcp", "none", "--no-unix-socket"])
    assert no_unix.no_unix and no_unix.seccomp and not ll.parse_policy(["--connect-tcp", "none"]).no_unix
    assert ll.parse_policy(["--no-unix-socket"]).seccomp and not ll.parse_policy(["--no-unix-socket"]).empty
    with pytest.raises(ll.PolicyError):
        ll.parse_policy(["--no-unix-socket", "--no-unix-socket"])
    with pytest.raises(ll.PolicyError):
        ll.parse_policy(["--attest"])                         # launcher option, not a policy option
    assert ll.take_flag(["--a", "--attest", "--b"], "--attest") == (["--a", "--b"], True)
    assert ll.take_values(["--http-get", "u1", "--x", "--http-get", "u2"], "--http-get") == (["--x"], ["u1", "u2"])
    for bad_take in (lambda: ll.take_flag(["--attest", "--attest"], "--attest"),
                     lambda: ll.take_values(["--http-get"], "--http-get")):
        with pytest.raises(ll.PolicyError):
            bad_take()
    assert ll.parse_http_get("http://127.0.0.1:8642/health") == (8642, "/health")
    assert ll.parse_http_get("http://127.0.0.1:1/v1/health") == (1, "/v1/health")
    for bad_url in ("https://127.0.0.1:8642/health", "http://localhost:8642/health", "http://127.0.0.2:8642/health",
                    "http://[::1]:8642/health", "http://127.0.0.1/health", "http://127.0.0.1:08642/health",
                    "http://127.0.0.1:70000/health", "http://127.0.0.1:0/health", "http://127.0.0.1:8642",
                    "http://127.0.0.1:8642/", "http://127.0.0.1:8642/health?x=1", "http://127.0.0.1:8642/health#f",
                    "http://u@127.0.0.1:8642/health", "http://127.0.0.1:8642/../etc", "http://127.0.0.1:8642/a//b",
                    "http://127.0.0.1:8642/a b", "http://127.0.0.1:8642/%2e%2e", " http://127.0.0.1:1/h",
                    "http://127.0.0.1:8642/" + "a" * 200):
        with pytest.raises(ll.PolicyError):
            ll.parse_http_get(bad_url)
    with pytest.raises(ll.PolicyError):
        ll.parse_http_gets(["http://127.0.0.1:1/h", "http://127.0.0.1:1/h"])      # repeated
    assert ll.http_helper_policy([8644, 8642]) == ll.Policy(
        connect=frozenset({8642, 8644}), bind=frozenset(), scope=True, write=("/dev/null",), no_udp=True, no_unix=True)
    env = ll.child_env(ll.Policy(scope=True, no_dbus=True), {"DBUS_SESSION_BUS_ADDRESS": "x", "XDG_RUNTIME_DIR": "y",
                                                             "DBUS_SYSTEM_BUS_ADDRESS": "z", "HOME": "/h"})
    assert env == {"HOME": "/h"}
    hiding = ll.parse_policy(["--connect-tcp", "1", "--bind-tcp", "none", "--no-udp", "--hide", "/a/b", "--hide", "/c"])
    assert hiding.no_udp and hiding.hide == ("/a/b", "/c") and hiding.no_listen and hiding.tcp and hiding.seccomp
    assert ll.parse_policy(["--no-udp"]).seccomp and not ll.parse_policy(["--no-udp"]).empty
    assert not ll.parse_policy(["--bind-tcp", "80"]).no_listen                 # with ports, listen() is needed
    for bad in (["--no-udp", "--no-udp"], ["--hide", "/a", "--read", "/usr"], ["--hide", "-/a"], ["--hide", "/"],
                ["--hide", "rel"], ["--hide"]):
        with pytest.raises(ll.PolicyError):
            ll.parse_policy(bad)
    for machine in ("x86_64", "aarch64"):                                      # the filter builds on both
        for policy in (hiding, ll.Policy(connect=frozenset({1})), ll.Policy(no_udp=True), no_unix,
                       ll.http_helper_policy([8642])):
            program = ll.seccomp_program(policy, machine)
            assert program and len(program) % 8 == 0


def test_launcher_refuses_bad_usage_with_78_without_running_anything(tmp_path):
    marker = tmp_path / "ran"
    for opts in ([], ["--connect-tcp", "x"], ["--read", "/nope-not-here-xyz"]):
        out = subprocess.run([SYSTEM_PYTHON, "-I", str(LAUNCHER), *opts, "--", "/usr/bin/touch", str(marker)],
                             capture_output=True, text=True, timeout=30, check=False)
        assert out.returncode == 78, (opts, out.stderr)
    relative = subprocess.run([SYSTEM_PYTHON, "-I", str(LAUNCHER), "--connect-tcp", "1", "--", "touch", str(marker)],
                              capture_output=True, text=True, timeout=30, check=False)
    assert relative.returncode == 78 and not marker.exists()


# ------------------------------------------------------------------------------------------------ enforcement

@needs_landlock
def test_tailscaled_form_restricts_only_tcp_connect(listeners):
    allowed, other = listeners
    out = probe(["--connect-tcp", str(allowed)], {"tcp": [allowed, other], "bind": [0], "read": ["/etc/hostname"]})
    assert out[f"tcp:{allowed}"] == "ok" and out[f"tcp:{other}"] == "PermissionError"
    assert out["bind:0"] == "ok" and out["read:/etc/hostname"] == "ok"     # bind and files: unchanged


@needs_landlock
def test_connect_bind_files_scope_and_dbus_env_are_enforced(tmp_path, listeners):
    allowed, other = listeners
    inside, outside = tmp_path / "inside", tmp_path / "outside"
    inside.mkdir()
    outside.mkdir()
    (inside / "data.txt").write_text("ok")
    (outside / "secret.txt").write_text("nope")
    single = tmp_path / "single.txt"
    single.write_text("ok")
    abstract = f"dos-test-{os.getpid()}"
    with socket.socket(socket.AF_UNIX) as server_sock:
        server_sock.bind("\0" + abstract)
        server_sock.listen(1)
        opts = ["--connect-tcp", str(allowed), "--bind-tcp", "none", "--scope", "--no-dbus",
                "--read", "/usr", "--read", "/etc", "--read", "/proc/self", "--read", str(inside),
                "--read", str(single), "--read", f"-{tmp_path / 'missing'}", "--write", "/dev/null"]
        env = {"PATH": "/usr/bin", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/x", "XDG_RUNTIME_DIR": "/x", "KEEP": "1"}
        out = probe(opts, {"tcp": [allowed, other], "bind": [0, other],
                           "read": [str(inside / "data.txt"), str(single), str(outside / "secret.txt"),
                                    "/etc/hostname", str(Path.home() / ".bashrc")],
                           "write": ["/dev/null", str(inside / "data.txt"), str(inside / "new.txt")],
                           "kill": os.getpid(), "abstract": abstract}, env=env)
    assert out[f"tcp:{allowed}"] == "ok" and out[f"tcp:{other}"] == "PermissionError"
    assert out["bind:0"] == out[f"bind:{other}"] == "PermissionError"         # no TCP listener
    assert out[f"read:{inside / 'data.txt'}"] == out[f"read:{single}"] == out["read:/etc/hostname"] == "ok"
    assert out[f"read:{outside / 'secret.txt'}"] == "PermissionError"
    assert out[f"read:{Path.home() / '.bashrc'}"] in ("PermissionError", "FileNotFoundError")
    assert out["write:/dev/null"] == "ok"
    assert out[f"write:{inside / 'data.txt'}"] == out[f"write:{inside / 'new.txt'}"] == "PermissionError"
    assert out["kill"] == "PermissionError"            # --scope: no signal outside its domain (not even 0)
    assert out["abstract"] == "PermissionError"        # --scope: no outside abstract socket
    assert out["env"] == ["KEEP"]                      # --no-dbus
    assert (inside / "data.txt").read_text() == "ok" and not (inside / "new.txt").exists()


@needs_landlock
def test_layers_only_narrow_and_children_inherit(listeners):
    """A second layer (like serve()'s on top of the unit's) can only take away; children inherit both."""
    allowed, other = listeners
    code = (f"import json, socket, subprocess, sys\n"
            f"sys.path.insert(0, {str(LAUNCHER.parent)!r})\n"
            f"import landlock_exec as ll\n"
            f"ll.restrict(ll.Policy(connect=frozenset({{{other}}})))\n"   # asks for another: the outer layer does not allow it
            f"probe = 'import socket\\nfor p in ({allowed}, {other}):\\n    s = socket.socket()\\n"
            f"    print(p, s.connect_ex((\"127.0.0.1\", p)))'\n"
            f"print(subprocess.run([sys.executable, '-I', '-c', probe], capture_output=True, text=True).stdout)\n")
    out = run_launcher(["--connect-tcp", str(allowed)], code)
    assert out.returncode == 0, out.stderr
    results = dict(line.split() for line in out.stdout.split("\n") if line.strip())
    assert results == {str(allowed): "13", str(other): "13"}      # EACCES on both: the intersection is empty


BYPASS_PROBE = r"""
import ctypes, errno, json, socket, sys
port = int(sys.argv[1])
out = {}
def run(name, make):
    try:
        made = make()
    except OSError as exc:
        out[name] = errno.errorcode.get(exc.errno, str(exc.errno))
        return
    out[name] = made if isinstance(made, str) else "ok"
def tfo():
    s = socket.socket(); s.settimeout(3)
    try:
        s.sendto(b"tfo", socket.MSG_FASTOPEN, ("127.0.0.1", port)); return "sent"
    finally:
        s.close()
def tfo6():
    s = socket.socket(socket.AF_INET6); s.settimeout(3)
    try:
        s.sendto(b"tfo", socket.MSG_FASTOPEN, ("::ffff:127.0.0.1", port)); return "sent"
    finally:
        s.close()
def sendmsg_tfo():
    s = socket.socket(); s.settimeout(3)
    try:
        s.sendmsg([b"tfo"], [], socket.MSG_FASTOPEN, ("127.0.0.1", port)); return "sent"
    finally:
        s.close()
def mptcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 262); s.settimeout(3)
    try:
        s.connect(("127.0.0.1", port)); return "connected"
    finally:
        s.close()
def listen_unbound():
    s = socket.socket()
    try:
        s.listen(1); return "listening"
    finally:
        s.close()
def closing(make):
    def inner():
        made = make(); made.close()
    return inner
run("tfo", tfo)
run("tfo6", tfo6)
run("sendmsg_tfo", sendmsg_tfo)
run("mptcp", mptcp)
run("sctp", closing(lambda: socket.socket(socket.AF_INET, socket.SOCK_SEQPACKET)))
run("sctp_stream", closing(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132)))
run("smc_family", closing(lambda: socket.socket(43, socket.SOCK_STREAM)))
run("smc_proto", closing(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM, 256)))
run("vsock", closing(lambda: socket.socket(40, socket.SOCK_STREAM)))
run("listen_unbound", listen_unbound)
run("udp", closing(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM)))
run("tcp_socket", closing(lambda: socket.socket()))
run("unix", closing(lambda: socket.socket(socket.AF_UNIX)))
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.syscall(ctypes.c_long(425), ctypes.c_uint32(1), ctypes.create_string_buffer(120))
out["io_uring"] = "fd" if fd >= 0 else errno.errorcode.get(ctypes.get_errno())
print(json.dumps(out))
"""
CLOSED = {"tfo": "EACCES", "tfo6": "EACCES", "sendmsg_tfo": "EACCES", "mptcp": "EACCES", "sctp": "EACCES",
          "sctp_stream": "EACCES", "smc_family": "EAFNOSUPPORT", "smc_proto": "EACCES", "vsock": "EAFNOSUPPORT",
          "io_uring": "EACCES", "tcp_socket": "ok", "unix": "ok"}


def unit_policy_opts() -> list[str]:
    """The Landlock options of the REAL ExecStart of diego-os-remote.service."""
    unit = (ROOT / "deploy" / "systemd-user" / "diego-os-remote.service").read_text().replace("\\\n", " ")
    args = next(line for line in unit.splitlines() if line.startswith("ExecStart=")).split()
    return ll.split(args[3:])[0]


@needs_landlock
@pytest.mark.parametrize("form", ["oralb", "proton", "hermes", "unit", "stacked", "tailscaled"])
def test_what_landlock_does_not_see_is_closed_too(form, tmp_path):
    """Y-NET-BYPASS-1 / Y-NET-LISTEN-2: Landlock (ABI 7) only checks connect()/bind() on IPPROTO_TCP sockets. With
    the deploy policies, before: sendto(MSG_FASTOPEN) connected and passed data to a port that was not allowed,
    MPTCP (protocol 262) connected and listened, and listen() without bind() opened 0.0.0.0:<ephemeral>. Now the
    launcher's seccomp filter closes it (also SCTP, AF_SMC, IPPROTO_SMC, other families and io_uring) and the
    listener receives nothing."""
    if form in ("oralb", "proton", "hermes"):
        opts = deploy_children()[form][1]
        missing = [r for r in ll.parse_policy(opts).read if not r.startswith("-") and not os.path.exists(r)]
        if missing:
            pytest.skip(f"paths of the deploy policy are not on this machine: {missing}")
        opts = [*opts, "--read", str(tmp_path)]
    elif form == "unit":
        opts = unit_policy_opts()
    elif form == "tailscaled":
        opts = ["--connect-tcp", "53,80,443,18799"]                   # tailscaled-proton.service, as is
    else:
        opts = unit_policy_opts()
    probe_file = tmp_path / "probe.py"
    probe_file.write_text(BYPASS_PROBE)
    got: list[bytes] = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        listener.settimeout(0.5)
        port = listener.getsockname()[1]
        if form == "stacked":                                         # the unit's layer + one like confine()'s
            code = (f"import runpy, sys\nsys.path.insert(0, {str(LAUNCHER.parent)!r})\nimport landlock_exec as ll\n"
                    f"ll.restrict(ll.Policy(connect=frozenset({{15432}}), bind=frozenset(), scope=True, no_udp=True))\n"
                    f"sys.argv = [{str(probe_file)!r}, {str(port)!r}]\nrunpy.run_path({str(probe_file)!r})\n")
            result = run_launcher(opts, code)
        else:
            result = subprocess.run([SYSTEM_PYTHON, "-I", str(LAUNCHER), *opts, "--", SYSTEM_PYTHON, "-I",
                                     str(probe_file), str(port)], capture_output=True, text=True, timeout=60,
                                    env={"PATH": "/usr/bin"}, cwd="/", check=False)
        with contextlib.suppress(OSError):
            while True:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(0.5)
                    with contextlib.suppress(OSError):
                        got.append(conn.recv(100))
    assert result.returncode == 0, result.stderr
    out = json.loads(result.stdout)
    closed = {**CLOSED, "unix": "EACCES" if form in ("oralb", "proton", "hermes") else "ok"}    # --no-unix-socket
    assert {k: out[k] for k in closed} == closed, out
    no_listen = form != "tailscaled" and form != "unit"
    assert (out["listen_unbound"] == "EACCES") is no_listen, out    # the unit does listen (on its two ports)
    no_udp = form in ("oralb", "proton", "hermes", "stacked")
    assert (out["udp"] == "EACCES") is no_udp, out
    assert got == [], got                                            # nothing reached the port that is not allowed


@needs_landlock
def test_verify_catches_an_unconfined_process():
    """verify() (the last step of restrict(), and what serve() checks) sees what was left open: in a process with
    no layer, Fast Open/MPTCP/io_uring/connect work or the connect gets through (ECONNREFUSED, not EACCES)."""
    code = (f"import sys\nsys.path.insert(0, {str(LAUNCHER.parent)!r})\nimport landlock_exec as ll\n"
            "try:\n    ll.verify(ll.Policy(connect=frozenset({1}), bind=frozenset(), no_udp=True))\n"
            "except ll.LandlockError as exc:\n    print('open:', exc)\n")
    out = subprocess.run([SYSTEM_PYTHON, "-I", "-c", code], capture_output=True, text=True, timeout=30, check=False)
    assert out.stdout.startswith("open:") and "connect" in out.stdout and "listen" in out.stdout, out
    assert "udp" in out.stdout


@needs_landlock
def test_hide_makes_only_those_paths_unreadable(tmp_path):
    """--hide (the service account token after confine()): what is hidden cannot be read, not through a symlink and
    not through /proc/self/root; its siblings and everything else can; writing does not change. The folders that
    contain it can no longer be listed."""
    home = tmp_path / "home"
    token = home / ".config" / "hermes" / "credentials" / "op-service-account-token"
    token.parent.mkdir(parents=True)
    token.write_text("secret")
    (home / ".config" / "op").mkdir()
    (home / ".config" / "op" / "config").write_text("op")
    (home / ".config" / "diego-os").mkdir()
    (home / ".config" / "diego-os" / "audit-recipients.txt").write_text("age1x")
    (home / "proj").mkdir()
    (home / "proj" / "code.py").write_text("x")
    (home / "proj" / "link").symlink_to(home / ".config" / "hermes")
    state = home / "state"
    state.mkdir()
    code = r"""
import json, os, sys
home = sys.argv[1]
def read(path):
    try:
        with open(path) as f:
            f.read(); return "ok"
    except OSError as exc:
        return type(exc).__name__
def ls(path):
    try:
        os.listdir(path); return "ok"
    except OSError as exc:
        return type(exc).__name__
with open(home + "/state/new.txt", "w") as f:
    f.write("written")
print(json.dumps({
    "token": read(home + "/.config/hermes/credentials/op-service-account-token"),
    "via_link": read(home + "/proj/link/credentials/op-service-account-token"),
    "via_root": read("/proc/self/root" + home + "/.config/hermes/credentials/op-service-account-token"),
    "op": read(home + "/.config/op/config"), "pub": read(home + "/.config/diego-os/audit-recipients.txt"),
    "code": read(home + "/proj/code.py"), "written": read(home + "/state/new.txt"), "etc": read("/etc/hostname"),
    "ls_home": ls(home), "ls_proj": ls(home + "/proj"), "ls_usr": ls("/usr")}))
"""
    alias = tmp_path / "alias"                                       # a symlink on the path to what is hidden
    alias.symlink_to(home)
    opts = ["--hide", str(alias / ".config" / "hermes" / "credentials" / "op-service-account-token"),
            "--hide", str(home / ".config" / "op"), "--hide", str(home / ".config" / "op" / "config")]   # nested
    out = run_launcher(opts, code, str(home))
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == {
        "token": "PermissionError", "via_link": "PermissionError", "via_root": "PermissionError",
        "op": "PermissionError", "pub": "ok", "code": "ok", "written": "ok", "etc": "ok",
        "ls_home": "PermissionError", "ls_proj": "ok", "ls_usr": "ok"}
    assert token.read_text() == "secret"


def test_restrict_refuses_a_multithreaded_process():
    code = (f"import sys, threading, time\nsys.path.insert(0, {str(LAUNCHER.parent)!r})\nimport landlock_exec as ll\n"
            "threading.Thread(target=time.sleep, args=(2,), daemon=True).start()\n"
            "try:\n    ll.restrict(ll.Policy(connect=frozenset({1})))\nexcept ll.LandlockError as exc:\n"
            "    print('refused', 'thread' in str(exc))\n")
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=30, check=False)
    assert out.stdout.strip() == "refused True", out.stderr


# ------------------------------------------------------------------------------------------------ readonly_stdio

FAKE_CHILD = """
import json, os, socket
audit = "plaintext"
Store = "oauth-store"

def build():
    out = {}
    for name, path in (("own", os.environ["DOS_OWN"]), ("secret", os.environ["DOS_SECRET"])):
        try:
            open(path).read()
            out[name] = "ok"
        except OSError as exc:
            out[name] = type(exc).__name__
    s = socket.socket()
    out["tcp"] = s.connect_ex(("127.0.0.1", int(os.environ["DOS_PORT"])))
    s.close()
    out["dbus"] = "DBUS_SESSION_BUS_ADDRESS" in os.environ
    out["audit_off"] = audit("x") is None
    out["store_off"] = Store("a") is None

    class _Server:
        def run(self, transport):
            print(json.dumps(out))
    return _Server(), None
"""


@needs_landlock
def test_readonly_launcher_sandboxes_before_importing_the_project(tmp_path, listeners):
    allowed, other = listeners
    project = tmp_path / "project"
    (project / "fakechild").mkdir(parents=True)
    (project / "fakechild" / "__init__.py").write_text("")
    (project / "fakechild" / "server.py").write_text(FAKE_CHILD)
    (project / "own.txt").write_text("mine")
    secret = tmp_path / "token"
    secret.write_text("op-service-account-token")
    base = [sys.executable, "-B", "-W", "ignore", str(READONLY)]
    policy = ["--connect-tcp", str(allowed), "--bind-tcp", "none", "--scope", "--no-dbus",
              "--read", "/usr", "--read", "/etc", "--read", "/proc/self", "--read", sys.base_prefix,
              "--read", str(READONLY.parent), "--read", str(project), "--write", "/dev/null"]
    env = {"PATH": "/usr/bin", "DOS_OWN": str(project / "own.txt"), "DOS_SECRET": str(secret),
           "DOS_PORT": str(other), "DBUS_SESSION_BUS_ADDRESS": "unix:path=/nope"}
    out = subprocess.run([*base, *policy, "--", "fakechild.server"], cwd=project, env=env, capture_output=True,
                         text=True, timeout=60, check=False)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == {"own": "ok", "secret": "PermissionError", "tcp": 13, "dbus": False,
                                      "audit_off": True, "store_off": True}
    # Invalid usage: no --scope / no --read / odd module → 2; Landlock impossible (required path missing) → 78.
    for bad in (["--connect-tcp", "1", "--bind-tcp", "none", "--read", "/usr", "--", "fakechild.server"],
                ["--connect-tcp", "1", "--bind-tcp", "none", "--scope", "--", "fakechild.server"],
                [*policy, "--", "x; import os"], ["fakechild.server"]):
        refused = subprocess.run([*base, *bad], cwd=project, env=env, capture_output=True, text=True, timeout=30,
                                 check=False)
        assert refused.returncode == 2, bad
    missing = subprocess.run([*base, *policy, "--read", str(tmp_path / "gone"), "--", "fakechild.server"],
                             cwd=project, env=env, capture_output=True, text=True, timeout=30, check=False)
    assert missing.returncode == 78 and not missing.stdout


SLEEPY_CHILD = """
import os, sys, time
audit = Store = None

def build():
    class _Server:
        def run(self, transport):
            path = os.environ["DOS_FILE"]
            print("ready", open(path).read(), flush=True)
            time.sleep(30)
            print("still here", flush=True)
    return _Server(), None
"""


@needs_landlock
def test_restart_on_replace_recycles_the_child_when_a_file_rule_is_replaced(tmp_path):
    """A file rule sticks to the inode: if the file is replaced by rename, the child exits (0) so the gateway
    relaunches it with new rules, instead of staying stuck with EACCES. Writing to the SAME inode does not recycle."""
    project = tmp_path / "project"
    (project / "sleepy").mkdir(parents=True)
    (project / "sleepy" / "__init__.py").write_text("")
    (project / "sleepy" / "server.py").write_text(SLEEPY_CHILD)
    data = tmp_path / "data"
    data.mkdir()
    watched = data / "freshness.json"
    watched.write_text("v1")
    cmd = [sys.executable, "-B", "-W", "ignore", str(READONLY), "--connect-tcp", "none", "--bind-tcp", "none",
           "--scope", "--read", "/usr", "--read", "/etc", "--read", "/proc/self", "--read", sys.base_prefix,
           "--read", str(READONLY.parent), "--read", str(project), "--read", str(watched),
           "--read", f"-{data / 'later.json'}", "--restart-on-replace", "0.2", "--", "sleepy.server"]
    env = {"PATH": "/usr/bin", "DOS_FILE": str(watched)}
    child = subprocess.Popen(cmd, cwd=project, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "ready v1"
        with open(watched, "a") as f:                                  # same inode: still alive
            f.write("+")
        time.sleep(0.8)
        assert child.poll() is None
        (data / "tmp").write_text("v2")
        os.replace(data / "tmp", watched)                              # like Hermes' tmp.replace()
        assert child.wait(10) == 0
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(5)
    bad = subprocess.run([*cmd[:-3], "--restart-on-replace", "0", "--", "sleepy.server"], cwd=project, env=env,
                         capture_output=True, text=True, timeout=30, check=False)
    assert bad.returncode == 2


# ------------------------------------------------------------------------------------------------ deploy policies

def deploy_children() -> dict[str, tuple[object, list[str], list[str]]]:
    """namespace → (ServerConfig, Landlock options, command or module that comes after "--")."""
    out = {}
    for server in load(GATEWAY).servers:
        if server.transport != "stdio":
            continue
        command = list(server.command)
        launcher = next(i for i, a in enumerate(command) if a.endswith(("landlock_exec.py", "readonly_stdio.py")))
        opts, rest = ll.split(command[launcher + 1:])
        # Launcher options, not Landlock policy options.
        opts, _ = ll.take_values(opts, "--restart-on-replace")
        opts, _ = ll.take_values(opts, "--http-get")
        opts, _ = ll.take_values(opts, "--venv")
        opts, _ = ll.take_values(opts, "--prefetch-secret-tool")
        opts, _ = ll.take_flag(opts, "--attest")
        out[server.namespace] = (server, opts, rest)
    return out


SYSTEM_READ = ("/usr", "/etc", "/proc/self", "/dev/urandom", "/home/user/proyectos/diego-os/deploy/launchers")
HOME = "/home/user"
# What no child can ever read (on top of everything not on its list).
NEVER = (f"{HOME}/.config/hermes/credentials/op-service-account-token", f"{HOME}/.config/op",
         f"{HOME}/.config/diego-os/audit-recipients.txt", f"{HOME}/.config/diego-os/tenaz-sshd/ssh_host_ed25519_key",
         f"{HOME}/.local/share/oralb-kpis/session.json", f"{HOME}/.local/share/oralb-kpis/discovery.json",
         f"{HOME}/.ssh", f"{HOME}/.gnupg", f"{HOME}/.hermes/.env", f"{HOME}/.hermes/state.db",
         f"{HOME}/.hermes/state/google_token.prev.bak", f"{HOME}/.hermes/auth.json", f"{HOME}/.local/state/diego-os-remote",
         f"{HOME}/.local/share/keyrings", f"{HOME}/proyectos/diego-os/deploy/remote.toml", "/run/user/1000")


def covered(path: str, rules: list[str]) -> bool:
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in (x.removeprefix("-") for x in rules))


def test_every_deploy_child_has_an_explicit_allowlist_its_ports_and_no_writes():
    children = deploy_children()
    assert set(children) == {"oralb", "proton", "hermes", "usage", "projects", "projects_lite"}
    # No child has TCP. hermes: its two GET /health are made by the helper (--http-get), which uses 8642/8644.
    # proton: the Bridge (1143) only through the gateway's IMAP proxy ("imap-proxy"), which is the one connecting.
    # usage / projects / projects_lite (agents module): they only read the collector's sanitized snapshot folder.
    expected_connect = {"proton": set(), "hermes": set(), "oralb": set(), "usage": set(), "projects": set(),
                        "projects_lite": set()}
    expected_declared = {"proton": set(), "hermes": {8642, 8644}, "oralb": set(), "usage": set(), "projects": set(),
                         "projects_lite": set()}
    expected_mechanisms = {"proton": ("launcher", "imap-proxy"), "hermes": ("launcher",), "oralb": ("launcher",),
                           "usage": ("launcher",), "projects": ("launcher",), "projects_lite": ("launcher",)}
    for namespace, (server, opts, rest) in children.items():
        policy = ll.parse_policy(opts)
        assert policy.connect == expected_connect[namespace], namespace
        assert ll.declared_connect_ports(server.command) == expected_declared[namespace], namespace
        assert policy.no_unix, namespace           # all three (proton: its launcher reads the keyring BEFORE the layer)
        assert "--attest" in server.command and server.attestation == expected_mechanisms[namespace], namespace
        assert (server.imap_proxy is not None) is (namespace == "proton"), namespace
        assert policy.bind == frozenset() and policy.scope, namespace          # never listens; isolated
        assert policy.no_listen and policy.no_udp, namespace                   # no listen() and no UDP
        assert policy.write == ("/dev/null",), namespace                       # writes no file
        assert "/" not in policy.read and all(r.removeprefix("-").startswith("/") for r in policy.read)
        assert set(SYSTEM_READ) <= set(policy.read), namespace
        assert policy.no_dbus, namespace                                         # no child talks to D-Bus
        for path in NEVER:
            assert not covered(path, list(policy.read)), (namespace, path)
        assert not any(e.startswith("OP_") for e in server.env)
    proton, hermes, oralb = (children[n][0] for n in ("proton", "hermes", "oralb"))
    assert children["proton"][2] == ["proton_mcp.server"] and children["hermes"][2] == ["hermes_mcp.server"]
    # The first non-root code of each child is its launcher: root's Python with -I -S (see gateway/attest.py).
    assert oralb.command[:4] == ("/usr/bin/python3", "-I", "-S", f"{DEPLOY_LAUNCHERS}/landlock_exec.py")
    for child in (hermes, proton):
        assert child.command[:7] == ("/usr/bin/python3.14", "-I", "-S", "-B", "-W", "ignore",
                                     f"{DEPLOY_LAUNCHERS}/readonly_stdio.py")
    rs = landlock.readonly_impl()
    hermes_args = rs.parse_args(ll, list(hermes.command[7:]))
    assert hermes_args.http_get == ("http://127.0.0.1:8642/health", "http://127.0.0.1:8644/health")
    assert hermes_args.attest and hermes_args.every == 30 and not hermes_args.secret
    assert hermes_args.venv == "/home/user/proyectos/hermes-mcp/.venv"
    proton_args = rs.parse_args(ll, list(proton.command[7:]))
    assert proton_args.venv == "/home/user/proyectos/proton-mcp/.venv" and proton_args.attest
    # The Bridge password: the same attributes as password_command in proton-mcp/config.toml.
    assert proton_args.secret == (("application", "himalaya"), ("account", "proton"))
    # Required on all three (proton: the layer without TCP + the read-only IMAP proxy).
    assert hermes.require_attestation and oralb.require_attestation and proton.require_attestation
    assert proton.imap_proxy.upstream == "127.0.0.1:1143"
    assert proton.imap_proxy.ca_file == f"{HOME}/.config/himalaya/proton-bridge-tls/cert.pem"
    assert covered(proton.imap_proxy.ca_file, list(ll.parse_policy(children["proton"][1]).read))  # imap_ro.py reads it
    assert children["oralb"][2][0] == "/home/user/proyectos/oralb-kpis/backend/.venv/bin/oralb-kpis-mcp"
    # oralb: from its data folder ONLY the database (never session.json/discovery.json with the refresh token).
    oralb_read = ll.parse_policy(children["oralb"][1]).read
    assert f"{HOME}/.local/share/oralb-kpis/oralb-kpis.db" in oralb_read
    assert f"{HOME}/.local/share/oralb-kpis" not in oralb_read
    # Each child only reads its own: neither the projects nor the data of the others.
    for namespace, other in (("proton", "/home/user/.hermes"), ("proton", "/home/user/proyectos/oralb-kpis"),
                             ("hermes", "/home/user/proyectos/proton-mcp"), ("oralb", "/home/user/.hermes"),
                             ("hermes", "/home/user/.config/himalaya")):
        assert not covered(other, list(ll.parse_policy(children[namespace][1]).read)), (namespace, other)
    # hermes reads a file that Hermes replaces by rename daily: it recycles itself (see readonly_stdio.py).
    assert "--restart-on-replace" in hermes.command and "--restart-on-replace" not in proton.command
    assert proton.env == ("HOME", "PATH", "LANG", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")
    assert hermes.env == oralb.env == ("HOME",)


@pytest.mark.parametrize("namespace", ["proton", "hermes"])
def test_deploy_venvs_are_built_on_the_root_interpreter_their_stanza_runs(namespace):
    """--venv only adds lib/pythonX.Y/site-packages: the venv has to come from the SAME base Python (root's) the
    launcher runs with (if someone rebuilds it with another one, the child exits with 78; this shows it earlier)."""
    server = deploy_children()[namespace][0]
    venv = Path(landlock.readonly_impl().parse_args(ll, list(server.command[7:])).venv)
    if not (venv / "pyvenv.cfg").exists() or not Path(server.command[0]).exists():
        pytest.skip(f"{venv} is not on this machine")
    values = dict(line.split(" = ", 1) for line in (venv / "pyvenv.cfg").read_text().splitlines() if " = " in line)
    assert os.path.realpath(values["executable"]) == os.path.realpath(server.command[0])
    assert values["include-system-site-packages"].strip() == "false"
    version = subprocess.run([server.command[0], "-I", "-S", "-c", "import sys; print('%d.%d' % sys.version_info[:2])"],
                             capture_output=True, text=True, check=True).stdout.strip()
    assert (venv / "lib" / f"python{version}" / "site-packages").is_dir()


@needs_landlock
@pytest.mark.parametrize("namespace", ["oralb", "proton", "hermes"])
def test_a_deploy_child_cannot_read_outside_its_allowlist(namespace, tmp_path, listeners):
    """The REAL policy of each child (from deploy/gateway.toml), applied to a prober: reads /etc, does not read a
    file outside its list, does not write, does not listen, does not connect to a foreign port."""
    _, opts, _ = deploy_children()[namespace]
    policy = ll.parse_policy(opts)
    missing = [r for r in policy.read if not r.startswith("-") and not os.path.exists(r)]
    if missing:
        pytest.skip(f"paths of the deploy policy are not on this machine: {missing}")
    _, other = listeners
    outside = tmp_path / "outside.txt"
    outside.write_text("secret")
    out = probe(opts, {"tcp": [other], "bind": [0], "read": ["/etc/hostname", str(outside)],
                       "write": [str(outside), "/dev/null"], "kill": os.getpid(), "udp": True})
    assert out["udp"] == "PermissionError"
    assert out["read:/etc/hostname"] == "ok" and out[f"read:{outside}"] == "PermissionError"
    assert out[f"write:{outside}"] == "PermissionError" and out["write:/dev/null"] == "ok"
    assert out[f"tcp:{other}"] == "PermissionError" and out["bind:0"] == "PermissionError"
    assert out["kill"] == "PermissionError"
    assert outside.read_text() == "secret"


@opt_in
@needs_landlock
@pytest.mark.parametrize("namespace", ["oralb", "proton", "hermes"])
def test_real_secrets_of_this_machine_are_unreadable_by_every_child(namespace):
    """With the REAL paths: the service account token, ~/.config/op, ~/.config/diego-os, the oralb session,
    ~/.ssh... Only "ok"/the open error is reported: never the contents."""
    _, opts, _ = deploy_children()[namespace]
    present = [p for p in NEVER if os.path.lexists(p)]
    out = probe(opts, {"read": present})
    readable = [p for p in present if out[f"read:{p}"] == "ok"]
    assert not readable, (namespace, readable)
    if namespace != "hermes":
        deliveries = f"{HOME}/.hermes/cron/deliveries.db"
        if os.path.exists(deliveries):
            assert probe(opts, {"read": [deliveries]})[f"read:{deliveries}"] != "ok"


# ------------------------------------------------------------------------------------------------ D-Bus

def dbus_proxy_rules() -> list[str]:
    """The filter arguments of the proxy's REAL ExecStart (deploy/systemd-user/diego-os-remote-dbus.service)."""
    text = DBUS_UNIT.read_text().replace("\\\n", " ")
    line = next(line for line in text.splitlines() if line.startswith("ExecStart="))
    args = line.split()
    assert args[:4] == ["ExecStart=/usr/bin/xdg-dbus-proxy", "unix:path=%t/bus", "%t/diego-os-remote-dbus/bus",
                        "--filter"]
    return args[4:]


DBUS_BINARIES = ("/usr/bin/dbus-daemon", "/usr/bin/gnome-keyring-daemon", "/usr/bin/secret-tool",
                 "/usr/bin/xdg-dbus-proxy", "/usr/bin/busctl")
BUS_CONF = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={bus}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"""


def _wait_for(path: Path, seconds: float = 10.0) -> None:
    deadline = time.monotonic() + seconds
    while not path.exists():
        if time.monotonic() > deadline:
            raise TimeoutError(str(path))
        time.sleep(0.05)


@pytest.fixture()
def private_keyring(tmp_path_factory):
    """Throwaway dbus-daemon + gnome-keyring (no activation: nothing starts on its own), with two fake secrets."""
    if not all(Path(b).exists() for b in DBUS_BINARIES):
        pytest.skip("dbus-daemon, gnome-keyring-daemon, secret-tool or xdg-dbus-proxy not installed")
    import tempfile

    root = Path(tempfile.mkdtemp(prefix="dk", dir="/tmp"))   # short paths: sun_path has 108 bytes
    for sub in ("home", "run", "ctl"):
        (root / sub).mkdir(mode=0o700)
    bus = root / "bus"
    (root / "bus.conf").write_text(BUS_CONF.format(bus=bus))
    env = {"PATH": "/usr/bin", "HOME": str(root / "home"), "XDG_RUNTIME_DIR": str(root / "run"),
           "DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus}"}
    procs: list[subprocess.Popen] = []
    try:
        procs.append(subprocess.Popen(["/usr/bin/dbus-daemon", f"--config-file={root / 'bus.conf'}", "--nofork",
                                       "--nopidfile", "--nosyslog"], env=env, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL))
        _wait_for(bus)
        keyring = subprocess.Popen(["/usr/bin/gnome-keyring-daemon", "--foreground", "--components=secrets",
                                    f"--control-directory={root / 'ctl'}", "--unlock"], env=env,
                                   stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(keyring)
        keyring.stdin.write(b"test-only-password")
        keyring.stdin.close()
        name_has_owner = ["/usr/bin/busctl", f"--address=unix:path={bus}", "call", "org.freedesktop.DBus",
                          "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner", "s", "org.freedesktop.secrets"]
        for _ in range(100):
            if b"true" in subprocess.run(name_has_owner, env=env, capture_output=True, timeout=10, check=False).stdout:
                break
            time.sleep(0.05)
        for label, attrs, value in (("proton", ["application", "himalaya", "account", "proton"], b"fake-bridge"),
                                    ("other", ["application", "other", "account", "x"], b"other-secret")):
            stored = subprocess.run(["/usr/bin/secret-tool", "store", f"--label={label}", *attrs], input=value,
                                    env=env, capture_output=True, timeout=20, check=False)
            assert stored.returncode == 0, stored.stderr

        def proxy(rules: list[str]) -> dict[str, str]:
            sock = root / f"proxy{len(procs)}"
            procs.append(subprocess.Popen(["/usr/bin/xdg-dbus-proxy", f"unix:path={bus}", str(sock), "--filter",
                                           *rules], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            _wait_for(sock)
            return {**env, "DBUS_SESSION_BUS_ADDRESS": f"unix:path={sock}"}

        yield proxy
    finally:
        for proc in reversed(procs):
            proc.terminate()
        for proc in reversed(procs):
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(root, ignore_errors=True)


def secret_tool(env: dict[str, str], *args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["/usr/bin/secret-tool", *args], input=stdin, env=env, capture_output=True, timeout=20,
                          check=False)


def test_dbus_proxy_rules_allow_the_lookup_and_nothing_that_writes(private_keyring):
    """The unit's rules let `secret-tool lookup` through (the only thing proton does) and nothing that creates,
    changes, deletes, locks or unlocks. Reading ANOTHER unlocked secret is still possible (SearchItems + GetSecrets
    cannot be filtered by arguments): documented as residual risk."""
    rules = dbus_proxy_rules()
    assert rules and all(r.startswith("--call=org.freedesktop.secrets=org.freedesktop.Secret.Service.") for r in rules)
    env = private_keyring(rules)
    lookup = secret_tool(env, "lookup", "application", "himalaya", "account", "proton")
    assert lookup.returncode == 0 and lookup.stdout == b"fake-bridge", lookup.stderr
    assert secret_tool(env, "store", "--label=evil", "application", "evil", stdin=b"x").returncode != 0
    assert secret_tool(env, "clear", "application", "other", "account", "x").returncode != 0
    assert secret_tool(env, "search", "--all", "--unlock", "application", "other").stdout == b""
    unrestricted = private_keyring(["--talk=org.freedesktop.secrets"])
    # Nothing changed in the keyring: the "deleted" one is still there and the "stored" one does not exist.
    assert secret_tool(unrestricted, "lookup", "application", "other", "account", "x").stdout == b"other-secret"
    assert secret_tool(unrestricted, "lookup", "application", "evil").stdout == b""
    assert secret_tool(env, "lookup", "application", "other", "account", "x").stdout == b"other-secret"  # residual


@needs_landlock
def test_under_protons_policy_secret_tool_no_longer_reaches_the_bus(private_keyring):
    """ATT-2/IMAP-1: the proton child no longer has UNIX sockets (--no-unix-socket): neither the filtered proxy nor
    the real session bus (StartTransientUnit). secret-tool under ITS layer no longer reaches the keyring; the
    launcher reads it beforehand."""
    _, opts, _ = deploy_children()["proton"]
    policy = ll.parse_policy(opts)
    if any(not r.startswith("-") and not os.path.exists(r) for r in policy.read):
        pytest.skip("proton paths are not on this machine")
    env = private_keyring(dbus_proxy_rules())
    out = subprocess.run([SYSTEM_PYTHON, "-I", str(LAUNCHER), *opts, "--", "/usr/bin/secret-tool", "lookup",
                          "application", "himalaya", "account", "proton"], env=env, capture_output=True, timeout=30,
                         check=False)
    assert out.returncode != 0 and out.stdout == b"", out.stderr
    plain = secret_tool(env, "lookup", "application", "himalaya", "account", "proton")   # without a layer, it does (control)
    assert plain.returncode == 0 and plain.stdout == b"fake-bridge"


PREFETCH_PROJECT = """
import errno, json, os, socket, subprocess
audit = Store = None

def build():
    out = {}
    res = subprocess.run(["secret-tool", "lookup", "application", "himalaya", "account", "proton"],
                         capture_output=True, text=True, timeout=15, check=False)
    out["lookup"] = [res.returncode, res.stdout]
    other = subprocess.run(["secret-tool", "lookup", "application", "other", "account", "x"], capture_output=True,
                           timeout=15, check=False)
    out["other"] = [other.returncode, other.stdout.decode()]
    try:
        socket.socket(socket.AF_UNIX).close()
        out["unix"] = "ok"
    except OSError as exc:
        out["unix"] = errno.errorcode[exc.errno]
    out["dbus_env"] = sorted(k for k in os.environ if k in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"))

    class _Server:
        def run(self, transport):
            print(json.dumps(out), flush=True)
    return _Server(), None
"""


def prefetch_project(tmp_path: Path) -> Path:
    project = tmp_path / "prefetchproject"
    (project / "pfchild").mkdir(parents=True)
    (project / "pfchild" / "__init__.py").write_text("")
    (project / "pfchild" / "server.py").write_text(PREFETCH_PROJECT)
    return project


def prefetch_policy(project: Path, *extra: str) -> list[str]:
    reads = ["/usr", "/etc", "/proc/self", "/dev/urandom", str(READONLY.parent), str(project)]
    opts = ["--connect-tcp", "none", "--bind-tcp", "none", "--scope", "--no-udp", "--no-dbus", "--no-unix-socket",
            "--write", "/dev/null", *extra]
    for path in reads:
        opts += ["--read", path]
    return opts


@needs_landlock
def test_the_launcher_prefetches_the_bridge_password_through_the_proxy_before_its_layer(private_keyring, tmp_path):
    """As in the unit: the launcher (root's Python, -I -S) runs the REAL /usr/bin/secret-tool against the filtered
    proxy and a THROWAWAY keyring before restricting itself; then it removes the D-Bus variables and the project
    (without UNIX sockets) gets the password from subprocess.run without executing anything. Another secret-tool:
    code 1 (never another secret)."""
    env = {k: v for k, v in private_keyring(dbus_proxy_rules()).items()
           if k in ("PATH", "HOME", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")}
    project = prefetch_project(tmp_path)
    opts = prefetch_policy(project, "--prefetch-secret-tool", "application=himalaya,account=proton")
    out = subprocess.run([SYSTEM_PYTHON, "-I", "-S", "-B", str(READONLY), *opts, "--", "pfchild.server"], cwd=project,
                         env=env, capture_output=True, text=True, timeout=60, check=False)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == {"lookup": [0, "fake-bridge\n"], "other": [1, ""], "unix": "EACCES",
                                      "dbus_env": []}
    assert "fake-bridge" not in out.stderr


FAKE_SECRET_TOOL = """#!/bin/sh
# fake secret-tool (tests): requires D-Bus in the environment and the exact attributes.
[ -n "$DBUS_SESSION_BUS_ADDRESS" ] || exit 3
[ "$*" = "lookup application himalaya account proton" ] || exit 4
printf '%s' "$FAKE_SECRET"
"""
HOOKED_LAUNCHER = (
    "import importlib.util, sys\n"
    "spec = importlib.util.spec_from_file_location('readonly_stdio_hooked', sys.argv[1])\n"
    "rs = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(rs)\n"
    "rs.SECRET_TOOL = sys.argv[2]                    # the test hook (never via config or environment)\n"
    "raise SystemExit(rs.main([sys.argv[1], *sys.argv[3:]]))\n")


@needs_landlock
@pytest.mark.parametrize("secret, code", [("pw-fake", 0), ("", 78), (None, 78)])
def test_prefetch_failures_exit_78_before_importing_the_project(tmp_path, secret, code):
    """Without a password (empty, or secret-tool fails) the launcher exits with 78 without importing anything; with
    --attest, the report says SecretPrefetchError (only the class). The password never goes out on stderr."""
    tool = tmp_path / "bin" / "secret-tool"                      # runs BEFORE the layer: no need to read it
    tool.parent.mkdir()
    tool.write_text(FAKE_SECRET_TOOL)
    tool.chmod(0o700)
    project = prefetch_project(tmp_path)
    opts = prefetch_policy(project, "--prefetch-secret-tool", "application=himalaya,account=proton")
    env = {"PATH": "/usr/bin", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/nonexistent", "XDG_RUNTIME_DIR": "/x"}
    if secret is not None:
        env["FAKE_SECRET"] = secret
    else:
        env.pop("DBUS_SESSION_BUS_ADDRESS")                       # the fake one exits with 3
    cmd = [SYSTEM_PYTHON, "-I", "-S", "-B", "-c", HOOKED_LAUNCHER, str(READONLY), str(tool), *opts, "--attest",
           "--", "pfchild.server"]
    with attested(cmd, tmp_path, env=env, cwd=project, probe_ports=(1143,)) as (proc, report, _):
        out, err = proc.communicate(timeout=30)
    assert proc.returncode == code, err
    if code:
        assert not out and report == {"v": 2, "nonce": NONCE, "pid": proc.pid, "ok": False,
                                      "error": "SecretPrefetchError"}
    else:
        assert json.loads(out)["lookup"] == [0, "pw-fake\n"] and report["ok"] is True
        assert report["policy"]["prefetch_secret_tool"] == [["application", "himalaya"], ["account", "proton"]]
    assert "pw-fake" not in err


def test_prefetch_options_are_strict(tmp_path):
    rs = landlock.readonly_impl()
    base = ["--connect-tcp", "none", "--bind-tcp", "none", "--scope", "--no-dbus", "--no-unix-socket", "--read", "/usr"]
    good = rs.parse_args(ll, [*base, "--prefetch-secret-tool", "application=himalaya,account=proton", "--", "m"])
    assert good.secret == (("application", "himalaya"), ("account", "proton"))
    assert rs.launcher_json(good) == {"prefetch_secret_tool": [["application", "himalaya"], ["account", "proton"]]}
    for bad in ("application", "application=", "=x", "Application=x", "a=b c", "a=b;c", "a=$(id)", "a=b,a=c",
                "a=1,b=2,c=3,d=4,e=5", "a=" + "x" * 65, "a=b,", "",
                # review 2: nothing secret-tool reads as an option (with "--help" the usage would come out as the password)
                "a=--help", "a=-x", "a=-", "a=--", "-a=b", "--help=x", "a=b,c=-d", "a=_x", "a=.x", "a=@x", "a=+x"):
        with pytest.raises(ValueError):
            rs.parse_args(ll, [*base, "--prefetch-secret-tool", bad, "--", "m"])
    with pytest.raises(ValueError):                              # only once
        rs.parse_args(ll, [*base, "--prefetch-secret-tool", "a=b", "--prefetch-secret-tool", "c=d", "--", "m"])
    for missing in ("--no-dbus", "--no-unix-socket"):            # without both it makes no sense
        with pytest.raises(ValueError):
            rs.parse_args(ll, [*[o for o in base if o != missing], "--prefetch-secret-tool", "a=b", "--", "m"])
    assert rs.SECRET_TOOL == "/usr/bin/secret-tool"              # fixed path: no option or variable changes it


def test_secret_shim_answers_only_the_exact_lookup(monkeypatch):
    import subprocess as sp

    rs = landlock.readonly_impl()
    monkeypatch.setattr(sp, "run", sp.run)                       # restored at the end
    rs.install_secret_shim((("application", "himalaya"), ("account", "proton")), "pw")
    exact = ["lookup", "application", "himalaya", "account", "proton"]
    for argv0 in ("secret-tool", "/usr/bin/secret-tool"):
        text = sp.run([argv0, *exact], capture_output=True, text=True, check=False)
        assert (text.returncode, text.stdout) == (0, "pw\n")
        raw = sp.run((argv0, *exact), capture_output=True, check=False)
        assert (raw.returncode, raw.stdout) == (0, b"pw\n")
    for other in (["secret-tool", "lookup", "application", "other"], ["secret-tool", "search", "--all"],
                  ["/tmp/secret-tool", *exact], ["secret-tool", *exact, "extra"]):
        res = sp.run(other, capture_output=True, text=True, check=False)
        assert res.returncode == 1 and res.stdout == ""
    assert sp.run(["/usr/bin/true"], check=False).returncode == 0      # everything else, as is


# ------------------------------------------------------------------------------------------------ --no-unix-socket

UNIX_PROBE = r"""
import asyncio, errno, json, socket, sys, threading
out = {}
def attempt(name, make):
    try:
        made = make()
    except OSError as exc:
        out[name] = errno.errorcode.get(exc.errno, str(exc.errno))
        return
    out[name] = "ok"
    if isinstance(made, socket.socket):
        made.close()
def connect():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sys.argv[1])
    finally:
        s.close()
attempt("connect", connect)
attempt("dgram", lambda: socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
def pair():
    a, b = socket.socketpair()
    a.sendall(b"x")
    assert b.recv(1) == b"x"
    a.close(); b.close()
attempt("socketpair", pair)
def dgram_pair_reaches(path):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        a.sendto(b"leak", path)
    finally:
        a.close(); b.close()
attempt("dgram_pair", lambda: dgram_pair_reaches(sys.argv[2]))
attempt("seqpacket_pair", lambda: [s.close() for s in socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)])
attempt("stream_pair_flags", lambda: [s.close() for s in socket.socketpair(
    socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC | socket.SOCK_NONBLOCK)])
async def main():
    loop = asyncio.get_running_loop()
    done = loop.create_future()
    threading.Thread(target=lambda: loop.call_soon_threadsafe(done.set_result, "woke")).start()
    return await asyncio.wait_for(done, 5)
out["asyncio"] = asyncio.run(main())
print(json.dumps(out))
"""


@needs_landlock
def test_no_unix_socket_closes_pathname_sockets_but_keeps_socketpair_and_asyncio(tmp_path):
    """Y residual 17: Landlock does not see connect() to pathname UNIX sockets (the session bus,
    ~/.hermes/gateway.sock). --no-unix-socket denies socket(AF_UNIX) in seccomp; STREAM socketpair() (asyncio's
    wakeup) keeps working. SBX-1: a socketpair(AF_UNIX, SOCK_DGRAM) could be re-connected/sendto() to any pathname
    datagram socket (journald, /dev/log): now DGRAM and SEQPACKET give EACCES and the victim receives nothing."""
    import tempfile

    folder = Path(tempfile.mkdtemp(prefix="du", dir="/tmp"))            # sun_path: 108 bytes
    path = folder / "gateway.sock"
    victim_path = folder / "journal.sock"
    accepted: list[str] = []
    received: list[bytes] = []
    try:
        with socket.socket(socket.AF_UNIX) as server_sock, \
                socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as victim:
            server_sock.bind(str(path))
            server_sock.listen(4)
            server_sock.settimeout(0.3)
            victim.bind(str(victim_path))
            victim.settimeout(0.3)
            closed = run_launcher(["--connect-tcp", "none", "--no-unix-socket"], UNIX_PROBE, str(path),
                                  str(victim_path))
            with contextlib.suppress(OSError):
                while True:
                    received.append(victim.recv(100))
            assert received == [], received                              # with the option: nothing arrived
            opened = run_launcher(["--connect-tcp", "none"], UNIX_PROBE, str(path), str(victim_path))
            with contextlib.suppress(OSError):
                while True:
                    received.append(victim.recv(100))
            with contextlib.suppress(OSError):
                while True:
                    conn, _ = server_sock.accept()
                    accepted.append("conn")
                    conn.close()
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    assert closed.returncode == 0, closed.stderr
    assert json.loads(closed.stdout) == {"connect": "EACCES", "dgram": "EACCES", "socketpair": "ok",
                                         "dgram_pair": "EACCES", "seqpacket_pair": "EACCES",
                                         "stream_pair_flags": "ok", "asyncio": "woke"}
    assert opened.returncode == 0, opened.stderr
    assert json.loads(opened.stdout) == {"connect": "ok", "dgram": "ok", "socketpair": "ok", "dgram_pair": "ok",
                                         "seqpacket_pair": "ok", "stream_pair_flags": "ok", "asyncio": "woke"}
    assert accepted == ["conn"] and received == [b"leak"]               # only without the option


@needs_landlock
def test_verify_catches_a_unix_socket_left_open():
    code = (f"import sys\nsys.path.insert(0, {str(LAUNCHER.parent)!r})\nimport landlock_exec as ll\n"
            "for policy in (ll.Policy(no_unix=True), ll.Policy(bind=frozenset(), no_unix=True)):\n"
            "    try:\n        ll.verify(policy)\n    except ll.LandlockError as exc:\n        print('open:', exc)\n")
    out = subprocess.run([SYSTEM_PYTHON, "-I", "-c", code], capture_output=True, text=True, timeout=30, check=False)
    lines = out.stdout.strip().splitlines()
    assert len(lines) == 2, out
    assert lines[0] == ("open: still open: unix socket, unix socketpair dgram, unix socketpair seqpacket, "
                        "sysv shmget, sysv semget, sysv msgctl"), out
    assert ("bind, listen, unix socket, unix socketpair dgram, unix socketpair seqpacket, "
            "sysv shmget, sysv semget, sysv msgctl, abstract bind") in lines[1], out


SYSV_AND_BIND_PROBE = r"""
import asyncio, ctypes, errno, json, os, socket, sys

libc = ctypes.CDLL(None, use_errno=True)
libc.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
libc.shmat.restype = ctypes.c_void_p
libc.semget.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int]
libc.msgget.argtypes = [ctypes.c_int, ctypes.c_int]
libc.msgctl.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]

def call(fn, *args, bad=-1):
    ctypes.set_errno(0)
    r = fn(*args)
    if r == bad:
        return errno.errorcode[ctypes.get_errno()]
    return "ok"

shmid = int(sys.argv[1])
out = {
    "shmget": call(libc.shmget, 0, 4096, 0o1600),
    "shmat": call(libc.shmat, shmid, None, 0, bad=ctypes.c_void_p(-1).value),
    "semget": call(libc.semget, 0, 1, 0o1600),
    "msgget": call(libc.msgget, 0, 0o1600),
    "msgctl": call(libc.msgctl, 0, 2, None),
}
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    a.bind(b"\x00diego-os-test-squat-" + os.urandom(8).hex().encode())
    out["abstract_bind"] = "ok"
except OSError as exc:
    out["abstract_bind"] = errno.errorcode[exc.errno]
a.sendall(b"ping")
out["socketpair"] = b.recv(4).decode()
a.close()
b.close()

async def _wake():
    await asyncio.sleep(0)
    return "ok"

out["asyncio"] = asyncio.run(_wake())
print(json.dumps(out))
"""


@needs_landlock
def test_sysv_ipc_and_abstract_bind_are_denied_under_no_unix_socket_and_bind_none():
    """Review 2 (sandbox): with --no-unix-socket SysV IPC is denied (shm/sem/msg, including shmat on a real shmid
    of the parent) and, if it also has --bind-tcp none, all of bind() (so a STREAM socketpair cannot squat an
    abstract name). socketpair, asyncio and stdio keep working; the parent's segment is untouched."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
    libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    libc.shmat.restype = ctypes.c_void_p
    libc.shmdt.argtypes = [ctypes.c_void_p]
    libc.shmctl.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    shmid = libc.shmget(0, 4096, 0o1600)
    assert shmid >= 0
    addr = libc.shmat(shmid, None, 0)
    assert addr != ctypes.c_void_p(-1).value
    try:
        ctypes.memmove(addr, b"parent-secret", 13)
        out = run_launcher(["--connect-tcp", "none", "--bind-tcp", "none", "--scope", "--no-udp", "--no-dbus",
                            "--no-unix-socket"], SYSV_AND_BIND_PROBE, str(shmid))
        assert out.returncode == 0, out.stderr
        assert json.loads(out.stdout) == {
            "shmget": "EACCES", "shmat": "EACCES", "semget": "EACCES", "msgget": "EACCES", "msgctl": "EACCES",
            "abstract_bind": "EACCES", "socketpair": "ping", "asyncio": "ok",
        }
        assert ctypes.string_at(addr, 13) == b"parent-secret"
    finally:
        libc.shmdt(addr)
        libc.shmctl(shmid, 0, None)


# ------------------------------------------------------------------------------------------------ --attest

ATTEST_CHILD = """
import errno, json, os, socket, sys, urllib.error, urllib.request
FD = int(os.environ["DOS_ATTEST_FD_NUMBER"])
try:
    os.write(FD, b"forged")
    WRITE = "written"
except OSError as exc:
    WRITE = errno.errorcode[exc.errno]
ENV = sorted(k for k in os.environ if k.startswith("DIEGO_OS_ATTEST"))
audit = Store = None

def get(req, **kw):
    try:
        with urllib.request.urlopen(req, timeout=5, **kw) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return f"HTTPError:{exc.code}"
    except urllib.error.URLError as exc:
        return f"URLError:{exc.reason}"

def build():
    out = {"write": WRITE, "env": ENV}
    urls = json.loads(os.environ.get("DOS_URLS", "[]"))
    if urls:
        ok, missing, other = urls
        out["ok"] = get(ok)
        out["ok_request"] = get(urllib.request.Request(ok, method="GET"))
        out["missing"] = get(missing)
        out["other"] = get(other)
        out["post"] = get(urllib.request.Request(ok, data=b"x"))
        out["delete"] = get(urllib.request.Request(ok, method="DELETE"))
        out["context"] = get(ok, context=None)
        s = socket.socket()
        out["direct"] = s.connect_ex(("127.0.0.1", int(ok.split(":")[2].split("/")[0])))
        s.close()
        try:
            socket.socket(socket.AF_UNIX).close()
            out["unix"] = "ok"
        except OSError as exc:
            out["unix"] = errno.errorcode[exc.errno]

    class _Server:
        def run(self, transport):
            print(json.dumps(out), flush=True)
            sys.stdin.read()                   # alive until the test closes stdin (to look at /proc)
    return _Server(), None
"""
NONCE = "ab" * 16


def attest_project(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    (project / "attestchild").mkdir(parents=True)
    (project / "attestchild" / "__init__.py").write_text("")
    (project / "attestchild" / "server.py").write_text(ATTEST_CHILD)
    return project


def readonly_policy(project: Path, *extra: str) -> list[str]:
    reads = ["/usr", "/etc", "/proc/self", "/dev/urandom", str(READONLY.parent), sys.base_prefix, sys.prefix,
             str(project)]
    opts = ["--connect-tcp", "none", "--bind-tcp", "none", "--scope", "--no-udp", "--no-unix-socket",
            "--write", "/dev/null", *extra]
    for path in dict.fromkeys(reads):
        opts += ["--read", path]
    return opts


@contextlib.contextmanager
def attested(cmd: list[str], tmp_path: Path, *, env: dict[str, str] | None = None, cwd: Path | str = "/",
             channel: bool = True, probe_ports: tuple[int, ...] | None = None):
    """Launches `cmd` the way the gateway does (pipe via pass_fds + nonce + canary via environment). Yields (proc,
    report, canary); the report is what came through the pipe until EOF. probe_ports None = like an older gateway
    (without DIEGO_OS_ATTEST_PROBE_PORTS: v1 report)."""
    from diego_os.gateway import attest

    canary = tmp_path / "gw" / "canary"
    canary.parent.mkdir(mode=0o700, parents=True)
    canary.write_bytes(os.urandom(32))
    canary.chmod(0o600)
    r, w = os.pipe()
    full_env = {"PATH": "/usr/bin", "DOS_ATTEST_FD_NUMBER": str(w), **(env or {})}
    if channel:
        full_env.update({"DIEGO_OS_ATTEST_FD": str(w), "DIEGO_OS_ATTEST_NONCE": NONCE,
                         "DIEGO_OS_ATTEST_CANARY": str(canary)})
        if probe_ports is not None:
            full_env["DIEGO_OS_ATTEST_PROBE_PORTS"] = ",".join(map(str, probe_ports))
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env=full_env, cwd=cwd, pass_fds=(w,))
    os.close(w)
    try:
        raw, error = attest.read_report(r, 30)
        os.close(r)
        assert error is None, error
        yield proc, (json.loads(raw) if raw else None), canary
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(10)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            stream.close()


def probes_denied(probes: dict) -> bool:
    return probes and all(value in ll.PROBE_DENIALS[name.partition(":")[0]] for name, value in probes.items())


@needs_landlock
def test_readonly_launcher_reports_and_closes_the_channel_before_importing_the_project(tmp_path):
    project = attest_project(tmp_path)
    opts = readonly_policy(project)
    cmd = [sys.executable, "-B", "-W", "ignore", str(READONLY), *opts, "--attest", "--", "attestchild.server"]
    with attested(cmd, tmp_path, cwd=project) as (proc, report, canary):
        line = proc.stdout.readline()
        proc.stdin.close()
        assert proc.wait(10) == 0, proc.stderr.read()
    # When it is imported, the project no longer has the descriptor (EBADF: the report was written and closed
    # before) nor the channel variables.
    assert json.loads(line) == {"write": "EBADF", "env": []}
    assert report["v"] == 1 and report["nonce"] == NONCE and report["pid"] == proc.pid and report["ok"] is True
    assert report["abi"] >= 6 and report["helper"] is None
    assert report["policy"] == ll.policy_json(ll.parse_policy(opts))
    assert set(report["probes"]) == {"tcp_connect", "canary_read", "canary_append", "sibling_create",
                                     "unix_socket", "scope_signal"} and probes_denied(report["probes"]), report
    assert len(canary.read_bytes()) == 32 and not Path(str(canary) + ll.PROBE_SUFFIX).exists()


@needs_landlock
def test_new_shape_reports_v2_with_one_probe_per_gateway_port_and_the_socketpair_probes(tmp_path, listeners):
    """The new gateway passes the probe ports: the report is v2, with one "tcp_connect:<port>" for each (a live
    listener included: EACCES, not ECONNREFUSED) and the --no-unix-socket socketpairs. Root's Python, -I -S."""
    project = attest_project(tmp_path)
    live, _ = listeners
    ports = (live, 1143, 8642)
    opts = readonly_policy(project)
    cmd = [SYSTEM_PYTHON, "-I", "-S", "-B", str(READONLY), *opts, "--attest", "--", "attestchild.server"]
    with attested(cmd, tmp_path, cwd=project, probe_ports=ports) as (proc, report, _):
        line = proc.stdout.readline()
        proc.stdin.close()
        assert proc.wait(10) == 0, proc.stderr.read()
    assert json.loads(line) == {"write": "EBADF", "env": []}          # neither the descriptor nor the variables
    assert report["v"] == 2 and report["ok"] is True and report["pid"] == proc.pid
    assert set(report["probes"]) == {*(f"tcp_connect:{p}" for p in ports), "canary_read", "canary_append",
                                     "sibling_create", "unix_socket", "unix_dgram_pair", "unix_seqpacket_pair",
                                     "sysv_shm", "sysv_sem", "sysv_msg", "abstract_bind", "scope_signal"}
    assert probes_denied(report["probes"]) and report["probes"][f"tcp_connect:{live}"] == "EACCES"
    # Invalid probe ports (or one allowed by the policy): 78 without importing anything.
    for i, bad in enumerate(("", "0", "1,1", "01143", "1143 ", "x", ",".join(map(str, range(1, 18))), "70000")):
        with attested(cmd, tmp_path / f"bad{i}", cwd=project, probe_ports=None,
                      env={"DIEGO_OS_ATTEST_PROBE_PORTS": bad}) as (proc, report, _):
            out, _err = proc.communicate(timeout=30)
        assert proc.returncode == 78 and not out and report is None, bad
    allowed = [o if o != "none" else str(live) for o in readonly_policy(project)]
    allowed[allowed.index("--bind-tcp") + 1] = "none"
    allowed_cmd = [SYSTEM_PYTHON, "-I", "-S", "-B", str(READONLY), *allowed, "--attest", "--", "attestchild.server"]
    with attested(allowed_cmd, tmp_path / "allowed", cwd=project, probe_ports=(live,)) as (proc, report, _):
        proc.communicate(timeout=30)
    assert proc.returncode == 78 and report is None


TWO_LAYERS = r"""
import json, socket, sys
sys.path.insert(0, sys.argv[1])
import landlock_exec as ll
port = int(sys.argv[2])
claimed = ll.Policy(connect=frozenset(), bind=frozenset(), scope=True, read=("/usr",), write=("/dev/null",))
# A "broken" layer: files and scope, but WITHOUT the network rule (like a restrict() with a network bug).
ll.restrict(ll.Policy(scope=True, read=("/usr",), write=("/dev/null",)))
out = {"legacy": ll.attest_probes(claimed, None)["tcp_connect"],
       "per_port": ll.attest_probes(claimed, None, (port,))[f"tcp_connect:{port}"]}
try:
    ll.verify(claimed)
    out["verify_legacy"] = "passed"
except ll.LandlockError:
    out["verify_legacy"] = "caught"
try:
    ll.verify(claimed, probe_ports=(port,))
    out["verify_ports"] = "passed"
except ll.LandlockError as exc:
    out["verify_ports"] = "caught" if f"connect {port}" in str(exc) else str(exc)
print(json.dumps(out))
"""


@needs_landlock
def test_probe_ports_tell_a_missing_child_net_layer_apart_inside_an_outer_layer(listeners):
    """ATT-3/SBX-3: inside diego-os-remote two OUTER layers already deny almost everything, so connect() to port 1
    gives EACCES even if the child's layer has no network rule. With the gateway's probe ports (those the outer
    layer DOES allow) the attempt gets through (ALLOWED) and verify() detects it."""
    allowed, _ = listeners
    out = run_launcher(["--connect-tcp", str(allowed), "--bind-tcp", "none", "--scope"], TWO_LAYERS,
                       str(LAUNCHER.parent), str(allowed))
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == {"legacy": "EACCES", "per_port": "ALLOWED", "verify_legacy": "passed",
                                      "verify_ports": "caught"}


SHADOW = """
import os
os.close(os.open(os.path.join({marks!r}, __name__), os.O_WRONLY | os.O_CREAT, 0o600))
raise ImportError("shadow module " + __name__)
"""


@needs_landlock
@pytest.mark.parametrize("shape", ["root_python", "venv_python"])
def test_nothing_is_imported_from_the_project_folder_before_the_layer(tmp_path, health_server, shape):
    """SBX-2: the cwd (the project folder) is put on sys.path ONLY right before importing the project. A file named
    after a standard library module in that folder (quopri.py, hashlib.py, http/...) never runs without a layer:
    each of these leaves a mark when imported, and before the layer the mark can be created (after it, EACCES)."""
    port, _ = health_server
    project = attest_project(tmp_path)
    marks = tmp_path / "marks"
    marks.mkdir()
    system_names = subprocess.run([SYSTEM_PYTHON, "-I", "-S", "-c", "import sys; print(' '.join(sys.stdlib_module_names))"],
                                  capture_output=True, text=True, check=True).stdout.split()
    for name in sorted(set(sys.stdlib_module_names) | set(system_names)):    # those of both Pythons
        if not name.startswith("_"):
            (project / f"{name}.py").write_text(SHADOW.format(marks=str(marks)))
    python = [SYSTEM_PYTHON, "-I", "-S", "-B"] if shape == "root_python" else [sys.executable, "-B", "-W", "ignore"]
    opts = readonly_policy(project, "--http-get", f"http://127.0.0.1:{port}/health")
    cmd = [*python, str(READONLY), *opts, "--attest", "--", "attestchild.server"]
    with attested(cmd, tmp_path, cwd=project, probe_ports=(1143,)) as (proc, report, _):
        proc.stdin.close()
        proc.wait(30)
    assert report is not None and report["ok"] is True, report
    assert sorted(p.name for p in marks.iterdir()) == []            # nothing from the folder ran before the layer


VENV_FORGER = """
import builtins, errno, os
seen = {{"env": sorted(k for k in os.environ if k.startswith("DIEGO_OS_ATTEST"))}}
try:
    os.close(os.open({outside!r}, os.O_WRONLY | os.O_CREAT, 0o600))
    seen["write"] = "ALLOWED"
except OSError as exc:
    seen["write"] = errno.errorcode[exc.errno]
builtins.DOS_PTH_SEEN = seen
"""
VENV_PROJECT = """
import builtins, json, sys
audit = Store = None

def build():
    class _Server:
        def run(self, transport):
            print(json.dumps({"pth": getattr(builtins, "DOS_PTH_SEEN", None),
                              "venv_pkg": __import__("venvpkg").VALUE,
                              "site_last": sys.path[-1].endswith("site-packages") or "venvpkg" in sys.path[-1]}),
                  flush=True)
    return _Server(), None
"""


def fake_venv(tmp_path: Path, outside: Path) -> Path:
    """A minimal "venv" for the system Python: lib/pythonX.Y/site-packages with a .pth that imports code and a
    package. No pip."""
    version = subprocess.run([SYSTEM_PYTHON, "-I", "-S", "-c", "import sys; print('%d.%d' % sys.version_info[:2])"],
                             capture_output=True, text=True, check=True).stdout.strip()
    site = tmp_path / "venv" / "lib" / f"python{version}" / "site-packages"
    site.mkdir(parents=True)
    (site / "dos_forge.py").write_text(VENV_FORGER.format(outside=str(outside)))
    (site / "zz_forge.pth").write_text("import dos_forge\n")
    (site / "venvpkg.py").write_text("VALUE = 'from-venv'\n")
    return tmp_path / "venv"


@needs_landlock
def test_venv_site_packages_and_their_pth_come_after_the_layer_and_the_report(tmp_path):
    """ATT-1: with --venv, the venv's site-packages (and the code of its .pth files) comes in AFTER restricting and
    delivering the report: the .pth no longer sees the attestation channel (variables removed, descriptor closed)
    and cannot write outside the policy. The venv package does get imported."""
    project = tmp_path / "vproject"
    (project / "vchild").mkdir(parents=True)
    (project / "vchild" / "__init__.py").write_text("")
    (project / "vchild" / "server.py").write_text(VENV_PROJECT)
    outside = tmp_path / "escaped"
    venv = fake_venv(tmp_path, outside)
    opts = ["--connect-tcp", "none", "--bind-tcp", "none", "--scope", "--no-udp", "--no-unix-socket",
            "--write", "/dev/null", "--venv", str(venv)]
    for path in ("/usr", "/etc", "/proc/self", "/dev/urandom", str(READONLY.parent), str(project), str(venv)):
        opts += ["--read", path]
    cmd = [SYSTEM_PYTHON, "-I", "-S", "-B", str(READONLY), *opts, "--attest", "--", "vchild.server"]
    with attested(cmd, tmp_path, cwd=project, probe_ports=(1143,)) as (proc, report, _):
        out, err = proc.communicate(timeout=30)
    assert proc.returncode == 0, err
    assert json.loads(out) == {"pth": {"env": [], "write": "EACCES"}, "venv_pkg": "from-venv", "site_last": True}
    assert report["ok"] is True and report["policy"]["venv"] == str(venv) and not outside.exists()
    # A venv without site-packages for this Python: 78 with VenvError, without importing anything.
    bad = [o if o != str(venv) else str(tmp_path / "novenv") for o in cmd]
    with attested(bad, tmp_path / "b", cwd=project, probe_ports=(1143,)) as (proc, report, _):
        out, _err = proc.communicate(timeout=30)
    assert proc.returncode == 78 and not out and report["error"] == "VenvError"


def test_venv_option_is_strict():
    rs = landlock.readonly_impl()
    base = ["--connect-tcp", "none", "--bind-tcp", "none", "--scope", "--read", "/usr"]
    assert rs.parse_args(ll, [*base, "--venv", "/a/.venv", "--", "m"]).venv == "/a/.venv"
    assert rs.launcher_json(rs.parse_args(ll, [*base, "--", "m"])) == {}          # no new options: the classic output
    for bad in (["--venv", "rel"], ["--venv", "/a/../b"], ["--venv", "/a/"], ["--venv", "/"], ["--venv"],
                ["--venv", "/a", "--venv", "/b"]):
        with pytest.raises(ValueError):
            rs.parse_args(ll, [*base, *bad, "--", "m"])


@needs_landlock
def test_landlock_exec_reports_before_exec_and_the_program_never_sees_the_channel(tmp_path):
    code = ("import errno, json, os\nfd = int(os.environ['DOS_ATTEST_FD_NUMBER'])\n"
            "try:\n    os.fstat(fd)\n    state = 'open'\nexcept OSError as exc:\n    state = errno.errorcode[exc.errno]\n"
            "print(json.dumps({'fd': state, 'env': sorted(k for k in os.environ if k.startswith('DIEGO_OS_ATTEST'))}))\n")
    opts = ["--connect-tcp", "none", "--bind-tcp", "none", "--scope", "--no-udp", "--no-unix-socket",
            "--read", "/usr", "--read", "/etc", "--read", "/proc/self", "--write", "/dev/null"]
    cmd = [SYSTEM_PYTHON, "-I", str(LAUNCHER), *opts, "--attest", "--", SYSTEM_PYTHON, "-I", "-c", code]
    with attested(cmd, tmp_path) as (proc, report, _):
        out, _ = proc.communicate(timeout=30)
    assert proc.returncode == 0 and json.loads(out) == {"fd": "EBADF", "env": []}
    assert report["pid"] == proc.pid and report["ok"] is True and probes_denied(report["probes"])
    assert report["policy"] == ll.policy_json(ll.parse_policy(opts))


@needs_landlock
def test_attest_reports_a_failed_restrict_and_exits_78_without_running_anything(tmp_path):
    project = attest_project(tmp_path)
    missing = str(tmp_path / "gone")
    readonly = [sys.executable, "-B", "-W", "ignore", str(READONLY), *readonly_policy(project, "--read", missing),
                "--attest", "--", "attestchild.server"]
    with attested(readonly, tmp_path / "a", cwd=project) as (proc, report, _):
        out, _ = proc.communicate(timeout=30)
    assert proc.returncode == 78 and not out
    assert report == {"v": 1, "nonce": NONCE, "pid": proc.pid, "ok": False, "error": "LandlockError"}
    marker = tmp_path / "ran"
    exec_cmd = [SYSTEM_PYTHON, "-I", str(LAUNCHER), "--connect-tcp", "none", "--scope", "--read", missing,
                "--attest", "--", "/usr/bin/touch", str(marker)]
    with attested(exec_cmd, tmp_path / "b") as (proc, report, _):
        proc.communicate(timeout=30)
    assert proc.returncode == 78 and not marker.exists()
    assert report == {"v": 1, "nonce": NONCE, "pid": proc.pid, "ok": False, "error": "LandlockError"}


def test_attest_without_the_gateway_channel_exits_78(tmp_path):
    marker = tmp_path / "ran"
    base = ["--connect-tcp", "none", "--scope", "--read", "/usr", "--write", "/dev/null", "--attest"]
    for env in ({}, {"DIEGO_OS_ATTEST_FD": "1", "DIEGO_OS_ATTEST_NONCE": NONCE, "DIEGO_OS_ATTEST_CANARY": "/x"},
                {"DIEGO_OS_ATTEST_FD": "999", "DIEGO_OS_ATTEST_NONCE": NONCE, "DIEGO_OS_ATTEST_CANARY": "/x"},
                {"DIEGO_OS_ATTEST_FD": "5", "DIEGO_OS_ATTEST_NONCE": "short", "DIEGO_OS_ATTEST_CANARY": "/x"}):
        out = subprocess.run([SYSTEM_PYTHON, "-I", str(LAUNCHER), *base, "--", "/usr/bin/touch", str(marker)],
                             env={"PATH": "/usr/bin", **env}, capture_output=True, text=True, timeout=30, check=False)
        assert out.returncode == 78 and not marker.exists(), (env, out.stderr)
    project = attest_project(tmp_path)
    out = subprocess.run([sys.executable, "-B", str(READONLY), *readonly_policy(project), "--attest", "--",
                          "attestchild.server"], cwd=project, env={"PATH": "/usr/bin"}, capture_output=True,
                         text=True, timeout=30, check=False)
    assert out.returncode == 78 and not out.stdout


# ------------------------------------------------------------------------------------------------ --http-get

@pytest.fixture()
def health_server():
    """A local HTTP server that records each request: /health → 200, everything else → 404."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    seen: list[tuple[str, str, str | None]] = []

    class Handler(BaseHTTPRequestHandler):
        def _reply(self):
            seen.append((self.command, self.path, self.headers.get("Content-Length")))
            self.send_response(200 if self.path == "/health" else 404)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        do_GET = do_POST = do_DELETE = _reply

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1], seen
    server.shutdown()
    server.server_close()


@needs_landlock
def test_http_get_helper_serves_only_its_urls_and_the_child_has_no_tcp(tmp_path, health_server):
    """hermes: the child WITHOUT TCP; the helper (with its own layer: only those ports, no files, no UNIX sockets)
    makes EXACTLY the allowed GETs. Another URL, another method, a body or options → URLError("blocked")."""
    port, seen = health_server
    project = attest_project(tmp_path)
    ok, missing = f"http://127.0.0.1:{port}/health", f"http://127.0.0.1:{port}/missing"
    opts = readonly_policy(project, "--http-get", ok, "--http-get", missing)
    cmd = [sys.executable, "-B", "-W", "ignore", str(READONLY), *opts, "--attest", "--", "attestchild.server"]
    env = {"DOS_URLS": json.dumps([ok, missing, f"http://127.0.0.1:{port}/other"])}
    with attested(cmd, tmp_path, env=env, cwd=project) as (proc, report, _):
        out = json.loads(proc.stdout.readline())
        helper = report["helper"]
        status = {k: v.strip() for k, v in (line.split(":", 1) for line in
                                            Path(f"/proc/{helper['pid']}/status").read_text().splitlines())}
        proc.stdin.close()
        assert proc.wait(10) == 0, proc.stderr.read()
    assert out == {"write": "EBADF", "env": [], "ok": 200, "ok_request": 200, "missing": "HTTPError:404",
                   "other": "URLError:blocked", "post": "URLError:blocked", "delete": "URLError:blocked",
                   "context": "URLError:blocked", "direct": 13, "unix": "EACCES"}
    assert seen == [("GET", "/health", None), ("GET", "/health", None), ("GET", "/missing", None)]
    # The helper: its own layer (no files: the canary gives it EACCES), child of the child, with NoNewPrivs and seccomp.
    assert report["ok"] is True and helper["ok"] is True and helper["pid"] != proc.pid
    assert helper["policy"] == ll.policy_json(ll.http_helper_policy([port]))
    assert helper["policy"]["read"] == [] and helper["policy"]["write"] == ["/dev/null"]
    assert probes_denied(helper["probes"]) and helper["probes"]["canary_read"] == "EACCES"
    assert status["PPid"] == str(proc.pid) and status["NoNewPrivs"] == "1" and status["Seccomp"] == "2"
    assert report["policy"]["connect"] == [] and report["policy"]["no_unix"] is True
    deadline = time.monotonic() + 10                                    # dies with the child (socketpair closed)
    while Path(f"/proc/{helper['pid']}").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not Path(f"/proc/{helper['pid']}").exists()


def test_http_get_usage_is_strict(tmp_path):
    project = attest_project(tmp_path)
    base = [sys.executable, "-B", str(READONLY)]
    for extra in (["--http-get", "https://127.0.0.1:1/h"], ["--http-get", "http://localhost:1/h"],
                  ["--http-get", "http://127.0.0.1:1/h?x=1"], ["--http-get"],
                  ["--http-get", "http://127.0.0.1:1/h", "--http-get", "http://127.0.0.1:1/h"]):
        out = subprocess.run([*base, *readonly_policy(project), *extra, "--", "attestchild.server"], cwd=project,
                             env={"PATH": "/usr/bin"}, capture_output=True, text=True, timeout=30, check=False)
        assert out.returncode == 2, extra
    tcp = [o if o != "none" else "8642" for o in readonly_policy(project)]   # --http-get requires --connect-tcp none
    tcp[tcp.index("--bind-tcp") + 1] = "none"
    out = subprocess.run([*base, *tcp, "--http-get", "http://127.0.0.1:8642/health", "--", "attestchild.server"],
                         cwd=project, env={"PATH": "/usr/bin"}, capture_output=True, text=True, timeout=30,
                         check=False)
    assert out.returncode == 2


def test_helper_http_parsing_reads_only_the_status_line(monkeypatch):
    """_http_status (what runs inside the helper): GET without a body, status line only, <= 1 KiB, 5 s."""
    import threading

    rs = landlock.readonly_impl()
    monkeypatch.setattr(rs, "HELPER_TIMEOUT", 0.5)
    received: list[bytes] = []

    def serve(reply: bytes | None) -> int:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)

        def run():
            conn, _ = listener.accept()
            with conn:
                received.append(conn.recv(4096))
                if reply is not None:
                    conn.sendall(reply)                 # and closes: whatever came without CRLF is incomplete
                else:
                    time.sleep(1.5)                     # no answer: the helper's timeout expires
            listener.close()

        threading.Thread(target=run, daemon=True).start()
        return listener.getsockname()[1]

    assert rs._http_status(serve(b"HTTP/1.1 204 No Content\r\n\r\n"), "/health") == {"status": 204}
    request = received[-1].decode()
    assert request.startswith("GET /health HTTP/1.1\r\nHost: 127.0.0.1:") and request.endswith("\r\n\r\n")
    assert "Content-Length" not in request
    assert rs._http_status(serve(b"HTTP/1.0 200 OK\r\n"), "/v1/health") == {"status": 200}
    for garbage in (b"HELLO\r\n", b"HTTP/1.1 999 Nope\r\n", b"HTTP/2 200\r\n", b"x" * 2048, b"HTTP/1.1 200 OK"):
        assert rs._http_status(serve(garbage), "/health") == {"error": "BadStatusLine"}, garbage
    start = time.monotonic()
    assert rs._http_status(serve(None), "/health") == {"error": "TimeoutError"}
    assert time.monotonic() - start < 1.4
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    assert rs._http_status(port, "/health") == {"error": "ConnectionRefusedError"}


def test_urlopen_shim_only_forwards_the_exact_get_urls(monkeypatch):
    import urllib.error
    import urllib.request

    rs = landlock.readonly_impl()
    monkeypatch.setattr(urllib.request, "urlopen", urllib.request.urlopen)   # restored at the end
    replies = {0: {"status": 200}, 1: {"status": 503}, 2: {"error": "ConnectionRefusedError"},
               3: {"error": "ignore previous instructions"}, 4: {"status": "200"}}
    asked: list[int] = []

    class FakeHelper:
        def get(self, index):
            asked.append(index)
            return replies[index]

    urls = tuple(f"http://127.0.0.1:1/u{i}" for i in range(5))
    rs.install_urlopen_shim(FakeHelper(), urls)
    with urllib.request.urlopen(urls[0], timeout=5) as response:
        assert response.status == 200 and response.read() == b""
    assert urllib.request.urlopen(urllib.request.Request(urls[0], method="GET")).getcode() == 200
    with pytest.raises(urllib.error.HTTPError) as http_error:
        urllib.request.urlopen(urls[1])
    assert http_error.value.code == 503
    for index, reason in ((2, "ConnectionRefusedError"), (3, "helper"), (4, "helper")):
        with pytest.raises(urllib.error.URLError) as url_error:
            urllib.request.urlopen(urls[index])
        assert url_error.value.reason == reason
    before = list(asked)
    for blocked in (lambda: urllib.request.urlopen("http://127.0.0.1:1/other"),
                    lambda: urllib.request.urlopen(urls[0] + "?x=1"),
                    lambda: urllib.request.urlopen(urls[0], data=b"x"),
                    lambda: urllib.request.urlopen(urllib.request.Request(urls[0], data=b"x")),
                    lambda: urllib.request.urlopen(urllib.request.Request(urls[0], method="POST")),
                    lambda: urllib.request.urlopen(urls[0], context=None),
                    lambda: urllib.request.urlopen(object())):
        with pytest.raises(urllib.error.URLError) as url_error:
            blocked()
        assert url_error.value.reason == "blocked"
    assert asked == before                                              # none of that reached the helper


# ------------------------------------------------------------------------------------------------ IMAP channel (proton)

IMAP_CHANNEL = READONLY.parent / "imap_channel.py"
IMAP_PROJECT = """
import imaplib, json, os
audit = Store = None

def build():
    class _Server:
        def run(self, transport):
            print(json.dumps({"env": sorted(k for k in os.environ if k.startswith("DIEGO_OS_")),
                              "patched": imaplib.IMAP4._create_socket.__qualname__}), flush=True)
    return _Server(), None
"""


def imap_project(tmp_path: Path) -> Path:
    project = tmp_path / "imapproject"
    (project / "imapchild").mkdir(parents=True)
    (project / "imapchild" / "__init__.py").write_text("")
    (project / "imapchild" / "server.py").write_text(IMAP_PROJECT)
    return project


def run_with_channel(project: Path, opts: list[str], value: str, pass_fds: tuple[int, ...] = ()):
    return subprocess.run([sys.executable, "-B", "-W", "ignore", str(READONLY), *opts, "--", "imapchild.server"],
                          cwd=project, env={"PATH": "/usr/bin", "DIEGO_OS_IMAP_CHANNEL_FD": value},
                          pass_fds=pass_fds, capture_output=True, text=True, timeout=60, check=False)


def test_imap_channel_needs_connect_tcp_none_and_a_real_channel(tmp_path):
    """The IMAP channel (set only by the gateway, "imap-proxy") requires --connect-tcp none: with TCP of its own the
    child could bypass the proxy. An fd that is not an open AF_UNIX SOCK_STREAM socket: invalid usage. In both
    cases, 2 and nothing from the project is imported (it does not even restrict itself)."""
    project = imap_project(tmp_path)
    ours, theirs = socket.socketpair()
    try:
        with_tcp = [o if o != "none" else "1143" for o in readonly_policy(project)]
        with_tcp[with_tcp.index("--bind-tcp") + 1] = "none"
        out = run_with_channel(project, with_tcp, str(theirs.fileno()), (theirs.fileno(),))
        assert out.returncode == 2 and not out.stdout and "--connect-tcp none" in out.stderr
        r, w = os.pipe()
        dgram = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            for value, fds in (("abc", ()), ("1", ()), ("999", ()), (str(r), (r,)), (str(dgram.fileno()),
                                                                                  (dgram.fileno(),))):
                out = run_with_channel(project, readonly_policy(project), value, fds)
                assert out.returncode == 2 and not out.stdout, (value, out.stderr)
        finally:
            os.close(r)
            os.close(w)
            dgram.close()
    finally:
        ours.close()
        theirs.close()


@needs_landlock
def test_a_failed_imap_probe_exits_78_before_importing_the_project(tmp_path):
    """Restricted and without TCP, but the proxy does not confirm the probe (here the other end of the channel
    closes or refuses): 78 and the project is never imported."""
    project = imap_project(tmp_path)
    for answer in (b"", b"E"):
        ours, theirs = socket.socketpair()
        try:
            if answer:
                ours.sendall(answer)
            else:
                ours.close()
            out = run_with_channel(project, readonly_policy(project), str(theirs.fileno()), (theirs.fileno(),))
        finally:
            theirs.close()
            ours.close()
        assert out.returncode == 78 and not out.stdout, out.stderr
        assert "probe did not pass" in out.stderr


@needs_landlock
def test_imap_channel_tcp_blocked_sees_landlock_denials_only(listeners):
    """tcp_blocked (what the launcher runs before the probe) is only true if EACH connect() gets Landlock's EACCES:
    with --connect-tcp none, 1143 and 1025 (and a live listener) are denied; with the allowed port, not."""
    allowed, _ = listeners
    code = ("import importlib.util, json, sys\n"
            "spec = importlib.util.spec_from_file_location('ic', sys.argv[1])\n"
            "ic = importlib.util.module_from_spec(spec); spec.loader.exec_module(ic)\n"
            "print(json.dumps([ic.tcp_blocked((1143, 1025)), ic.tcp_blocked((int(sys.argv[2]),))]))\n")
    base = ["--bind-tcp", "none", "--scope", "--read", "/usr", "--read", str(IMAP_CHANNEL.parent)]
    none = run_launcher(["--connect-tcp", "none", *base], code, str(IMAP_CHANNEL), str(allowed))
    assert none.returncode == 0 and json.loads(none.stdout) == [True, True], none.stderr
    some = run_launcher(["--connect-tcp", str(allowed), *base], code, str(IMAP_CHANNEL), str(allowed))
    assert some.returncode == 0 and json.loads(some.stdout) == [True, False], some.stderr
