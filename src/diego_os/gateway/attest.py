"""BACKEND-SIDE read-only attestation: what gateway_status calls `attested_read_only`.

`attested_read_only` is true ONLY if every mechanism configured for that server (`attestation = [...]` in
deploy/gateway.toml) passed its checks and is still fresh (`attestation_max_age_seconds`, 900 s by default). A
server with no mechanism gives false with reason "no_backend_mechanism": someone writing a reason in the config
proves nothing. `attest_read_only` (now `annotation_override` in the status) is still ONLY the policy.py exception
for tools without annotations; this does not change it.

CLOSED registry of mechanisms (MECHANISMS): an unknown name makes the config invalid. Implemented: "launcher",
"imap-proxy" (proton's read-only IMAP proxy, over a gateway socketpair; see ImapProxyMechanism) and
"external-file" (an out-of-band verifier leaves a fresh JSON that the gateway validates; money; see
ExternalFileMechanism). Each mechanism is a class (Mechanism) with validate(cfg) (when the config loads), spawn_hook()
(if it needs to talk to the child at launch; otherwise None), outcome(), refresh() (cheap checks when the result is
already old) and, optionally, due() (wants refresh() even when not old), bearer_read(id) (the gateway read the bearer
of an HTTP server: only its numeric id) and close(). Attestation combines them: the state is the WORST of all.

"launcher" mechanism (stdio children launched by deploy/launchers/landlock_exec.py or readonly_stdio.py with --attest):
0. Root of trust: Landlock leaves no trace in /proc, so everything the gateway cannot see from outside is reported
   by the child's code. That only counts if the LAUNCHER is the first non-root code that runs in the process. That is
   why validate() requires `<interpreter> -I -S <launcher>`: -S = no site, no .pth, no sitecustomize/usercustomize (a
   venv's run with -I and without -S, BEFORE the launcher, and could forge a perfect report: NoNewPrivs + a seccomp
   filter that allows everything + the JSON); and a root-owned interpreter: its path as given and its realpath, and
   every folder that contains them up to /, owned by root and not writable by group or others (os.lstat/os.stat; any
   error = invalid). Inside a user namespace where root is not mapped (the remote unit) root shows up as overflowuid:
   there that uid is accepted, which is also the uid of any unmapped uid (e.g. a subuid of diego, reachable only with
   a diego shell, a limit already accepted). The project venv comes in AFTER (readonly_stdio.py --venv, under the
   layer). What stays trusted: the interpreter and the standard library (root) and the files in deploy/launchers (the
   same ones as this gateway).
1. Before each child (StdioTransport.spawn_hook): a pipe (only that child inherits the write end, via pass_fds), a
   new nonce and a CANARY (32 random bytes, 0600) in a gateway folder the child cannot read (<schema cache
   folder>/attest: ~/.cache/diego-os-remote/attest inside the unit, writable through its CacheDirectory and readable
   after confine(); ~/.cache/diego-os/attest under Hermes' diego-os-mcp), and the PROBE PORTS: the TCP ports this
   process can reach (those in its config and Postgres; probe_ports, with a fixed fallback list) minus the ones the
   child declares, at most 16. They are passed ONLY through the environment
   (DIEGO_OS_ATTEST_FD/NONCE/CANARY/PROBE_PORTS): argv stays identical to `command`. A connect() to a port that an
   OUTER layer already denies (inside the unit, almost all) would give EACCES even if the child had no layer of its
   own: that is why exactly the ports the gateway can reach are probed.
2. The launcher restricts itself, probes what its policy must deny and writes ONE JSON report before importing or
   running the project (see landlock_exec.py, "Attestation"). It removes the three variables from os.environ, but
   readonly_stdio.py does not execve: they stay in /proc/self/environ (the process's initial memory). That does not
   matter: by the time the project runs, the report was already delivered and the descriptor is closed (the nonce is
   useless by then) and the canary is still unreadable to it. landlock_exec.py runs the program without them.
3. The gateway, without trusting the report on its own, requires ALL of this (fails closed on any exception):
   - the report arrived within half of timeout_seconds (the other half is for initialize), weighs <= 64 KiB,
     v == 2, the nonce matches and pid == Popen.pid;
   - abi >= 6; the reported policy == the one the gateway derives from the SAME `command` with the launcher's parser
     (with readonly_stdio.py's --venv and --prefetch-secret-tool);
   - each attempt got the expected denial (DENIALS; ALLOWED or any other errno = failure), with EXACTLY one
     "tcp_connect:<port>" per probe port sent, and the launcher says ok; the canary is unchanged (content, inode and
     mtime) and the probe file next to it does not exist;
   - the policy has --no-unix-socket: otherwise it fails with reason "child_unix_unconfined" (without it, a
     compromised child reaches the real session bus by path, and ~/.hermes/gateway.sock under Hermes' diego-os-mcp,
     which has no mount sandbox);
   - from outside, /proc/<pid>/status: NoNewPrivs 1, Seccomp 2 and Seccomp_filters == those of the gateway thread
     that launched it + 1 per launcher layer (computed from the policy); realpath(/proc/<pid>/exe) ==
     realpath(command[0]) and /proc/<pid>/cmdline == command (landlock_exec.py does execve: the program after "--"
     also counts, with its interpreter if it is a "#!" script);
   - with --http-get, the same for the helper: its policy == http_helper_policy(ports), its attempts denied (the probe
     ports minus its own), and via /proc NoNewPrivs/Seccomp/filters, exe and cmdline of the child, and PPid == the
     child.
   The result is stored with (pid, starttime from /proc/<pid>/stat). If it is older than attestation_max_age_seconds,
   before a call (and in gateway_status/tools/list) the cheap checks from outside are repeated (same pid and
   starttime, NoNewPrivs/Seccomp/filters, exe, cmdline; the helper alive with its PPid). Each relaunched child is
   attested from scratch.
4. require_attestation = true: if it fails or expired without being renewed, the namespace publishes nothing
   (excluded "attestation_failed"), the child is killed and every call returns source_unavailable with reason
   "attestation_failed". Without require_attestation the server works as before and the status says so honestly.

"imap-proxy" mechanism (proton; also requires "launcher", which attests that the child has no TCP):
1. Config: imap_proxy = {upstream = "<loopback IP>:<port>", ca_file = "<absolute path>"}, the command goes through
   readonly_stdio.py with --connect-tcp none (and without --http-get).
2. ONE ImapReadOnlyProxy per server, created on the first spawn (its asyncio thread starts with the first
   new_channel(): on the remote, after confine()). Each child gets a NEW channel: the fd goes ONLY through the
   environment (DIEGO_OS_IMAP_CHANNEL_FD) and pass_fds, argv stays identical to `command`; the parent always closes
   its copy after Popen (whether it worked or not) and remembers the CURRENT channel. When the child closes (or if it
   never launched), close_channel.
3. outcome() is LIVE, from channel_report(current channel): ok only if the probe the proxy judged passed, the TLS to
   the Bridge was pinned and there were no anomalies (a forbidden command outside the probe = compromised child:
   failure; with require_attestation the child is killed and the next use relaunches it and attests it from scratch).
   Reasons: not_checked_yet, no_child_probe, probe_failed, upstream_tls_failed, unknown_channel,
   check_failed:anomalies. The checks only show counters, booleans and class names. The last child's failure stays
   until another one is launched.
4. The first refusal of each verb outside the probe is sealed in the gateway log as
   "<namespace>.imap_refused:<VERB>" (result "refused"; fixed vocabulary; never arguments or mailboxes) through a
   non-blocking relay (store.AuditRelay): the callback runs on the proxy's thread. Repeats of that verb on the same
   channel are counted and come out in ONE record when the channel closes (result "repeated:<n>").

"external-file" mechanism (money; HTTP only): attestation_file (absolute path) and attestation_layers (non-empty
subset of token_scope/database; binding is always included). Until the gateway reads the bearer, pending
(not_checked_yet); then it keeps ONLY the numeric id of the Sanctum token ("<id>|…", never the secret) and validates
the file with attest_file.load_external_attestation (endpoint = url from the config, that id, the layers, max_age =
attestation_max_age_seconds). It is reread every EXTERNAL_FILE_RELOAD_SECONDS (due) and on expiry. The age is the
file's (the verifier's checked_at). From the file only layer names and reasons from a closed vocabulary are shown.

What the status shows never carries secrets or environment values: check names, errno, numbers from /proc and
"match"/"mismatch". What the child (or an external file) reports is shown only if it fits a CLOSED vocabulary: an
errno from errno.errorcode (or ALLOWED/ERROR/EUNKNOWN), otherwise "invalid"; the error class from a fixed list
(RESTRICT_ERRORS: the ones the launchers can raise), otherwise "other"; pid and abi only within range. A compromised
child cannot put text into gateway_status.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import select
import stat
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar
from urllib.parse import urlsplit

from .. import config as dos_config
from .. import landlock
from ..mcp_client import McpError
from ..sealed_log import private_dir
from . import attest_file
from .imap_proxy import ImapReadOnlyProxy

if TYPE_CHECKING:
    import subprocess

    from .config import ServerConfig

# Closed registry. Adding a mechanism = a class here + its name in MECHANISMS (and removing it from PLANNED, which
# reserves names that still make the config invalid with "not implemented yet").
PLANNED_MECHANISMS: tuple[str, ...] = ()
DEFAULT_MAX_AGE_SECONDS = 900
MAX_AGE_RANGE = (60, 86400)

LAUNCHERS = {"landlock_exec.py": "landlock_exec", "readonly_stdio.py": "readonly_stdio"}
# The only things allowed between the interpreter and the launcher in `command` (e.g. "-I -S -B -W ignore").
INTERPRETER_FLAGS = frozenset({"-I", "-S", "-B", "-E", "-s", "-u"})
INTERPRETER_VALUE_FLAGS = frozenset({"-W", "-X"})
# Required with attestation: -I (no PYTHON*, neither the cwd nor the script's folder in sys.path) and -S (no site: no
# .pth and no sitecustomize before the launcher). See point 0 of the docstring.
REQUIRED_INTERPRETER_FLAGS = ("-I", "-S")
# With attestation: never -X (-X pycache_prefix=<diego's folder> loads foreign stdlib bytecode before the
# launcher) and -W only with a bare action (with "::module.Class" the interpreter imports that module before the
# launcher).
REFUSED_INTERPRETER_FLAGS = frozenset({"-X"})
WARNING_ACTIONS = frozenset({"default", "error", "ignore", "always", "all", "module", "once"})
# The attested interpreter is the system CPython 3 (its realpath): not another root binary that accepts "-I -S".
_PYTHON_NAME = re.compile(r"python3(\.[0-9]{1,2})?")
ATTEST_FD_ENV = "DIEGO_OS_ATTEST_FD"
ATTEST_NONCE_ENV = "DIEGO_OS_ATTEST_NONCE"
ATTEST_CANARY_ENV = "DIEGO_OS_ATTEST_CANARY"
ATTEST_PROBE_PORTS_ENV = "DIEGO_OS_ATTEST_PROBE_PORTS"
REPORT_VERSION = 2
MAX_REPORT_BYTES = 64 * 1024
MIN_ABI = 6
PROBE_SUFFIX = ".probe"
# Probe ports: the ones the gateway reaches (config + Postgres) and, as a fallback, these (the deploy's: Bridge
# IMAP/SMTP, Hermes, Postgres, Alexa, the remote's two and Money). Always minus the child's own; at most 16.
FALLBACK_PROBE_PORTS = (1143, 1025, 8642, 8644, 15432, 18787, 18798, 18799, 18881, 18882)
MAX_PROBE_PORTS = 16
TCP_PROBE = "tcp_connect"
# The gateway's OWN table (written separately from the launcher's; tests/test_attestation.py compares them).
# "tcp_connect:<port>" uses the "tcp_connect" row.
DENIALS: dict[str, frozenset[str]] = {
    TCP_PROBE: frozenset({"EACCES"}), "canary_read": frozenset({"EACCES"}),
    "canary_append": frozenset({"EACCES"}), "sibling_create": frozenset({"EACCES"}),
    "unix_socket": frozenset({"EACCES"}), "unix_dgram_pair": frozenset({"EACCES"}),
    "unix_seqpacket_pair": frozenset({"EACCES"}), "sysv_shm": frozenset({"EACCES"}),
    "sysv_sem": frozenset({"EACCES"}), "sysv_msg": frozenset({"EACCES"}),
    "abstract_bind": frozenset({"EACCES"}), "scope_signal": frozenset({"EPERM"}),
}
# CLOSED vocabulary of what the child reports and the status shows.
ERRNO_NAMES = frozenset(errno.errorcode.values()) | {"ALLOWED", "ERROR", "EUNKNOWN"}
# The classes AttestChannel.fail/_send can report (landlock_exec.py and readonly_stdio.py).
RESTRICT_ERRORS = frozenset({"LandlockError", "PolicyError", "HelperError", "ReportTooLarge", "SecretPrefetchError",
                             "VenvError"})
MAX_PID = 1 << 22                                   # largest pid_max Linux allows
MAX_SHOWN_ABI = 64
UNIX_UNCONFINED = "child_unix_unconfined"
# Only for class names the GATEWAY produces (IMAP proxy, external file loader, its own exceptions).
_CLASS_SHOWN = re.compile(r"[A-Za-z][A-Za-z0-9]{0,39}")
CANARY_BYTES = 32
REPORT_TIMEOUT_FRACTION = 0.5           # of the server's timeout_seconds (the rest: initialize)
IDENTITY_TRIES = 25                     # x 20 ms: how long an execve takes to settle

STATE_NONE, STATE_PENDING, STATE_OK, STATE_STALE, STATE_FAILED = "none", "pending", "ok", "stale", "failed"
_SEVERITY = {STATE_OK: 0, STATE_PENDING: 1, STATE_STALE: 2, STATE_FAILED: 3}


class SpecError(ValueError):
    """Invalid attestation config (config.py turns it into ConfigError). No secret values."""


# ------------------------------------------------------------------------------------------------ command → policy

@dataclass(frozen=True)
class LauncherSpec:
    kind: str                       # "landlock_exec" | "readonly_stdio"
    attest: bool
    policy: Any                     # landlock_exec.Policy
    http_get: tuple[str, ...] = ()
    target: tuple[str, ...] = ()    # landlock_exec: the program after "--"; readonly_stdio: (module,)
    flags: tuple[str, ...] = ()     # the interpreter's standalone options (without the -W/-X values)
    extra: tuple[tuple[str, Any], ...] = ()   # readonly_stdio.launcher_json: --venv, --prefetch-secret-tool
    launcher: str = ""              # the launcher path exactly as in `command`
    values: tuple[tuple[str, str], ...] = ()  # (-W|-X, value), in order

    @property
    def policy_json(self) -> dict[str, Any]:
        return {**landlock.impl().policy_json(self.policy), **dict(self.extra)}

    @property
    def helper_policy(self) -> Any | None:
        if not self.http_get:
            return None
        ll = landlock.impl()
        return ll.http_helper_policy(ll.parse_http_get(url)[0] for url in self.http_get)

    @property
    def layers(self) -> int:
        """Seccomp filters the launcher adds (one per restrict() with something to filter)."""
        return 1 if self.policy.seccomp else 0


def launcher_spec(command: Sequence[str]) -> LauncherSpec | None:
    """What the launcher in `command` will apply, using ITS parser. None if the command does not run a launcher (the
    interpreter, only INTERPRETER_FLAGS options and then landlock_exec.py or readonly_stdio.py with an absolute path);
    SpecError if it runs one with invalid options."""
    args = list(command)
    i = 1
    standalone: list[str] = []       # "-W -I" is not -I: it is the value of -W
    values: list[tuple[str, str]] = []
    while i < len(args):
        arg = args[i]
        if os.path.isabs(arg) and os.path.basename(arg) in LAUNCHERS:
            break
        if arg in INTERPRETER_FLAGS:
            standalone.append(arg)
            i += 1
        elif arg in INTERPRETER_VALUE_FLAGS and i + 1 < len(args):
            values.append((arg, args[i + 1]))
            i += 2
        else:
            return None
    else:
        return None
    ll = landlock.impl()
    kind = LAUNCHERS[os.path.basename(args[i])]
    flags, where = tuple(standalone), {"launcher": args[i], "values": tuple(values)}
    try:
        if kind == "readonly_stdio":
            rs = landlock.readonly_impl()
            parsed = rs.parse_args(ll, args[i + 1:])
            return LauncherSpec(kind, parsed.attest, parsed.policy, parsed.http_get, (parsed.module,), flags,
                                tuple(rs.launcher_json(parsed).items()), **where)
        opts, target = ll.split(args[i + 1:])
        opts, attest = ll.take_flag(opts, ll.ATTEST_FLAG)
        policy = ll.parse_policy(opts)
        if policy.empty or not target or not os.path.isabs(target[0]):
            raise SpecError("landlock_exec.py: empty policy or relative program")
        return LauncherSpec(kind, attest, policy, (), tuple(target), flags, **where)
    except ValueError:                           # the launcher's PolicyError included (its text is not shown)
        raise SpecError(f"{kind}: invalid launcher options") from None


def _trusted_uids(proc: Path = Path("/proc")) -> frozenset[int]:
    """How root looks from THIS user namespace: 0 without a user namespace; the inside uid if root is mapped;
    the overflowuid if it is not (the remote unit). ValueError if it cannot be determined (fails closed)."""
    try:
        for line in (proc / "self" / "uid_map").read_text(encoding="ascii").splitlines():
            inside, outside, count = (int(x) for x in line.split())
            if outside <= 0 < outside + count:
                return frozenset({inside - outside})
        return frozenset({int((proc / "sys" / "kernel" / "overflowuid").read_text(encoding="ascii").strip())})
    except (OSError, ValueError) as exc:
        raise ValueError(type(exc).__name__) from None


def _chain(path: str) -> list[str]:
    """/a/b/c → ["/", "/a", "/a/b", "/a/b/c"] (resolves nothing)."""
    out, current = ["/"], "/"
    for part in [p for p in path.split("/") if p]:
        current = os.path.join(current, part)
        out.append(current)
    return out


def interpreter_problem(path: str, *, proc: Path = Path("/proc")) -> str | None:
    """None if `path` is a root-owned interpreter: the path as given (lstat of each component: symlinks only by their
    owner) and its realpath (stat of each component, the last one a regular file), with every component owned by root
    and not writable by group or others, and it is CPython 3 (the realpath is named python3 or python3.N). Otherwise a
    short reason (no paths). Any error = problem (fails closed)."""
    if not os.path.isabs(path) or os.path.normpath(path) != path:
        return "interpreter path is not absolute and normalized"
    try:
        trusted = _trusted_uids(proc)
        real = os.path.realpath(path, strict=True)
        for candidate, follow in ((path, False), (real, True)):
            for component in _chain(candidate):
                st = os.stat(component) if follow else os.lstat(component)
                if st.st_uid not in trusted:
                    return "interpreter is not root-owned (with every parent folder)"
                if not stat.S_ISLNK(st.st_mode) and st.st_mode & 0o022:
                    return "interpreter or a parent folder is writable by group or others"
        if not stat.S_ISREG(os.stat(real).st_mode):
            return "interpreter is not a regular file"
    except (OSError, ValueError):
        return "interpreter cannot be checked"
    if not _PYTHON_NAME.fullmatch(os.path.basename(real)):
        return "interpreter is not python3"
    return None


def trusted_launcher_dirs() -> frozenset[str]:
    """The launcher folders THIS gateway trusts: only the one from its own code (landlock.LAUNCHERS_DIR, resolved),
    the same one it loads the launchers' parser from. From another copy of the repo (e.g. a worktree), that copy's
    folder."""
    return frozenset({os.path.realpath(landlock.LAUNCHERS_DIR)})


def launcher_problem(path: str) -> str | None:
    """None if the launcher in `command`, as given (no symlink from another folder) and resolved (realpath), is a
    regular file with the SAME name inside trusted_launcher_dirs(): a copy or a symlink in the project folder does not
    count. Otherwise a short reason (no paths). Any error = problem (fails closed)."""
    if not os.path.isabs(path) or os.path.normpath(path) != path:
        return "launcher is not in this gateway's deploy/launchers"
    try:
        real = os.path.realpath(path, strict=True)
        parent = os.path.realpath(os.path.dirname(path), strict=True)
        if not stat.S_ISREG(os.stat(real).st_mode):
            return "launcher is not a regular file"
    except (OSError, ValueError):
        return "launcher cannot be checked"
    trusted = trusted_launcher_dirs()
    if os.path.basename(real) != os.path.basename(path) or parent not in trusted or os.path.dirname(real) not in trusted:
        return "launcher is not in this gateway's deploy/launchers"
    return None


def interpreter_option_problem(spec: LauncherSpec) -> str | None:
    """None if the interpreter's value options run nothing before the launcher: no -X and every -W with a bare
    action (no "::module"). Otherwise a short reason."""
    for flag, value in spec.values:
        if flag in REFUSED_INTERPRETER_FLAGS:
            return f"{flag} is refused (it can load code that is not root's before the launcher)"
        if flag == "-W" and value not in WARNING_ACTIONS:
            return "-W takes only an action (with a category it imports a module before the launcher)"
    return None


def known_tcp_ports(servers: Iterable[ServerConfig], *, strict: bool = False) -> frozenset[int]:
    """TCP ports the gateway process reaches according to its config: the URL port of each enabled HTTP remote, the
    ones each stdio child declares (--connect-tcp and --http-get) and the upstream of each imap_proxy. Used by the
    probe ports (probe_ports) and remote/server.runtime_tcp_ports (strict: invalid port options raise ValueError;
    otherwise that child adds nothing and will fail in its own launcher)."""
    ll = landlock.impl()
    ports: set[int] = set()
    for server in servers:
        if not server.enabled:
            continue
        if server.transport == "http" and server.url:
            url = urlsplit(server.url)
            ports.add(url.port or (443 if url.scheme == "https" else 80))
        elif server.transport == "stdio":
            try:
                ports |= ll.declared_connect_ports(server.command) or frozenset()
            except ValueError:
                if strict:
                    raise
            if server.imap_proxy is not None:
                ports.add(server.imap_proxy.port)
    return frozenset(ports)


def probe_ports(connect: frozenset[int] | None, known: Iterable[int] = ()) -> tuple[int, ...]:
    """A child's probe ports: `known` (sorted) and then FALLBACK_PROBE_PORTS, without those in `connect`, at most
    MAX_PROBE_PORTS. Never empty: if everything is allowed, the first port that is not."""
    allowed = frozenset(connect or ())
    ordered = dict.fromkeys([*sorted(p for p in known if 0 < p < 65536), *FALLBACK_PROBE_PORTS])
    ports = [p for p in ordered if p not in allowed][:MAX_PROBE_PORTS]
    if not ports:
        ports = [next(p for p in range(1, 65536) if p not in allowed)]
    return tuple(ports)


def expected_probes(policy: Any, ports: Sequence[int] = ()) -> frozenset[str]:
    """The attempts a launcher with --attest makes for this policy (it always gets a canary): one per probe port
    ("tcp_connect:<port>") and, with --no-unix-socket, the socketpair ones, SysV IPC and (with --bind-tcp none)
    abstract_bind."""
    names: set[str] = set()
    if policy.connect is not None:
        names |= {f"{TCP_PROBE}:{port}" for port in ports}
    if policy.filesystem:
        names |= {"canary_read", "canary_append", "sibling_create"}
    if policy.no_unix:
        names |= {"unix_socket", "unix_dgram_pair", "unix_seqpacket_pair"}
    if policy.no_sysv_ipc:
        names |= {"sysv_shm", "sysv_sem", "sysv_msg"}
    if policy.no_bind:
        names.add("abstract_bind")
    if policy.scope:
        names.add("scope_signal")
    return frozenset(names)


def helper_ports(ports: Sequence[int], helper_policy: Any) -> tuple[int, ...]:
    """The helper's probe ports: the child's minus the ones the helper may use (like the launcher)."""
    return tuple(p for p in ports if p not in (helper_policy.connect or ()))


# ------------------------------------------------------------------------------------------------ results

@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    observed: Any = None

    def as_dict(self, prefix: str = "") -> dict[str, Any]:
        return {"name": f"{prefix}{self.name}", "ok": self.ok, "observed": self.observed}


@dataclass(frozen=True)
class Outcome:
    state: str                       # pending | ok | failed (age decides stale)
    reason: str | None
    checks: tuple[Check, ...] = ()
    checked_at: str | None = None
    checked_mono: float | None = None

    @classmethod
    def from_checks(cls, checks: Sequence[Check], *, at: str, mono: float) -> Outcome:
        failed = next((c.name for c in checks if not c.ok), None)
        if not checks:
            failed = "no_checks"
        return cls(STATE_FAILED if failed else STATE_OK, f"check_failed:{failed}" if failed else None,
                   tuple(checks), at, mono)


NOT_CHECKED = Outcome(STATE_PENDING, "not_checked_yet")
NOT_RUNNING = Outcome(STATE_PENDING, "not_running")


def _shown_errno(value: Any) -> str:
    """Only a name from errno.errorcode (or ALLOWED/ERROR/EUNKNOWN); anything else, "invalid"."""
    if value is None:
        return "missing"
    return value if isinstance(value, str) and value in ERRNO_NAMES else "invalid"


def _shown_error_class(value: Any) -> str:
    """The launcher's error class, only from RESTRICT_ERRORS; anything else, "other"."""
    return value if isinstance(value, str) and value in RESTRICT_ERRORS else "other"


def _denials(key: str) -> frozenset[str]:
    return DENIALS.get(key.partition(":")[0] if key.startswith(f"{TCP_PROBE}:") else key, frozenset())


def probe_check(name: str, probes: Any, expected: frozenset[str]) -> Check:
    if not isinstance(probes, dict):
        return Check(name, False, "invalid")
    ok = set(probes) == set(expected) and bool(expected)
    observed: dict[str, Any] = {}
    for key in sorted(expected):
        value = probes.get(key)
        observed[key] = _shown_errno(value)
        if not isinstance(value, str) or value not in _denials(key):
            ok = False
    if extra := len(set(probes) - set(expected)):
        observed["unexpected"] = extra
    return Check(name, ok, observed)


def _int_or_invalid(value: Any, high: int = MAX_PID) -> int | str:
    return value if type(value) is int and 0 <= value <= high else "invalid"


def report_checks(raw: bytes | None, error: str | None, *, nonce: str, pid: int, spec: LauncherSpec,
                  ports: Sequence[int] = ()) -> tuple[list[Check], dict[str, Any] | None]:
    """What is checked in the report itself (pure: no /proc, no files). ports: the probe ports the gateway passed
    to THIS child."""
    if error is not None:
        return [Check("report", False, error)], None
    if not raw:
        return [Check("report", False, "missing")], None
    try:
        report = json.loads(raw)
    except (ValueError, RecursionError):
        return [Check("report", False, "invalid_json")], None
    if not isinstance(report, dict):
        return [Check("report", False, "invalid_json")], None
    version_ok = type(report.get("v")) is int and report["v"] == REPORT_VERSION
    checks = [Check("report", version_ok, "ok" if version_ok else "bad_version")]
    got = report.get("nonce")
    nonce_ok = isinstance(got, str) and hmac.compare_digest(got.encode("utf-8", "replace"), nonce.encode())
    checks.append(Check("nonce", nonce_ok, "match" if nonce_ok else "mismatch"))
    checks.append(Check("pid", type(report.get("pid")) is int and report["pid"] == pid,
                        _int_or_invalid(report.get("pid"))))
    if "error" in report:                        # restrict() (or the helper) failed in the launcher: exited with 78
        checks.append(Check("restrict", False, f"error:{_shown_error_class(report.get('error'))}"))
        return checks, report
    abi = report.get("abi")
    checks.append(Check("abi", type(abi) is int and MIN_ABI <= abi <= MAX_SHOWN_ABI, _int_or_invalid(abi, MAX_SHOWN_ABI)))
    policy_ok = report.get("policy") == spec.policy_json
    checks.append(Check("policy", policy_ok, "match" if policy_ok else "mismatch"))
    checks.append(probe_check("probes", report.get("probes"), expected_probes(spec.policy, ports)))
    checks.append(Check("self_check", report.get("ok") is True, "ok" if report.get("ok") is True else "not_ok"))
    helper = report.get("helper")
    if spec.helper_policy is None:
        checks.append(Check("helper", helper is None, "none" if helper is None else "unexpected"))
    else:
        checks += helper_report_checks(helper, child_pid=pid, spec=spec, ports=ports)
    return checks, report


def helper_report_checks(helper: Any, *, child_pid: int, spec: LauncherSpec,
                         ports: Sequence[int] = ()) -> list[Check]:
    if not isinstance(helper, dict):
        return [Check("helper", False, "missing")]
    hpid = helper.get("pid")
    checks = [Check("helper", type(hpid) is int and 1 < hpid <= MAX_PID and hpid != child_pid,
                    _int_or_invalid(hpid))]
    abi = helper.get("abi")
    checks.append(Check("helper.abi", type(abi) is int and MIN_ABI <= abi <= MAX_SHOWN_ABI,
                        _int_or_invalid(abi, MAX_SHOWN_ABI)))
    helper_policy = spec.helper_policy
    policy_ok = helper.get("policy") == landlock.impl().policy_json(helper_policy)
    checks.append(Check("helper.policy", policy_ok, "match" if policy_ok else "mismatch"))
    checks.append(probe_check("helper.probes", helper.get("probes"),
                              expected_probes(helper_policy, helper_ports(ports, helper_policy))))
    checks.append(Check("helper.self_check", helper.get("ok") is True,
                        "ok" if helper.get("ok") is True else "not_ok"))
    return checks


# ------------------------------------------------------------------------------------------------ /proc

@dataclass(frozen=True)
class ProcInfo:
    state: str
    ppid: int
    starttime: int
    status: dict[str, str]


def read_proc(pid: int, root: Path = Path("/proc")) -> ProcInfo | None:
    """stat (state, PPid, starttime: field 22) and status. None if the process no longer exists."""
    try:
        stat_line = (root / str(pid) / "stat").read_text(encoding="ascii", errors="replace")
        status_text = (root / str(pid) / "status").read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    fields = stat_line.rpartition(")")[2].split()
    try:
        state, ppid, starttime = fields[0], int(fields[1]), int(fields[19])
    except (IndexError, ValueError):
        return None
    status = {}
    for line in status_text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            status[key.strip()] = value.strip()
    return ProcInfo(state, ppid, starttime, status)


def _status_int(info: ProcInfo, key: str) -> int | None:
    try:
        return int(info.status[key])
    except (KeyError, ValueError):
        return None


def own_seccomp_filters(root: Path = Path("/proc")) -> int | None:
    """The seccomp filters of the calling THREAD (the ones a child launched by this thread inherits)."""
    for name in ("thread-self", "self"):
        try:
            text = (root / name / "status").read_text(encoding="ascii", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            key, _, value = line.partition(":")
            if key.strip() == "Seccomp_filters":
                try:
                    return int(value.strip())
                except ValueError:
                    return None
        return None
    return None


Identity = tuple[str, tuple[str, ...]]


def _shebang(path: str) -> list[str] | None:
    """The interpreter (and its optional argument) of a "#!" script as Linux builds it; None if not a script."""
    try:
        with open(path, "rb") as f:
            head = f.read(256)
    except OSError:
        return None
    if not head.startswith(b"#!"):
        return None
    line = head[2:].split(b"\n", 1)[0].strip()
    interpreter, _, argument = line.partition(b" ")
    if not interpreter.startswith(b"/"):
        return None
    out = [os.fsdecode(interpreter)]
    if argument.strip():
        out.append(os.fsdecode(argument.strip()))
    return out


def accepted_identities(command: Sequence[str], spec: LauncherSpec) -> tuple[Identity, ...]:
    """(real exe, cmdline) the child may have: the command as given and, if the launcher does execve
    (landlock_exec.py), the program after "--" (with its interpreter if it is a script)."""
    states: list[Identity] = [(os.path.realpath(command[0]), tuple(command))]
    if spec.kind == "landlock_exec" and spec.target:
        target = list(spec.target)
        interpreter = _shebang(target[0])
        if interpreter is None:
            states.append((os.path.realpath(target[0]), tuple(target)))
        else:
            states.append((os.path.realpath(interpreter[0]), (*interpreter, *target)))
    return tuple(states)


def read_identity(pid: int, root: Path = Path("/proc")) -> Identity | None:
    """(exe, cmdline) read consistently: cmdline (non-empty) and exe equal before and after. An execve halfway
    through (landlock_exec.py runs the program right after delivering the report; while the kernel builds the new
    memory, cmdline reads empty) is retried. None if they cannot be read or never settle."""
    base = root / str(pid)
    for _ in range(IDENTITY_TRIES):
        try:
            before = (base / "cmdline").read_bytes()
            exe = os.readlink(base / "exe")
            after = (base / "cmdline").read_bytes()
            exe_after = os.readlink(base / "exe")
        except OSError:
            return None
        if before and before == after and exe == exe_after:
            parts = before.split(b"\0")
            if parts and parts[-1] == b"":
                parts.pop()
            return exe, tuple(os.fsdecode(p) for p in parts)
        time.sleep(0.02)
    return None


@dataclass(frozen=True)
class ProcExpect:
    pid: int
    filters: int | None                 # expected Seccomp_filters
    identities: tuple[Identity, ...]
    ppid: int | None = None
    starttime: int | None = None        # on recheck: the same process


def process_checks(expect: ProcExpect, *, prefix: str = "",
                   root: Path = Path("/proc")) -> tuple[list[Check], ProcInfo | None]:
    info = read_proc(expect.pid, root)
    if info is None or info.state in ("Z", "X") or (expect.starttime is not None
                                                    and info.starttime != expect.starttime):
        return [Check(f"{prefix}process", False, "exited")], None
    checks = [Check(f"{prefix}process", True, "running")]
    nnp, seccomp, filters = (_status_int(info, k) for k in ("NoNewPrivs", "Seccomp", "Seccomp_filters"))
    checks.append(Check(f"{prefix}no_new_privs", nnp == 1, nnp))
    checks.append(Check(f"{prefix}seccomp", seccomp == 2, seccomp))
    checks.append(Check(f"{prefix}seccomp_filters", filters is not None and filters == expect.filters,
                        {"value": filters, "expected": expect.filters}))
    identity = read_identity(expect.pid, root)
    exe_ok = identity is not None and any(identity[0] == exe for exe, _ in expect.identities)
    cmd_ok = identity is not None and any(identity == state for state in expect.identities)
    checks.append(Check(f"{prefix}exe", exe_ok, "match" if exe_ok else "mismatch"))
    checks.append(Check(f"{prefix}cmdline", cmd_ok, "match" if cmd_ok else "mismatch"))
    if expect.ppid is not None:
        checks.append(Check(f"{prefix}ppid", info.ppid == expect.ppid, "match" if info.ppid == expect.ppid
                            else "mismatch"))
    return checks, info


# ------------------------------------------------------------------------------------------------ canary and pipe

class Canary:
    """32 random bytes in a freshly created 0600 file, in a gateway folder the child cannot read."""

    def __init__(self, folder: Path):
        private_dir(folder)
        self.path = folder / f"canary-{secrets.token_hex(12)}"
        self._content = secrets.token_bytes(CANARY_BYTES)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.write(fd, self._content)
            st = os.fstat(fd)
        finally:
            os.close(fd)
        self._identity = (st.st_ino, st.st_mtime_ns, st.st_size)

    @property
    def probe_path(self) -> Path:
        return Path(str(self.path) + PROBE_SUFFIX)

    def check(self) -> Check:
        if os.path.lexists(self.probe_path):
            return Check("canary", False, "probe_file_created")
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            return Check("canary", False, "missing")
        try:
            st = os.fstat(fd)
            content = os.read(fd, CANARY_BYTES + 1)
        finally:
            os.close(fd)
        same = (st.st_ino, st.st_mtime_ns, st.st_size) == self._identity and content == self._content
        return Check("canary", same, "unchanged" if same else "modified")

    def remove(self) -> None:
        for path in (self.probe_path, self.path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError:
                pass


def read_report(fd: int, timeout: float) -> tuple[bytes | None, str | None]:
    """Everything that comes through the pipe until EOF: (data, None) or (None, "timeout" | "too_large")."""
    deadline = time.monotonic() + timeout
    poller = select.poll()
    poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    chunks: list[bytes] = []
    size = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, "timeout"
        if not poller.poll(max(1, int(remaining * 1000))):
            continue
        chunk = os.read(fd, 65536)
        if not chunk:
            return b"".join(chunks), None
        size += len(chunk)
        if size > MAX_REPORT_BYTES:
            return None, "too_large"
        chunks.append(chunk)


# ------------------------------------------------------------------------------------------------ mechanisms

def _now_iso() -> str:
    return datetime.now(dos_config.TZ).isoformat(timespec="seconds")


def _wall_now() -> datetime:
    return datetime.now(dos_config.TZ)


def _class_name(exc: BaseException) -> str:
    name = type(exc).__name__
    return name if _CLASS_SHOWN.fullmatch(name) else "Error"


# (tool, result) to the gateway's sealed log (store.AuditRelay: never blocks or raises).
AuditSink = Callable[[str, str], None]


class Mechanism:
    """Interface of a registry mechanism. validate/outcome are required; the rest have a default.

    All are built the same way: Mechanism(cfg, canary_dir=…, clock=…, proc_root=…, audit=…, wall=…, known_ports=…)."""

    name: ClassVar[str] = ""
    required: bool = False

    @staticmethod
    def validate(cfg: ServerConfig) -> None:
        raise NotImplementedError

    def spawn_hook(self) -> Any | None:
        return None

    def outcome(self) -> Outcome:
        raise NotImplementedError

    def refresh(self) -> None:
        """Cheap checks when the result is already old (or due()). By default, nothing."""

    def due(self) -> bool:
        """True if it wants refresh() even though its result is not old (reread a file, cut off a child that failed)."""
        return False

    def bearer_read(self, token_id: int | None, *, token_sha256: str | None = None) -> None:
        """The gateway read this HTTP server's bearer: only its numeric id or sha256 (never the secret)."""

    def close(self) -> None:
        """Releases what it owns (threads, proxies) when the server closes."""


@dataclass
class _Facts:
    """What gets the cheap recheck: the child (and its helper) that passed the full attestation."""
    child: ProcExpect
    helper: ProcExpect | None = None


class LauncherAttestation(Mechanism):
    """The "launcher" mechanism: see the module docstring."""

    name: ClassVar[str] = "launcher"

    @staticmethod
    def validate(cfg: ServerConfig) -> None:
        if cfg.transport != "stdio":
            raise SpecError("launcher attestation is only for stdio servers")
        spec = launcher_spec(cfg.command)
        if spec is None:
            raise SpecError("launcher attestation needs a command that runs deploy/launchers/landlock_exec.py or "
                            "readonly_stdio.py")
        if not spec.attest:
            raise SpecError("launcher attestation needs --attest in the launcher options")
        policy = spec.policy
        if not (policy.filesystem and policy.connect is not None and policy.scope):
            raise SpecError("launcher attestation needs a policy with --read/--write, --connect-tcp and --scope")
        # The root of trust (point 0 of the docstring): nothing that is not root's runs before the launcher.
        if not all(flag in spec.flags for flag in REQUIRED_INTERPRETER_FLAGS):
            raise SpecError("launcher attestation needs the interpreter with -I and -S (nothing from site, .pth or "
                            "sitecustomize may run before the launcher)")
        if (problem := interpreter_option_problem(spec)) is not None:
            raise SpecError(f"launcher attestation: {problem}")
        if (problem := interpreter_problem(cfg.command[0])) is not None:
            raise SpecError(f"launcher attestation needs a root-owned interpreter: {problem}")
        if (problem := launcher_problem(spec.launcher)) is not None:
            raise SpecError(f"launcher attestation needs this gateway's own launcher: {problem}")

    def __init__(self, cfg: ServerConfig, *, canary_dir: Path, clock: Callable[[], float] = time.monotonic,
                 proc_root: Path = Path("/proc"), audit: AuditSink | None = None,
                 wall: Callable[[], datetime] | None = None, known_ports: Iterable[int] = ()):
        self.cfg = cfg
        self.required = cfg.require_attestation
        self._canary_dir = canary_dir
        self._clock = clock
        self._proc = proc_root
        self._lock = threading.Lock()
        self._outcome = NOT_CHECKED
        self._facts: _Facts | None = None
        self._generation = 0
        try:
            self._spec: LauncherSpec | None = launcher_spec(cfg.command)
        except SpecError:
            self._spec = None
        # THIS child's probe ports (the same on every relaunch): see probe_ports.
        self.probe_ports: tuple[int, ...] = probe_ports(self._spec.policy.connect if self._spec else None,
                                                        known_ports)

    # --- state ---

    def outcome(self) -> Outcome:
        with self._lock:
            return self._outcome

    def _set(self, outcome: Outcome, facts: _Facts | None, generation: int | None = None) -> None:
        with self._lock:
            if generation is not None and generation != self._generation:
                return                                   # result from a child that is no longer the current one
            self._outcome, self._facts = outcome, facts

    # --- spawn hook (StdioTransport) ---

    def spawn_hook(self) -> LauncherAttestation:
        return self

    def prepare(self) -> _Spawn:
        """Pipe, nonce and canary for the next child. If they cannot be set up (canary folder impossible, out of
        descriptors…), the child is not launched: without the channel, its launcher with --attest would exit 78
        anyway."""
        with self._lock:
            self._generation += 1
            generation = self._generation
        fds: list[int] = []
        try:
            fds = list(os.pipe())                        # both with O_CLOEXEC; only the child inherits the write end
            canary = Canary(self._canary_dir)
        except Exception as exc:  # noqa: BLE001 - recorded as an attestation failure (fails closed)
            for fd in fds:
                os.close(fd)
            self._set(Outcome.from_checks([Check("setup", False, type(exc).__name__)], at=_now_iso(),
                                          mono=self._clock()), None, generation)
            raise McpError("attestation setup failed", kind="attestation") from None
        return _Spawn(self, generation, fds[0], fds[1], secrets.token_hex(16), canary,
                      own_seccomp_filters(self._proc), self.probe_ports)

    def _verify(self, spawn: _Spawn, proc: subprocess.Popen[bytes]) -> None:
        mono = self._clock()
        facts = None
        try:
            os.close(spawn.write_fd)                     # without this copy, EOF arrives when the child closes its own
            spawn.write_fd = -1
            raw, error = read_report(spawn.read_fd, max(1.0, self.cfg.timeout_seconds * REPORT_TIMEOUT_FRACTION))
            checks, facts = self._evaluate(raw, error, spawn, proc.pid)
        except Exception as exc:  # noqa: BLE001 - any failure while verifying = not attested (fails closed)
            checks, facts = [Check("internal", False, type(exc).__name__)], None
        finally:
            spawn.release()
        outcome = Outcome.from_checks(checks, at=_now_iso(), mono=mono)
        if self._spec is not None and not self._spec.policy.no_unix:
            outcome = replace(outcome, state=STATE_FAILED, reason=UNIX_UNCONFINED)
        self._set(outcome, facts if outcome.state == STATE_OK else None, spawn.generation)
        if self.required and outcome.state != STATE_OK:
            raise McpError("attestation failed", kind="attestation")

    def _evaluate(self, raw: bytes | None, error: str | None, spawn: _Spawn,
                  pid: int) -> tuple[list[Check], _Facts | None]:
        spec = self._spec
        if spec is None:
            return [Check("spec", False, "invalid_command")], None
        checks, report = report_checks(raw, error, nonce=spawn.nonce, pid=pid, spec=spec, ports=spawn.probe_ports)
        # Without --no-unix-socket the child reaches by path sockets Landlock does not see (the real session bus,
        # Hermes' control socket under its diego-os-mcp): never attested (reason child_unix_unconfined).
        checks.insert(0, Check("child_unix", spec.policy.no_unix, "confined" if spec.policy.no_unix
                               else "unconfined"))
        checks.append(spawn.canary.check())
        own = spawn.own_filters
        child = ProcExpect(pid, own + spec.layers if own is not None else None,
                           accepted_identities(self.cfg.command, spec))
        proc_checks, info = process_checks(child, root=self._proc)
        checks += proc_checks
        if info is None:
            return checks, None
        facts = _Facts(replace(child, starttime=info.starttime))
        helper_policy = spec.helper_policy
        if helper_policy is not None:
            helper = report.get("helper") if isinstance(report, dict) else None
            hpid = helper.get("pid") if isinstance(helper, dict) else None
            if type(hpid) is int and hpid > 1 and hpid != pid:
                layers = 1 if helper_policy.seccomp else 0
                expect = ProcExpect(hpid, own + layers if own is not None else None,
                                    ((os.path.realpath(self.cfg.command[0]), tuple(self.cfg.command)),), ppid=pid)
                helper_checks, helper_info = process_checks(expect, prefix="helper.", root=self._proc)
                checks += helper_checks
                if helper_info is not None:
                    facts.helper = replace(expect, starttime=helper_info.starttime)
        return checks, facts

    def _closed(self, generation: int) -> None:
        """The transport closed THIS child: if it was attested, nothing attested is running anymore. A failed
        result stays (it keeps blocking until a new child passes)."""
        with self._lock:
            if generation == self._generation and self._outcome.state == STATE_OK:
                self._outcome, self._facts = NOT_RUNNING, None

    # --- cheap recheck ---

    def refresh(self) -> None:
        with self._lock:
            facts, outcome, generation = self._facts, self._outcome, self._generation
        if facts is None or outcome.state != STATE_OK:
            return
        mono = self._clock()
        try:
            checks, _ = process_checks(facts.child, root=self._proc)
            if facts.helper is not None and checks[0].ok:
                helper_checks, _ = process_checks(facts.helper, prefix="helper.", root=self._proc)
                checks += helper_checks
        except Exception as exc:  # noqa: BLE001 - a failure while rechecking is a failure (never "not running")
            checks = [Check("internal", False, type(exc).__name__)]
        if checks[0].name == "process" and checks[0].observed == "exited":
            self._set(NOT_RUNNING, None, generation)     # the child is gone: relaunched and attested later
            return
        failed = next((c for c in checks if not c.ok), None)
        if failed is None:
            self._set(replace(outcome, checked_at=_now_iso(), checked_mono=mono), facts, generation)
        else:
            self._set(Outcome(STATE_FAILED, f"check_failed:recheck.{failed.name}",
                              (*outcome.checks, *(replace(c, name=f"recheck.{c.name}") for c in checks)),
                              _now_iso(), mono), None, generation)


@dataclass
class _Spawn:
    """What is prepared for ONE child (mcp_client.PreparedSpawn)."""
    owner: LauncherAttestation
    generation: int
    read_fd: int
    write_fd: int
    nonce: str
    canary: Canary
    own_filters: int | None
    probe_ports: tuple[int, ...] = ()
    env: dict[str, str] = field(init=False)
    pass_fds: tuple[int, ...] = field(init=False)

    def __post_init__(self) -> None:
        self.env = {ATTEST_FD_ENV: str(self.write_fd), ATTEST_NONCE_ENV: self.nonce,
                    ATTEST_CANARY_ENV: str(self.canary.path),
                    ATTEST_PROBE_PORTS_ENV: ",".join(str(port) for port in self.probe_ports)}
        self.pass_fds = (self.write_fd,)

    def started(self, proc: subprocess.Popen[bytes]) -> None:
        self.owner._verify(self, proc)

    def release(self) -> None:
        for name in ("read_fd", "write_fd"):
            fd = getattr(self, name)
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, name, -1)
        self.canary.remove()

    def abandon(self) -> None:
        self.release()

    def closed(self) -> None:
        self.owner._closed(self.generation)


# ------------------------------------------------------------------------------------------------ imap-proxy

# Same as imap_channel.ENV_CHANNEL_FD (deploy/launchers; a test requires them to be equal).
IMAP_CHANNEL_ENV = "DIEGO_OS_IMAP_CHANNEL_FD"
IMAP_AUDIT_EVENTS = frozenset({"imap_refused", "imap_refused_repeated"})
MAX_REPEATS_SHOWN = 10**9
# VERB from the proxy's fixed vocabulary ("UID STORE", "UNKNOWN", "MALFORMED"…); in the log, with "_".
_VERB_SHOWN = re.compile(r"[A-Z]{1,20}(?: [A-Z]{1,20})?")


def _count(report: Mapping[str, Any], key: str) -> int | str:
    value = report.get(key)
    return value if type(value) is int and value >= 0 else "invalid"


def imap_outcome(report: Mapping[str, Any], *, at: str, mono: float) -> Outcome:
    """The result for the CURRENT channel from channel_report (pure). Only counters, booleans and classes."""
    unknown = report.get("last_error_class") == "UnknownChannel" and report.get("channel_open") is False
    channel_open = report.get("channel_open") is True
    probe_ok = report.get("probe_ok") is True
    tls = report.get("upstream_tls_pinned") is True
    probed = report.get("checked_at") is not None              # the proxy already judged this channel's probe
    anomalies = _count(report, "anomalies")
    error = report.get("last_error_class")
    shown_error = None if error is None else (error if isinstance(error, str) and _CLASS_SHOWN.fullmatch(error)
                                              else "invalid")
    sessions, refusals = _count(report, "sessions"), _count(report, "refusals")
    checks = (
        Check("child_tcp", True, "none"),                       # validate(): --connect-tcp none
        Check("channel", not unknown, "unknown" if unknown else ("open" if channel_open else "closed")),
        Check("probe", probe_ok, {"result": "passed" if probe_ok else ("failed" if probed else "pending"),
                                  "refused": _count(report, "probe_refused")}),
        Check("upstream_tls", tls, "pinned" if tls else "not_pinned"),
        Check("anomalies", anomalies == 0, anomalies),
        Check("sessions", type(sessions) is int, sessions),
        Check("refusals", type(refusals) is int, refusals),     # every refusal is also an anomaly
        Check("last_error_class", True, shown_error),
    )
    if unknown:
        state, reason = STATE_FAILED, "unknown_channel"
    elif not probed:
        # No probe yet: pending while the channel is still open (the child runs it before importing the
        # project); a closed channel without a probe is a child that never ran it.
        state, reason = (STATE_PENDING if channel_open else STATE_FAILED), "no_child_probe"
    elif not tls:
        state, reason = STATE_FAILED, "upstream_tls_failed"
    elif not probe_ok:
        state, reason = STATE_FAILED, "probe_failed"
    elif (failed := next((c.name for c in checks if not c.ok), None)) is not None:
        state, reason = STATE_FAILED, f"check_failed:{failed}"
    else:
        state, reason = STATE_OK, None
    if state == STATE_PENDING:
        return Outcome(state, reason, checks)
    return Outcome(state, reason, checks, at, mono)


class ImapProxyMechanism(Mechanism):
    """The "imap-proxy" mechanism: see the module docstring."""

    name: ClassVar[str] = "imap-proxy"

    @staticmethod
    def validate(cfg: ServerConfig) -> None:
        if cfg.transport != "stdio":
            raise SpecError("imap-proxy attestation is only for stdio servers")
        if cfg.imap_proxy is None:
            raise SpecError("imap-proxy attestation needs imap_proxy = {upstream, ca_file}")
        if "launcher" not in cfg.attestation:
            raise SpecError('imap-proxy attestation needs "launcher" too (it attests that the child has no TCP)')
        spec = launcher_spec(cfg.command)
        if spec is None or spec.kind != "readonly_stdio":
            raise SpecError("imap-proxy attestation needs a command that runs deploy/launchers/readonly_stdio.py")
        if spec.policy.connect != frozenset():
            raise SpecError("imap-proxy attestation needs --connect-tcp none (the child must have no TCP)")
        if spec.http_get:
            raise SpecError("imap-proxy attestation does not combine with --http-get")

    def __init__(self, cfg: ServerConfig, *, canary_dir: Path, clock: Callable[[], float] = time.monotonic,
                 proc_root: Path = Path("/proc"), audit: AuditSink | None = None,
                 wall: Callable[[], datetime] | None = None, known_ports: Iterable[int] = ()):
        self.cfg = cfg
        self.required = cfg.require_attestation
        self._clock = clock
        self._audit = audit
        self._lock = threading.Lock()
        self._proxy: ImapReadOnlyProxy | None = None
        self._cid: str | None = None                    # channel of the CURRENT child
        self._generation = 0
        self._kept: Outcome | None = None               # the last child's failure (until another one is launched)
        self._spawned = False
        try:
            self.validate(cfg)
            self._valid = True
        except SpecError:
            self._valid = False

    # --- state ---

    def outcome(self) -> Outcome:
        if not self._valid:
            return Outcome(STATE_FAILED, "check_failed:config", (Check("config", False, "invalid"),))
        with self._lock:
            cid, kept, spawned, proxy = self._cid, self._kept, self._spawned, self._proxy
        if cid is None or proxy is None:
            if kept is not None:
                return kept
            return NOT_RUNNING if spawned else NOT_CHECKED
        return self._evaluate(proxy, cid)

    def _evaluate(self, proxy: ImapReadOnlyProxy, cid: str) -> Outcome:
        mono = self._clock()
        try:
            report = proxy.channel_report(cid)
            return imap_outcome(report, at=_now_iso(), mono=mono)
        except Exception as exc:  # noqa: BLE001 - not being able to read the channel = failure (fails closed)
            return Outcome.from_checks([Check("internal", False, _class_name(exc))], at=_now_iso(), mono=mono)

    def due(self) -> bool:
        """With require_attestation, a live child whose channel already failed (e.g. an anomaly) is cut off at the
        next tools/list or gateway_status, not only at the next call."""
        with self._lock:
            current = self._cid is not None
        return self.required and current and self.outcome().state == STATE_FAILED

    # --- spawn hook (StdioTransport) ---

    def spawn_hook(self) -> ImapProxyMechanism:
        return self

    def _proxy_instance(self) -> ImapReadOnlyProxy:
        """The proxy is created on the first spawn (its thread, on the first new_channel(): on the remote, after
        confine())."""
        upstream = self.cfg.imap_proxy
        if upstream is None:
            raise SpecError("imap_proxy missing")
        with self._lock:
            if self._proxy is None:
                self._proxy = ImapReadOnlyProxy((upstream.host, upstream.port), ca_file=upstream.ca_file,
                                                server_hostname=upstream.host, audit=self._audit_refused)
            return self._proxy

    def prepare(self) -> _ImapSpawn:
        """A NEW channel for the next child. If that is not possible (proxy impossible, out of descriptors…), the
        child is not launched: without a channel its launcher would not reach the Bridge (and with no TCP of its own
        it has no other path)."""
        try:
            if not self._valid:
                raise SpecError("invalid imap-proxy config")
            cid, fd = self._proxy_instance().new_channel()
        except Exception as exc:  # noqa: BLE001 - recorded as an attestation failure (fails closed)
            with self._lock:
                self._generation += 1
                self._cid = None
                self._kept = Outcome.from_checks([Check("setup", False, _class_name(exc))], at=_now_iso(),
                                                 mono=self._clock())
            raise McpError("imap-proxy setup failed", kind="attestation") from None
        with self._lock:
            self._generation += 1
            self._cid, self._kept, self._spawned = cid, None, True
            generation = self._generation
        return _ImapSpawn(self, generation, cid, fd)

    def _closed(self, generation: int, cid: str) -> None:
        """The child of THAT channel closed (or never launched): the channel is forgotten. If it was the current one
        and its result was a failure, the failure stays (it keeps blocking until a new child is launched and passes)."""
        with self._lock:
            current = generation == self._generation and self._cid == cid
            proxy = self._proxy
        final = self._evaluate(proxy, cid) if current and proxy is not None else None
        with self._lock:
            if generation == self._generation and self._cid == cid:
                self._cid = None
                self._kept = final if final is not None and final.state == STATE_FAILED else None
        if proxy is not None:
            proxy.close_channel(cid)

    def _audit_refused(self, event: str, verb: str, count: object = None) -> None:
        """Proxy callback (runs on ITS thread): only enqueues on the log relay; never blocks.
        ("imap_refused", VERB) → result "refused"; ("imap_refused_repeated", VERB, n) → "repeated:<n>" (the n
        further refusals of that verb on that channel, in a single record). Same tool name in both."""
        sink = self._audit
        if sink is None or event not in IMAP_AUDIT_EVENTS:
            return
        label = verb.replace(" ", "_") if isinstance(verb, str) and _VERB_SHOWN.fullmatch(verb) else "UNKNOWN"
        if event == "imap_refused":
            outcome = "refused"
        elif type(count) is int and count > 0:
            outcome = f"repeated:{min(count, MAX_REPEATS_SHOWN)}"
        else:
            outcome = "repeated:invalid"
        sink(f"{self.cfg.namespace}.imap_refused:{label}", outcome)

    def close(self) -> None:
        with self._lock:
            proxy, self._proxy, self._cid = self._proxy, None, None
        if proxy is not None:
            proxy.close()


@dataclass
class _ImapSpawn:
    """What is prepared for ONE child: the child's end of the control channel (mcp_client.PreparedSpawn)."""
    owner: ImapProxyMechanism
    generation: int
    cid: str
    fd: int
    env: dict[str, str] = field(init=False)
    pass_fds: tuple[int, ...] = field(init=False)
    _fd_lock: threading.Lock = field(init=False, default_factory=threading.Lock)

    def __post_init__(self) -> None:
        self.env = {IMAP_CHANNEL_ENV: str(self.fd)}
        self.pass_fds = (self.fd,)

    def _release_fd(self) -> None:
        """The PARENT's copy is always closed, exactly once (if it stayed open, the proxy would not see EOF when the
        child dies; if it were closed twice, it could close an unrelated descriptor that reused the number)."""
        with self._fd_lock:
            fd, self.fd = self.fd, -1
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)

    def started(self, proc: subprocess.Popen[bytes]) -> None:
        self._release_fd()

    def abandon(self) -> None:
        self._release_fd()
        self.owner._closed(self.generation, self.cid)

    def closed(self) -> None:
        self._release_fd()
        self.owner._closed(self.generation, self.cid)


# ------------------------------------------------------------------------------------------------ external-file

MONEY_EXTERNAL_LAYERS = ("token_scope", "database")
TEAMS_EXTERNAL_LAYERS = ("proxy_policy", "child_sandbox")
EXTERNAL_FILE_LAYERS = MONEY_EXTERNAL_LAYERS + TEAMS_EXTERNAL_LAYERS  # requirable; "binding" always applies
EXTERNAL_FILE_RELOAD_SECONDS = 60.0
# Loader reasons shown as is; the rest are summarized (never text from the file).
_EXTERNAL_REASONS = frozenset({
    "ok", "missing", "unreadable", "not_regular_file", "bad_owner", "bad_permissions", "too_large", "malformed_json",
    "unsupported_verifier_version", "inconsistent_layers", "endpoint_mismatch", "token_id_mismatch",
    "token_sha256_mismatch", "from_future", "stale"})
_SANCTUM_ID = re.compile(r"[1-9][0-9]{0,18}")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def bearer_token_id(token: Any) -> int | None:
    """The id of a Sanctum token "<id>|<secret>" (like attest_money.token_id_from_bearer). Only the integer: the rest
    of the token never leaves here. None if it does not have that shape."""
    if not isinstance(token, str):
        return None
    prefix, sep, rest = token.strip().partition("|")
    if not sep or not rest or not _SANCTUM_ID.fullmatch(prefix):
        return None
    return int(prefix)


def bearer_token_sha256(token: Any) -> str | None:
    """SHA-256 hex digest of the bearer (one-way; never exposes the secret). None if the token is empty."""
    if not isinstance(token, str):
        return None
    clean = token.strip()
    if not clean:
        return None
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()


def external_file_reason(reason: Any) -> str:
    """The loader's reason in a closed vocabulary."""
    if not isinstance(reason, str):
        return "invalid"
    if reason in _EXTERNAL_REASONS:
        return reason
    for prefix in ("bad_schema", "bad_arguments"):
        if reason == prefix or reason.startswith(f"{prefix}:"):
            return prefix
    if reason.startswith("error:"):
        name = reason.removeprefix("error:")
        return f"error:{name}" if _CLASS_SHOWN.fullmatch(name) else "error"
    return "invalid"


def _layer_reason(reason: Any, ok: bool) -> str:
    """A layer's reason (free text from the verifier) in a closed vocabulary."""
    if ok:
        return "ok"
    if isinstance(reason, str) and reason.startswith("not_enforced"):
        return "not_enforced"
    if reason == "no checks ran":
        return "no_checks"
    return "failed"


def _shown_time(value: Any) -> str | None:
    """The file's checked_at, rewritten by the gateway (never the text as is)."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dos_config.TZ).isoformat(timespec="seconds")


def external_file_outcome(result: Mapping[str, Any], layers: Sequence[str], *, mono: float) -> Outcome:
    """The result of load_external_attestation as gateway checks (pure): "file" (the file and its binding:
    endpoint, token, freshness…) and one per required layer (binding always). The age is the file's."""
    reason = result.get("reason")
    all_layers = attest_file.ALL_LAYERS
    layer_failure = isinstance(reason, str) and any(reason.startswith(f"{n}: ") for n in all_layers)
    loader_ok = result.get("ok") is True and reason == "ok"
    file_reason = "ok" if loader_ok or layer_failure else external_file_reason(reason)
    if file_reason == "ok" and not (loader_ok or layer_failure):
        file_reason = "invalid"
    checks = [Check("file", file_reason == "ok", file_reason)]
    seen: dict[str, Check] = {}
    raw = result.get("checks")
    for item in raw if isinstance(raw, list) else []:
        layer = item.get("layer") if isinstance(item, dict) else None
        if isinstance(item, dict) and layer in all_layers and layer not in seen:
            ok = item.get("ok") is True
            seen[layer] = Check(layer, ok, _layer_reason(item.get("reason"), ok))
    wanted = set(layers) | set(attest_file.ALWAYS_REQUIRED)
    for name in all_layers:
        if name in seen and name in wanted:
            checks.append(seen[name])
        elif name in wanted and file_reason == "ok":
            checks.append(Check(name, False, "missing"))            # the file passed but the layer is missing
    if not loader_ok and all(c.ok for c in checks):
        checks.append(Check("loader", False, "not_ok"))              # never ok without the loader's approval
    age = result.get("age_seconds")
    age = age if type(age) is int and age >= 0 else None
    at = _shown_time(result.get("checked_at")) or _now_iso()
    return Outcome.from_checks(checks, at=at, mono=mono - age if age is not None else mono)


class ExternalFileMechanism(Mechanism):
    """The "external-file" mechanism: see the module docstring."""

    name: ClassVar[str] = "external-file"

    @staticmethod
    def validate(cfg: ServerConfig) -> None:
        if cfg.transport != "http":
            raise SpecError("external-file attestation is only for http servers")
        if not cfg.attestation_file or not os.path.isabs(cfg.attestation_file):
            raise SpecError("external-file attestation needs attestation_file (an absolute path)")
        layers = set(cfg.attestation_layers)
        valid_family = bool(layers) and (layers <= set(MONEY_EXTERNAL_LAYERS) or layers <= set(TEAMS_EXTERNAL_LAYERS))
        if not valid_family:
            raise SpecError(
                f"external-file attestation needs attestation_layers from {list(MONEY_EXTERNAL_LAYERS)} "
                f"or {list(TEAMS_EXTERNAL_LAYERS)}"
            )
        if not cfg.url:
            raise SpecError("external-file attestation needs url (the file is bound to it)")
        if not cfg.bearer_op_ref:
            raise SpecError("external-file attestation needs bearer_op_ref (the file is bound to its token)")

    def __init__(self, cfg: ServerConfig, *, canary_dir: Path, clock: Callable[[], float] = time.monotonic,
                 proc_root: Path = Path("/proc"), audit: AuditSink | None = None,
                 wall: Callable[[], datetime] | None = None, known_ports: Iterable[int] = ()):
        self.cfg = cfg
        self.required = cfg.require_attestation
        self._clock = clock
        self._wall = wall or _wall_now
        self._lock = threading.Lock()
        self._bound = False                       # the bearer was already read
        self._token_id: int | None = None
        self._token_sha256: str | None = None
        self._teams_mode = set(cfg.attestation_layers) <= set(TEAMS_EXTERNAL_LAYERS)
        self._outcome = NOT_CHECKED
        self._loaded: float | None = None

    def outcome(self) -> Outcome:
        with self._lock:
            return self._outcome

    def bearer_read(self, token_id: int | None, *, token_sha256: str | None = None) -> None:
        with self._lock:
            self._bound = True
            self._token_id = token_id if type(token_id) is int and token_id > 0 else None
            self._token_sha256 = (
                token_sha256 if isinstance(token_sha256, str) and _SHA256_HEX.fullmatch(token_sha256) else None
            )
        self.refresh()

    def due(self) -> bool:
        with self._lock:
            bound, loaded = self._bound, self._loaded
        return bound and (loaded is None or self._clock() - loaded >= EXTERNAL_FILE_RELOAD_SECONDS)

    def refresh(self) -> None:
        with self._lock:
            bound, token_id, token_sha256 = self._bound, self._token_id, self._token_sha256
        if not bound:
            return                                # no bearer read: pending (not_checked_yet)
        mono = self._clock()
        try:
            if self._teams_mode:
                if token_sha256 is None:
                    outcome = Outcome.from_checks([Check("token_sha256", False, "unknown")], at=_now_iso(), mono=mono)
                else:
                    result = attest_file.load_external_attestation(
                        self.cfg.attestation_file or "", expected_endpoint=self.cfg.url or "",
                        expected_token_sha256=token_sha256, required_layers=list(self.cfg.attestation_layers),
                        max_age_seconds=self.cfg.attestation_max_age_seconds, now=self._wall())
                    outcome = external_file_outcome(result, self.cfg.attestation_layers, mono=mono)
            elif token_id is None:                # a bearer without a Sanctum id cannot be bound to any money file
                outcome = Outcome.from_checks([Check("token_id", False, "unknown")], at=_now_iso(), mono=mono)
            else:
                result = attest_file.load_external_attestation(
                    self.cfg.attestation_file or "", expected_endpoint=self.cfg.url or "",
                    expected_token_id=token_id, required_layers=list(self.cfg.attestation_layers),
                    max_age_seconds=self.cfg.attestation_max_age_seconds, now=self._wall())
                outcome = external_file_outcome(result, self.cfg.attestation_layers, mono=mono)
        except Exception as exc:  # noqa: BLE001 - any failure while validating = not attested (fails closed)
            outcome = Outcome.from_checks([Check("internal", False, _class_name(exc))], at=_now_iso(), mono=mono)
        with self._lock:
            self._outcome, self._loaded = outcome, mono


MECHANISMS: dict[str, type[Mechanism]] = {
    "launcher": LauncherAttestation, "imap-proxy": ImapProxyMechanism, "external-file": ExternalFileMechanism}


def validate(cfg: ServerConfig) -> None:
    """When the config loads: names from the closed registry and what each mechanism requires. SpecError otherwise."""
    for name in cfg.attestation:
        if name in PLANNED_MECHANISMS:
            raise SpecError(f"attestation mechanism {name!r} is not implemented yet")
        if name not in MECHANISMS:
            raise SpecError(f"attestation mechanisms must be among {sorted(MECHANISMS)}")
        MECHANISMS[name].validate(cfg)
    if cfg.transport == "stdio" and "launcher" not in cfg.attestation and "--attest" in cfg.command[1:]:
        spec = launcher_spec(cfg.command)
        if spec is not None and spec.attest:             # the launcher would exit 78 without the gateway's channel
            raise SpecError('a launcher with --attest needs attestation = ["launcher"]')


# ------------------------------------------------------------------------------------------------ per server

class _CombinedSpawn:
    def __init__(self, parts: list[Any]):
        self.parts = parts
        self.env = {k: v for part in parts for k, v in part.env.items()}
        self.pass_fds = tuple(fd for part in parts for fd in part.pass_fds)

    def started(self, proc: subprocess.Popen[bytes]) -> None:
        """Each part gets started() (each releases its own: the IMAP channel fd is closed even if the launcher does
        not pass); the first failure is raised and StdioTransport kills the child and calls closed() on all of them."""
        error: Exception | None = None
        for part in self.parts:
            try:
                part.started(proc)
            except Exception as exc:  # noqa: BLE001 - raised after every part gets its turn
                error = error or exc
        if error is not None:
            raise error

    def abandon(self) -> None:
        for part in self.parts:
            part.abandon()

    def closed(self) -> None:
        for part in self.parts:
            part.closed()


class _CombinedHook:
    def __init__(self, hooks: list[Any]):
        self.hooks = hooks

    def prepare(self) -> _CombinedSpawn:
        """If a part cannot be prepared, the ones already prepared are abandoned (pipe, canary, channel) and it
        raises."""
        parts: list[Any] = []
        try:
            for hook in self.hooks:
                parts.append(hook.prepare())
        except BaseException:
            for part in parts:
                part.abandon()
            raise
        return _CombinedSpawn(parts)


class Attestation:
    """All of a server's mechanisms. The state is the worst of them; ok only if all passed and are fresh."""

    def __init__(self, cfg: ServerConfig, *, canary_dir: Path, clock: Callable[[], float] = time.monotonic,
                 proc_root: Path = Path("/proc"), audit: AuditSink | None = None,
                 wall: Callable[[], datetime] | None = None, known_ports: Iterable[int] = ()):
        """known_ports: the TCP ports this process reaches (Gateway: known_tcp_ports from its config + Postgres);
        each child's probe ports come from these."""
        self.required = cfg.require_attestation
        self.max_age = cfg.attestation_max_age_seconds
        self._clock = clock
        known = frozenset(known_ports)
        self.mechanisms: list[Mechanism] = [
            MECHANISMS[name](cfg, canary_dir=canary_dir, clock=clock, proc_root=proc_root, audit=audit, wall=wall,
                             known_ports=known)
            for name in cfg.attestation if name in MECHANISMS]

    def spawn_hook(self) -> Any | None:
        hooks = [hook for m in self.mechanisms if (hook := m.spawn_hook()) is not None]
        if not hooks:
            return None
        return hooks[0] if len(hooks) == 1 else _CombinedHook(hooks)

    def _stale(self, outcome: Outcome) -> bool:
        return (outcome.state == STATE_OK and outcome.checked_mono is not None
                and self._clock() - outcome.checked_mono > self.max_age)

    def _wants_refresh(self, mechanism: Mechanism) -> bool:
        return self._stale(mechanism.outcome()) or mechanism.due()

    def needs_refresh(self) -> bool:
        return any(self._wants_refresh(m) for m in self.mechanisms)

    def ensure_fresh(self) -> None:
        """Repeats the cheap checks for whatever is already old (or what the mechanism asks for: due())."""
        for mechanism in self.mechanisms:
            if self._wants_refresh(mechanism):
                mechanism.refresh()

    def bearer_read(self, token_id: int | None, *, token_sha256: str | None = None) -> None:
        """The gateway read the bearer (HTTP): each mechanism gets ONLY its numeric id or sha256."""
        for mechanism in self.mechanisms:
            mechanism.bearer_read(token_id, token_sha256=token_sha256)

    def close(self) -> None:
        for mechanism in self.mechanisms:
            with contextlib.suppress(Exception):          # closing never breaks shutdown
                mechanism.close()

    def _states(self) -> list[tuple[str, Outcome, str]]:
        out = []
        for mechanism in self.mechanisms:
            outcome = mechanism.outcome()
            state = STATE_STALE if self._stale(outcome) else outcome.state
            out.append((state, outcome, mechanism.name))
        return out

    def state(self) -> tuple[str, str | None]:
        if not self.mechanisms:
            return STATE_NONE, "no_backend_mechanism"
        state, outcome, name = max(self._states(), key=lambda item: _SEVERITY[item[0]])
        if state == STATE_STALE:
            return state, "stale"
        reason = outcome.reason
        if reason is not None and reason.startswith("check_failed:"):
            reason = f"check_failed:{name}.{reason.removeprefix('check_failed:')}"
        return state, reason

    @property
    def ok(self) -> bool:
        return self.state()[0] == STATE_OK

    @property
    def blocked(self) -> bool:
        """require_attestation and the last attestation of a live child failed or expired: nothing is published or
        called."""
        return self.required and self.state()[0] in (STATE_FAILED, STATE_STALE)

    def status(self) -> dict[str, Any]:
        """No secrets or environment values: names, errno, numbers from /proc and match/mismatch."""
        state, reason = self.state()
        states = self._states()
        checked = [o for _, o, _ in states if o.checked_mono is not None]
        oldest = min(checked, key=lambda o: o.checked_mono or 0.0) if checked else None
        return {
            "mechanisms": [m.name for m in self.mechanisms], "required": self.required, "ok": state == STATE_OK,
            "reason": None if state == STATE_OK else reason,
            "checked_at": oldest.checked_at if oldest is not None else None,
            "age_seconds": (int(max(0.0, self._clock() - oldest.checked_mono))
                            if oldest is not None and oldest.checked_mono is not None else None),
            "max_age_seconds": self.max_age if self.mechanisms else None,
            "checks": [check.as_dict(f"{name}.") for _, outcome, name in states for check in outcome.checks],
        }

