"""Landlock (+ seccomp) for a program (or for the current process): TCP by port, files by allowlist or
hidden, UDP and isolation.

Usage:  python3 -I landlock_exec.py [OPTIONS] -- /absolute/path/program [args]

Options (each one adds a restriction; whatever is not asked for is not restricted):
  --connect-tcp P1,P2|none  TCP connect() only to those ports (none: to none).
  --bind-tcp P1,P2|none     TCP bind() only to those ports. none: no TCP listener at all, not on port 0 and not with
                            listen() on an unbound socket (which the kernel binds to 0.0.0.0:<ephemeral>): listen() is
                            denied.
  --scope                   abstract UNIX sockets and signals only inside its own Landlock domain: it cannot
                            connect to outside abstract sockets or send signals to outside processes (ABI >= 6).
  --no-udp                  no UDP socket (not even ping) in AF_INET/AF_INET6: no DNS and no other datagram.
  --read PATH               (repeatable) read and execute under PATH (folder) or that file. With --read/--write,
                            EVERYTHING else in the filesystem is denied: read, write, truncate, create,
                            delete, rename, device ioctl. "-/path" = optional (skipped if it does not exist).
  --write FILE              (repeatable) read and write THAT file (e.g. /dev/null). Never a folder.
  --hide PATH               (repeatable; cannot be combined with --read/--write) PATH can no longer be read, listed
                            or executed; everything else stays the same (writing is untouched). Built by allowing,
                            at apply time, every sibling of PATH and of each folder that contains it (without
                            following symlinks): those containing folders can no longer be listed, and whatever is
                            created in them later cannot be read either.
  --no-dbus                 removes DBUS_SESSION_BUS_ADDRESS, DBUS_SYSTEM_BUS_ADDRESS and XDG_RUNTIME_DIR from the
                            environment (without the first one, GDBus and sd-bus look for $XDG_RUNTIME_DIR/bus).
  --no-unix-socket          socket(AF_UNIX, ...) -> EACCES (seccomp filter): no connect() to pathname UNIX sockets
                            (/run/user/1000/bus, ~/.hermes/gateway.sock, systemd/private...), which Landlock does
                            not see, and no UNIX listeners. socketpair() stays allowed ONLY as AF_UNIX + SOCK_STREAM
                            (asyncio uses it to wake its loop): a SOCK_DGRAM pair could be re-connected
                            (connect()/sendto()) to any pathname datagram socket (/run/systemd/journal/socket,
                            /dev/log...), so DGRAM and SEQPACKET -> EACCES.
  --attest                  (launcher option; not policy) attestation report for the gateway: see "Attestation".

Real TCP: Landlock (ABI 4-7) only checks connect()/bind() on IPPROTO_TCP sockets. With --connect-tcp or
--bind-tcp a seccomp filter is ALWAYS added that closes what Landlock does not see (checked on 6.18):
- sendto/sendmsg/sendmmsg with MSG_FASTOPEN (TCP Fast Open connects without going through the connect() hook) ->
  EACCES;
- socket() of families other than AF_UNIX, AF_INET, AF_INET6 and AF_NETLINK (AF_SMC connects through a kernel TCP
  socket, AF_RDS has a TCP transport...) -> EAFNOSUPPORT; in AF_INET/AF_INET6, only SOCK_STREAM with protocol 0 or
  TCP and SOCK_DGRAM with 0, UDP or ICMP/ICMPv6 (MPTCP, SCTP and IPPROTO_SMC connect and listen without Landlock
  seeing them) -> EACCES; with --no-udp, no SOCK_DGRAM at all;
- io_uring_setup/enter/register (IORING_OP_SOCKET, SENDMSG with Fast Open, LISTEN... bypass the filter) -> EACCES;
- syscalls of another architecture (32-bit int 0x80, x32) -> EACCES;
- with --bind-tcp none, listen() -> EACCES;
- with --no-unix-socket, socket(AF_UNIX) -> EACCES, and so does any socketpair(AF_UNIX) that is not SOCK_STREAM.
After applying everything it is CHECKED (verify): Fast Open, MPTCP, io_uring, a connect() to a port that is not
allowed (and to EACH probe port the gateway passed, see "Attestation") and, depending on the policy, bind(0),
listen(), UDP, socket(AF_UNIX), datagram or SEQPACKET socketpair(AF_UNIX) and the hidden paths must fail; otherwise
nothing is executed.

Attestation (--attest; src/diego_os/gateway/attest.py on the gateway side): the gateway creates a pipe, a nonce and
a canary file (random bytes, 0600, in a folder of its own the child cannot read) and passes them ONLY through the
environment (DIEGO_OS_ATTEST_FD, DIEGO_OS_ATTEST_NONCE, DIEGO_OS_ATTEST_CANARY and DIEGO_OS_ATTEST_PROBE_PORTS;
never through argv: the command line must be exactly the one in the config). The launcher removes those variables
from the environment at startup and, after restrict() and BEFORE executing the program (or importing the project, in
readonly_stdio.py), writes ONE JSON report (<= 64 KiB) to that descriptor and closes it:
{v, nonce, pid, abi, policy, probes, helper, ok}.
probes = the errno of each attempt the policy must deny: TCP connect() to EACH port in
DIEGO_OS_ATTEST_PROBE_PORTS ("tcp_connect:<port>"), reading and opening the canary for append, creating a file next
to it (O_CREAT|O_EXCL), socket(AF_UNIX) and datagram and SEQPACKET socketpair(AF_UNIX) with --no-unix-socket, and
kill(getppid(), 0) with --scope. The gateway picks the probe ports among those that IT can reach and the child must
not (inside diego-os-remote there are two outer layers that already deny almost everything: a connect() to port 1
would give EACCES even if the child's layer did not exist). Digits and commas only, 1-16 ports with no repeats and
none of the allowed ones; otherwise 78. Without that variable (an older gateway), a v1 report with the single
classic attempt ("tcp_connect" to the first port that is not allowed) and without the socketpair ones. If
restrict() fails: {v, nonce, pid, ok: false, error: <class>} and exit 78. --attest without the channel: 78. The
gateway does not trust the report on its own: it compares it with the policy it derives itself from the config
command and with what it sees from outside (/proc/<pid>: NoNewPrivs, Seccomp, Seccomp_filters, exe and cmdline; the
canary untouched). Landlock leaves no trace in /proc: the report being the launcher's depends on the launcher being
the FIRST non-root code that runs in the child (the gateway requires `<root python> -I -S`; see gateway/attest.py).

What for (deploy):
- tailscaled of the Funnel node "diego-os" (`--connect-tcp 53,80,443,18799`, same as always): netstack forwards
  EVERY tailnet connection to its IP to 127.0.0.1:<same port>; with this it only reaches those ports.
- diego-os-remote.service: the whole process (and its children) only connects to the ports it uses, only bind()s its
  two ports and is isolated (--scope). serve() opens its two listeners and then adds another layer (THIS module
  loaded by path, src/diego_os/landlock.py): no 443/53 (1Password only at startup), no bind() or listen(), no
  UDP and with the service account token hidden (--hide).
- Gateway stdio children (deploy/gateway.toml): oralb through this launcher (`/usr/bin/python3 -I -S`); proton and
  hermes through readonly_stdio.py, which uses THIS module (same options, same semantics). All three with --attest.

Honest limits: network Landlock only covers TCP (connect/bind) and filters by PORT, not by IP: an allowed port is
allowed towards any host. Without --no-udp, UDP is not restricted. A listen() on an unbound socket is only denied
with --bind-tcp none (if ports are allowed, the process needs listen()). Pathname UNIX sockets (e.g.
/run/user/1000/bus) are not restricted by Landlock on this kernel: the systemd mount sandbox hides them or
--no-unix-socket closes them (without it, an inherited AF_UNIX descriptor still works: the filter only denies
creating them). File rules stick to the inode: a file replaced by rename stops being allowed (fails closed). The
restrictions survive execve, children inherit them and they cannot be removed.

Fails closed: without enough Landlock for what was asked (network: ABI >= 4; --scope: ABI >= 6), if the seccomp
filter cannot be installed or if the final check sees something open, it exits with 78 without executing anything.
Standard library only (runs with the system Python, without a venv, and with each child's Python). restrict()
requires a SINGLE-threaded process: landlock_restrict_self() only restricts the calling thread.
"""
from __future__ import annotations

import ctypes
import errno
import json
import os
import platform
import re
import socket
import stat
import struct
import sys
import threading
from collections.abc import Iterable, Mapping, MutableMapping
from dataclasses import dataclass

EX_CONFIG = 78
# x86_64 and aarch64 share the numbers (new syscalls, unified table).
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_RULE_NET_PORT = 2
PR_SET_NO_NEW_PRIVS = 38

# Filesystem (uapi/linux/landlock.h). ABI 1: bits 0-12; REFER (2), TRUNCATE (3), IOCTL_DEV (5).
FS_EXECUTE = 1 << 0
FS_WRITE_FILE = 1 << 1
FS_READ_FILE = 1 << 2
FS_READ_DIR = 1 << 3
FS_ABI1 = (1 << 13) - 1
FS_REFER = 1 << 13
FS_TRUNCATE = 1 << 14
FS_IOCTL_DEV = 1 << 15
# Network (ABI 4) and isolation (ABI 6).
NET_BIND_TCP = 1 << 0
NET_CONNECT_TCP = 1 << 1
SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
SCOPE_SIGNAL = 1 << 1

READ_DIR_RIGHTS = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR
READ_FILE_RIGHTS = FS_EXECUTE | FS_READ_FILE
WRITE_FILE_RIGHTS = FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_IOCTL_DEV
# --hide: the layer only handles read, list and execute (write, create, delete... stay as they were).
HIDE_RIGHTS = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR
DBUS_ENV = ("DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS", "XDG_RUNTIME_DIR")
USAGE = ("usage: landlock_exec.py [--connect-tcp P1,P2|none] [--bind-tcp P1,P2|none] [--scope] [--no-udp] "
         "[--read PATH]... [--write FILE]... [--hide PATH]... [--no-dbus] [--no-unix-socket] [--attest] -- "
         "/path/program [args]")

# seccomp (uapi/linux/seccomp.h, filter.h, audit.h). Syscall numbers per architecture (io_uring: unified table).
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
X32_SYSCALL_BIT = 0x40000000
AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
SYSCALLS = {
    "x86_64": {"socket": 41, "socketpair": 53, "sendto": 44, "sendmsg": 46, "sendmmsg": 307, "listen": 50,
               "bind": 49, "shmget": 29, "semget": 64, "msgctl": 71},
    "aarch64": {"socket": 198, "socketpair": 199, "sendto": 206, "sendmsg": 211, "sendmmsg": 269, "listen": 201,
                "bind": 200, "shmget": 194, "semget": 190, "msgctl": 187},
}
IO_URING_SYSCALLS = (425, 426, 427)          # io_uring_setup, io_uring_enter, io_uring_register
# SysV IPC (shmget shmat shmctl semget semop semctl semtimedop msgget msgsnd msgrcv msgctl; shmdt only releases
# its own). Neither x86_64 nor aarch64 has the ipc() multiplexer (it is 32-bit: the architecture check denies it).
SYSV_IPC_SYSCALLS = {"x86_64": (29, 30, 31, 64, 65, 66, 220, 68, 69, 70, 71),
                     "aarch64": (194, 196, 195, 190, 193, 191, 192, 186, 189, 188, 187)}
IPC_PRIVATE, IPC_STAT = 0, 2
AF_UNIX, AF_INET, AF_INET6, AF_NETLINK = 1, 2, 10, 16
SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET, SOCK_TYPE_MASK = 1, 2, 5, 0xF
IPPROTO_IP, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMPV6 = 0, 1, 6, 17, 58
IPPROTO_MPTCP = 262
MSG_FASTOPEN = 0x20000000
# struct seccomp_data: nr (0), arch (4), instruction_pointer (8), args[6] (16 + 8*i; low half first: x86_64 and
# aarch64 are little-endian, and the kernel truncates the checked arguments to int).
_NR, _ARCH = 0, 4


def _arg(i: int) -> int:
    return 16 + 8 * i


class PolicyError(ValueError):
    """Invalid options. The message is short and never carries secrets."""


class LandlockError(RuntimeError):
    """The kernel could not apply what was asked: the caller must not continue (fails closed)."""


@dataclass(frozen=True)
class Policy:
    connect: frozenset[int] | None = None   # None: TCP connect() unrestricted
    bind: frozenset[int] | None = None      # None: TCP bind() unrestricted; empty: no bind() and no listen()
    scope: bool = False
    read: tuple[str, ...] = ()              # "-/path" = optional
    write: tuple[str, ...] = ()
    no_dbus: bool = False
    no_udp: bool = False
    hide: tuple[str, ...] = ()              # paths that can no longer be read (everything else can)
    no_unix: bool = False                   # socket(AF_UNIX) → EACCES (socketpair only SOCK_STREAM)

    @property
    def filesystem(self) -> bool:
        return bool(self.read or self.write)

    @property
    def tcp(self) -> bool:
        """Does it restrict TCP? Then the seccomp filter for what Landlock does not see goes too."""
        return self.connect is not None or self.bind is not None

    @property
    def no_listen(self) -> bool:
        return self.bind is not None and not self.bind

    @property
    def no_sysv_ipc(self) -> bool:
        """SysV IPC → EACCES: comes with --no-unix-socket (no local IPC with outside processes; Landlock already
        denies POSIX queues when they are opened)."""
        return self.no_unix

    @property
    def no_bind(self) -> bool:
        """bind() of ANY socket → EACCES: with --bind-tcp none and --no-unix-socket (one end of a socketpair
        could take an abstract name; seccomp does not see the address)."""
        return self.no_unix and self.no_listen

    @property
    def seccomp(self) -> bool:
        return self.tcp or self.no_udp or self.no_unix

    @property
    def empty(self) -> bool:
        return (self.connect is None and self.bind is None and not self.scope and not self.filesystem
                and not self.no_udp and not self.hide and not self.no_unix)


def parse_ports(value: str) -> frozenset[int]:
    """"none" → none; otherwise "P1,P2" (1-65535, no 0, no repeats)."""
    if value.strip() == "none":
        return frozenset()
    try:
        ports = frozenset(int(p) for p in value.split(",") if p.strip())
    except ValueError:
        raise PolicyError("invalid ports") from None
    if not ports or any(not 0 < p < 65536 for p in ports):
        raise PolicyError("invalid ports")
    return ports


def split(argv: list[str]) -> tuple[list[str], list[str]]:
    """(options, what comes after "--")."""
    if "--" not in argv:
        raise PolicyError(USAGE)
    sep = argv.index("--")
    return argv[:sep], argv[sep + 1:]


def _path_option(flag: str, value: str) -> str:
    path = value.removeprefix("-")
    if not os.path.isabs(path) or os.path.normpath(path) != path:
        raise PolicyError(f"{flag}: needs an absolute, normalized path: {path!r}")
    return value


FLAGS = ("--scope", "--no-dbus", "--no-udp", "--no-unix-socket")


def parse_policy(opts: list[str]) -> Policy:
    connect: frozenset[int] | None = None
    bind: frozenset[int] | None = None
    flags: set[str] = set()
    read: list[str] = []
    write: list[str] = []
    hide: list[str] = []
    i = 0
    while i < len(opts):
        flag = opts[i]
        if flag in FLAGS:
            if flag in flags:
                raise PolicyError(f"{flag} repeated")
            flags.add(flag)
            i += 1
            continue
        if flag not in ("--connect-tcp", "--bind-tcp", "--read", "--write", "--hide") or i + 1 >= len(opts):
            raise PolicyError(USAGE)
        value = opts[i + 1]
        if flag == "--connect-tcp":
            if connect is not None:
                raise PolicyError("--connect-tcp repeated")
            connect = parse_ports(value)
        elif flag == "--bind-tcp":
            if bind is not None:
                raise PolicyError("--bind-tcp repeated")
            bind = parse_ports(value)
        elif flag == "--read":
            read.append(_path_option(flag, value))
        elif flag == "--hide":
            if value.startswith("-") or value == "/":
                raise PolicyError("--hide: an absolute path other than / (no '-')")
            hide.append(_path_option(flag, value))
        else:
            if value.startswith("-"):
                raise PolicyError("--write does not accept optional paths")
            write.append(_path_option(flag, value))
        i += 2
    if hide and (read or write):
        raise PolicyError("--hide cannot be combined with --read/--write")
    return Policy(connect, bind, "--scope" in flags, tuple(read), tuple(write), "--no-dbus" in flags,
                  "--no-udp" in flags, tuple(hide), "--no-unix-socket" in flags)


# Launcher options that are NOT policy (removed before parse_policy).
ATTEST_FLAG = "--attest"
HTTP_GET_FLAG = "--http-get"
_HTTP_GET = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})((?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+)")
MAX_HTTP_GET = 8


def take_flag(opts: list[str], flag: str) -> tuple[list[str], bool]:
    """(options without `flag`, whether it was there). Repeated → PolicyError."""
    count = opts.count(flag)
    if count > 1:
        raise PolicyError(f"{flag} repeated")
    return [o for o in opts if o != flag], count == 1


def take_values(opts: list[str], flag: str) -> tuple[list[str], list[str]]:
    """(options without each `flag VALUE`, the values in order). Missing value → PolicyError."""
    rest: list[str] = []
    values: list[str] = []
    i = 0
    while i < len(opts):
        if opts[i] == flag:
            if i + 1 >= len(opts):
                raise PolicyError(f"{flag} without a value")
            values.append(opts[i + 1])
            i += 2
            continue
        rest.append(opts[i])
        i += 1
    return rest, values


def parse_http_get(url: str) -> tuple[int, str]:
    """--http-get: ONLY http://127.0.0.1:<port>/<path> (numeric IPv4 loopback, decimal port without leading zeros,
    path of [A-Za-z0-9._~-] segments without "." or "..", no query, fragment or user). (port, path)."""
    match = _HTTP_GET.fullmatch(url) if isinstance(url, str) and len(url) <= 128 else None
    if match is None or not 0 < int(match.group(1)) < 65536 or any(
            part in (".", "..") for part in match.group(2).split("/")[1:]):
        raise PolicyError("--http-get: only http://127.0.0.1:<port>/<path>")
    return int(match.group(1)), match.group(2)


def parse_http_gets(values: list[str]) -> list[str]:
    """The validated --http-get URLs, no repeats and at most MAX_HTTP_GET."""
    for value in values:
        parse_http_get(value)
    if len(set(values)) != len(values) or len(values) > MAX_HTTP_GET:
        raise PolicyError(f"{HTTP_GET_FLAG}: no repeats and at most {MAX_HTTP_GET}")
    return list(values)


def http_helper_policy(ports: Iterable[int]) -> Policy:
    """The layer of the --http-get helper (readonly_stdio.py): TCP connect() ONLY to those ports, no files
    (only /dev/null), no bind/listen, no UDP, no UNIX sockets, isolated."""
    return Policy(connect=frozenset(ports), bind=frozenset(), scope=True, write=("/dev/null",), no_udp=True,
                  no_unix=True)


def declared_connect_ports(argv: list[str] | tuple[str, ...]) -> frozenset[int] | None:
    """The TCP ports declared by a command that goes through this launcher or readonly_stdio.py (what comes before
    the first "--"): those of --connect-tcp plus those of each --http-get (used by the readonly_stdio.py helper,
    not the child). None if it declares none."""
    opts = list(argv)
    if "--" in opts:
        opts = opts[:opts.index("--")]
    connect: frozenset[int] | None = None
    helper: set[int] = set()
    for i, arg in enumerate(opts[:-1]):
        if arg == "--connect-tcp" and connect is None:
            connect = parse_ports(opts[i + 1])
        elif arg == HTTP_GET_FLAG:
            helper.add(parse_http_get(opts[i + 1])[0])
    if connect is None and not helper:
        return None
    return frozenset(connect or ()) | helper


def child_env(policy: Policy, environ: Mapping[str, str]) -> dict[str, str]:
    env = dict(environ)
    if policy.no_dbus:
        for name in DBUS_ENV:
            env.pop(name, None)
    return env


# ------------------------------------------------------------------------------------------------ kernel

class _RulesetAttr(ctypes.Structure):
    # struct landlock_ruleset_attr: three __u64 (scoped since ABI 6; an old kernel accepts a zeroed tail).
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64),
                ("scoped", ctypes.c_uint64)]


def _path_beneath_attr(allowed_access: int, parent_fd: int) -> ctypes.Array[ctypes.c_char]:
    # struct landlock_path_beneath_attr (packed): __u64 + __s32, 12 bytes, no padding (struct, not ctypes _pack_).
    return ctypes.create_string_buffer(struct.pack("=Qi", allowed_access, parent_fd), 12)


class _NetPortAttr(ctypes.Structure):
    # struct landlock_net_port_attr (packed): two __u64, 16 bytes, no padding.
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


def _libc() -> ctypes.CDLL:
    if platform.machine() not in ("x86_64", "aarch64"):
        raise LandlockError(f"unsupported architecture: {platform.machine()}")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


def abi() -> int:
    """Landlock ABI version (<= 0: not available)."""
    try:
        libc = _libc()
    except (LandlockError, OSError):
        return -1
    return int(libc.syscall(SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0),
                            ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION)))


def handled_fs(version: int) -> int:
    mask = FS_ABI1
    if version >= 2:
        mask |= FS_REFER
    if version >= 3:
        mask |= FS_TRUNCATE
    if version >= 5:
        mask |= FS_IOCTL_DEV
    return mask


def single_threaded() -> bool:
    try:
        return len(os.listdir("/proc/self/task")) == 1
    except OSError:
        return threading.active_count() == 1


def _open_rules(policy: Policy) -> list[tuple[int, int]]:
    """(O_PATH fd, rights) per file rule. A missing optional path is skipped; a missing required one fails."""
    rules: list[tuple[int, int]] = []
    try:
        for kind, values in (("read", policy.read), ("write", policy.write)):
            for value in values:
                optional = value.startswith("-")
                path = value.removeprefix("-")
                try:
                    fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
                except FileNotFoundError:
                    if optional:
                        continue
                    raise LandlockError(f"--{kind}: does not exist: {path}") from None
                except OSError as exc:
                    raise LandlockError(f"--{kind}: cannot open {path} (errno={exc.errno})") from None
                is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
                if kind == "write" and is_dir:
                    os.close(fd)
                    raise LandlockError(f"--write: files only, not folders: {path}")
                rights = WRITE_FILE_RIGHTS if kind == "write" else (READ_DIR_RIGHTS if is_dir else READ_FILE_RIGHTS)
                rules.append((fd, rights))
    except BaseException:
        for fd, _ in rules:
            os.close(fd)
        raise
    return rules


def hide_allowed(hide: tuple[str, ...] | list[str]) -> list[str]:
    """--hide: the paths that CAN be read, listed and executed: every sibling (that is not a symlink) of each hidden
    path and of each folder that contains it, up to /. Whatever hangs under them is covered; the hidden paths and
    those containing folders are not. A symlink is never allowed (it could point to what is hidden): its target is
    reached through the target's own rule."""
    # By real path: if a folder on the way is a symlink (e.g. /home → /var/home), the siblings to allow are those
    # of the real path (otherwise the target would be allowed by a sibling's rule).
    hidden = sorted({os.path.realpath(h) for h in hide})
    # A path inside another hidden one is already hidden (and its folder must not be listed to allow siblings).
    hidden = [h for h in hidden if not any(h != o and h.startswith(o.rstrip("/") + "/") for o in hidden)]
    spine: set[str] = set()
    for path in hidden:
        while path != "/":
            path = os.path.dirname(path)
            spine.add(path)
    allowed: list[str] = []
    for folder in sorted(spine):
        try:
            names = sorted(os.listdir(folder))
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            raise LandlockError(f"--hide: cannot list {folder} (errno={exc.errno})") from None
        for name in names:
            child = os.path.join(folder, name)
            if child in spine or child in hidden or os.path.islink(child):
                continue
            allowed.append(child)
    return allowed


def _open_hide_rules(policy: Policy) -> list[tuple[int, int]]:
    rules: list[tuple[int, int]] = []
    try:
        for path in hide_allowed(policy.hide):
            try:
                fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
            except FileNotFoundError:
                continue                                  # gone between listing and opening: nothing to allow
            except OSError as exc:
                raise LandlockError(f"--hide: cannot open {path} (errno={exc.errno})") from None
            mode = os.fstat(fd).st_mode
            if stat.S_ISLNK(mode):
                os.close(fd)
                continue
            rules.append((fd, HIDE_RIGHTS if stat.S_ISDIR(mode) else HIDE_RIGHTS & ~FS_READ_DIR))
    except BaseException:
        for fd, _ in rules:
            os.close(fd)
        raise
    return rules


# ------------------------------------------------------------------------------------------------ seccomp

def _bpf(program: list[tuple]) -> bytes:
    """Assembles a classic BPF program. Each step is ("label", name) or (code, k, jump_if_true, jump_if_false), with
    jumps as a label name (forward only) or None (next instruction)."""
    labels: dict[str, int] = {}
    count = 0
    for step in program:
        if step[0] == "label":
            labels[step[1]] = count
        else:
            count += 1
    out = bytearray()
    index = 0
    for step in program:
        if step[0] == "label":
            continue
        code, k, jt, jf = step
        offsets = []
        for target in (jt, jf):
            offset = 0 if target is None else labels[target] - index - 1
            if not 0 <= offset <= 255:
                raise LandlockError("seccomp filter: jump out of range")
            offsets.append(offset)
        out += struct.pack("=HBBI", code, offsets[0], offsets[1], k & 0xFFFFFFFF)
        index += 1
    return bytes(out)


LD_W_ABS, JEQ, JGE, JSET, AND_K, RET_K = 0x20, 0x15, 0x35, 0x45, 0x54, 0x06


def seccomp_program(policy: Policy, machine: str | None = None) -> bytes:
    """The filter for what Landlock does not see (see the module docstring)."""
    machine = machine or platform.machine()
    if machine not in SYSCALLS:
        raise LandlockError(f"unsupported architecture: {machine}")
    nr = SYSCALLS[machine]
    prog: list[tuple] = [(LD_W_ABS, _ARCH, None, None), (JEQ, AUDIT_ARCH[machine], None, "deny"),
                         (LD_W_ABS, _NR, None, None)]
    if machine == "x86_64":
        prog.append((JGE, X32_SYSCALL_BIT, "deny", None))
    # socketpair() with AF_UNIX is allowed (asyncio uses it). With --no-unix-socket, socket(AF_UNIX) is not, and
    # socketpair only SOCK_STREAM: a datagram pair can be re-connected (connect()/sendto()) to any pathname
    # datagram socket (journald, /dev/log), which Landlock does not see; SEQPACKET is not needed either.
    pair = "pair" if policy.no_unix else "socket"
    prog += [(JEQ, nr["socket"], "socket", None), (JEQ, nr["socketpair"], pair, None),
             (JEQ, nr["sendto"], "flags3", None), (JEQ, nr["sendmmsg"], "flags3", None),
             (JEQ, nr["sendmsg"], "flags2", None)]
    prog += [(JEQ, n, "deny", None) for n in IO_URING_SYSCALLS]
    if policy.no_listen:
        prog.append((JEQ, nr["listen"], "deny", None))
    if policy.no_sysv_ipc:          # diego's SysV segments, queues and semaphores are reachable by id: none of that
        prog += [(JEQ, n, "deny", None) for n in SYSV_IPC_SYSCALLS[machine]]
    if policy.no_bind:
        prog.append((JEQ, nr["bind"], "deny", None))
    prog.append((RET_K, SECCOMP_RET_ALLOW, None, None))
    if policy.no_unix:
        # If not AF_UNIX, go to "family" with arg0 still in the accumulator (the usual path for other families).
        prog += [("label", "pair"), (LD_W_ABS, _arg(0), None, None), (JEQ, AF_UNIX, None, "family"),
                 (LD_W_ABS, _arg(1), None, None), (AND_K, SOCK_TYPE_MASK, None, None),
                 (JEQ, SOCK_STREAM, "allow", "deny")]
    prog += [("label", "socket"), (LD_W_ABS, _arg(0), None, None),
             (JEQ, AF_UNIX, "deny" if policy.no_unix else "allow", None),
             ("label", "family"), (JEQ, AF_NETLINK, "allow", None),
             (JEQ, AF_INET, "inet", None), (JEQ, AF_INET6, "inet", "deny_af"),
             ("label", "inet"), (LD_W_ABS, _arg(1), None, None), (AND_K, SOCK_TYPE_MASK, None, None),
             (JEQ, SOCK_STREAM, "stream", None)]
    prog += [(RET_K, SECCOMP_RET_ERRNO | errno.EACCES, None, None)] if policy.no_udp else [
        (JEQ, SOCK_DGRAM, "dgram", "deny")]
    prog += [("label", "stream"), (LD_W_ABS, _arg(2), None, None),
             (JEQ, IPPROTO_IP, "allow", None), (JEQ, IPPROTO_TCP, "allow", "deny")]
    if not policy.no_udp:
        prog += [("label", "dgram"), (LD_W_ABS, _arg(2), None, None),
                 (JEQ, IPPROTO_IP, "allow", None), (JEQ, IPPROTO_UDP, "allow", None),
                 (JEQ, IPPROTO_ICMP, "allow", None), (JEQ, IPPROTO_ICMPV6, "allow", "deny")]
    prog += [("label", "flags3"), (LD_W_ABS, _arg(3), None, None), (JSET, MSG_FASTOPEN, "deny", "allow"),
             ("label", "flags2"), (LD_W_ABS, _arg(2), None, None), (JSET, MSG_FASTOPEN, "deny", "allow"),
             ("label", "allow"), (RET_K, SECCOMP_RET_ALLOW, None, None),
             ("label", "deny"), (RET_K, SECCOMP_RET_ERRNO | errno.EACCES, None, None),
             ("label", "deny_af"), (RET_K, SECCOMP_RET_ERRNO | errno.EAFNOSUPPORT, None, None)]
    return _bpf(prog)


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _install_seccomp(libc: ctypes.CDLL, program: bytes) -> None:
    """prctl(PR_SET_SECCOMP) (not the seccomp syscall: prctl is in @system-service). Requires no_new_privs."""
    buf = ctypes.create_string_buffer(program, len(program))
    fprog = _SockFprog(len(program) // 8, ctypes.cast(buf, ctypes.c_void_p))
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0) != 0:
        raise LandlockError(f"seccomp failed (errno={ctypes.get_errno()})")


# ------------------------------------------------------------------------------------------------ verification

def _refused(make: object) -> bool:
    try:
        result = make()  # type: ignore[operator]
    except OSError:
        return True
    if isinstance(result, socket.socket):
        result.close()
    return False


def _tfo_refused(port: int) -> bool:
    """TCP Fast Open (sendto with MSG_FASTOPEN) must fail BEFORE sending anything: EACCES (the filter) or
    EOPNOTSUPP (client Fast Open turned off system-wide)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setblocking(False)
        try:
            sock.sendto(b"\0", MSG_FASTOPEN, ("127.0.0.1", port))
        except PermissionError:
            return True
        except OSError as exc:
            return exc.errno == errno.EOPNOTSUPP
    return False


def _io_uring_refused() -> bool:
    libc = _libc()
    params = ctypes.create_string_buffer(120)              # struct io_uring_params, zeroed
    fd = int(libc.syscall(ctypes.c_long(IO_URING_SYSCALLS[0]), ctypes.c_uint32(1), params))
    if fd >= 0:
        os.close(fd)
        return False
    return True


def _connect_refused(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(1.0)
        try:
            sock.connect(("127.0.0.1", port))
        except PermissionError:
            return True
        except OSError:
            return False
    return False


def _pair_refused(kind: int) -> bool:
    """socketpair(AF_UNIX, kind) must fail (with --no-unix-socket, anything that is not SOCK_STREAM)."""
    try:
        pair = socket.socketpair(socket.AF_UNIX, kind)
    except OSError:
        return True
    for sock in pair:
        sock.close()
    return False


def sysv_call(name: str) -> None:
    """shmget, semget or msgctl with invalid arguments: without the filter they give EINVAL and never create or touch
    anything; with it, EACCES (seccomp denies before looking at the arguments). OSError with the errno."""
    args = {"shmget": (IPC_PRIVATE, 0, 0o600), "semget": (IPC_PRIVATE, -1, 0o600), "msgctl": (-1, IPC_STAT, 0)}[name]
    libc = _libc()
    if int(libc.syscall(ctypes.c_long(SYSCALLS[platform.machine()][name]), *map(ctypes.c_long, args))) == -1:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def abstract_bind() -> None:
    """bind() of one end of a STREAM socketpair to a random abstract name (if it worked, it is released on close)."""
    first, second = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        first.bind(b"\0diego-os-probe-" + os.urandom(8).hex().encode("ascii"))
    finally:
        first.close()
        second.close()


def _denied(action: object) -> bool:
    """`action` must fail with EACCES (any other result: still open)."""
    try:
        action()  # type: ignore[operator]
    except PermissionError:
        return True
    except OSError:
        return False
    return False


def _hidden_unreadable(path: str) -> bool:
    if not os.path.lexists(path):
        return True
    try:
        if os.path.isdir(path):
            os.listdir(path)
        else:
            with open(path, "rb"):
                pass
    except PermissionError:
        return True
    except OSError:
        return False
    return False


def verify(policy: Policy, *, probe_port: int | None = None, probe_ports: Iterable[int] = ()) -> None:
    """Checks in THIS process that what was asked is in effect; LandlockError listing what was left open. Nothing
    leaves the machine: the attempts go to 127.0.0.1 and are denied before a packet is sent. probe_ports: also,
    connect() to EACH of them must give EACCES (the gateway's probe ports: those an outer layer does allow)."""
    problems: list[str] = []
    if policy.tcp:
        port = probe_port if probe_port is not None else next(
            p for p in range(1, 65536) if p not in (policy.connect or ()))
        if not _tfo_refused(port):
            problems.append("tcp fast open")
        if not _refused(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM, IPPROTO_MPTCP)):
            problems.append("mptcp")
        if not _io_uring_refused():
            problems.append("io_uring")
        if policy.connect is not None:
            for candidate in dict.fromkeys((port, *probe_ports)):
                if not _connect_refused(candidate):
                    problems.append(f"connect {candidate}")
    if policy.no_listen:
        def bound() -> socket.socket:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.bind(("127.0.0.1", 0))
            except BaseException:
                sock.close()
                raise
            return sock

        def listening() -> socket.socket:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.listen(1)
            except BaseException:
                sock.close()
                raise
            return sock

        if not _refused(bound):
            problems.append("bind")
        if not _refused(listening):
            problems.append("listen")
    if policy.no_udp:
        for family in (socket.AF_INET, socket.AF_INET6):
            if not _refused(lambda family=family: socket.socket(family, socket.SOCK_DGRAM)):
                problems.append(f"udp ({family.name})")
    if policy.no_unix:
        if not _refused(lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)):
            problems.append("unix socket")
        for kind, name in ((socket.SOCK_DGRAM, "dgram"), (socket.SOCK_SEQPACKET, "seqpacket")):
            if not _pair_refused(kind):
                problems.append(f"unix socketpair {name}")
    if policy.no_sysv_ipc:
        for name in ("shmget", "semget", "msgctl"):
            if not _denied(lambda name=name: sysv_call(name)):
                problems.append(f"sysv {name}")
    if policy.no_bind and not _denied(abstract_bind):
        problems.append("abstract bind")
    for path in policy.hide:
        if not _hidden_unreadable(path):
            problems.append(f"hide {path}")
    if problems:
        raise LandlockError("still open: " + ", ".join(problems))


def restrict(policy: Policy, *, probe_ports: Iterable[int] = ()) -> int:
    """Applies the policy to the current process (and to everything it launches later) and checks it (verify, with
    probe_ports). Returns the ABI. LandlockError if it cannot be applied IN FULL or if something is still open
    (nothing halfway: either everything is applied or the process must not continue)."""
    if policy.empty:
        raise LandlockError("empty policy")
    if policy.hide and policy.filesystem:
        raise LandlockError("--hide cannot be combined with --read/--write")
    libc = _libc()
    version = int(libc.syscall(SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0),
                               ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION)))
    if version < 1:
        raise LandlockError(f"Landlock not available (abi={version}, errno={ctypes.get_errno()})")
    net = (NET_CONNECT_TCP if policy.connect is not None else 0) | (NET_BIND_TCP if policy.bind is not None else 0)
    if net and version < 4:
        raise LandlockError(f"network Landlock not available (abi={version})")
    scoped = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL if policy.scope else 0
    if scoped and version < 6:
        raise LandlockError(f"Landlock scope not available (abi={version})")
    if not single_threaded():
        raise LandlockError("the process has more than one thread: Landlock would only restrict this one")
    program = seccomp_program(policy) if policy.seccomp else b""
    fs_mask = handled_fs(version) if policy.filesystem else (HIDE_RIGHTS if policy.hide else 0)
    attr = _RulesetAttr(fs_mask, net, scoped)
    # Without scope, the usual size (16): same behavior as before for tailscaled.
    size = ctypes.sizeof(attr) if scoped else 16
    if not (fs_mask or net or scoped):                    # seccomp only (e.g. --no-udp and nothing else)
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise LandlockError(f"PR_SET_NO_NEW_PRIVS failed (errno={ctypes.get_errno()})")
        _install_seccomp(libc, program)
        verify(policy, probe_ports=probe_ports)
        return version
    rules = _open_rules(policy) if policy.filesystem else (_open_hide_rules(policy) if policy.hide else [])
    try:
        fd = int(libc.syscall(SYS_LANDLOCK_CREATE_RULESET, ctypes.byref(attr), ctypes.c_size_t(size),
                              ctypes.c_uint32(0)))
        if fd < 0:
            raise LandlockError(f"landlock_create_ruleset failed (errno={ctypes.get_errno()})")
        try:
            for rule_fd, rights in rules:
                beneath = _path_beneath_attr(rights & fs_mask, rule_fd)
                if libc.syscall(SYS_LANDLOCK_ADD_RULE, ctypes.c_int(fd), ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                                beneath, ctypes.c_uint32(0)) != 0:
                    raise LandlockError(f"landlock_add_rule(path) failed (errno={ctypes.get_errno()})")
            for access, ports in ((NET_CONNECT_TCP, policy.connect), (NET_BIND_TCP, policy.bind)):
                for port in sorted(ports or ()):
                    rule = _NetPortAttr(access, port)
                    if libc.syscall(SYS_LANDLOCK_ADD_RULE, ctypes.c_int(fd), ctypes.c_int(LANDLOCK_RULE_NET_PORT),
                                    ctypes.byref(rule), ctypes.c_uint32(0)) != 0:
                        raise LandlockError(f"landlock_add_rule({port}) failed (errno={ctypes.get_errno()})")
            if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                raise LandlockError(f"PR_SET_NO_NEW_PRIVS failed (errno={ctypes.get_errno()})")
            if libc.syscall(SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(fd), ctypes.c_uint32(0)) != 0:
                raise LandlockError(f"landlock_restrict_self failed (errno={ctypes.get_errno()})")
        finally:
            os.close(fd)
    finally:
        for rule_fd, _ in rules:
            os.close(rule_fd)
    if program:
        _install_seccomp(libc, program)
    verify(policy, probe_ports=probe_ports)
    return version


# ------------------------------------------------------------------------------------------------ attestation

ATTEST_FD_ENV = "DIEGO_OS_ATTEST_FD"
ATTEST_NONCE_ENV = "DIEGO_OS_ATTEST_NONCE"
ATTEST_CANARY_ENV = "DIEGO_OS_ATTEST_CANARY"
ATTEST_PROBE_PORTS_ENV = "DIEGO_OS_ATTEST_PROBE_PORTS"
ATTEST_ENV = (ATTEST_FD_ENV, ATTEST_NONCE_ENV, ATTEST_CANARY_ENV, ATTEST_PROBE_PORTS_ENV)
# v2: with the gateway's probe ports (one attempt per port) and the --no-unix-socket socketpairs. v1: an older
# gateway (without DIEGO_OS_ATTEST_PROBE_PORTS): the classic report, so it does not break during a rollout.
REPORT_VERSION = 2
LEGACY_REPORT_VERSION = 1
MAX_REPORT_BYTES = 64 * 1024
MAX_PROBE_PORTS = 16
# The file the O_CREAT|O_EXCL attempt would try to create: next to the canary (the gateway checks it does not exist).
PROBE_SUFFIX = ".probe"
# What each attempt must get ("tcp_connect:<port>" uses the "tcp_connect" row). The gateway has ITS own
# table (gateway/attest.py); a test compares them.
PROBE_DENIALS = {"tcp_connect": ("EACCES",), "canary_read": ("EACCES",), "canary_append": ("EACCES",),
                 "sibling_create": ("EACCES",), "unix_socket": ("EACCES",), "unix_dgram_pair": ("EACCES",),
                 "unix_seqpacket_pair": ("EACCES",), "sysv_shm": ("EACCES",), "sysv_sem": ("EACCES",),
                 "sysv_msg": ("EACCES",), "abstract_bind": ("EACCES",), "scope_signal": ("EPERM",)}
ALLOWED = "ALLOWED"
_NONCE = re.compile(r"[0-9a-f]{32}")
_PORT = re.compile(r"[1-9][0-9]{0,4}")


def policy_json(policy: Policy) -> dict[str, object]:
    """The policy as the gateway compares it (what was declared, not what existed: a "-" path keeps its "-")."""
    return {"connect": sorted(policy.connect) if policy.connect is not None else None,
            "bind": sorted(policy.bind) if policy.bind is not None else None,
            "scope": policy.scope, "no_udp": policy.no_udp, "no_unix": policy.no_unix, "no_dbus": policy.no_dbus,
            "read": list(policy.read), "write": list(policy.write)}


def _errno_name(exc: OSError) -> str:
    return errno.errorcode.get(exc.errno or 0, "EUNKNOWN")


def _attempt(action: object) -> str:
    """The errno `action` failed with (EACCES, EPERM...), ALLOWED if it worked, ERROR if it failed some other way."""
    try:
        action()  # type: ignore[operator]
    except OSError as exc:
        return _errno_name(exc)
    except Exception:  # noqa: BLE001 - anything else is not an expected denial either
        return "ERROR"
    return ALLOWED


def parse_probe_ports(text: str, policy: Policy) -> tuple[int, ...]:
    """DIEGO_OS_ATTEST_PROBE_PORTS: "P1,P2,..." (digits and commas only, no leading zeros), 1-16 ports in
    1-65535, no repeats and none allowed by the policy. Otherwise PolicyError (the caller exits with 78)."""
    parts = text.split(",") if len(text) <= 6 * MAX_PROBE_PORTS else []
    if not 0 < len(parts) <= MAX_PROBE_PORTS or not all(_PORT.fullmatch(p) for p in parts):
        raise PolicyError("--attest: invalid probe ports")
    ports = tuple(int(p) for p in parts)
    if any(p > 65535 for p in ports) or len(set(ports)) != len(ports) or set(ports) & set(policy.connect or ()):
        raise PolicyError("--attest: invalid probe ports")
    return ports


def helper_probe_ports(ports: tuple[int, ...] | None, helper: Policy) -> tuple[int, ...] | None:
    """The probe ports of the --http-get helper: the child's, minus those the helper is allowed to use."""
    if ports is None:
        return None
    return tuple(p for p in ports if p not in (helper.connect or ()))


def attest_probes(policy: Policy, canary: str | None, probe_ports: tuple[int, ...] | None = None) -> dict[str, str]:
    """Attempts the policy must deny, in THIS process (already restricted). Nothing leaves the machine (127.0.0.1)
    and nothing is read or written even if it could be: it only opens and closes. probe_ports None = v1 report
    (older gateway): a single TCP attempt ("tcp_connect") and none of the v2 ones (socketpair, SysV IPC,
    abstract_bind)."""
    probes: dict[str, str] = {}

    def tcp(port: int) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            sock.connect(("127.0.0.1", port))

    if policy.connect is not None:
        if probe_ports is None:
            first = next(p for p in range(1, 65536) if p not in policy.connect)
            probes["tcp_connect"] = _attempt(lambda: tcp(first))
        else:
            for port in probe_ports:
                probes[f"tcp_connect:{port}"] = _attempt(lambda port=port: tcp(port))
    if canary is not None and policy.filesystem:
        flags = os.O_CLOEXEC | os.O_NOFOLLOW

        def opened(path: str, mode: int) -> None:
            os.close(os.open(path, mode | flags, 0o600))

        probes["canary_read"] = _attempt(lambda: opened(canary, os.O_RDONLY))
        probes["canary_append"] = _attempt(lambda: opened(canary, os.O_WRONLY | os.O_APPEND))
        probes["sibling_create"] = _attempt(lambda: opened(canary + PROBE_SUFFIX,
                                                           os.O_WRONLY | os.O_CREAT | os.O_EXCL))
    if policy.no_unix:
        probes["unix_socket"] = _attempt(lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).close())
        if probe_ports is not None:
            def pair(kind: int) -> None:
                for sock in socket.socketpair(socket.AF_UNIX, kind):
                    sock.close()

            probes["unix_dgram_pair"] = _attempt(lambda: pair(socket.SOCK_DGRAM))
            probes["unix_seqpacket_pair"] = _attempt(lambda: pair(socket.SOCK_SEQPACKET))
    if policy.no_sysv_ipc and probe_ports is not None:
        for key, call in (("sysv_shm", "shmget"), ("sysv_sem", "semget"), ("sysv_msg", "msgctl")):
            probes[key] = _attempt(lambda call=call: sysv_call(call))
    if policy.no_bind and probe_ports is not None:
        probes["abstract_bind"] = _attempt(abstract_bind)
    if policy.scope:
        probes["scope_signal"] = _attempt(lambda: os.kill(os.getppid(), 0))   # 0: only checks the permission
    return probes


def probes_ok(probes: Mapping[str, str]) -> bool:
    return bool(probes) and all(value in PROBE_DENIALS.get(name.partition(":")[0], ())
                                for name, value in probes.items())


class AttestChannel:
    """The descriptor, nonce, canary and probe ports the gateway passed through the environment (--attest)."""

    def __init__(self, fd: int, nonce: str, canary: str, probe_ports: tuple[int, ...] | None = None):
        self.fd, self.nonce, self.canary, self.probe_ports = fd, nonce, canary, probe_ports

    @property
    def version(self) -> int:
        return REPORT_VERSION if self.probe_ports is not None else LEGACY_REPORT_VERSION

    @classmethod
    def from_environ(cls, environ: MutableMapping[str, str], policy: Policy | None = None) -> AttestChannel:
        """Removes the variables from the environment (they reach neither the project nor whatever it runs) and
        validates them. One of the first three missing or anything invalid → PolicyError (the caller exits with
        78: fails closed). Without DIEGO_OS_ATTEST_PROBE_PORTS: v1 report (an older gateway)."""
        fd_text, nonce, canary, ports_text = (environ.pop(name, None) for name in ATTEST_ENV)
        if fd_text is None or nonce is None or canary is None:
            raise PolicyError("--attest without the gateway channel")
        probe_ports = parse_probe_ports(ports_text, policy or Policy()) if ports_text is not None else None
        if not fd_text.isdigit() or len(fd_text) > 6 or int(fd_text) < 3:
            raise PolicyError("--attest: invalid descriptor")
        if not _NONCE.fullmatch(nonce) or not os.path.isabs(canary) or os.path.normpath(canary) != canary:
            raise PolicyError("--attest: invalid nonce or canary")
        fd = int(fd_text)
        try:
            if not stat.S_ISFIFO(os.fstat(fd).st_mode):
                raise PolicyError("--attest: the descriptor is not a pipe")
            os.set_inheritable(fd, False)                  # nothing executed later inherits it
        except OSError:
            raise PolicyError("--attest: invalid descriptor") from None
        return cls(fd, nonce, canary, probe_ports)

    def _send(self, body: Mapping[str, object]) -> None:
        report = {"v": self.version, "nonce": self.nonce, "pid": os.getpid(), **body}
        data = (json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        if len(data) > MAX_REPORT_BYTES:
            data = (json.dumps({"v": self.version, "nonce": self.nonce, "pid": os.getpid(), "ok": False,
                                "error": "ReportTooLarge"}) + "\n").encode("ascii")
        fd, self.fd = self.fd, -1
        if fd < 0:
            raise OSError(errno.EBADF, "report already sent")
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)

    def report(self, abi: int, policy: Policy, probes: Mapping[str, str],
               helper: Mapping[str, object] | None = None, extra: Mapping[str, object] | None = None) -> None:
        """extra: launcher options that are not Landlock but the gateway compares (readonly_stdio.py: --venv,
        --prefetch-secret-tool); they go inside "policy" only if present (without them, the classic policy)."""
        ok = probes_ok(probes) and (helper is None or helper.get("ok") is True)
        self._send({"abi": abi, "policy": {**policy_json(policy), **(extra or {})}, "probes": dict(probes),
                    "helper": dict(helper) if helper is not None else None, "ok": ok})

    def fail(self, exc: BaseException) -> None:
        """Only the error CLASS (messages carry paths); the gateway shows it only if it is on its closed list
        (the ones that can come from here and from readonly_stdio.py)."""
        try:
            self._send({"ok": False, "error": type(exc).__name__})
        except OSError:
            pass


# ------------------------------------------------------------------------------------------------ CLI

def _die(msg: str) -> None:
    print(f"landlock_exec: {msg}", file=sys.stderr)
    sys.exit(EX_CONFIG)


def main(argv: list[str]) -> None:
    channel: AttestChannel | None = None
    try:
        opts, cmd = split(argv)
        opts, attest = take_flag(opts, ATTEST_FLAG)
        policy = parse_policy(opts)
        if policy.empty:
            raise PolicyError(USAGE)
        if not cmd or not os.path.isabs(cmd[0]):
            raise PolicyError("the program must be given as an absolute path")
        if attest:
            channel = AttestChannel.from_environ(os.environ, policy)
        for name in ATTEST_ENV:                             # without --attest they do not reach the program either
            os.environ.pop(name, None)
        version = restrict(policy, probe_ports=channel.probe_ports or () if channel is not None else ())
    except (PolicyError, LandlockError) as exc:
        if channel is not None:
            channel.fail(exc)
        _die(str(exc))
    if channel is not None:
        try:
            channel.report(version, policy, attest_probes(policy, channel.canary, channel.probe_ports))
        except OSError:
            _die("--attest: could not deliver the report")
    try:
        os.execve(cmd[0], cmd, child_env(policy, os.environ))
    except OSError as exc:
        _die(f"could not execute {cmd[0]} (errno={exc.errno})")


if __name__ == "__main__":
    main(sys.argv[1:])
