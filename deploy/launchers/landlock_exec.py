"""Landlock (+ seccomp) para un programa (o para el proceso actual): TCP por puerto, archivos por lista permitida o
escondidos, UDP y aislamiento.

Uso:  python3 -I landlock_exec.py [OPCIONES] -- /ruta/absoluta/programa [args]

Opciones (cada una agrega una restricción; lo que no se pide no se restringe):
  --connect-tcp P1,P2|none  connect() TCP solo a esos puertos (none: a ninguno).
  --bind-tcp P1,P2|none     bind() TCP solo a esos puertos. none: ningún listener TCP, ni en el 0 ni con listen()
                            sobre un socket sin bind (que el kernel ata solo a 0.0.0.0:<efímero>): listen() se niega.
  --scope                   sockets UNIX abstractos y señales solo dentro de su propio dominio de Landlock: no puede
                            conectarse a sockets abstractos de fuera ni mandar señales a procesos de fuera (ABI >= 6).
  --no-udp                  ningún socket UDP (ni de ping) en AF_INET/AF_INET6: ni DNS ni ningún otro datagrama.
  --read RUTA               (repetible) leer y ejecutar bajo RUTA (carpeta) o ese archivo. Con --read/--write,
                            TODO lo demás del sistema de archivos queda negado: leer, escribir, truncar, crear,
                            borrar, renombrar, ioctl de dispositivos. "-/ruta" = opcional (si no existe, se omite).
  --write ARCHIVO           (repetible) leer y escribir ESE archivo (p. ej. /dev/null). Nunca una carpeta.
  --hide RUTA               (repetible; no se combina con --read/--write) RUTA deja de poder leerse, listarse y
                            ejecutarse; todo lo demás sigue igual (escribir no se toca). Se arma permitiendo, al
                            aplicarse, cada hermano de RUTA y de cada carpeta que la contiene (sin seguir symlinks):
                            esas carpetas contenedoras ya no se pueden listar, y lo que se cree en ellas después
                            tampoco se lee.
  --no-dbus                 quita DBUS_SESSION_BUS_ADDRESS, DBUS_SYSTEM_BUS_ADDRESS y XDG_RUNTIME_DIR del entorno
                            (sin la primera, GDBus y sd-bus buscan $XDG_RUNTIME_DIR/bus).
  --no-unix-socket          socket(AF_UNIX, …) → EACCES (filtro seccomp): ni connect() a sockets UNIX con ruta
                            (/run/user/1000/bus, ~/.hermes/gateway.sock, systemd/private…), que Landlock no ve, ni
                            listeners UNIX. socketpair() sigue permitido SOLO como AF_UNIX + SOCK_STREAM (asyncio lo
                            usa para despertar su loop): un par SOCK_DGRAM se podría re-conectar (connect()/sendto())
                            a cualquier socket de datagramas con ruta (/run/systemd/journal/socket, /dev/log…), así
                            que DGRAM y SEQPACKET → EACCES.
  --attest                  (lanzador; no es política) reporte de atestación para el gateway: ver "Atestación".

TCP de verdad: Landlock (ABI 4-7) solo revisa connect()/bind() de sockets IPPROTO_TCP. Con --connect-tcp o
--bind-tcp se agrega SIEMPRE un filtro seccomp que cierra lo que Landlock no ve (comprobado en 6.18):
- sendto/sendmsg/sendmmsg con MSG_FASTOPEN (TCP Fast Open conecta sin pasar por el hook de connect()) → EACCES;
- socket() de otras familias que AF_UNIX, AF_INET, AF_INET6 y AF_NETLINK (AF_SMC conecta por un socket TCP del
  kernel, AF_RDS tiene transporte TCP…) → EAFNOSUPPORT; en AF_INET/AF_INET6, solo SOCK_STREAM con protocolo 0 o
  TCP y SOCK_DGRAM con 0, UDP o ICMP/ICMPv6 (MPTCP, SCTP e IPPROTO_SMC conectan y escuchan sin que Landlock los
  vea) → EACCES; con --no-udp, nada de SOCK_DGRAM;
- io_uring_setup/enter/register (IORING_OP_SOCKET, SENDMSG con Fast Open, LISTEN… se saltan el filtro) → EACCES;
- syscalls de otra arquitectura (int 0x80 de 32 bits, x32) → EACCES;
- con --bind-tcp none, listen() → EACCES;
- con --no-unix-socket, socket(AF_UNIX) → EACCES, y socketpair(AF_UNIX) que no sea SOCK_STREAM también.
Después de aplicar todo se COMPRUEBA (verify): Fast Open, MPTCP, io_uring, un connect() a un puerto no permitido
(y a CADA puerto de prueba que pasó el gateway, ver "Atestación") y, según la política, bind(0), listen(), UDP,
socket(AF_UNIX), socketpair(AF_UNIX) de datagramas o SEQPACKET y las rutas escondidas tienen que fallar; si no, no
se ejecuta nada.

Atestación (--attest; src/diego_os/gateway/attest.py del lado del gateway): el gateway crea un pipe, un nonce y un
archivo canario (bytes al azar, 0600, en una carpeta suya que el hijo no puede leer) y se los pasa SOLO por entorno
(DIEGO_OS_ATTEST_FD, DIEGO_OS_ATTEST_NONCE, DIEGO_OS_ATTEST_CANARY y DIEGO_OS_ATTEST_PROBE_PORTS; nunca por argv:
la línea de comandos debe ser exactamente la de la config). El lanzador quita esas variables del entorno al empezar
y, después de restrict() y ANTES de ejecutar el programa (o de importar el proyecto, en readonly_stdio.py), escribe
UN reporte JSON (<= 64 KiB) en ese descriptor y lo cierra: {v, nonce, pid, abi, policy, probes, helper, ok}.
probes = el errno de cada intento que la política debe negar: connect() TCP a CADA puerto de
DIEGO_OS_ATTEST_PROBE_PORTS ("tcp_connect:<puerto>"), leer y abrir para agregar el canario, crear un archivo junto a
él (O_CREAT|O_EXCL), socket(AF_UNIX) y socketpair(AF_UNIX) de datagramas y SEQPACKET con --no-unix-socket, y
kill(getppid(), 0) con --scope. Los puertos de prueba los elige el gateway entre los que ÉL puede alcanzar y el hijo
no debe (dentro de diego-os-remote hay dos capas de fuera que ya niegan casi todo: un connect() al puerto 1 daría
EACCES aunque la capa del hijo no existiera). Son solo dígitos y comas, 1-16 puertos sin repetir y ninguno de los
permitidos; si no, 78. Sin esa variable (un gateway anterior), reporte v1 con el único intento de siempre
("tcp_connect" al primer puerto no permitido) y sin los de socketpair. Si restrict() falla: {v, nonce, pid, ok:
false, error: <clase>} y sale con 78. --attest sin el canal: 78. El gateway no le cree al reporte por sí solo: lo
compara con la política que él mismo deriva del comando de la config y con lo que ve desde fuera (/proc/<pid>:
NoNewPrivs, Seccomp, Seccomp_filters, exe y cmdline; el canario intacto). Landlock no deja huella en /proc: que el
reporte sea del lanzador depende de que el lanzador sea el PRIMER código no-root que corre en el hijo (el gateway
exige `<python de root> -I -S`; ver gateway/attest.py).

Para qué (deploy):
- tailscaled del nodo de Funnel "diego-os" (`--connect-tcp 53,80,443,18799`, igual que siempre): netstack reenvía
  TODA conexión del tailnet hacia su IP a 127.0.0.1:<mismo puerto>; con esto solo llega a esos puertos.
- diego-os-remote.service: el proceso entero (y sus hijos) solo conecta a los puertos que usa, solo hace bind() a sus
  dos puertos y queda aislado (--scope). serve() abre sus dos listeners y luego agrega otra capa (ESTE módulo
  cargado por ruta, src/diego_os/landlock.py): sin 443/53 (1Password solo al arrancar), sin bind() ni listen(), sin
  UDP y con el token de la service account escondido (--hide).
- Hijos stdio del gateway (deploy/gateway.toml): oralb por este lanzador (`/usr/bin/python3 -I -S`); proton y
  hermes por readonly_stdio.py, que usa ESTE módulo (mismas opciones, misma semántica). Los tres con --attest.

Límites honestos: Landlock de red solo cubre TCP (connect/bind) y filtra por PUERTO, no por IP: un puerto permitido
lo es hacia cualquier host. Sin --no-udp, UDP no se restringe. Un listen() sobre un socket sin bind solo se niega con
--bind-tcp none (si se permiten puertos, el proceso necesita listen()). Los sockets UNIX con ruta (p. ej.
/run/user/1000/bus) no los restringe Landlock en este kernel: los esconde el sandbox de montajes de systemd o los
cierra --no-unix-socket (sin él, un descriptor AF_UNIX heredado sigue sirviendo: el filtro solo niega crearlos). Las
reglas de archivo se pegan al inodo: un archivo reemplazado por rename deja de estar permitido (falla cerrado). Las
restricciones sobreviven a execve, las heredan los hijos y no se pueden quitar.

Falla cerrado: sin Landlock suficiente para lo pedido (red: ABI >= 4; --scope: ABI >= 6), si el filtro seccomp no
se puede poner o si la comprobación final ve algo abierto, sale con 78 sin ejecutar nada.
Solo biblioteca estándar (corre con el Python del sistema, sin venv, y con el Python de cada hijo). restrict() exige
un proceso de UN solo hilo: landlock_restrict_self() solo restringe al hilo que la llama.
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
# x86_64 y aarch64 comparten los números (syscalls nuevas, tabla unificada).
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_RULE_NET_PORT = 2
PR_SET_NO_NEW_PRIVS = 38

# Sistema de archivos (uapi/linux/landlock.h). ABI 1: bits 0-12; REFER (2), TRUNCATE (3), IOCTL_DEV (5).
FS_EXECUTE = 1 << 0
FS_WRITE_FILE = 1 << 1
FS_READ_FILE = 1 << 2
FS_READ_DIR = 1 << 3
FS_ABI1 = (1 << 13) - 1
FS_REFER = 1 << 13
FS_TRUNCATE = 1 << 14
FS_IOCTL_DEV = 1 << 15
# Red (ABI 4) y aislamiento (ABI 6).
NET_BIND_TCP = 1 << 0
NET_CONNECT_TCP = 1 << 1
SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
SCOPE_SIGNAL = 1 << 1

READ_DIR_RIGHTS = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR
READ_FILE_RIGHTS = FS_EXECUTE | FS_READ_FILE
WRITE_FILE_RIGHTS = FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_IOCTL_DEV
# --hide: la capa solo maneja leer, listar y ejecutar (escribir, crear, borrar… quedan como estaban).
HIDE_RIGHTS = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR
DBUS_ENV = ("DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS", "XDG_RUNTIME_DIR")
USAGE = ("uso: landlock_exec.py [--connect-tcp P1,P2|none] [--bind-tcp P1,P2|none] [--scope] [--no-udp] "
         "[--read RUTA]... [--write ARCHIVO]... [--hide RUTA]... [--no-dbus] [--no-unix-socket] [--attest] -- "
         "/ruta/programa [args]")

# seccomp (uapi/linux/seccomp.h, filter.h, audit.h). Números de syscall por arquitectura (io_uring: tabla unificada).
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
# SysV IPC (shmget shmat shmctl semget semop semctl semtimedop msgget msgsnd msgrcv msgctl; shmdt solo suelta lo
# propio). Ni x86_64 ni aarch64 tienen el multiplexor ipc() (es de 32 bits: ya lo niega la revisión de arquitectura).
SYSV_IPC_SYSCALLS = {"x86_64": (29, 30, 31, 64, 65, 66, 220, 68, 69, 70, 71),
                     "aarch64": (194, 196, 195, 190, 193, 191, 192, 186, 189, 188, 187)}
IPC_PRIVATE, IPC_STAT = 0, 2
AF_UNIX, AF_INET, AF_INET6, AF_NETLINK = 1, 2, 10, 16
SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET, SOCK_TYPE_MASK = 1, 2, 5, 0xF
IPPROTO_IP, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMPV6 = 0, 1, 6, 17, 58
IPPROTO_MPTCP = 262
MSG_FASTOPEN = 0x20000000
# struct seccomp_data: nr (0), arch (4), instruction_pointer (8), args[6] (16 + 8*i; la mitad baja primero: x86_64 y
# aarch64 son little-endian, y el kernel trunca a int los argumentos que se revisan).
_NR, _ARCH = 0, 4


def _arg(i: int) -> int:
    return 16 + 8 * i


class PolicyError(ValueError):
    """Opciones inválidas. El mensaje es corto y nunca trae secretos."""


class LandlockError(RuntimeError):
    """El kernel no pudo aplicar lo pedido: quien llama no debe seguir (falla cerrado)."""


@dataclass(frozen=True)
class Policy:
    connect: frozenset[int] | None = None   # None: connect() TCP sin restringir
    bind: frozenset[int] | None = None      # None: bind() TCP sin restringir; vacío: ni bind() ni listen()
    scope: bool = False
    read: tuple[str, ...] = ()              # "-/ruta" = opcional
    write: tuple[str, ...] = ()
    no_dbus: bool = False
    no_udp: bool = False
    hide: tuple[str, ...] = ()              # rutas que dejan de leerse (todo lo demás sí)
    no_unix: bool = False                   # socket(AF_UNIX) → EACCES (socketpair solo SOCK_STREAM)

    @property
    def filesystem(self) -> bool:
        return bool(self.read or self.write)

    @property
    def tcp(self) -> bool:
        """¿Restringe TCP? Entonces también va el filtro seccomp de lo que Landlock no ve."""
        return self.connect is not None or self.bind is not None

    @property
    def no_listen(self) -> bool:
        return self.bind is not None and not self.bind

    @property
    def no_sysv_ipc(self) -> bool:
        """SysV IPC → EACCES: va con --no-unix-socket (ninguna IPC local con procesos de fuera; las colas POSIX ya
        las niega Landlock al abrirlas)."""
        return self.no_unix

    @property
    def no_bind(self) -> bool:
        """bind() de CUALQUIER socket → EACCES: con --bind-tcp none y --no-unix-socket (un extremo de socketpair
        tomaría un nombre abstracto; seccomp no ve la dirección)."""
        return self.no_unix and self.no_listen

    @property
    def seccomp(self) -> bool:
        return self.tcp or self.no_udp or self.no_unix

    @property
    def empty(self) -> bool:
        return (self.connect is None and self.bind is None and not self.scope and not self.filesystem
                and not self.no_udp and not self.hide and not self.no_unix)


def parse_ports(value: str) -> frozenset[int]:
    """"none" → ninguno; si no, "P1,P2" (1-65535, sin repetir el 0)."""
    if value.strip() == "none":
        return frozenset()
    try:
        ports = frozenset(int(p) for p in value.split(",") if p.strip())
    except ValueError:
        raise PolicyError("puertos inválidos") from None
    if not ports or any(not 0 < p < 65536 for p in ports):
        raise PolicyError("puertos inválidos")
    return ports


def split(argv: list[str]) -> tuple[list[str], list[str]]:
    """(opciones, lo que va después de "--")."""
    if "--" not in argv:
        raise PolicyError(USAGE)
    sep = argv.index("--")
    return argv[:sep], argv[sep + 1:]


def _path_option(flag: str, value: str) -> str:
    path = value.removeprefix("-")
    if not os.path.isabs(path) or os.path.normpath(path) != path:
        raise PolicyError(f"{flag}: ruta absoluta y normalizada: {path!r}")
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
                raise PolicyError(f"{flag} repetido")
            flags.add(flag)
            i += 1
            continue
        if flag not in ("--connect-tcp", "--bind-tcp", "--read", "--write", "--hide") or i + 1 >= len(opts):
            raise PolicyError(USAGE)
        value = opts[i + 1]
        if flag == "--connect-tcp":
            if connect is not None:
                raise PolicyError("--connect-tcp repetido")
            connect = parse_ports(value)
        elif flag == "--bind-tcp":
            if bind is not None:
                raise PolicyError("--bind-tcp repetido")
            bind = parse_ports(value)
        elif flag == "--read":
            read.append(_path_option(flag, value))
        elif flag == "--hide":
            if value.startswith("-") or value == "/":
                raise PolicyError("--hide: una ruta absoluta que no sea / (sin '-')")
            hide.append(_path_option(flag, value))
        else:
            if value.startswith("-"):
                raise PolicyError("--write no admite rutas opcionales")
            write.append(_path_option(flag, value))
        i += 2
    if hide and (read or write):
        raise PolicyError("--hide no se combina con --read/--write")
    return Policy(connect, bind, "--scope" in flags, tuple(read), tuple(write), "--no-dbus" in flags,
                  "--no-udp" in flags, tuple(hide), "--no-unix-socket" in flags)


# Opciones de los lanzadores que NO son política (se quitan antes de parse_policy).
ATTEST_FLAG = "--attest"
HTTP_GET_FLAG = "--http-get"
_HTTP_GET = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})((?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+)")
MAX_HTTP_GET = 8


def take_flag(opts: list[str], flag: str) -> tuple[list[str], bool]:
    """(opciones sin `flag`, si estaba). Repetida → PolicyError."""
    count = opts.count(flag)
    if count > 1:
        raise PolicyError(f"{flag} repetido")
    return [o for o in opts if o != flag], count == 1


def take_values(opts: list[str], flag: str) -> tuple[list[str], list[str]]:
    """(opciones sin cada `flag VALOR`, los valores en orden). Sin valor → PolicyError."""
    rest: list[str] = []
    values: list[str] = []
    i = 0
    while i < len(opts):
        if opts[i] == flag:
            if i + 1 >= len(opts):
                raise PolicyError(f"{flag} sin valor")
            values.append(opts[i + 1])
            i += 2
            continue
        rest.append(opts[i])
        i += 1
    return rest, values


def parse_http_get(url: str) -> tuple[int, str]:
    """--http-get: SOLO http://127.0.0.1:<puerto>/<ruta> (IPv4 numérica de loopback, puerto decimal sin ceros a la
    izquierda, ruta de segmentos [A-Za-z0-9._~-] sin "." ni "..", sin consulta, fragmento ni usuario). (puerto, ruta)."""
    match = _HTTP_GET.fullmatch(url) if isinstance(url, str) and len(url) <= 128 else None
    if match is None or not 0 < int(match.group(1)) < 65536 or any(
            part in (".", "..") for part in match.group(2).split("/")[1:]):
        raise PolicyError("--http-get: solo http://127.0.0.1:<puerto>/<ruta>")
    return int(match.group(1)), match.group(2)


def parse_http_gets(values: list[str]) -> list[str]:
    """Las URLs de --http-get validadas, sin repetir y como mucho MAX_HTTP_GET."""
    for value in values:
        parse_http_get(value)
    if len(set(values)) != len(values) or len(values) > MAX_HTTP_GET:
        raise PolicyError(f"{HTTP_GET_FLAG}: sin repetir y como mucho {MAX_HTTP_GET}")
    return list(values)


def http_helper_policy(ports: Iterable[int]) -> Policy:
    """La capa del ayudante de --http-get (readonly_stdio.py): connect() TCP SOLO a esos puertos, ningún archivo
    (solo /dev/null), ni bind/listen, ni UDP, ni sockets UNIX, aislado."""
    return Policy(connect=frozenset(ports), bind=frozenset(), scope=True, write=("/dev/null",), no_udp=True,
                  no_unix=True)


def declared_connect_ports(argv: list[str] | tuple[str, ...]) -> frozenset[int] | None:
    """Los puertos TCP que un comando que pasa por este lanzador o por readonly_stdio.py declara (lo de antes del
    primer "--"): los de --connect-tcp más los de cada --http-get (los usa el ayudante de readonly_stdio.py, no el
    hijo). None si no declara ninguno."""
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
    # struct landlock_ruleset_attr: tres __u64 (scoped desde ABI 6; un kernel viejo acepta la cola en cero).
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64),
                ("scoped", ctypes.c_uint64)]


def _path_beneath_attr(allowed_access: int, parent_fd: int) -> ctypes.Array[ctypes.c_char]:
    # struct landlock_path_beneath_attr (packed): __u64 + __s32, 12 bytes, sin relleno (struct, no _pack_ de ctypes).
    return ctypes.create_string_buffer(struct.pack("=Qi", allowed_access, parent_fd), 12)


class _NetPortAttr(ctypes.Structure):
    # struct landlock_net_port_attr (packed): dos __u64, 16 bytes, sin relleno.
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


def _libc() -> ctypes.CDLL:
    if platform.machine() not in ("x86_64", "aarch64"):
        raise LandlockError(f"arquitectura no soportada: {platform.machine()}")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


def abi() -> int:
    """Versión del ABI de Landlock (<= 0: no disponible)."""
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
    """(fd O_PATH, derechos) por regla de archivos. Una ruta opcional que no existe se omite; una obligatoria falla."""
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
                    raise LandlockError(f"--{kind}: no existe: {path}") from None
                except OSError as exc:
                    raise LandlockError(f"--{kind}: no se puede abrir {path} (errno={exc.errno})") from None
                is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
                if kind == "write" and is_dir:
                    os.close(fd)
                    raise LandlockError(f"--write: solo archivos, no carpetas: {path}")
                rights = WRITE_FILE_RIGHTS if kind == "write" else (READ_DIR_RIGHTS if is_dir else READ_FILE_RIGHTS)
                rules.append((fd, rights))
    except BaseException:
        for fd, _ in rules:
            os.close(fd)
        raise
    return rules


def hide_allowed(hide: tuple[str, ...] | list[str]) -> list[str]:
    """--hide: las rutas que SÍ se pueden leer, listar y ejecutar: cada hermano (que no sea symlink) de cada ruta
    escondida y de cada carpeta que la contiene, hasta /. Lo que cuelga de ellas queda cubierto; lo escondido y esas
    carpetas contenedoras, no. Un symlink no se permite nunca (podría apuntar a lo escondido): se llega a su destino
    por la regla de su destino."""
    # Por su ruta real: si una carpeta del camino es un symlink (p. ej. /home → /var/home), los hermanos que hay que
    # permitir son los del camino real (si no, el destino quedaría permitido por la regla de un hermano).
    hidden = sorted({os.path.realpath(h) for h in hide})
    # Una ruta dentro de otra escondida ya está escondida (y su carpeta no debe listarse para permitir hermanos).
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
            raise LandlockError(f"--hide: no se puede listar {folder} (errno={exc.errno})") from None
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
                continue                                  # desapareció entre listar y abrir: nada que permitir
            except OSError as exc:
                raise LandlockError(f"--hide: no se puede abrir {path} (errno={exc.errno})") from None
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
    """Ensambla un programa BPF clásico. Cada paso es ("label", nombre) o (código, k, salto_si, salto_si_no), con los
    saltos como nombre de etiqueta (hacia adelante) o None (siguiente instrucción)."""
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
                raise LandlockError("filtro seccomp: salto fuera de rango")
            offsets.append(offset)
        out += struct.pack("=HBBI", code, offsets[0], offsets[1], k & 0xFFFFFFFF)
        index += 1
    return bytes(out)


LD_W_ABS, JEQ, JGE, JSET, AND_K, RET_K = 0x20, 0x15, 0x35, 0x45, 0x54, 0x06


def seccomp_program(policy: Policy, machine: str | None = None) -> bytes:
    """El filtro de lo que Landlock no ve (ver el docstring del módulo)."""
    machine = machine or platform.machine()
    if machine not in SYSCALLS:
        raise LandlockError(f"arquitectura no soportada: {machine}")
    nr = SYSCALLS[machine]
    prog: list[tuple] = [(LD_W_ABS, _ARCH, None, None), (JEQ, AUDIT_ARCH[machine], None, "deny"),
                         (LD_W_ABS, _NR, None, None)]
    if machine == "x86_64":
        prog.append((JGE, X32_SYSCALL_BIT, "deny", None))
    # socketpair() con AF_UNIX se permite (asyncio lo usa). Con --no-unix-socket, socket(AF_UNIX) no, y socketpair
    # solo SOCK_STREAM: un par de datagramas se puede re-conectar (connect()/sendto()) a cualquier socket de
    # datagramas con ruta (journald, /dev/log), que Landlock no ve; SEQPACKET tampoco hace falta.
    pair = "pair" if policy.no_unix else "socket"
    prog += [(JEQ, nr["socket"], "socket", None), (JEQ, nr["socketpair"], pair, None),
             (JEQ, nr["sendto"], "flags3", None), (JEQ, nr["sendmmsg"], "flags3", None),
             (JEQ, nr["sendmsg"], "flags2", None)]
    prog += [(JEQ, n, "deny", None) for n in IO_URING_SYSCALLS]
    if policy.no_listen:
        prog.append((JEQ, nr["listen"], "deny", None))
    if policy.no_sysv_ipc:          # segmentos, colas y semáforos SysV de diego se alcanzan por id: nada de eso
        prog += [(JEQ, n, "deny", None) for n in SYSV_IPC_SYSCALLS[machine]]
    if policy.no_bind:
        prog.append((JEQ, nr["bind"], "deny", None))
    prog.append((RET_K, SECCOMP_RET_ALLOW, None, None))
    if policy.no_unix:
        # Si no es AF_UNIX, a "family" con arg0 todavía en el acumulador (lo de siempre para otras familias).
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
    """prctl(PR_SET_SECCOMP) (no la syscall seccomp: prctl está en @system-service). Exige no_new_privs."""
    buf = ctypes.create_string_buffer(program, len(program))
    fprog = _SockFprog(len(program) // 8, ctypes.cast(buf, ctypes.c_void_p))
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0) != 0:
        raise LandlockError(f"seccomp falló (errno={ctypes.get_errno()})")


# ------------------------------------------------------------------------------------------------ comprobación

def _refused(make: object) -> bool:
    try:
        result = make()  # type: ignore[operator]
    except OSError:
        return True
    if isinstance(result, socket.socket):
        result.close()
    return False


def _tfo_refused(port: int) -> bool:
    """TCP Fast Open (sendto con MSG_FASTOPEN) tiene que fallar ANTES de mandar nada: EACCES (el filtro) o
    EOPNOTSUPP (Fast Open de cliente apagado en el sistema)."""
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
    params = ctypes.create_string_buffer(120)              # struct io_uring_params, en ceros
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
    """socketpair(AF_UNIX, kind) tiene que fallar (con --no-unix-socket, todo lo que no sea SOCK_STREAM)."""
    try:
        pair = socket.socketpair(socket.AF_UNIX, kind)
    except OSError:
        return True
    for sock in pair:
        sock.close()
    return False


def sysv_call(name: str) -> None:
    """shmget, semget o msgctl con argumentos inválidos: sin el filtro dan EINVAL y nunca crean ni tocan nada; con
    él, EACCES (seccomp niega antes de mirar los argumentos). OSError con el errno."""
    args = {"shmget": (IPC_PRIVATE, 0, 0o600), "semget": (IPC_PRIVATE, -1, 0o600), "msgctl": (-1, IPC_STAT, 0)}[name]
    libc = _libc()
    if int(libc.syscall(ctypes.c_long(SYSCALLS[platform.machine()][name]), *map(ctypes.c_long, args))) == -1:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def abstract_bind() -> None:
    """bind() de un extremo de socketpair STREAM a un nombre abstracto al azar (si funcionara, se suelta al cerrar)."""
    first, second = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        first.bind(b"\0diego-os-probe-" + os.urandom(8).hex().encode("ascii"))
    finally:
        first.close()
        second.close()


def _denied(action: object) -> bool:
    """`action` tiene que fallar con EACCES (cualquier otro resultado: sigue abierto)."""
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
    """Comprueba en ESTE proceso que lo pedido está en efecto; LandlockError con lo que quedó abierto. Nada sale de
    la máquina: los intentos van a 127.0.0.1 y se niegan antes de mandar un paquete. probe_ports: además, connect()
    a CADA uno tiene que dar EACCES (los puertos de prueba del gateway: los que una capa de fuera sí permite)."""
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
        raise LandlockError("sigue abierto: " + ", ".join(problems))


def restrict(policy: Policy, *, probe_ports: Iterable[int] = ()) -> int:
    """Aplica la política al proceso actual (y a todo lo que lance después) y la comprueba (verify, con probe_ports).
    Devuelve el ABI. LandlockError si no se puede aplicar COMPLETA o si algo sigue abierto (nada a medias: o se
    aplica todo o el proceso no debe seguir)."""
    if policy.empty:
        raise LandlockError("política vacía")
    if policy.hide and policy.filesystem:
        raise LandlockError("--hide no se combina con --read/--write")
    libc = _libc()
    version = int(libc.syscall(SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0),
                               ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION)))
    if version < 1:
        raise LandlockError(f"Landlock no disponible (abi={version}, errno={ctypes.get_errno()})")
    net = (NET_CONNECT_TCP if policy.connect is not None else 0) | (NET_BIND_TCP if policy.bind is not None else 0)
    if net and version < 4:
        raise LandlockError(f"Landlock de red no disponible (abi={version})")
    scoped = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL if policy.scope else 0
    if scoped and version < 6:
        raise LandlockError(f"Landlock scope no disponible (abi={version})")
    if not single_threaded():
        raise LandlockError("el proceso tiene más de un hilo: Landlock solo restringiría a este")
    program = seccomp_program(policy) if policy.seccomp else b""
    fs_mask = handled_fs(version) if policy.filesystem else (HIDE_RIGHTS if policy.hide else 0)
    attr = _RulesetAttr(fs_mask, net, scoped)
    # Sin scope, el tamaño de siempre (16): mismo comportamiento que antes para tailscaled.
    size = ctypes.sizeof(attr) if scoped else 16
    if not (fs_mask or net or scoped):                    # solo seccomp (p. ej. --no-udp sin nada más)
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise LandlockError(f"PR_SET_NO_NEW_PRIVS falló (errno={ctypes.get_errno()})")
        _install_seccomp(libc, program)
        verify(policy, probe_ports=probe_ports)
        return version
    rules = _open_rules(policy) if policy.filesystem else (_open_hide_rules(policy) if policy.hide else [])
    try:
        fd = int(libc.syscall(SYS_LANDLOCK_CREATE_RULESET, ctypes.byref(attr), ctypes.c_size_t(size),
                              ctypes.c_uint32(0)))
        if fd < 0:
            raise LandlockError(f"landlock_create_ruleset falló (errno={ctypes.get_errno()})")
        try:
            for rule_fd, rights in rules:
                beneath = _path_beneath_attr(rights & fs_mask, rule_fd)
                if libc.syscall(SYS_LANDLOCK_ADD_RULE, ctypes.c_int(fd), ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                                beneath, ctypes.c_uint32(0)) != 0:
                    raise LandlockError(f"landlock_add_rule(ruta) falló (errno={ctypes.get_errno()})")
            for access, ports in ((NET_CONNECT_TCP, policy.connect), (NET_BIND_TCP, policy.bind)):
                for port in sorted(ports or ()):
                    rule = _NetPortAttr(access, port)
                    if libc.syscall(SYS_LANDLOCK_ADD_RULE, ctypes.c_int(fd), ctypes.c_int(LANDLOCK_RULE_NET_PORT),
                                    ctypes.byref(rule), ctypes.c_uint32(0)) != 0:
                        raise LandlockError(f"landlock_add_rule({port}) falló (errno={ctypes.get_errno()})")
            if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                raise LandlockError(f"PR_SET_NO_NEW_PRIVS falló (errno={ctypes.get_errno()})")
            if libc.syscall(SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(fd), ctypes.c_uint32(0)) != 0:
                raise LandlockError(f"landlock_restrict_self falló (errno={ctypes.get_errno()})")
        finally:
            os.close(fd)
    finally:
        for rule_fd, _ in rules:
            os.close(rule_fd)
    if program:
        _install_seccomp(libc, program)
    verify(policy, probe_ports=probe_ports)
    return version


# ------------------------------------------------------------------------------------------------ atestación

ATTEST_FD_ENV = "DIEGO_OS_ATTEST_FD"
ATTEST_NONCE_ENV = "DIEGO_OS_ATTEST_NONCE"
ATTEST_CANARY_ENV = "DIEGO_OS_ATTEST_CANARY"
ATTEST_PROBE_PORTS_ENV = "DIEGO_OS_ATTEST_PROBE_PORTS"
ATTEST_ENV = (ATTEST_FD_ENV, ATTEST_NONCE_ENV, ATTEST_CANARY_ENV, ATTEST_PROBE_PORTS_ENV)
# v2: con los puertos de prueba del gateway (un intento por puerto) y los socketpair de --no-unix-socket. v1: un
# gateway anterior (sin DIEGO_OS_ATTEST_PROBE_PORTS): el reporte de siempre, para no romperlo mientras se despliega.
REPORT_VERSION = 2
LEGACY_REPORT_VERSION = 1
MAX_REPORT_BYTES = 64 * 1024
MAX_PROBE_PORTS = 16
# El archivo que el intento O_CREAT|O_EXCL trataría de crear: junto al canario (el gateway revisa que no exista).
PROBE_SUFFIX = ".probe"
# Lo que cada intento debe recibir ("tcp_connect:<puerto>" usa la fila "tcp_connect"). El gateway tiene SU propia
# tabla (gateway/attest.py); una prueba las compara.
PROBE_DENIALS = {"tcp_connect": ("EACCES",), "canary_read": ("EACCES",), "canary_append": ("EACCES",),
                 "sibling_create": ("EACCES",), "unix_socket": ("EACCES",), "unix_dgram_pair": ("EACCES",),
                 "unix_seqpacket_pair": ("EACCES",), "sysv_shm": ("EACCES",), "sysv_sem": ("EACCES",),
                 "sysv_msg": ("EACCES",), "abstract_bind": ("EACCES",), "scope_signal": ("EPERM",)}
ALLOWED = "ALLOWED"
_NONCE = re.compile(r"[0-9a-f]{32}")
_PORT = re.compile(r"[1-9][0-9]{0,4}")


def policy_json(policy: Policy) -> dict[str, object]:
    """La política como la compara el gateway (lo declarado, no lo que existía: una ruta "-" sigue con su "-")."""
    return {"connect": sorted(policy.connect) if policy.connect is not None else None,
            "bind": sorted(policy.bind) if policy.bind is not None else None,
            "scope": policy.scope, "no_udp": policy.no_udp, "no_unix": policy.no_unix, "no_dbus": policy.no_dbus,
            "read": list(policy.read), "write": list(policy.write)}


def _errno_name(exc: OSError) -> str:
    return errno.errorcode.get(exc.errno or 0, "EUNKNOWN")


def _attempt(action: object) -> str:
    """El errno con que falló `action` (EACCES, EPERM…), ALLOWED si funcionó, ERROR si falló de otra forma."""
    try:
        action()  # type: ignore[operator]
    except OSError as exc:
        return _errno_name(exc)
    except Exception:  # noqa: BLE001 - cualquier otra cosa tampoco es una negación esperada
        return "ERROR"
    return ALLOWED


def parse_probe_ports(text: str, policy: Policy) -> tuple[int, ...]:
    """DIEGO_OS_ATTEST_PROBE_PORTS: "P1,P2,…" (solo dígitos y comas, sin ceros a la izquierda), 1-16 puertos de
    1-65535 sin repetir y ninguno permitido por la política. Si no, PolicyError (quien llama sale con 78)."""
    parts = text.split(",") if len(text) <= 6 * MAX_PROBE_PORTS else []
    if not 0 < len(parts) <= MAX_PROBE_PORTS or not all(_PORT.fullmatch(p) for p in parts):
        raise PolicyError("--attest: puertos de prueba inválidos")
    ports = tuple(int(p) for p in parts)
    if any(p > 65535 for p in ports) or len(set(ports)) != len(ports) or set(ports) & set(policy.connect or ()):
        raise PolicyError("--attest: puertos de prueba inválidos")
    return ports


def helper_probe_ports(ports: tuple[int, ...] | None, helper: Policy) -> tuple[int, ...] | None:
    """Los puertos de prueba del ayudante de --http-get: los del hijo menos los que el ayudante sí puede usar."""
    if ports is None:
        return None
    return tuple(p for p in ports if p not in (helper.connect or ()))


def attest_probes(policy: Policy, canary: str | None, probe_ports: tuple[int, ...] | None = None) -> dict[str, str]:
    """Intentos que la política debe negar, en ESTE proceso (ya restringido). Nada sale de la máquina (127.0.0.1) y
    nada se lee ni se escribe aunque se pudiera: solo se abre y se cierra. probe_ports None = reporte v1 (gateway
    anterior): un solo intento TCP ("tcp_connect") y sin los de v2 (socketpair, SysV IPC, abstract_bind)."""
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
        probes["scope_signal"] = _attempt(lambda: os.kill(os.getppid(), 0))   # 0: solo revisa el permiso
    return probes


def probes_ok(probes: Mapping[str, str]) -> bool:
    return bool(probes) and all(value in PROBE_DENIALS.get(name.partition(":")[0], ())
                                for name, value in probes.items())


class AttestChannel:
    """El descriptor, el nonce, el canario y los puertos de prueba que el gateway pasó por entorno (--attest)."""

    def __init__(self, fd: int, nonce: str, canary: str, probe_ports: tuple[int, ...] | None = None):
        self.fd, self.nonce, self.canary, self.probe_ports = fd, nonce, canary, probe_ports

    @property
    def version(self) -> int:
        return REPORT_VERSION if self.probe_ports is not None else LEGACY_REPORT_VERSION

    @classmethod
    def from_environ(cls, environ: MutableMapping[str, str], policy: Policy | None = None) -> AttestChannel:
        """Quita las variables del entorno (no llegan al proyecto ni a lo que ejecute) y las valida. Falta alguna
        de las tres primeras o algo no sirve → PolicyError (quien llama sale con 78: falla cerrado). Sin
        DIEGO_OS_ATTEST_PROBE_PORTS: reporte v1 (un gateway anterior)."""
        fd_text, nonce, canary, ports_text = (environ.pop(name, None) for name in ATTEST_ENV)
        if fd_text is None or nonce is None or canary is None:
            raise PolicyError("--attest sin el canal del gateway")
        probe_ports = parse_probe_ports(ports_text, policy or Policy()) if ports_text is not None else None
        if not fd_text.isdigit() or len(fd_text) > 6 or int(fd_text) < 3:
            raise PolicyError("--attest: descriptor inválido")
        if not _NONCE.fullmatch(nonce) or not os.path.isabs(canary) or os.path.normpath(canary) != canary:
            raise PolicyError("--attest: nonce o canario inválidos")
        fd = int(fd_text)
        try:
            if not stat.S_ISFIFO(os.fstat(fd).st_mode):
                raise PolicyError("--attest: el descriptor no es un pipe")
            os.set_inheritable(fd, False)                  # nada que se ejecute después lo hereda
        except OSError:
            raise PolicyError("--attest: descriptor inválido") from None
        return cls(fd, nonce, canary, probe_ports)

    def _send(self, body: Mapping[str, object]) -> None:
        report = {"v": self.version, "nonce": self.nonce, "pid": os.getpid(), **body}
        data = (json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        if len(data) > MAX_REPORT_BYTES:
            data = (json.dumps({"v": self.version, "nonce": self.nonce, "pid": os.getpid(), "ok": False,
                                "error": "ReportTooLarge"}) + "\n").encode("ascii")
        fd, self.fd = self.fd, -1
        if fd < 0:
            raise OSError(errno.EBADF, "reporte ya enviado")
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)

    def report(self, abi: int, policy: Policy, probes: Mapping[str, str],
               helper: Mapping[str, object] | None = None, extra: Mapping[str, object] | None = None) -> None:
        """extra: opciones del lanzador que no son de Landlock pero el gateway compara (readonly_stdio.py: --venv,
        --prefetch-secret-tool); van dentro de "policy" solo si están (sin ellas, la política de siempre)."""
        ok = probes_ok(probes) and (helper is None or helper.get("ok") is True)
        self._send({"abi": abi, "policy": {**policy_json(policy), **(extra or {})}, "probes": dict(probes),
                    "helper": dict(helper) if helper is not None else None, "ok": ok})

    def fail(self, exc: BaseException) -> None:
        """Solo la CLASE del error (los mensajes traen rutas); el gateway la muestra solo si es de su lista cerrada
        (las que pueden salir de aquí y de readonly_stdio.py)."""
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
            raise PolicyError("el programa debe ir con ruta absoluta")
        if attest:
            channel = AttestChannel.from_environ(os.environ, policy)
        for name in ATTEST_ENV:                             # sin --attest tampoco pasan al programa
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
            _die("--attest: no se pudo entregar el reporte")
    try:
        os.execve(cmd[0], cmd, child_env(policy, os.environ))
    except OSError as exc:
        _die(f"no se pudo ejecutar {cmd[0]} (errno={exc.errno})")


if __name__ == "__main__":
    main(sys.argv[1:])
