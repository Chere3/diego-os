"""Atestación de solo lectura del LADO DEL BACKEND: lo que gateway_status llama `attested_read_only`.

`attested_read_only` es true SOLO si cada mecanismo configurado para ese servidor (`attestation = [...]` en
deploy/gateway.toml) pasó sus comprobaciones y sigue fresco (`attestation_max_age_seconds`, 900 s por omisión). Un
servidor sin mecanismo da false con reason "no_backend_mechanism": que alguien haya escrito un motivo en la config
no prueba nada. `attest_read_only` (ahora `annotation_override` en el estado) sigue siendo SOLO la excepción de
policy.py para herramientas sin anotaciones; no cambia por esto.

Registro CERRADO de mecanismos (MECHANISMS): un nombre desconocido invalida la config. Implementados: "launcher",
"imap-proxy" (el proxy IMAP de solo lectura de proton, por un socketpair del gateway; ver ImapProxyMechanism) y
"external-file" (un verificador fuera de banda deja un JSON fresco que el gateway valida; money; ver
ExternalFileMechanism). Cada mecanismo es una clase (Mechanism) con validate(cfg) (al cargar la config), spawn_hook()
(si necesita hablar con el hijo al lanzarlo; si no, None), outcome(), refresh() (comprobaciones baratas cuando el
resultado ya es viejo) y, opcionales, due() (quiere refresh() aunque no esté viejo), bearer_read(id) (el gateway leyó
el bearer de un servidor HTTP: solo su id numérico) y close(). Attestation los junta: el estado es el PEOR de todos.

Mecanismo "launcher" (hijos stdio lanzados por deploy/launchers/landlock_exec.py o readonly_stdio.py con --attest):
0. Raíz de confianza: Landlock no deja huella en /proc, así que todo lo que el gateway no ve desde fuera lo reporta
   código del hijo. Eso solo vale si el LANZADOR es el primer código no-root que corre en el proceso. Por eso
   validate() exige `<intérprete> -I -S <lanzador>`: -S = ni site, ni .pth, ni sitecustomize/usercustomize (los de un
   venv corren con -I y sin -S, ANTES del lanzador, y podrían falsificar un reporte perfecto: NoNewPrivs + un filtro
   seccomp que todo lo permite + el JSON); e intérprete de root: su ruta tal cual y su realpath, y cada carpeta que
   los contiene hasta /, de root y sin escritura para grupo ni otros (os.lstat/os.stat; cualquier error = inválido).
   Dentro de un user namespace donde root no está mapeado (el unit remoto) root se ve como overflowuid: ahí se acepta
   ese uid, que también es el de cualquier uid no mapeado (p. ej. un subuid de diego, alcanzable solo con una shell
   de diego, límite ya aceptado). El venv del proyecto entra DESPUÉS (readonly_stdio.py --venv, bajo la capa). Lo
   que sigue siendo de confianza: el intérprete y la biblioteca estándar (root) y los archivos de deploy/launchers
   (los mismos de este gateway).
1. Antes de cada hijo (StdioTransport.spawn_hook): un pipe (el extremo de escritura solo lo hereda ese hijo, por
   pass_fds), un nonce nuevo y un CANARIO (32 bytes al azar, 0600) en una carpeta del gateway que el hijo no puede
   leer (<carpeta del caché de esquemas>/attest: ~/.cache/diego-os-remote/attest dentro del unit, escribible por su
   CacheDirectory y legible después de confine(); ~/.cache/diego-os/attest bajo el diego-os-mcp de Hermes), y los
   PUERTOS DE PRUEBA: los TCP que este proceso puede alcanzar (los de su config y Postgres; probe_ports, con una lista
   fija de respaldo) menos los que el hijo declara, como mucho 16. Se le pasan SOLO por entorno
   (DIEGO_OS_ATTEST_FD/NONCE/CANARY/PROBE_PORTS): argv queda idéntico a `command`. Un connect() a un puerto que una
   capa de FUERA ya niega (dentro del unit, casi todos) daría EACCES aunque el hijo no tuviera capa propia: por eso
   se prueban justo los que el gateway sí alcanza.
2. El lanzador se restringe, prueba lo que su política debe negar y escribe UN reporte JSON antes de importar o
   ejecutar el proyecto (ver landlock_exec.py, "Atestación"). Quita las tres variables de os.environ, pero
   readonly_stdio.py no hace execve: siguen en /proc/self/environ (la memoria inicial del proceso). No importa: cuando
   el proyecto corre, el reporte ya se entregó y el descriptor está cerrado (el nonce ya no sirve para nada) y el
   canario sigue ilegible para él. landlock_exec.py ejecuta el programa sin ellas.
3. El gateway, sin creerle al reporte por sí solo, exige TODO esto (falla cerrado ante cualquier excepción):
   - el reporte llegó antes de la mitad de timeout_seconds (la otra mitad es para initialize), pesa <= 64 KiB,
     v == 2, el nonce coincide y pid == Popen.pid;
   - abi >= 6; la política reportada == la que el gateway deriva del MISMO `command` con el parser del lanzador
     (con --venv y --prefetch-secret-tool de readonly_stdio.py);
   - cada intento recibió la negación esperada (DENIALS; ALLOWED o cualquier otro errno = falla), con EXACTAMENTE un
     "tcp_connect:<puerto>" por puerto de prueba enviado, y el lanzador dice ok; el canario sigue igual (contenido,
     inodo y mtime) y el archivo de prueba de al lado no existe;
   - la política tiene --no-unix-socket: si no, falla con reason "child_unix_unconfined" (sin él, un hijo comprometido
     llega por ruta al bus de sesión real y a ~/.hermes/gateway.sock bajo el diego-os-mcp de Hermes, que no tiene
     sandbox de montajes);
   - desde fuera, /proc/<pid>/status: NoNewPrivs 1, Seccomp 2 y Seccomp_filters == los del hilo del gateway que lo
     lanzó + 1 por capa del lanzador (se calcula de la política); realpath(/proc/<pid>/exe) == realpath(command[0])
     y /proc/<pid>/cmdline == command (landlock_exec.py hace execve: también vale el programa de después de "--",
     con su intérprete si es un script "#!");
   - con --http-get, el ayudante igual: su política == http_helper_policy(puertos), sus intentos negados (los puertos
     de prueba menos los suyos), y por /proc NoNewPrivs/Seccomp/filtros, exe y cmdline del hijo, y PPid == el hijo.
   El resultado se guarda con (pid, starttime de /proc/<pid>/stat). Si tiene más de attestation_max_age_seconds,
   antes de una llamada (y en gateway_status/tools/list) se repiten las comprobaciones baratas desde fuera (mismo
   pid y starttime, NoNewPrivs/Seccomp/filtros, exe, cmdline; el ayudante vivo con su PPid). Cada hijo relanzado se
   atestigua desde cero.
4. require_attestation = true: si falla o venció sin poder renovarse, el namespace no publica nada (excluded
   "attestation_failed"), el hijo se mata y cada llamada devuelve source_unavailable con reason
   "attestation_failed". Sin require_attestation el servidor sigue como antes y el estado lo dice con honestidad.

Mecanismo "imap-proxy" (proton; exige también "launcher", que atestigua que el hijo no tiene TCP):
1. Config: imap_proxy = {upstream = "<IP de loopback>:<puerto>", ca_file = "<ruta absoluta>"}, el comando pasa por
   readonly_stdio.py con --connect-tcp none (y sin --http-get).
2. UN ImapReadOnlyProxy por servidor, creado al primer spawn (su hilo asyncio nace con el primer new_channel(): en el
   remoto, después de confine()). Cada hijo recibe un canal NUEVO: el fd va SOLO por entorno (DIEGO_OS_IMAP_CHANNEL_FD)
   y pass_fds, argv sigue idéntico a `command`; el padre cierra su copia siempre después del Popen (haya funcionado o
   no) y recuerda el canal ACTUAL. Al cerrarse el hijo (o si no llegó a lanzarse), close_channel.
3. outcome() es EN VIVO, de channel_report(canal actual): ok solo si la prueba que juzgó el proxy pasó, el TLS hacia
   el Bridge quedó fijado y no hubo anomalías (un comando prohibido fuera de la prueba = hijo comprometido: falla;
   con require_attestation el hijo se mata y el siguiente uso lo relanza y atestigua desde cero). Motivos:
   not_checked_yet, no_child_probe, probe_failed, upstream_tls_failed, unknown_channel, check_failed:anomalies. Las
   comprobaciones solo muestran contadores, booleanos y nombres de clase. La falla del último hijo se queda hasta que
   se lance otro.
4. La primera negativa de cada verbo fuera de la prueba se sella en la bitácora del gateway como
   "<namespace>.imap_refused:<VERBO>" (resultado "refused"; vocabulario fijo; nunca argumentos ni buzones) por un
   relevo no bloqueante (store.AuditRelay): el callback corre en el hilo del proxy. Las repetidas de ese verbo en el
   mismo canal se cuentan y salen en UN registro al cerrarse el canal (resultado "repeated:<n>").

Mecanismo "external-file" (money; solo HTTP): attestation_file (ruta absoluta) y attestation_layers (subconjunto no
vacío de token_scope/database; binding va siempre). Hasta que el gateway lee el bearer, pending (not_checked_yet);
luego se queda SOLO con el id numérico del token Sanctum ("<id>|…", nunca el secreto) y valida el archivo con
attest_file.load_external_attestation (endpoint = url de la config, ese id, las capas, max_age =
attestation_max_age_seconds). Se relee cada EXTERNAL_FILE_RELOAD_SECONDS (due) y al vencer. La edad es la del
archivo (checked_at del verificador). Del archivo solo se muestran nombres de capa y motivos de un vocabulario cerrado.

Lo que el estado muestra nunca trae secretos ni valores de entorno: nombres de comprobaciones, errno, números de
/proc y "match"/"mismatch". Lo que reporta el hijo (o un archivo externo) se muestra solo si cabe en un vocabulario
CERRADO: un errno de errno.errorcode (o ALLOWED/ERROR/EUNKNOWN), si no "invalid"; la clase de error de una lista fija
(RESTRICT_ERRORS: las que pueden salir de los lanzadores), si no "other"; pid y abi solo en rango. Un hijo
comprometido no puede meter texto en gateway_status.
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

# Registro cerrado. Agregar un mecanismo = una clase aquí + su nombre en MECHANISMS (y sacarlo de PLANNED, donde se
# reservan nombres que todavía invalidan la config con "not implemented yet").
PLANNED_MECHANISMS: tuple[str, ...] = ()
DEFAULT_MAX_AGE_SECONDS = 900
MAX_AGE_RANGE = (60, 86400)

LAUNCHERS = {"landlock_exec.py": "landlock_exec", "readonly_stdio.py": "readonly_stdio"}
# Lo único que puede ir entre el intérprete y el lanzador en `command` (p. ej. "-I -S -B -W ignore").
INTERPRETER_FLAGS = frozenset({"-I", "-S", "-B", "-E", "-s", "-u"})
INTERPRETER_VALUE_FLAGS = frozenset({"-W", "-X"})
# Con atestación, obligatorias: -I (sin PYTHON*, sin el cwd ni la carpeta del script en sys.path) y -S (sin site: ni
# .pth ni sitecustomize antes del lanzador). Ver el punto 0 del docstring.
REQUIRED_INTERPRETER_FLAGS = ("-I", "-S")
# Con atestación: -X nunca (-X pycache_prefix=<carpeta de diego> carga bytecode ajeno de la stdlib antes del
# lanzador) y -W solo con una acción sola (con "::modulo.Clase" el intérprete importa ese módulo antes del lanzador).
REFUSED_INTERPRETER_FLAGS = frozenset({"-X"})
WARNING_ACTIONS = frozenset({"default", "error", "ignore", "always", "all", "module", "once"})
# El intérprete atestiguado es CPython 3 del sistema (su realpath): no otro binario de root que acepte "-I -S".
_PYTHON_NAME = re.compile(r"python3(\.[0-9]{1,2})?")
ATTEST_FD_ENV = "DIEGO_OS_ATTEST_FD"
ATTEST_NONCE_ENV = "DIEGO_OS_ATTEST_NONCE"
ATTEST_CANARY_ENV = "DIEGO_OS_ATTEST_CANARY"
ATTEST_PROBE_PORTS_ENV = "DIEGO_OS_ATTEST_PROBE_PORTS"
REPORT_VERSION = 2
MAX_REPORT_BYTES = 64 * 1024
MIN_ABI = 6
PROBE_SUFFIX = ".probe"
# Puertos de prueba: los que el gateway alcanza (config + Postgres) y, de respaldo, estos (los del deploy: Bridge
# IMAP/SMTP, Hermes, Postgres, Alexa, los dos del remoto y Money). Siempre menos los del hijo; como mucho 16.
FALLBACK_PROBE_PORTS = (1143, 1025, 8642, 8644, 15432, 18787, 18798, 18799, 18881, 18882)
MAX_PROBE_PORTS = 16
TCP_PROBE = "tcp_connect"
# Tabla PROPIA del gateway (escrita aparte de la del lanzador; tests/test_attestation.py las compara).
# "tcp_connect:<puerto>" usa la fila "tcp_connect".
DENIALS: dict[str, frozenset[str]] = {
    TCP_PROBE: frozenset({"EACCES"}), "canary_read": frozenset({"EACCES"}),
    "canary_append": frozenset({"EACCES"}), "sibling_create": frozenset({"EACCES"}),
    "unix_socket": frozenset({"EACCES"}), "unix_dgram_pair": frozenset({"EACCES"}),
    "unix_seqpacket_pair": frozenset({"EACCES"}), "sysv_shm": frozenset({"EACCES"}),
    "sysv_sem": frozenset({"EACCES"}), "sysv_msg": frozenset({"EACCES"}),
    "abstract_bind": frozenset({"EACCES"}), "scope_signal": frozenset({"EPERM"}),
}
# Vocabulario CERRADO de lo que el hijo reporta y el estado muestra.
ERRNO_NAMES = frozenset(errno.errorcode.values()) | {"ALLOWED", "ERROR", "EUNKNOWN"}
# Las clases que AttestChannel.fail/_send pueden reportar (landlock_exec.py y readonly_stdio.py).
RESTRICT_ERRORS = frozenset({"LandlockError", "PolicyError", "HelperError", "ReportTooLarge", "SecretPrefetchError",
                             "VenvError"})
MAX_PID = 1 << 22                                   # pid_max más grande que admite Linux
MAX_SHOWN_ABI = 64
UNIX_UNCONFINED = "child_unix_unconfined"
# Solo para nombres de clase que produce el GATEWAY (proxy IMAP, loader del archivo externo, excepciones propias).
_CLASS_SHOWN = re.compile(r"[A-Za-z][A-Za-z0-9]{0,39}")
CANARY_BYTES = 32
REPORT_TIMEOUT_FRACTION = 0.5           # del timeout_seconds del servidor (el resto: initialize)
IDENTITY_TRIES = 25                     # x 20 ms: lo que tarda un execve en asentarse

STATE_NONE, STATE_PENDING, STATE_OK, STATE_STALE, STATE_FAILED = "none", "pending", "ok", "stale", "failed"
_SEVERITY = {STATE_OK: 0, STATE_PENDING: 1, STATE_STALE: 2, STATE_FAILED: 3}


class SpecError(ValueError):
    """Config de atestación inválida (config.py la convierte en ConfigError). Sin valores de secretos."""


# ------------------------------------------------------------------------------------------------ comando → política

@dataclass(frozen=True)
class LauncherSpec:
    kind: str                       # "landlock_exec" | "readonly_stdio"
    attest: bool
    policy: Any                     # landlock_exec.Policy
    http_get: tuple[str, ...] = ()
    target: tuple[str, ...] = ()    # landlock_exec: el programa de después de "--"; readonly_stdio: (módulo,)
    flags: tuple[str, ...] = ()     # las opciones sueltas del intérprete (sin los valores de -W/-X)
    extra: tuple[tuple[str, Any], ...] = ()   # readonly_stdio.launcher_json: --venv, --prefetch-secret-tool
    launcher: str = ""              # la ruta del lanzador tal cual está en `command`
    values: tuple[tuple[str, str], ...] = ()  # (-W|-X, valor), en orden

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
        """Filtros seccomp que agrega el lanzador (uno por restrict() con algo que filtrar)."""
        return 1 if self.policy.seccomp else 0


def launcher_spec(command: Sequence[str]) -> LauncherSpec | None:
    """Lo que el lanzador de `command` va a aplicar, con SU parser. None si el comando no corre un lanzador (el
    intérprete, solo opciones de INTERPRETER_FLAGS y luego landlock_exec.py o readonly_stdio.py con ruta absoluta);
    SpecError si lo corre con opciones inválidas."""
    args = list(command)
    i = 1
    standalone: list[str] = []       # "-W -I" no es -I: es el valor de -W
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
    except ValueError:                           # PolicyError del lanzador incluida (no se muestra su texto)
        raise SpecError(f"{kind}: invalid launcher options") from None


def _trusted_uids(proc: Path = Path("/proc")) -> frozenset[int]:
    """Cómo se ve root desde ESTE espacio de usuarios: 0 sin user namespace; el uid de adentro si root está mapeado;
    el overflowuid si no lo está (el unit remoto). ValueError si no se puede saber (falla cerrado)."""
    try:
        for line in (proc / "self" / "uid_map").read_text(encoding="ascii").splitlines():
            inside, outside, count = (int(x) for x in line.split())
            if outside <= 0 < outside + count:
                return frozenset({inside - outside})
        return frozenset({int((proc / "sys" / "kernel" / "overflowuid").read_text(encoding="ascii").strip())})
    except (OSError, ValueError) as exc:
        raise ValueError(type(exc).__name__) from None


def _chain(path: str) -> list[str]:
    """/a/b/c → ["/", "/a", "/a/b", "/a/b/c"] (sin resolver nada)."""
    out, current = ["/"], "/"
    for part in [p for p in path.split("/") if p]:
        current = os.path.join(current, part)
        out.append(current)
    return out


def interpreter_problem(path: str, *, proc: Path = Path("/proc")) -> str | None:
    """None si `path` es un intérprete de root: la ruta tal cual (lstat de cada componente: los symlinks solo por su
    dueño) y su realpath (stat de cada componente, el último un archivo regular), con cada componente de root y sin
    escritura para grupo ni otros, y que sea CPython 3 (el realpath se llama python3 o python3.N). Si no, un motivo
    corto (sin rutas). Cualquier error = problema (falla cerrado)."""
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
    """Las carpetas de lanzadores en las que confía ESTE gateway: solo la de su propio código (landlock.LAUNCHERS_DIR,
    resuelta), la misma de donde carga el parser de los lanzadores. Desde otra copia del repo (p. ej. un worktree), la
    de esa copia."""
    return frozenset({os.path.realpath(landlock.LAUNCHERS_DIR)})


def launcher_problem(path: str) -> str | None:
    """None si el lanzador de `command`, tal cual (sin symlink desde otra carpeta) y resuelto (realpath), es un
    archivo regular con el MISMO nombre dentro de trusted_launcher_dirs(): una copia o un symlink en la carpeta del
    proyecto no sirven. Si no, un motivo corto (sin rutas). Cualquier error = problema (falla cerrado)."""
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
    """None si las opciones con valor del intérprete no corren nada antes del lanzador: sin -X y cada -W con una
    acción sola (sin "::módulo"). Si no, un motivo corto."""
    for flag, value in spec.values:
        if flag in REFUSED_INTERPRETER_FLAGS:
            return f"{flag} is refused (it can load code that is not root's before the launcher)"
        if flag == "-W" and value not in WARNING_ACTIONS:
            return "-W takes only an action (with a category it imports a module before the launcher)"
    return None


def known_tcp_ports(servers: Iterable[ServerConfig], *, strict: bool = False) -> frozenset[int]:
    """Puertos TCP que el proceso del gateway alcanza según su config: el de la URL de cada remoto HTTP encendido,
    los que cada hijo stdio declara (--connect-tcp y --http-get) y el upstream de cada imap_proxy. Lo usan los
    puertos de prueba (probe_ports) y remote/server.runtime_tcp_ports (strict: opciones de puertos inválidas
    levantan ValueError; si no, ese hijo no suma nada y fallará en su propio lanzador)."""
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
    """Los puertos de prueba de un hijo: `known` (ordenados) y luego FALLBACK_PROBE_PORTS, sin los de `connect`, como
    mucho MAX_PROBE_PORTS. Nunca vacío: si todo está permitido, el primer puerto que no lo esté."""
    allowed = frozenset(connect or ())
    ordered = dict.fromkeys([*sorted(p for p in known if 0 < p < 65536), *FALLBACK_PROBE_PORTS])
    ports = [p for p in ordered if p not in allowed][:MAX_PROBE_PORTS]
    if not ports:
        ports = [next(p for p in range(1, 65536) if p not in allowed)]
    return tuple(ports)


def expected_probes(policy: Any, ports: Sequence[int] = ()) -> frozenset[str]:
    """Los intentos que un lanzador con --attest hace para esta política (siempre recibe canario): uno por puerto de
    prueba ("tcp_connect:<puerto>") y, con --no-unix-socket, los de socketpair, SysV IPC y (con --bind-tcp none)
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
    """Los puertos de prueba del ayudante: los del hijo menos los que el ayudante sí puede usar (como el lanzador)."""
    return tuple(p for p in ports if p not in (helper_policy.connect or ()))


# ------------------------------------------------------------------------------------------------ resultados

@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    observed: Any = None

    def as_dict(self, prefix: str = "") -> dict[str, Any]:
        return {"name": f"{prefix}{self.name}", "ok": self.ok, "observed": self.observed}


@dataclass(frozen=True)
class Outcome:
    state: str                       # pending | ok | failed (stale lo decide la edad)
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
    """Solo un nombre de errno.errorcode (o ALLOWED/ERROR/EUNKNOWN); cualquier otra cosa, "invalid"."""
    if value is None:
        return "missing"
    return value if isinstance(value, str) and value in ERRNO_NAMES else "invalid"


def _shown_error_class(value: Any) -> str:
    """La clase de error del lanzador, solo de RESTRICT_ERRORS; cualquier otra cosa, "other"."""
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
    """Lo que se comprueba del reporte en sí (puro: sin /proc ni archivos). ports: los puertos de prueba que el
    gateway le pasó a ESTE hijo."""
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
    if "error" in report:                        # restrict() (o el ayudante) falló en el lanzador: salió con 78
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
    """stat (estado, PPid, starttime: campo 22) y status. None si el proceso ya no existe."""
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
    """Los filtros seccomp del HILO que llama (los que hereda un hijo que este hilo lance)."""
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
    """El intérprete (y su argumento opcional) de un script "#!" como lo arma Linux; None si no es script."""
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
    """(exe real, cmdline) que puede tener el hijo: el comando tal cual y, si el lanzador hace execve
    (landlock_exec.py), el programa de después de "--" (con su intérprete si es un script)."""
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
    """(exe, cmdline) leídos de forma consistente: cmdline (no vacío) y exe iguales antes y después. Un execve a la
    mitad (landlock_exec.py ejecuta el programa justo después de entregar el reporte; mientras el kernel arma la
    memoria nueva, cmdline se lee vacío) se reintenta. None si no se pueden leer o nunca se estabilizan."""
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
    filters: int | None                 # Seccomp_filters esperados
    identities: tuple[Identity, ...]
    ppid: int | None = None
    starttime: int | None = None        # al re-comprobar: el mismo proceso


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


# ------------------------------------------------------------------------------------------------ canario y pipe

class Canary:
    """32 bytes al azar en un archivo 0600 recién creado, en una carpeta del gateway que el hijo no lee."""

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
    """Todo lo que llegue por el pipe hasta EOF: (datos, None) o (None, "timeout" | "too_large")."""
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


# ------------------------------------------------------------------------------------------------ mecanismos

def _now_iso() -> str:
    return datetime.now(dos_config.TZ).isoformat(timespec="seconds")


def _wall_now() -> datetime:
    return datetime.now(dos_config.TZ)


def _class_name(exc: BaseException) -> str:
    name = type(exc).__name__
    return name if _CLASS_SHOWN.fullmatch(name) else "Error"


# (herramienta, resultado) hacia la bitácora sellada del gateway (store.AuditRelay: nunca bloquea ni levanta).
AuditSink = Callable[[str, str], None]


class Mechanism:
    """Interfaz de un mecanismo del registro. validate/outcome son obligatorios; lo demás tiene un valor por omisión.

    Todos se construyen igual: Mechanism(cfg, canary_dir=…, clock=…, proc_root=…, audit=…, wall=…, known_ports=…)."""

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
        """Comprobaciones baratas cuando el resultado ya es viejo (o due()). Por omisión, nada."""

    def due(self) -> bool:
        """True si quiere refresh() aunque su resultado no esté viejo (releer un archivo, cortar un hijo que falló)."""
        return False

    def bearer_read(self, token_id: int | None, *, token_sha256: str | None = None) -> None:
        """El gateway leyó el bearer de este servidor HTTP: solo su id numérico o sha256 (nunca el secreto)."""

    def close(self) -> None:
        """Libera lo suyo (hilos, proxies) al cerrar el servidor."""


@dataclass
class _Facts:
    """Lo que se re-comprueba barato: el hijo (y su ayudante) que pasó la atestación completa."""
    child: ProcExpect
    helper: ProcExpect | None = None


class LauncherAttestation(Mechanism):
    """Mecanismo "launcher": ver el docstring del módulo."""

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
        # La raíz de confianza (punto 0 del docstring): nada que no sea de root corre antes del lanzador.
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
        # Los puertos de prueba de ESTE hijo (los mismos en cada relanzamiento): ver probe_ports.
        self.probe_ports: tuple[int, ...] = probe_ports(self._spec.policy.connect if self._spec else None,
                                                        known_ports)

    # --- estado ---

    def outcome(self) -> Outcome:
        with self._lock:
            return self._outcome

    def _set(self, outcome: Outcome, facts: _Facts | None, generation: int | None = None) -> None:
        with self._lock:
            if generation is not None and generation != self._generation:
                return                                   # resultado de un hijo que ya no es el actual
            self._outcome, self._facts = outcome, facts

    # --- spawn hook (StdioTransport) ---

    def spawn_hook(self) -> LauncherAttestation:
        return self

    def prepare(self) -> _Spawn:
        """Pipe, nonce y canario para el próximo hijo. Si no se pueden armar (carpeta del canario imposible, sin
        descriptores…), el hijo no se lanza: sin el canal, su lanzador con --attest saldría con 78 de todos modos."""
        with self._lock:
            self._generation += 1
            generation = self._generation
        fds: list[int] = []
        try:
            fds = list(os.pipe())                        # los dos con O_CLOEXEC; solo el hijo hereda el de escritura
            canary = Canary(self._canary_dir)
        except Exception as exc:  # noqa: BLE001 - se registra como falla de la atestación (falla cerrado)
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
            os.close(spawn.write_fd)                     # sin esta copia, EOF llega cuando el hijo cierra la suya
            spawn.write_fd = -1
            raw, error = read_report(spawn.read_fd, max(1.0, self.cfg.timeout_seconds * REPORT_TIMEOUT_FRACTION))
            checks, facts = self._evaluate(raw, error, spawn, proc.pid)
        except Exception as exc:  # noqa: BLE001 - cualquier falla al verificar = no atestiguado (falla cerrado)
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
        # Sin --no-unix-socket el hijo llega por ruta a sockets que Landlock no ve (el bus de sesión real, el control
        # de Hermes bajo su diego-os-mcp): nunca atestiguado (reason child_unix_unconfined).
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
        """El transporte cerró a ESTE hijo: si estaba atestiguado, ya no hay nada atestiguado corriendo. Un
        resultado fallido se queda (sigue bloqueando hasta que un hijo nuevo pase)."""
        with self._lock:
            if generation == self._generation and self._outcome.state == STATE_OK:
                self._outcome, self._facts = NOT_RUNNING, None

    # --- re-comprobación barata ---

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
        except Exception as exc:  # noqa: BLE001 - una falla al re-comprobar es una falla (nunca "no corre")
            checks = [Check("internal", False, type(exc).__name__)]
        if checks[0].name == "process" and checks[0].observed == "exited":
            self._set(NOT_RUNNING, None, generation)     # el hijo ya no existe: se relanzará y atestiguará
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
    """Lo preparado para UN hijo (mcp_client.PreparedSpawn)."""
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

# Igual a imap_channel.ENV_CHANNEL_FD (deploy/launchers; un test exige que sean iguales).
IMAP_CHANNEL_ENV = "DIEGO_OS_IMAP_CHANNEL_FD"
IMAP_AUDIT_EVENTS = frozenset({"imap_refused", "imap_refused_repeated"})
MAX_REPEATS_SHOWN = 10**9
# VERBO del vocabulario fijo del proxy ("UID STORE", "UNKNOWN", "MALFORMED"…); en la bitácora, con "_".
_VERB_SHOWN = re.compile(r"[A-Z]{1,20}(?: [A-Z]{1,20})?")


def _count(report: Mapping[str, Any], key: str) -> int | str:
    value = report.get(key)
    return value if type(value) is int and value >= 0 else "invalid"


def imap_outcome(report: Mapping[str, Any], *, at: str, mono: float) -> Outcome:
    """El resultado del canal ACTUAL a partir de channel_report (puro). Solo contadores, booleanos y clases."""
    unknown = report.get("last_error_class") == "UnknownChannel" and report.get("channel_open") is False
    channel_open = report.get("channel_open") is True
    probe_ok = report.get("probe_ok") is True
    tls = report.get("upstream_tls_pinned") is True
    probed = report.get("checked_at") is not None              # el proxy ya juzgó la prueba de este canal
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
        Check("refusals", type(refusals) is int, refusals),     # cada negativa también es una anomalía
        Check("last_error_class", True, shown_error),
    )
    if unknown:
        state, reason = STATE_FAILED, "unknown_channel"
    elif not probed:
        # Sin prueba todavía: pendiente mientras el canal siga abierto (el hijo la hace antes de importar el
        # proyecto); un canal cerrado sin prueba es un hijo que nunca la hizo.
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
    """Mecanismo "imap-proxy": ver el docstring del módulo."""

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
        self._cid: str | None = None                    # canal del hijo ACTUAL
        self._generation = 0
        self._kept: Outcome | None = None               # la falla del último hijo (hasta que se lance otro)
        self._spawned = False
        try:
            self.validate(cfg)
            self._valid = True
        except SpecError:
            self._valid = False

    # --- estado ---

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
        except Exception as exc:  # noqa: BLE001 - no poder leer el canal = falla (falla cerrado)
            return Outcome.from_checks([Check("internal", False, _class_name(exc))], at=_now_iso(), mono=mono)

    def due(self) -> bool:
        """Con require_attestation, un hijo vivo cuyo canal ya falló (p. ej. una anomalía) se corta en el próximo
        tools/list o gateway_status, no solo en la próxima llamada."""
        with self._lock:
            current = self._cid is not None
        return self.required and current and self.outcome().state == STATE_FAILED

    # --- spawn hook (StdioTransport) ---

    def spawn_hook(self) -> ImapProxyMechanism:
        return self

    def _proxy_instance(self) -> ImapReadOnlyProxy:
        """El proxy se crea al primer spawn (su hilo, al primer new_channel(): en el remoto, después de confine())."""
        upstream = self.cfg.imap_proxy
        if upstream is None:
            raise SpecError("imap_proxy missing")
        with self._lock:
            if self._proxy is None:
                self._proxy = ImapReadOnlyProxy((upstream.host, upstream.port), ca_file=upstream.ca_file,
                                                server_hostname=upstream.host, audit=self._audit_refused)
            return self._proxy

    def prepare(self) -> _ImapSpawn:
        """Un canal NUEVO para el próximo hijo. Si no se puede (proxy imposible, sin descriptores…), el hijo no se
        lanza: sin canal su lanzador no llegaría al Bridge (y sin TCP propio no tiene otro camino)."""
        try:
            if not self._valid:
                raise SpecError("invalid imap-proxy config")
            cid, fd = self._proxy_instance().new_channel()
        except Exception as exc:  # noqa: BLE001 - se registra como falla de la atestación (falla cerrado)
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
        """El hijo de ESE canal se cerró (o no llegó a lanzarse): se olvida el canal. Si era el actual y su resultado
        era una falla, la falla se queda (sigue bloqueando hasta que un hijo nuevo se lance y pase)."""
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
        """Callback del proxy (corre en SU hilo): solo encola en el relevo de la bitácora; nunca bloquea.
        ("imap_refused", VERBO) → resultado "refused"; ("imap_refused_repeated", VERBO, n) → "repeated:<n>" (las n
        negativas más de ese verbo en ese canal, en un solo registro). Mismo nombre de herramienta en los dos."""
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
    """Lo preparado para UN hijo: el extremo del hijo del canal de control (mcp_client.PreparedSpawn)."""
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
        """La copia del PADRE se cierra siempre, una sola vez (si se quedara, el proxy no vería EOF cuando el hijo
        muere; si se cerrara dos veces, podría cerrar un descriptor ajeno que reusó el número)."""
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
EXTERNAL_FILE_LAYERS = MONEY_EXTERNAL_LAYERS + TEAMS_EXTERNAL_LAYERS  # las que se pueden exigir; "binding" va siempre
EXTERNAL_FILE_RELOAD_SECONDS = 60.0
# Motivos del loader que se muestran tal cual; los demás se resumen (nunca texto del archivo).
_EXTERNAL_REASONS = frozenset({
    "ok", "missing", "unreadable", "not_regular_file", "bad_owner", "bad_permissions", "too_large", "malformed_json",
    "unsupported_verifier_version", "inconsistent_layers", "endpoint_mismatch", "token_id_mismatch",
    "token_sha256_mismatch", "from_future", "stale"})
_SANCTUM_ID = re.compile(r"[1-9][0-9]{0,18}")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def bearer_token_id(token: Any) -> int | None:
    """El id de un token Sanctum "<id>|<secreto>" (como attest_money.token_id_from_bearer). Solo el entero: el resto
    del token no sale de aquí. None si no tiene esa forma."""
    if not isinstance(token, str):
        return None
    prefix, sep, rest = token.strip().partition("|")
    if not sep or not rest or not _SANCTUM_ID.fullmatch(prefix):
        return None
    return int(prefix)


def bearer_token_sha256(token: Any) -> str | None:
    """SHA-256 hex digest del bearer (una sola vía; nunca expone el secreto). None si el token está vacío."""
    if not isinstance(token, str):
        return None
    clean = token.strip()
    if not clean:
        return None
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()


def external_file_reason(reason: Any) -> str:
    """El motivo del loader en un vocabulario cerrado."""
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
    """El motivo de una capa (texto libre del verificador) en un vocabulario cerrado."""
    if ok:
        return "ok"
    if isinstance(reason, str) and reason.startswith("not_enforced"):
        return "not_enforced"
    if reason == "no checks ran":
        return "no_checks"
    return "failed"


def _shown_time(value: Any) -> str | None:
    """checked_at del archivo, vuelto a escribir por el gateway (nunca el texto tal cual)."""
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
    """El resultado de load_external_attestation como comprobaciones del gateway (puro): "file" (el archivo y su
    vínculo: endpoint, token, frescura…) y una por capa exigida (binding siempre). La edad es la del archivo."""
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
            checks.append(Check(name, False, "missing"))            # el archivo pasó pero falta la capa
    if not loader_ok and all(c.ok for c in checks):
        checks.append(Check("loader", False, "not_ok"))              # nunca ok sin el visto bueno del loader
    age = result.get("age_seconds")
    age = age if type(age) is int and age >= 0 else None
    at = _shown_time(result.get("checked_at")) or _now_iso()
    return Outcome.from_checks(checks, at=at, mono=mono - age if age is not None else mono)


class ExternalFileMechanism(Mechanism):
    """Mecanismo "external-file": ver el docstring del módulo."""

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
        self._bound = False                       # ya se leyó el bearer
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
            return                                # sin bearer leído: pending (not_checked_yet)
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
            elif token_id is None:                # un bearer sin id Sanctum no se puede ligar a ningún archivo money
                outcome = Outcome.from_checks([Check("token_id", False, "unknown")], at=_now_iso(), mono=mono)
            else:
                result = attest_file.load_external_attestation(
                    self.cfg.attestation_file or "", expected_endpoint=self.cfg.url or "",
                    expected_token_id=token_id, required_layers=list(self.cfg.attestation_layers),
                    max_age_seconds=self.cfg.attestation_max_age_seconds, now=self._wall())
                outcome = external_file_outcome(result, self.cfg.attestation_layers, mono=mono)
        except Exception as exc:  # noqa: BLE001 - cualquier falla al validar = no atestiguado (falla cerrado)
            outcome = Outcome.from_checks([Check("internal", False, _class_name(exc))], at=_now_iso(), mono=mono)
        with self._lock:
            self._outcome, self._loaded = outcome, mono


MECHANISMS: dict[str, type[Mechanism]] = {
    "launcher": LauncherAttestation, "imap-proxy": ImapProxyMechanism, "external-file": ExternalFileMechanism}


def validate(cfg: ServerConfig) -> None:
    """Al cargar la config: nombres del registro cerrado y lo que cada mecanismo exige. SpecError si no."""
    for name in cfg.attestation:
        if name in PLANNED_MECHANISMS:
            raise SpecError(f"attestation mechanism {name!r} is not implemented yet")
        if name not in MECHANISMS:
            raise SpecError(f"attestation mechanisms must be among {sorted(MECHANISMS)}")
        MECHANISMS[name].validate(cfg)
    if cfg.transport == "stdio" and "launcher" not in cfg.attestation and "--attest" in cfg.command[1:]:
        spec = launcher_spec(cfg.command)
        if spec is not None and spec.attest:             # el lanzador saldría con 78 sin el canal del gateway
            raise SpecError('a launcher with --attest needs attestation = ["launcher"]')


# ------------------------------------------------------------------------------------------------ por servidor

class _CombinedSpawn:
    def __init__(self, parts: list[Any]):
        self.parts = parts
        self.env = {k: v for part in parts for k, v in part.env.items()}
        self.pass_fds = tuple(fd for part in parts for fd in part.pass_fds)

    def started(self, proc: subprocess.Popen[bytes]) -> None:
        """Cada parte recibe started() (cada una libera lo suyo: el fd del canal IMAP se cierra aunque el lanzador
        no pase); se levanta la primera falla y StdioTransport mata al hijo y llama closed() en todas."""
        error: Exception | None = None
        for part in self.parts:
            try:
                part.started(proc)
            except Exception as exc:  # noqa: BLE001 - se levanta después de darle su turno a cada parte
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
        """Si una parte no se puede preparar, las ya preparadas se abandonan (pipe, canario, canal) y se levanta."""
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
    """Todos los mecanismos de un servidor. El estado es el peor de ellos; ok solo si todos pasaron y están frescos."""

    def __init__(self, cfg: ServerConfig, *, canary_dir: Path, clock: Callable[[], float] = time.monotonic,
                 proc_root: Path = Path("/proc"), audit: AuditSink | None = None,
                 wall: Callable[[], datetime] | None = None, known_ports: Iterable[int] = ()):
        """known_ports: los puertos TCP que este proceso alcanza (Gateway: known_tcp_ports de su config + Postgres);
        de ahí salen los puertos de prueba de cada hijo."""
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
        """Repite las comprobaciones baratas de lo que ya está viejo (o lo que el mecanismo pide: due())."""
        for mechanism in self.mechanisms:
            if self._wants_refresh(mechanism):
                mechanism.refresh()

    def bearer_read(self, token_id: int | None, *, token_sha256: str | None = None) -> None:
        """El gateway leyó el bearer (HTTP): cada mecanismo recibe SOLO su id numérico o sha256."""
        for mechanism in self.mechanisms:
            mechanism.bearer_read(token_id, token_sha256=token_sha256)

    def close(self) -> None:
        for mechanism in self.mechanisms:
            with contextlib.suppress(Exception):          # cerrar nunca rompe el apagado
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
        """require_attestation y la última atestación de un hijo vivo falló o venció: no se publica ni se llama."""
        return self.required and self.state()[0] in (STATE_FAILED, STATE_STALE)

    def status(self) -> dict[str, Any]:
        """Sin secretos ni valores de entorno: nombres, errno, números de /proc y match/mismatch."""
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

