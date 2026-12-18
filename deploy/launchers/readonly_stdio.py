"""Lanzador stdio de SOLO LECTURA para los hijos Python del gateway (proton-mcp, hermes-mcp), con su propio Landlock.

Uso (deploy/gateway.toml):

    /usr/bin/python3.14 -I -S -B -W ignore /home/user/proyectos/diego-os/deploy/launchers/readonly_stdio.py \
        --connect-tcp P|none --bind-tcp none --scope [--no-udp] [--no-dbus] [--no-unix-socket] --read RUTA... \
        --write /dev/null [--venv VENV] [--prefetch-secret-tool ATRIBUTO=VALOR,…] [--http-get URL]... \
        [--restart-on-replace SEGUNDOS] [--attest] -- <módulo>

con cwd = la carpeta del proyecto. Corre con el Python BASE de root (el mismo del venv del hijo) con -I -S: nada del
venv (ni sus .pth, ni sitecustomize, ni el pyvenv.cfg del proyecto) corre antes que este lanzador, así que el primer
código no-root del proceso es este archivo. No importa nada de diego_os. Las opciones son las de landlock_exec.py
(mismo módulo, misma semántica; ver ahí) y aquí son OBLIGATORIAS: --connect-tcp, --bind-tcp, --scope y al menos un
--read (sin --write, el hijo no escribe en ningún archivo). La forma vieja (`<python del venv> -B -W ignore
readonly_stdio.py …`, sin --venv) sigue funcionando igual, pero el gateway ya no la atestigua (ver gateway/attest.py).

0. --venv VENV (ruta absoluta del venv del proyecto; va en la política que compara el gateway): su
   lib/pythonX.Y/site-packages se agrega con site.addsitedir() DESPUÉS de restringirse, de entregar el reporte de
   --attest (descriptor cerrado, variables quitadas) y de la prueba del canal IMAP, justo antes de importar el
   proyecto: sus .pth y su sitecustomize corren YA bajo Landlock. Si esa carpeta no existe (otro Python), 78.
1. sys.path como `python -c`, también justo antes de importar el proyecto (nunca antes de restringirse: un módulo
   del proyecto con nombre de la biblioteca estándar no puede correr sin capa): quita la carpeta de este archivo y
   pone el cwd primero (los proyectos no están instalados en su venv; se importan desde su carpeta).
2. sqlite3.connect: a un URI `file:…?mode=ro` cuyo `-wal` NO existe le agrega `immutable=1`. Sin poder escribir
   (ProtectHome del servicio, Landlock), SQLite no puede crear el `-shm` de una base en modo WAL y falla con
   "unable to open database file" (p. ej. ~/.hermes/cron/executions.db de estado_hermes). Sin `-wal` no hay
   nada pendiente de leer fuera de la base, e immutable la abre sin `-shm` ni candados. Con `-wal` presente se
   abre normal: SQLite usa el `-shm` existente en solo lectura.
3. --no-dbus: quita DBUS_SESSION_BUS_ADDRESS, DBUS_SYSTEM_BUS_ADDRESS y XDG_RUNTIME_DIR (hermes nunca usa D-Bus).
   --prefetch-secret-tool ATRIBUTO=VALOR,… (proton; exige --no-dbus y --no-unix-socket): ANTES de restringirse y de
   quitar esas variables, el lanzador corre `/usr/bin/secret-tool lookup ATRIBUTO VALOR …` (ruta fija, atributos
   literales: [a-z][a-z0-9_.-]{0,31} = [A-Za-z0-9_.@+-]{1,64}, 1-4 pares sin repetir) con stdin y stderr a /dev/null
   y 15 s; la contraseña queda SOLO en memoria (nunca en el entorno, en argv ni en un archivo). Si falla: 78 (con
   --attest, reporte de error SecretPrefetchError). Después, subprocess.run([secret-tool|/usr/bin/secret-tool,
   "lookup", <los mismos atributos en el mismo orden>], …) del proyecto la devuelve sin ejecutar nada (es lo que
   hace proton_mcp/imap_ro.BridgeConnection._open, que no se modifica); cualquier otro secret-tool → código 1. Así
   el hijo no necesita D-Bus: sin bus de sesión (ni StartTransientUnit) y con --no-unix-socket.
4. Landlock + seccomp (landlock_exec.restrict, que además COMPRUEBA que quedó puesto) ANTES de importar el
   proyecto: desde aquí el hijo solo lee su lista, solo conecta por TCP a sus puertos (tampoco por TCP Fast Open,
   MPTCP, SCTP, AF_SMC ni io_uring), no abre listeners (ni bind() ni listen()), con --no-udp no manda datagramas,
   no habla con sockets abstractos ni manda señales fuera.
   --restart-on-replace S: una regla de ARCHIVO se pega a su inodo; si cada S segundos alguno de esos archivos
   ya es otro (reemplazado por rename, p. ej. whisper-money-finance-freshness.json de hermes, cada día) o
   apareció/desapareció, el hijo sale (0) y el gateway lo relanza en la siguiente llamada con reglas nuevas, en vez
   de fallar con EACCES hasta que alguien lo reinicie. Nunca amplía nada: solo recicla.
   --http-get URL (repetible; SOLO http://127.0.0.1:<puerto>/<ruta>, y exige --connect-tcp none): el hijo no tiene
   TCP. ANTES de restringirse, el lanzador crea un socketpair y un AYUDANTE (fork, sin exec) que se restringe solo:
   connect() TCP únicamente a los puertos de esas URLs, ningún archivo (solo /dev/null), ni bind/listen, ni UDP, ni
   sockets UNIX, --scope; stdin/stdout/stderr a /dev/null y ningún otro descriptor heredado. Protocolo: 1 byte (el
   índice de la URL) → una línea JSON {"status": int} o {"error": "<Clase>"}; solo GET, sin cuerpo, 5 s, lee como
   mucho 1 KiB y solo interpreta la línea de estado. Sale cuando se cierra el socketpair (muere con el hijo). En el
   hijo, urllib.request.urlopen se reemplaza: EXACTAMENTE esas URLs con GET van al ayudante (respuesta con .status,
   usable con `with`; >= 400 → HTTPError, como urllib); cualquier otra cosa → URLError("blocked"). Así hermes-mcp
   (sin modificar) sigue haciendo GET /health y no puede abrir ningún TCP propio (ni hacia otro host).
   --attest: reporte de atestación para el gateway (ver landlock_exec.py, "Atestación"), con el del ayudante dentro.
5. Canal IMAP (proton, mecanismo "imap-proxy" del gateway): si el entorno trae DIEGO_OS_IMAP_CHANNEL_FD (lo pone SOLO
   el gateway, con el fd por pass_fds; argv no cambia), exige --connect-tcp none (si no, 2), carga imap_channel.py de
   esta carpeta por ruta (como landlock_exec.py), valida el fd (un socket AF_UNIX SOCK_STREAM; si no, 2), lo deja sin
   heredar y quita la variable. DESPUÉS de restringirse y de entregar el reporte de --attest, y ANTES de importar el
   proyecto: el connect() a 127.0.0.1:1143/1025 tiene que dar EACCES (si no, 78), la sesión de prueba que juzga el
   proxy tiene que pasar (si no, 78) y luego imaplib.IMAP4 va por el canal (imap_channel.install): el único camino del
   hijo al Bridge es el proxy de solo lectura del gateway.
6. Apaga la bitácora en TEXTO PLANO y el almacén OAuth del hijo (`audit`, `Store`) ANTES de build(): esas
   llamadas quedan en la bitácora sellada del gateway.
7. build()[0].run("stdio").

Salidas: 2 = uso inválido (también: canal IMAP sin --connect-tcp none o con un fd que no sirve); 78 = Landlock/seccomp
no se pudo aplicar completo, algo quedó abierto, el ayudante no quedó restringido, --attest sin el canal del gateway,
el secreto de --prefetch-secret-tool no se pudo leer, el site-packages de --venv no existe, o el canal IMAP: TCP al
Bridge no negado o la prueba del proxy no pasó (falla cerrado, no se importa nada).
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
IMAP_CHANNEL_ENV = "DIEGO_OS_IMAP_CHANNEL_FD"   # = imap_channel.ENV_CHANNEL_FD = attest.IMAP_CHANNEL_ENV del gateway
IMAP_BRIDGE_PORTS = (1143, 1025)              # IMAP y SMTP del Bridge: el hijo con canal no debe alcanzar ninguno
HELPER_TIMEOUT = 5.0                  # cada GET del ayudante
HELPER_MAX_RESPONSE = 1024            # lo más que el ayudante lee de una respuesta HTTP
HELPER_REPLY_MAX = 512                # una línea del ayudante (respuesta a un índice)
HELPER_HELLO_MAX = 16 * 1024          # su reporte de arranque
HELPER_HELLO_TIMEOUT = 15.0
_STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9][0-9])(?: [\x20-\x7e]*)?")
_ERROR_CLASS = re.compile(r"[A-Za-z][A-Za-z0-9]{0,39}")
VENV_FLAG = "--venv"
PREFETCH_FLAG = "--prefetch-secret-tool"
# Ruta FIJA (nunca de la config ni del entorno). Solo una prueba la cambia, cargando este módulo y asignándola.
SECRET_TOOL = "/usr/bin/secret-tool"
SECRET_TOOL_TIMEOUT = 15.0
SECRET_MAX_BYTES = 4096
MAX_SECRET_ATTRS = 4
# Nombre y valor nunca empiezan con "-": secret-tool los pasaría a su parser de opciones (p. ej. "--help" imprime el uso
# en stdout con código 0 y eso se tomaría como la contraseña).
_SECRET_ATTR = re.compile(r"[a-z][a-z0-9_.-]{0,31}")
_SECRET_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@+-]{0,63}")


def readonly_uri(database: object) -> object:
    """`file:<ruta>?mode=ro…` sin `<ruta>-wal` → el mismo URI con `&immutable=1`. Todo lo demás, tal cual."""
    if not isinstance(database, str) or not database.startswith("file:"):
        return database
    path, _, query = database[len("file:"):].partition("?")
    params = dict(parse_qsl(query, keep_blank_values=True))
    if params.get("mode") != "ro" or "immutable" in params:
        return database
    if path.startswith("//"):  # file://<autoridad>/ruta: solo la autoridad vacía o localhost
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
    """landlock_exec.py de esta misma carpeta, cargado por ruta (sin tocar sys.path ni escribir __pycache__)."""
    spec = importlib.util.spec_from_file_location("_dos_landlock_exec", os.path.join(here, "landlock_exec.py"))
    if spec is None or spec.loader is None:
        raise ImportError("landlock_exec.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses lo busca ahí al crear Policy
    spec.loader.exec_module(module)
    return module


def imap_channel_module(here: str) -> ModuleType:
    """imap_channel.py de esta misma carpeta, cargado por ruta (sin tocar sys.path ni escribir __pycache__)."""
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
    """Las reglas --read que NO son carpetas (o que no existen todavía): su inodo de ahora."""
    paths = (value.removeprefix("-") for value in read)
    return {path: _identity(path) for path in paths if not os.path.isdir(path)}


def restart_on_replace(watched: dict[str, tuple[int, int] | None], every: float) -> threading.Thread:
    """Hilo (creado DESPUÉS de Landlock: hereda la capa) que termina el proceso si un archivo vigilado cambió de
    inodo. os._exit: el gateway ve el hijo muerto y lo relanza una vez en la siguiente llamada."""
    def watch() -> None:
        while True:
            time.sleep(every)
            if any(_identity(path) != ident for path, ident in watched.items()):
                os._exit(0)

    thread = threading.Thread(target=watch, name="restart-on-replace", daemon=True)
    thread.start()
    return thread


class LaunchArgs(NamedTuple):         # NamedTuple: se puede cargar por ruta sin registrarse en sys.modules
    policy: Any                   # landlock_exec.Policy
    module: str
    every: float | None           # --restart-on-replace
    http_get: tuple[str, ...]     # --http-get, en orden (el índice es el byte del protocolo del ayudante)
    attest: bool
    venv: str | None = None       # --venv
    secret: tuple[tuple[str, str], ...] = ()   # --prefetch-secret-tool, en orden


def parse_secret_attrs(values: list[str]) -> tuple[tuple[str, str], ...]:
    """--prefetch-secret-tool A=V,B=W (una sola vez): pares literales estrictos, 1-4, sin repetir atributo."""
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
    """--venv RUTA (una sola vez): absoluta y normalizada, nunca "/"."""
    if not values:
        return None
    venv = values[0]
    if len(values) != 1 or not os.path.isabs(venv) or os.path.normpath(venv) != venv or venv == "/":
        raise ValueError(VENV_FLAG)
    return venv


def parse_args(ll: ModuleType, argv: list[str]) -> LaunchArgs:
    """Las opciones de este lanzador (lo de después del script). PolicyError/ValueError = uso inválido. El gateway
    usa este MISMO parser para saber qué política esperar (gateway/attest.py)."""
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
        raise ValueError("--http-get needs --connect-tcp none")      # el hijo no tiene TCP propio
    secret = parse_secret_attrs(secret_values)
    if secret and not (policy.no_dbus and policy.no_unix):
        raise ValueError(f"{PREFETCH_FLAG} needs --no-dbus and --no-unix-socket")   # si no, no tiene sentido
    return LaunchArgs(policy, rest[0], every, http_get, attest, parse_venv(venv_values), secret)


def launcher_json(args: LaunchArgs) -> dict[str, object]:
    """Lo de este lanzador que el gateway compara junto con la política (va dentro de "policy" del reporte). Solo
    lo que está: sin --venv ni --prefetch-secret-tool, la política de siempre."""
    out: dict[str, object] = {}
    if args.venv is not None:
        out["venv"] = args.venv
    if args.secret:
        out["prefetch_secret_tool"] = [list(pair) for pair in args.secret]
    return out


def venv_site_packages(venv: str) -> str:
    """El site-packages del venv para ESTE Python (lib/pythonX.Y/site-packages)."""
    return os.path.join(venv, "lib", f"python{sys.version_info[0]}.{sys.version_info[1]}", "site-packages")


# ------------------------------------------------------------------------------------------------ secreto

class SecretPrefetchError(RuntimeError):
    """secret-tool no devolvió el secreto (sin mensaje útil: nunca se muestra nada de su salida)."""


class VenvError(RuntimeError):
    """El site-packages de --venv no existe para este Python."""


def _secret_argv(attrs: tuple[tuple[str, str], ...]) -> list[str]:
    return ["lookup", *(part for pair in attrs for part in pair)]


def prefetch_secret(attrs: tuple[tuple[str, str], ...], environ: dict[str, str]) -> str:
    """`SECRET_TOOL lookup A V …` ANTES de la capa (con el D-Bus del entorno). Solo la contraseña, en memoria: sin
    el salto de línea final, nunca vacía ni de más de 4 KiB. SecretPrefetchError si no."""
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
    """subprocess.run([secret-tool|/usr/bin/secret-tool, "lookup", <attrs en orden>], …) → el secreto ya leído, sin
    ejecutar nada (stdout como texto si se pidió texto). Otro secret-tool → código 1 sin ejecutar nada (sin D-Bus
    fallaría igual). Cualquier otro comando, tal cual."""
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
    """El ayudante de --http-get no quedó restringido o no contestó como debe."""


def _send_line(sock: socket.socket, payload: dict[str, Any]) -> None:
    sock.sendall((json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii"))


def _http_status(port: int, path: str) -> dict[str, Any]:
    """GET http://127.0.0.1:<port><path>, sin cuerpo; solo la línea de estado, de lo que llegue en 1 KiB y 5 s."""
    deadline = time.monotonic() + HELPER_TIMEOUT
    data = b""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
            conn.settimeout(HELPER_TIMEOUT)
            conn.connect(("127.0.0.1", port))                # IPv4 numérica: sin getaddrinfo ni archivos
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
    """El ayudante (proceso hijo del lanzador, sin exec): se restringe, informa y atiende índices hasta EOF.
    probe_ports: los del gateway menos los del ayudante (None: reporte v1, gateway anterior)."""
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
    """Lado del hijo: el socketpair con el ayudante. Un GET a la vez; si el protocolo se rompe, queda roto (falla
    cerrado: URLError hasta que el hijo se relance)."""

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
        """El reporte de arranque del ayudante (para la atestación). HelperError si no quedó restringido."""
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
    """fork() ANTES de restringir al hijo (el ayudante se pone su propia capa: los puertos que el hijo no tendrá)."""
    targets = [ll.parse_http_get(url) for url in urls]
    mine, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    devnull = os.open(os.devnull, os.O_RDWR)
    pid = os.fork()
    if pid == 0:                                             # el ayudante
        try:
            mine.close()
            for target in (0, 1, 2):                         # nunca toca el canal MCP del gateway
                os.dup2(devnull, target)
            keep = theirs.fileno()
            os.closerange(3, keep)                           # ni el descriptor de la atestación ni nada heredado
            os.closerange(keep + 1, os.sysconf("SC_OPEN_MAX"))
            _helper_main(ll, theirs, targets, canary, probe_ports)
        finally:
            os._exit(0)
    os.close(devnull)
    theirs.close()
    return HttpHelper(pid, mine)


class HelperResponse:
    """Lo que urlopen devuelve para una URL permitida: solo el estado (hermes-mcp solo lee .status)."""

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
    """urllib.request.urlopen: EXACTAMENTE las URLs de --http-get con GET (sin cuerpo ni opciones) van al ayudante;
    cualquier otra cosa → URLError("blocked"). El hijo no tiene TCP: un camino que no pase por aquí falla igual."""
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
    """Antes de importar el proyecto: el error (solo su clase) al gateway, el ayudante detenido y 78."""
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
    # Canal IMAP (antes que nada más: ni el ayudante de --http-get ni el proyecto ven la variable).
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
    for name in ll.ATTEST_ENV:                               # nunca llegan al proyecto
        os.environ.pop(name, None)
    probe_ports = channel.probe_ports if channel is not None else None
    install_sqlite_readonly()
    site_packages = venv_site_packages(args.venv) if args.venv is not None else None
    if site_packages is not None and not os.path.isdir(site_packages):
        return _fail(channel, None, VenvError("venv"), "--venv: no site-packages for this Python")
    helper = None
    if args.http_get:
        # El shim: se carga aquí, antes de la capa y con sys.path todavía sin el cwd (solo la biblioteca estándar).
        for name in ("email.message", "urllib.error", "urllib.request"):
            importlib.import_module(name)
        helper = start_http_helper(ll, args.http_get, channel.canary if channel is not None else None, probe_ports)
    secret = None
    if args.secret:                   # con el D-Bus del entorno, antes de quitarlo y de la capa; después del fork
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
        # Ya restringido y con el reporte entregado; todavía sin importar nada del proyecto.
        if not imap.tcp_blocked(IMAP_BRIDGE_PORTS):
            print("readonly_stdio: imap channel: tcp to the bridge is not denied", file=sys.stderr)
            return EX_CONFIG
        if not imap.run_probe(imap_fd):
            print("readonly_stdio: imap channel: the proxy probe did not pass", file=sys.stderr)
            return EX_CONFIG
        # Con contraseña precargada: si el Bridge niega el LOGIN (p. ej. tras rotarla), el hijo sale para que el
        # gateway lo relance y vuelva a leer el keyring (sin devolver D-Bus al hijo).
        imap.install(imap_fd, on_auth_failed=(lambda: os._exit(1)) if secret is not None else None)
    if helper is not None:
        install_urlopen_shim(helper, args.http_get)
    if secret is not None:
        install_secret_shim(args.secret, secret)
    if watched and args.every is not None:
        restart_on_replace(watched, args.every)
    # Recién aquí, ya bajo la capa y con el reporte entregado: el venv (sus .pth y sitecustomize corren ahora) y el
    # cwd primero en sys.path. Nada del proyecto ni de su venv corrió antes.
    if site_packages is not None and site_packages not in sys.path:     # con -S nunca está (sin -S, ya corrió)
        import site

        site.addsitedir(site_packages)
    sys.path[:] = [p for p in sys.path if os.path.realpath(p or os.curdir) != here]
    sys.path.insert(0, os.getcwd())
    server = importlib.import_module(args.module)
    server.audit = lambda *a, **k: None      # bitácora en texto plano del hijo: apagada
    server.Store = lambda *a, **k: None      # su almacén OAuth (solo sirve para su HTTP): apagado
    server.build()[0].run("stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
