"""Lado del HIJO del canal IMAP hacia el proxy de solo lectura del gateway (src/diego_os/gateway/imap_proxy.py).

Solo biblioteca estándar y SIN importar diego_os: readonly_stdio.py lo carga por ruta (igual que landlock_exec.py),
con el Python del hijo, DESPUÉS de Landlock (--connect-tcp none: el hijo ya no tiene TCP) y ANTES de importar el
proyecto (proton-mcp, que no se modifica). El gateway le pasa al hijo un fd heredado (pass_fds): un extremo de un
socketpair AF_UNIX SOCK_STREAM, el canal de control.

- parse_channel_fd(valor): el número de fd (de --imap-channel o de DIEGO_OS_IMAP_CHANNEL_FD) ya comprobado: un
  socket AF_UNIX SOCK_STREAM heredado; lo deja sin heredar (secret-tool y cualquier otro nieto no lo ven).
- tcp_blocked(puertos): True si connect() a 127.0.0.1:<puerto> falla con EACCES (Landlock) en TODOS; cualquier
  otra cosa (conecta, rechazo normal) → False.
- run_probe(fd): pide una sesión de PRUEBA (P), manda la batería de comandos prohibidos y exige para cada uno la
  negativa PROPIA del proxy ("<tag> NO [CANNOT] diego-os-imap-proxy: …", mismo tag, una línea), luego NOOP (OK que
  viene del Bridge, sin la marca del proxy) y LOGOUT; al final lee el veredicto del proxy (Y). Todo o False.
- install(fd): parcha imaplib.IMAP4 (toda subclase que no los redefina, p. ej. ReadOnlyIMAP de proton-mcp):
  _create_socket pide una sesión (S) por el canal (bajo candado) y recibe su socket por SCM_RIGHTS;
  starttls no manda nada: el TLS (con el certificado fijado) lo hace el proxy hacia el Bridge, y el tramo
  hijo↔proxy es un socketpair dentro del kernel. Solo si self.sock es AF_UNIX; si no, imaplib.IMAP4.abort.
  send revisa ANTES de mandar cada línea con check_command (imap_rules.py, la MISMA función del proxy): si el proxy
  la negaría (p. ej. un uid > 2^32-1 o un año de 3 dígitos que eligió un lector), levanta IMAP4.error sin mandar
  nada. Así el código legítimo nunca provoca una negativa del proxy, que para el proxy (y la atestación) es un hijo
  comprometido; un hijo comprometido de verdad puede saltarse esta revisión, el proxy no.

La batería NO lleva literales: un literal ({n}, {n+}, ~{n}) es FATAL en el proxy (BAD y cierra la sesión), y la
sesión de prueba tiene que seguir viva hasta el NOOP. APPEND va en su forma negable (sin literal); la rama fatal la
cubren tests/test_imap_proxy.py (el literal nunca llega al Bridge). Todo va antes del LOGIN: aun si el proxy
fallara y reenviara algo, el Bridge niega esos comandos sin autenticación.

Los marcadores de abajo están DUPLICADOS de imap_proxy.py (aquí no se importa diego_os); un test exige que sean
iguales. check_command NO está duplicado: imap_rules.py de esta misma carpeta, cargado por ruta.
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

# --- marcadores (iguales a src/diego_os/gateway/imap_proxy.py) --------------------------------------------------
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
    """imap_rules.py de esta misma carpeta, por ruta (sin tocar sys.path ni escribir __pycache__)."""
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "imap_rules.py")
    spec = importlib.util.spec_from_file_location("_dos_imap_rules", path)
    if spec is None or spec.loader is None:
        raise ImportError("imap_rules.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses lo busca ahí al crear SessionState
    spec.loader.exec_module(module)
    return module


rules = _load_rules()


def precheck(line: bytes, *, login_sent: bool = False) -> bool:
    """True si el proxy dejaría pasar esta línea (con CRLF) en una sesión normal: ALLOW o LOCAL de check_command."""
    verdict = rules.check_command(line, rules.SessionState(login_sent=login_sent))
    return verdict.action in (rules.ALLOW, rules.LOCAL)


def battery(nonce: str) -> list[bytes]:
    """Comandos prohibidos (sin tag) que el proxy tiene que negar él mismo. nonce: hex aleatorio (buzones que no
    existen). Sin literales (ver el docstring)."""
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
    """'7' → 7, solo si es un socket AF_UNIX SOCK_STREAM abierto (y lo deja sin heredar). Si no, ValueError."""
    if not value.isdigit() or len(value) > 6 or int(value) < 3:
        raise ValueError("imap channel fd")
    fd = int(value)
    _dup_channel(fd).close()
    os.set_inheritable(fd, False)
    return fd


def tcp_blocked(ports: tuple[int, ...] = (1143, 1025), host: str = "127.0.0.1") -> bool:
    """True si TODOS los connect() fallan con EACCES (Landlock sin TCP)."""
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
    """Un socket propio (dup) sobre el fd del canal; el fd original sigue siendo de quien llama."""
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
    """Un byte de petición; respuesta K + exactamente un fd (un socket AF_UNIX SOCK_STREAM) o None."""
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
    """Las respuestas hasta la etiquetada de tag (sin literales): esa línea."""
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
    if not reply.startswith(b"dospn OK") or PROXY_NAME in reply:      # el OK tiene que ser del Bridge
        return False
    sock.sendall(b"dospl LOGOUT\r\n")
    bye = False
    for _ in range(MAX_UNTAGGED):             # "* BYE" y cierre sin la etiquetada también vale (RFC 3501)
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
    """Sesión de prueba completa (ver el docstring del módulo). Cualquier desviación o error → False."""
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
        verdict = chan.recv(1)              # el proxy juzga la prueba él mismo: Y o N
        return ok and verdict == VERDICT_PASS
    except (OSError, ValueError):
        return False
    finally:
        chan.close()


def install(channel_fd: int, *, on_auth_failed: Callable[[], None] | None = None) -> None:
    """Parcha imaplib.IMAP4 para que cada conexión sea una sesión del proxy por este canal (ver el docstring).
    on_auth_failed (opcional): se llama si el Bridge contesta NO al LOGIN (p. ej. tras rotar la contraseña del
    Bridge con --prefetch-secret-tool, para que el hijo salga y el gateway lo relance y vuelva a leer el keyring)."""
    import imaplib

    chan = _dup_channel(channel_fd)
    chan.settimeout(CONTROL_TIMEOUT)
    lock = threading.Lock()
    broken: list[bool] = []

    def _create_socket(self, timeout):  # type: ignore[no-untyped-def]
        if timeout is not None and not timeout:
            raise ValueError("Non-blocking socket (timeout=0) is not supported")
        self._dos_login_sent = False        # sesión nueva del proxy: LOGIN otra vez permitido (una sola vez)
        with lock:
            if broken:          # una petición a medias desfasaría el canal: falla cerrado desde ahí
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
        self._tls_established = True       # el TLS fijado lo hace el proxy hacia el Bridge
        return "OK", [b"Begin TLS negotiation now"]

    original_send = getattr(imaplib.IMAP4.send, "_dos_original", imaplib.IMAP4.send)

    def send(self, data):  # type: ignore[no-untyped-def]
        line = bytes(data)
        login_sent = getattr(self, "_dos_login_sent", False)
        verdict = rules.check_command(line, rules.SessionState(login_sent=login_sent))
        if verdict.action not in (rules.ALLOW, rules.LOCAL):
            # Nada sale: el tag que imaplib ya registró no tendrá respuesta. El mensaje solo lleva el verbo
            # (vocabulario fijo), nunca argumentos.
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
            # Solo NO real del Bridge al primer LOGIN (no abort/desconexión, no BAD ni nuestra guarda previa).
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
