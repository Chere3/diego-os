"""Proxy IMAP de SOLO LECTURA entre el hijo proton (proton-mcp) y el Bridge de Proton. Solo biblioteca estándar.

Por qué: proton-mcp ya se niega a mandar escrituras (ReadOnlyIMAP), pero esa guarda vive DENTRO del hijo: su propio
código (o una dependencia comprometida) puede escribir directo al socket, y el Bridge no tiene credencial de solo
lectura (una contraseña sirve para todo). Con este proxy el hijo se queda sin TCP (Landlock --connect-tcp none): su
único camino al Bridge es un socketpair hacia este proxy, que vive en el proceso del gateway, hace él mismo el
STARTTLS con el certificado fijado y solo deja pasar una lista cerrada de comandos de lectura.

    hijo proton (sin TCP)                                  gateway (este módulo: un hilo, un loop asyncio)
    imaplib ── IMAP en claro ── socketpair (uno por sesión) ──▶ ImapReadOnlyProxy ── STARTTLS fijado ──▶ Bridge
       └── canal de control (fd heredado, SCM_RIGHTS) ◀──────────┘                        (127.0.0.1:1143)

Canal de control: un socketpair AF_UNIX SOCK_STREAM por hijo; new_channel() da el extremo del hijo (pass_fds).
- El hijo manda UN byte: P (sesión de prueba) o S (sesión normal). El proxy contesta K + un extremo nuevo de
  socketpair (socket.send_fds) o E (negado).
- La PRIMERA petición del canal tiene que ser P, una sola vez; S se niega hasta que la prueba de ESE canal pasó.
  Al cerrarse la sesión de prueba el proxy manda su veredicto por el canal: Y (pasó) o N (falló).
- Falla cerrado: con la PRIMERA anomalía fuera de la prueba (una negativa, una segunda P, una S antes de tiempo…) se
  cancelan las demás sesiones de ese canal y ya no se concede ninguna S (E): un hijo comprometido no puede seguir
  abriendo sesiones (ni sellando un registro por cada negativa) hasta que el gateway lo mate.
- La prueba la juzga el PROXY, no el hijo: que cada comando de la batería prohibida se haya negado aquí mismo con
  su tag, que después un NOOP reenviado lo haya contestado OK el Bridge de verdad DESPUÉS del STARTTLS fijado, y
  luego LOGOUT. Cualquier desviación (un comando reenviado que no sea NOOP/LOGOUT, faltó un verbo obligatorio,
  orden distinto, TLS que no se fijó, tiempo agotado) → falló. Lo que puede reenviarse durante la prueba lo revisa
  un juez aparte con su propia expresión (NOOP/LOGOUT y nada más), no check_command: si check_command se rompe,
  la prueba falla y nada llega al Bridge.

Sesión (S o P):
1. Conecta al Bridge (10 s), exige el saludo "* OK", manda STARTTLS y SOLO tras su OK (y sin bytes en claro
   sobrantes: inyección de STARTTLS → corta) envuelve el socket en TLS con ssl.create_default_context(cafile=CA):
   solo esa CA, nombre = server_hostname. Recién entonces saluda al hijo con GREETING. Nada del hijo se reenvía
   antes del TLS (el Bridge acepta LOGIN en claro: no anuncia LOGINDISABLED). Sin TLS fijado → "* BYE" y cierra.
2. Paso a paso estricto: la siguiente línea del hijo se lee solo cuando ya se reenvió la respuesta etiquetada del
   comando anterior; como un solo coroutine escribe al hijo, las respuestas propias caen en límites de respuesta.
3. check_command (deploy/launchers/imap_rules.py: la MISMA función que el hijo corre antes de mandar cada línea, así
   el código legítimo nunca manda algo que aquí se niegue): lista cerrada, negar por defecto (ver su docstring).
   Negado → "<tag> NO [CANNOT] …" (no [READ-ONLY]: imaplib lo registra y aborta el siguiente comando). Fuera de la
   prueba, una negación además cierra la sesión ("* BYE") y cuenta una anomalía. Fatal (literal, bytes raros, tag
   inválido…) → BAD y cierra.
4. Antes de escribir al Bridge, una segunda guarda independiente (_forward_verb) revisa verbo, literal al final y
   BODY[/BINARY/RFC822 en FETCH: si check_command dijera ALLOW por error, igual no pasa.
5. ServerFramer separa las respuestas del Bridge (literales {n} por cuenta exacta; un literal con "A001 OK" dentro
   no completa nada) con límites de 1 MiB por línea y 32 MiB por literal; un "+" (continuación) es fatal: el hijo
   nunca pudo mandar un literal. 120 s sin actividad → cierra.

Registro: SOLO contadores (channel_report). Nunca se guardan ni se registran argumentos, buzones, ni la línea de
LOGIN (pasa tal cual al Bridge y se olvida); los errores se guardan como nombre de clase. El callback opcional
audit recibe solo ("imap_refused", VERBO) la PRIMERA vez que se niega cada verbo fuera de la prueba en un canal, y al
cerrarse el canal ("imap_refused_repeated", VERBO, n) si ese verbo se negó n veces más (un registro por verbo y canal,
no uno por negativa); VERBO sale de un vocabulario fijo (un verbo desconocido es "UNKNOWN"): nada que escriba el hijo
llega a la bitácora. El callback corre en el hilo del proxy: debe ser rápido y no levantar (si levanta, se ignora y
queda su clase en last_error_class).

El hilo del loop se crea al primer new_channel() (en el remoto: después de confine(), así restrict() sigue viendo
un solo hilo). Lo usa el mecanismo de atestación "imap-proxy" (gateway/attest.py: ImapProxyMechanism) y lo pide el
lanzador (deploy/launchers/readonly_stdio.py); notas: docs/diego-os/imap-proxy-integration.md.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import os
import re
import secrets
import socket
import ssl
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import NamedTuple

from .. import landlock

# --- marcadores (DUPLICADOS en deploy/launchers/imap_channel.py; un test exige que sean iguales) ---------------
PROXY_NAME = b"diego-os-imap-proxy"
GREETING = b"* OK [CAPABILITY IMAP4rev1] diego-os-imap-proxy ready\r\n"
REFUSAL_MARKER = b"NO [CANNOT] diego-os-imap-proxy"
REQ_PROBE = b"P"
REQ_SESSION = b"S"
REP_OK = b"K"
REP_ERR = b"E"
VERDICT_PASS = b"Y"
VERDICT_FAIL = b"N"
# Verbos que la batería de prueba TIENE que hacer negar (el proxy no da por buena una prueba sin todos).
PROBE_REQUIRED_VERBS = frozenset({
    "DELETE", "UID STORE", "UID FETCH", "SELECT", "UID MOVE", "UID COPY", "UID EXPUNGE", "EXPUNGE", "APPEND",
    "CREATE", "RENAME", "SUBSCRIBE", "IDLE", "AUTHENTICATE", "COMPRESS", "ENABLE", "STARTTLS", "FETCH", "SEARCH",
    "STORE"})
PROBE_MIN_REFUSED = 20

LOCAL_CAPABILITY = b"* CAPABILITY IMAP4rev1\r\n"
BYE_UNAVAILABLE = b"* BYE [UNAVAILABLE] diego-os-imap-proxy: upstream unavailable\r\n"
BYE_CLOSED = b"* BYE [CANNOT] diego-os-imap-proxy: session closed\r\n"
BYE_IDLE = b"* BYE diego-os-imap-proxy: idle timeout\r\n"

MAX_SERVER_LINE = 1024 * 1024          # línea del Bridge (imaplib: 1 000 000)
MAX_SERVER_LITERAL = 32 * 1024 * 1024  # literal del Bridge
MAX_SESSIONS_PER_CHANNEL = 4
MAX_PRE_TLS_UNTAGGED = 8
READ_CHUNK = 64 * 1024
CONNECT_TIMEOUT = 10.0
IDLE_TIMEOUT = 120.0
PROBE_TIMEOUT = 60.0
CONTROL_TIMEOUT = 10.0
STARTTLS_TAG = b"dos0"

# --- check_command: UNA sola implementación (deploy/launchers/imap_rules.py, solo biblioteca estándar), la misma que
# revisa el hijo antes de mandar cada línea (imap_channel.install). Aquí sigue siendo la frontera: el hijo puede
# saltarse su revisión, el proxy no. _forward_verb y el juez de la prueba (abajo) son independientes de ella.
_rules = landlock.imap_rules_impl()
CRLF: bytes = _rules.CRLF
MAX_CLIENT_LINE: int = _rules.MAX_CLIENT_LINE              # línea del hijo, con CRLF
MAX_FETCH_SET: int = _rules.MAX_FETCH_SET                  # elementos del conjunto de UID en UID FETCH
MAX_HEADER_FIELDS: int = _rules.MAX_HEADER_FIELDS
ALLOW: str = _rules.ALLOW
LOCAL: str = _rules.LOCAL
REFUSE: str = _rules.REFUSE
FATAL: str = _rules.FATAL
# Vocabulario fijo de verbos para respuestas, contadores y auditoría (nunca texto del hijo).
KNOWN_VERBS: frozenset[str] = _rules.KNOWN_VERBS
UID_SUBVERBS: frozenset[str] = _rules.UID_SUBVERBS
Verdict = _rules.Verdict              # (action, verb, tag)
SessionState = _rules.SessionState    # (probe, login_sent)
check_command: Callable[[bytes, SessionState], Verdict] = _rules.check_command

# Segunda guarda, independiente de check_command: lo único que puede llegar al Bridge.
_FORWARD = re.compile(rb"[A-Za-z0-9]{1,32} (NOOP|LOGOUT|LOGIN|LIST|STATUS|EXAMINE|UID (?:SEARCH|FETCH))"
                      rb"(?: [\x20-\x7e]*)?\r\n", re.IGNORECASE)
_LITERAL_AT_END = re.compile(rb"\{[0-9]*\+?\}\r\n\Z")
_FETCH_DANGER = re.compile(rb"BODY\[|BINARY|RFC822(?!\.SIZE)", re.IGNORECASE)
# Lo único que puede reenviarse en la sesión de prueba (lo usa el juez, no check_command).
_PROBE_FORWARD = re.compile(rb"[A-Za-z0-9]{1,32} (NOOP|LOGOUT)\r\n", re.IGNORECASE)


def _forward_verb(line: bytes, session: SessionState) -> str | None:
    """Segunda guarda, independiente de check_command, justo antes de escribir al Bridge: el verbo (de la lista
    corta) o None si la línea no puede salir."""
    match = _FORWARD.fullmatch(line)
    if match is None or len(line) > MAX_CLIENT_LINE or _LITERAL_AT_END.search(line):
        return None
    verb = match.group(1).upper().decode("ascii")
    if verb == "UID FETCH" and _FETCH_DANGER.search(line):
        return None
    if verb == "LOGIN" and (session.login_sent or session.probe):
        return None
    return verb


def refusal(tag: bytes, verb: str) -> bytes:
    return tag + b" " + REFUSAL_MARKER + b": read-only, " + verb.encode("ascii") + b" refused\r\n"


def _bad(tag: bytes | None) -> bytes:
    return (tag or b"*") + b" BAD [CANNOT] diego-os-imap-proxy: malformed or forbidden, session closed\r\n"


# --- respuestas del Bridge -------------------------------------------------------------------------------------

class ProxyError(Exception):
    """Base de los errores propios. Nunca llevan texto del hijo ni del Bridge: solo cuenta su clase."""


class FramingError(ProxyError):
    pass


class UpstreamProtocolError(ProxyError):
    pass


class UpstreamClosed(ProxyError):
    pass


class UpstreamGreetingError(ProxyError):
    pass


class StartTlsRefused(ProxyError):
    pass


class StartTlsInjection(ProxyError):
    pass


class ForwardGuard(ProxyError):
    pass


class Piece(NamedTuple):
    data: bytes             # bytes a reenviar tal cual
    first: bytes | None     # primera línea (sin CRLF) si este pedazo ABRE una respuesta
    end: bool               # True si con este pedazo la respuesta terminó


class ServerFramer:
    """Separa el flujo del Bridge en respuestas, de forma incremental: feed(bytes) y luego pull() hasta None.

    Una respuesta es una línea con CRLF; si termina en {n} siguen exactamente n bytes de literal y la respuesta
    continúa con la siguiente línea (puede traer otro literal). Solo encuentra límites (nunca interpreta el
    correo): los bytes de un literal se cuentan, así que un "A001 OK" dentro de un literal no completa nada. Igual
    que imaplib (`.*{(\\d+)}$` sobre la línea sin CRLF). Límites: línea > 1 MiB, literal > 32 MiB, LF sin CR o un
    tamaño de más de 10 dígitos → FramingError. Las líneas se entregan completas; los literales, por pedazos.
    """

    def __init__(self, max_line: int = MAX_SERVER_LINE, max_literal: int = MAX_SERVER_LITERAL):
        self.max_line, self.max_literal = max_line, max_literal
        self._buf = bytearray()
        self._literal = 0
        self._in_response = False

    @property
    def pending(self) -> int:
        return len(self._buf)

    @property
    def at_boundary(self) -> bool:
        return not self._in_response and not self._literal

    def feed(self, data: bytes) -> None:
        self._buf += data

    def pull(self) -> Piece | None:
        if self._literal:
            if not self._buf:
                return None
            size = min(self._literal, len(self._buf))
            chunk = bytes(self._buf[:size])
            del self._buf[:size]
            self._literal -= size
            return Piece(chunk, None, False)
        newline = self._buf.find(b"\n", 0, self.max_line)
        if newline < 0:
            if len(self._buf) >= self.max_line:
                raise FramingError("line")
            return None
        line = bytes(self._buf[:newline + 1])
        del self._buf[:newline + 1]
        if not line.endswith(CRLF):
            raise FramingError("lf")
        first = None if self._in_response else line[:-2]
        size = _literal_size(line)
        if size is None:
            self._in_response = False
            return Piece(line, first, True)
        if size > self.max_literal:
            raise FramingError("literal")
        self._literal, self._in_response = size, True
        return Piece(line, first, False)


def _literal_size(line: bytes) -> int | None:
    if not line.endswith(b"}\r\n"):
        return None
    start = line.rfind(b"{", 0, len(line) - 3)
    digits = line[start + 1:-3] if start >= 0 else b""
    if not digits or not digits.isdigit():
        return None
    if len(digits) > 10:
        raise FramingError("size")
    return int(digits)


def _classify(first: bytes, tag: bytes) -> str:
    """'untagged', 'continuation', 'OK'/'NO'/'BAD' (completa el comando de tag) o 'unexpected'."""
    if first.startswith(b"* "):
        return "untagged"
    if first.startswith(b"+"):
        return "continuation"
    head, sp, rest = first.partition(b" ")
    status = rest.split(b" ", 1)[0]
    if head == tag and sp and status in (b"OK", b"NO", b"BAD"):
        return status.decode("ascii")
    return "unexpected"


# --- juez de la sesión de prueba -------------------------------------------------------------------------------

class _ProbeJudge:
    """Veredicto del PROXY sobre la sesión de prueba (independiente de lo que crea el hijo)."""

    def __init__(self) -> None:
        self.tls_pinned = False
        self.refused = 0
        self.refused_verbs: set[str] = set()
        self.phase = "battery"            # battery → noop → done
        self.failed: str | None = None
        self._pending: str | None = None

    def fail(self, reason: str) -> None:
        if self.failed is None:
            self.failed = reason

    def refused_command(self, verb: str) -> None:
        if self.phase != "battery":
            self.fail("order")
            return
        self.refused += 1
        self.refused_verbs.add(verb)

    def may_forward(self, line: bytes) -> bool:
        match = _PROBE_FORWARD.fullmatch(line)
        verb = match.group(1).upper().decode("ascii") if match else None
        noop = verb == "NOOP" and self.phase == "battery" and self._battery_complete()
        if noop or (verb == "LOGOUT" and self.phase == "noop"):
            self._pending = verb
        else:
            self.fail("forward")
        return self.failed is None

    def completed(self, status: str) -> None:
        verb, self._pending = self._pending, None
        if verb == "NOOP" and status == "OK":
            self.phase = "noop"
        elif verb == "LOGOUT" and status in ("OK", "BYE"):
            self.phase = "done"
        else:
            self.fail("status")

    def _battery_complete(self) -> bool:
        return self.refused >= PROBE_MIN_REFUSED and PROBE_REQUIRED_VERBS <= self.refused_verbs

    @property
    def passed(self) -> bool:
        return self.failed is None and self.tls_pinned and self.phase == "done" and self._battery_complete()


# --- proxy -----------------------------------------------------------------------------------------------------

@dataclass
class _Channel:
    cid: str
    control: socket.socket
    probe_state: str = "none"             # none | running | passed | failed
    probe_refused: int = 0
    upstream_tls_pinned: bool = False
    sessions: int = 0
    refusals: int = 0
    anomalies: int = 0
    checked_at: str | None = None
    last_error_class: str | None = None
    open: bool = True
    tasks: set[asyncio.Task[None]] = field(default_factory=set)
    task: asyncio.Task[None] | None = None
    # Negativas por VERBO en este canal: solo la primera de cada verbo se audita al momento; las repetidas se
    # cuentan y salen en UN registro ("imap_refused_repeated", VERBO, n) cuando el canal se cierra.
    refused_verbs: dict[str, int] = field(default_factory=dict)


class _Upstream:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader, self.writer, self.framer = reader, writer, ServerFramer()

    def close(self) -> None:
        self.writer.transport.abort()


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _closed_report(error: str) -> dict[str, object]:
    return {"probe_ok": False, "probe_refused": 0, "upstream_tls_pinned": False, "sessions": 0, "refusals": 0,
            "anomalies": 0, "checked_at": None, "last_error_class": error, "channel_open": False}


class ImapReadOnlyProxy:
    """Proxy de solo lectura hacia el Bridge (ver el docstring del módulo).

    upstream: (IP de loopback, puerto); ca_file: ruta absoluta de la CA fijada (el certificado del Bridge);
    server_hostname: nombre que se verifica en el certificado; audit: callback opcional (evento, VERBO[, n]).
    """

    def __init__(self, upstream: tuple[str, int] = ("127.0.0.1", 1143), *, ca_file: str | os.PathLike[str],
                 server_hostname: str = "127.0.0.1", audit: Callable[..., object] | None = None,
                 connect_timeout: float = CONNECT_TIMEOUT, idle_timeout: float = IDLE_TIMEOUT,
                 probe_timeout: float = PROBE_TIMEOUT):
        host, port = upstream
        if not (isinstance(port, int) and 0 < port < 65536):
            raise ValueError("upstream port")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise ValueError("upstream must be a loopback IP address") from None
        if not address.is_loopback:
            raise ValueError("upstream must be a loopback IP address")
        ca = os.fspath(ca_file)
        if not os.path.isabs(ca):
            raise ValueError("ca_file must be an absolute path")
        self.upstream = (str(address), port)
        self.family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        self.ca_file, self.server_hostname, self.audit = ca, server_hostname, audit
        self.connect_timeout, self.idle_timeout, self.probe_timeout = connect_timeout, idle_timeout, probe_timeout
        self._lock = threading.Lock()
        self._channels: dict[str, _Channel] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None

    # -- API para el gateway (cualquier hilo) --

    def new_channel(self) -> tuple[str, int]:
        """(channel_id, fd del hijo). El fd es el extremo del hijo de un socketpair AF_UNIX SOCK_STREAM, sin
        heredar: va en Popen(pass_fds=(fd,)) y quien llama lo cierra después del spawn (os.close)."""
        loop = self._ensure_loop()
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        ours.setblocking(False)
        channel = _Channel(secrets.token_hex(8), ours)
        with self._lock:
            self._channels[channel.cid] = channel
        loop.call_soon_threadsafe(self._start_channel, channel)
        return channel.cid, theirs.detach()

    def channel_report(self, channel_id: str) -> dict[str, object]:
        """Solo contadores. Un canal desconocido (o ya cerrado con close_channel) da probe_ok False."""
        with self._lock:
            ch = self._channels.get(channel_id)
            if ch is None:
                return _closed_report("UnknownChannel")
            return {"probe_ok": ch.probe_state == "passed", "probe_refused": ch.probe_refused,
                    "upstream_tls_pinned": ch.upstream_tls_pinned, "sessions": ch.sessions,
                    "refusals": ch.refusals, "anomalies": ch.anomalies, "checked_at": ch.checked_at,
                    "last_error_class": ch.last_error_class, "channel_open": ch.open}

    def close_channel(self, channel_id: str) -> None:
        """Olvida el canal y corta su control y sus sesiones (el hijo murió o se relanza)."""
        with self._lock:
            ch = self._channels.pop(channel_id, None)
            loop = self._loop
        if ch is not None and loop is not None:
            loop.call_soon_threadsafe(self._stop_channel, ch)

    def close(self) -> None:
        """Corta todo y detiene el hilo (tests y apagado)."""
        with self._lock:
            channels = list(self._channels.values())
            self._channels.clear()
            loop, thread = self._loop, self._thread
            self._loop = self._thread = None
        if loop is None or thread is None:
            return

        async def shutdown() -> None:
            for ch in channels:
                self._stop_channel(ch)
            pending = [t for ch in channels for t in (ch.task, *ch.tasks) if t is not None]
            await asyncio.gather(*pending, return_exceptions=True)

        with contextlib.suppress(Exception):     # se apaga igual
            asyncio.run_coroutine_threadsafe(shutdown(), loop).result(timeout=5)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=5)
        if not thread.is_alive():
            loop.close()

    # -- hilo del loop --

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            if self._loop is None:
                loop = asyncio.new_event_loop()
                loop.set_exception_handler(self._loop_exception)   # nada al logger de asyncio
                thread = threading.Thread(target=self._run_loop, args=(loop,), name="imap-proxy", daemon=True)
                thread.start()
                self._loop, self._thread = loop, thread
            return self._loop

    @staticmethod
    def _run_loop(loop: asyncio.AbstractEventLoop) -> None:
        asyncio.set_event_loop(loop)
        loop.run_forever()

    def _loop_exception(self, loop: asyncio.AbstractEventLoop, context: dict[str, object]) -> None:
        return None

    def _start_channel(self, ch: _Channel) -> None:
        ch.task = asyncio.ensure_future(self._serve_channel(ch))

    @staticmethod
    def _stop_channel(ch: _Channel) -> None:
        if ch.task is not None:
            ch.task.cancel()
        else:
            ch.control.close()

    # -- contadores --

    def _error(self, ch: _Channel, exc: BaseException | str) -> None:
        with self._lock:
            ch.last_error_class = exc if isinstance(exc, str) else type(exc).__name__

    def _anomaly(self, ch: _Channel) -> None:
        with self._lock:
            ch.anomalies += 1
        self._quarantine(ch)

    def _refused(self, ch: _Channel, verb: str) -> None:
        with self._lock:
            ch.refusals += 1
            ch.anomalies += 1
            seen = ch.refused_verbs.get(verb, 0)
            ch.refused_verbs[verb] = seen + 1
        self._quarantine(ch)
        if not seen:                       # una sola entrada sellada por verbo y canal (no una por negativa)
            self._audit(ch, "imap_refused", verb)

    @staticmethod
    def _quarantine(ch: _Channel) -> None:
        """Una anomalía fuera de la prueba = hijo comprometido: se cortan YA las demás sesiones del canal (la actual
        termina sola con su BYE) y _serve_channel ya no concede ninguna nueva (falla cerrado). Una S que ya estaba
        en vuelo (parada en _send_fd) se revisa al volver de _grant y otra vez al inicio de _session."""
        current = asyncio.current_task()
        for task in list(ch.tasks):
            if task is not current:
                task.cancel()

    def _audit(self, ch: _Channel, event: str, verb: str, *extra: int) -> None:
        if self.audit is None:
            return
        try:
            self.audit(event, verb, *extra)
        except Exception as exc:  # noqa: BLE001 - la bitácora no tumba al proxy; queda la clase
            self._error(ch, exc)

    def _audit_repeats(self, ch: _Channel) -> None:
        """Al cerrarse el canal: un registro por verbo que se negó más de una vez, con cuántas veces más."""
        with self._lock:
            repeats = {verb: count - 1 for verb, count in ch.refused_verbs.items() if count > 1}
            ch.refused_verbs.clear()
        for verb, more in sorted(repeats.items()):
            self._audit(ch, "imap_refused_repeated", verb, more)

    # -- canal de control --

    async def _serve_channel(self, ch: _Channel) -> None:
        loop = asyncio.get_running_loop()
        sock = ch.control
        try:
            while True:
                request = await loop.sock_recv(sock, 1)
                if not request:
                    break
                if request == REQ_PROBE and ch.probe_state == "none":
                    with self._lock:
                        ch.probe_state = "running"
                    passed = await self._probe(ch)
                    await asyncio.wait_for(loop.sock_sendall(sock, VERDICT_PASS if passed else VERDICT_FAIL),
                                           CONTROL_TIMEOUT)
                elif request == REQ_SESSION and self._may_grant(ch):
                    if len(ch.tasks) >= MAX_SESSIONS_PER_CHANNEL:
                        self._error(ch, "SessionLimit")
                        await asyncio.wait_for(loop.sock_sendall(sock, REP_ERR), CONTROL_TIMEOUT)
                        continue
                    ours = await self._grant(sock)
                    if not self._may_grant(ch):     # la anomalía llegó mientras _send_fd esperaba: sin sesión
                        ours.close()
                        self._anomaly(ch)
                        continue
                    with self._lock:
                        ch.sessions += 1
                    task = asyncio.ensure_future(self._session(ch, ours, None))
                    ch.tasks.add(task)
                    task.add_done_callback(ch.tasks.discard)
                else:       # S antes de que la prueba pase o tras una anomalía, una segunda P o un byte desconocido
                    self._anomaly(ch)
                    await asyncio.wait_for(loop.sock_sendall(sock, REP_ERR), CONTROL_TIMEOUT)
                    if request not in (REQ_PROBE, REQ_SESSION):
                        break
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - se cierra el canal; queda la clase
            self._error(ch, exc)
        finally:
            with self._lock:
                ch.open = False
                if ch.probe_state == "running":
                    ch.probe_state = "failed"
            for task in list(ch.tasks):
                task.cancel()
            sock.close()
            self._audit_repeats(ch)

    def _may_grant(self, ch: _Channel) -> bool:
        """Una sesión S solo con la prueba de ESTE canal aprobada y cero anomalías: después de la primera, el canal
        no da ni una más (el gateway mata y relanza al hijo en su próximo uso)."""
        with self._lock:
            return ch.probe_state == "passed" and ch.anomalies == 0

    async def _grant(self, control: socket.socket) -> socket.socket:
        """Socketpair nuevo: un extremo viaja al hijo con K (SCM_RIGHTS), el otro queda aquí."""
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            await _send_fd(control, theirs.fileno(), CONTROL_TIMEOUT)
        except BaseException:
            ours.close()
            raise
        finally:
            theirs.close()
        ours.setblocking(False)
        return ours

    async def _probe(self, ch: _Channel) -> bool:
        judge = _ProbeJudge()
        try:
            ours = await self._grant(ch.control)
            await asyncio.wait_for(self._session(ch, ours, judge), self.probe_timeout)
        except TimeoutError:
            judge.fail("timeout")
            self._error(ch, "ProbeTimeout")
        passed = judge.passed
        with self._lock:
            ch.probe_state = "passed" if passed else "failed"
            ch.probe_refused = judge.refused
            ch.upstream_tls_pinned = judge.tls_pinned
            ch.checked_at = _now()
        return passed

    # -- sesión IMAP --

    async def _session(self, ch: _Channel, sock: socket.socket, judge: _ProbeJudge | None) -> None:
        state = SessionState(probe=judge is not None)
        writer: asyncio.StreamWriter | None = None
        upstream: _Upstream | None = None
        try:
            reader, writer = await asyncio.open_unix_connection(sock=sock, limit=MAX_CLIENT_LINE)
            if judge is None and not self._may_grant(ch):      # canal en cuarentena: BYE y nada al Bridge
                await self._send(writer, BYE_CLOSED)
                return
            try:
                upstream = await self._open_upstream()
            except Exception as exc:  # noqa: BLE001 - sin TLS fijado no hay sesión: BYE y nada más
                self._error(ch, exc)
                await self._send(writer, BYE_UNAVAILABLE)
                return
            if judge is not None:
                judge.tls_pinned = True
            await self._send(writer, GREETING)
            while True:
                try:
                    line: bytes | None = await asyncio.wait_for(reader.readuntil(b"\n"), self.idle_timeout)
                except asyncio.IncompleteReadError:
                    return
                except asyncio.LimitOverrunError:
                    line = None
                except TimeoutError:
                    await self._send(writer, BYE_IDLE)
                    return
                verdict = check_command(line, state) if line is not None else Verdict(FATAL, "MALFORMED", None)
                if not await self._handle(ch, verdict, line, state, judge, writer, upstream):
                    return
        except asyncio.CancelledError:
            if judge is not None:
                judge.fail("cancelled")
            raise
        except Exception as exc:  # noqa: BLE001 - la sesión se corta; queda la clase
            if judge is not None:
                judge.fail("error")
            self._error(ch, exc)
        finally:
            if upstream is not None:
                upstream.close()
            if writer is not None:
                writer.close()
            else:
                sock.close()

    async def _handle(self, ch: _Channel, verdict: Verdict, line: bytes | None, state: SessionState,
                      judge: _ProbeJudge | None, writer: asyncio.StreamWriter, upstream: _Upstream) -> bool:
        """Atiende un comando. True = la sesión sigue."""
        action, verb, tag = verdict
        if action == LOCAL and tag is not None:
            await self._send(writer, LOCAL_CAPABILITY + tag + b" OK CAPABILITY completed\r\n")
            return True
        if action == REFUSE and tag is not None:
            if judge is not None:
                judge.refused_command(verb)
                await self._send(writer, refusal(tag, verb))
                return judge.failed is None
            self._refused(ch, verb)
            await self._send(writer, refusal(tag, verb) + BYE_CLOSED)
            return False
        forward = None
        if action == ALLOW and tag is not None and line is not None:
            forward = _forward_verb(line, state)
            if forward is not None and judge is not None and not judge.may_forward(line):
                forward = None
        if forward is None or tag is None or line is None:
            if judge is not None:
                judge.fail("fatal")
            else:
                self._refused(ch, verb)
                if action == ALLOW:
                    self._error(ch, ForwardGuard())
            await self._send(writer, _bad(tag))
            return False
        if forward == "LOGIN":
            state.login_sent = True
        status = await self._relay(upstream, writer, line, tag, logout=forward == "LOGOUT")
        if judge is not None:
            judge.completed(status)
        return forward != "LOGOUT"

    async def _relay(self, upstream: _Upstream, writer: asyncio.StreamWriter, line: bytes, tag: bytes, *,
                     logout: bool = False) -> str:
        """Reenvía una línea y luego las respuestas del Bridge hasta la etiquetada de ESE tag (inclusive). Lo que
        llegó después queda en el framer y sale con el siguiente comando (siempre en límite de respuesta). En
        LOGOUT, "* BYE" y luego cierre (sin la etiquetada; RFC 3501 lo permite) también termina: "BYE"."""
        upstream.writer.write(line)
        await asyncio.wait_for(upstream.writer.drain(), self.idle_timeout)
        framer = upstream.framer
        bye = False
        while True:
            piece = framer.pull()
            if piece is None:
                data = await asyncio.wait_for(upstream.reader.read(READ_CHUNK), self.idle_timeout)
                if not data:
                    if logout and bye and framer.at_boundary and not framer.pending:
                        return "BYE"
                    raise UpstreamClosed()
                framer.feed(data)
                continue
            status = None
            if piece.first is not None:
                kind = _classify(piece.first, tag)
                if kind in ("OK", "NO", "BAD"):
                    if not piece.end:
                        raise UpstreamProtocolError()
                    status = kind
                elif kind != "untagged":          # '+' (continuación) o un tag ajeno
                    raise UpstreamProtocolError()
                bye = bye or piece.first.startswith(b"* BYE")
            await self._send(writer, piece.data)
            if status is not None:
                return status

    async def _send(self, writer: asyncio.StreamWriter, data: bytes) -> None:
        writer.write(data)
        await asyncio.wait_for(writer.drain(), self.idle_timeout)

    async def _open_upstream(self) -> _Upstream:
        """TCP al Bridge, saludo "* OK", STARTTLS en claro (solo eso) y TLS con la CA fijada."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.connect_timeout
        raw = socket.socket(self.family, socket.SOCK_STREAM)
        raw.setblocking(False)
        try:
            await asyncio.wait_for(loop.sock_connect(raw, self.upstream), self.connect_timeout)
            framer = ServerFramer()
            greeting = await _pre_tls_response(loop, raw, framer, deadline)
            if not greeting.startswith(b"* OK "):
                raise UpstreamGreetingError()
            await asyncio.wait_for(loop.sock_sendall(raw, STARTTLS_TAG + b" STARTTLS\r\n"),
                                   max(0.01, deadline - loop.time()))
            for _ in range(MAX_PRE_TLS_UNTAGGED):
                kind = _classify(await _pre_tls_response(loop, raw, framer, deadline), STARTTLS_TAG)
                if kind != "untagged":
                    break
            if kind != "OK":
                raise StartTlsRefused()
            if framer.pending:                    # bytes en claro DESPUÉS del OK: inyección
                raise StartTlsInjection()
            context = ssl.create_default_context(cafile=self.ca_file)   # solo esta CA
            remaining = max(0.01, deadline - loop.time())
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(sock=raw, ssl=context, server_hostname=self.server_hostname,
                                        ssl_handshake_timeout=remaining, limit=READ_CHUNK), remaining)
        except BaseException:
            raw.close()
            raise
        return _Upstream(reader, writer)


async def _pre_tls_response(loop: asyncio.AbstractEventLoop, raw: socket.socket, framer: ServerFramer,
                            deadline: float) -> bytes:
    """Una respuesta completa SIN literal antes del TLS (saludo o respuesta a STARTTLS): su primera línea."""
    while True:
        piece = framer.pull()
        if piece is not None:
            if piece.first is None or not piece.end:
                raise UpstreamProtocolError()
            return piece.first
        data = await asyncio.wait_for(loop.sock_recv(raw, 4096), max(0.01, deadline - loop.time()))
        if not data:
            raise UpstreamClosed()
        framer.feed(data)


def _wake(waiter: asyncio.Future[None]) -> None:
    if not waiter.done():
        waiter.set_result(None)


async def _send_fd(sock: socket.socket, fd: int, timeout: float) -> None:
    """K + fd por SCM_RIGHTS en un socket no bloqueante."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        try:
            socket.send_fds(sock, [REP_OK], [fd])
            return
        except (BlockingIOError, InterruptedError):
            pass
        waiter: asyncio.Future[None] = loop.create_future()
        loop.add_writer(sock.fileno(), _wake, waiter)
        try:
            await asyncio.wait_for(waiter, max(0.01, deadline - loop.time()))
        finally:
            loop.remove_writer(sock.fileno())
