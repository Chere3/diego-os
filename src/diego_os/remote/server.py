"""MCP remoto de Diego OS para claude.ai: reemplaza a los conectores "Hermes MCP" y "Proton MCP".

Misma forma que hermes-mcp/proton-mcp (un proceso, dos puertos, ambos en 127.0.0.1), endurecida:

- Puerto público (server.port, 18799): MCP por streamable HTTP + OAuth 2.1 (remote/oauth.py) + /pending + /health.
  Lo publica Tailscale Funnel en un nodo propio (TLS termina en ese nodo). Nada más es accesible sin token.
- Puerto de aprobaciones (consent.port, 18798): remote/consent.py, publicado SOLO con `tailscale serve` (tailnet).
  Las solicitudes pendientes viven en memoria: los dos puertos tienen que estar en el mismo proceso.

Herramientas: las 8 nativas (rol dos_reader, solo lectura) y el gateway filtrado por la allowlist de namespaces de
deploy/remote.toml, publicado como <namespace>__<herramienta> (claude.ai no acepta puntos). Ninguna escritura
existe por aquí: la regla de publicación del gateway sigue igual.

Registros que nadie más puede leer:
- Una sola bitácora SELLADA con age (<state_dir>/remote-audit.sealed) hacia llaves públicas cuya privada no está
  en este servidor, FIJADAS por huella (server.audit_recipient_sha256): eventos OAuth (registro, aprobación,
  emisión, reuso, revocación), cada llamada a herramienta (herramienta, resultado, duración, prefijo de 8
  caracteres del client_id) y los límites alcanzados. Nunca argumentos, resultados, tokens, códigos ni query
  strings. Sin destinatarios válidos y fijados NO arranca.
- AuditSink coalesce lo que genera el tráfico sin autenticar (COALESCED_EVENTS: el primero por evento, motivo y,
  si aplica, cliente autenticado, por ventana de 60 s, más UN registro audit.coalesced con la cuenta): nadie de
  internet multiplica los sellos. Lo que cambia la seguridad de un cliente aprobado o autenticado (emitir,
  refrescar, revocar, aprobar, rechazar, reuso) se sella uno por uno y dentro de la transacción del almacén.
- Ningún `age` corre en el loop de eventos: el proveedor OAuth corre almacén + sello en hilos, igual que la página
  de aprobación, /pending, los límites y la revisión de la bitácora antes de cada llamada.
- Ningún log en claro con datos: access log apagado; nada de mcp/uvicorn por debajo de WARNING; y de terceros solo
  sale nivel, logger, función:línea y la clase de la excepción (sus mensajes y tracebacks podrían traer argumentos,
  resultados o query strings). El almacén OAuth guarda solo hashes de códigos y tokens.

Puerto público, además del SDK:
- cabeceras de seguridad en toda respuesta; Host exacto (421);
- cuerpo solo en POST a las rutas que lo usan (el resto se rechaza sin leerlo), máximo 256 KiB también en chunked
  (413) y entero en BODY_TIMEOUT_SECONDS (408). Toda respuesta de rechazo cierra la conexión (Connection: close):
  un cliente lento no retiene un lugar de limit_concurrency;
- límites (429): /register global; /authorize, /token y /revoke por cliente registrado (y autenticado en /token y
  /revoke) más UNA ventana compartida para los anónimos o desconocidos; /pending por navegador que espera (su
  cookie) más una compartida. Así nadie de internet puede agotar el refresh del conector ya conectado;
- límite de llamadas por cliente OAuth (error JSON-RPC);
- plazo para las cabeceras (HEADER_TIMEOUT_SECONDS) en los dos puertos: una conexión que no completa las cabeceras
  de su petición en 10 s se cierra (al abrirla y en cada reuso keep-alive). Sin esto, uvicorn esperaba para
  siempre a quien manda las cabeceras byte por byte (o nada);
- sesiones MCP acotadas (SessionGuard): solo un `initialize` crea sesión, a lo más MAX_SESSIONS_PER_CLIENT por
  cliente y MAX_SESSIONS en total (se cierra la más vieja) y expiran tras SESSION_IDLE_SECONDS sin uso;
- protección DNS-rebinding del SDK con el host público y 127.0.0.1/localhost:<puerto>.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import functools
import json
import logging
import os
import secrets
import signal
import socket
import stat
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import parse_qsl, unquote, urlsplit

import anyio
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings
from mcp.shared.exceptions import MCPError
from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .. import config as dos_config
from .. import db, landlock
from ..gateway import ConfigError, Gateway, attest, load_gateway
from ..gateway.store import AuditLog
from ..mcp_server import AUDIT_UNAVAILABLE, RATE_LIMITED, TOOL_NAMES, DiegoOSServer, create_server
from ..sealed_log import (
    RECIPIENTS_NOT_PINNED,
    SealedLog,
    check_recipients,
    private_dir,
    recipient_fingerprints,
)
from ..secrets import SecretUnavailable, go_offline, prefetch, stop_op_daemon
from . import settings
from .consent import (
    PENDING_HEADERS,
    HostTables,
    PeerUid,
    SecurityHeaders,
    WaitCookie,
    build_consent_app,
    host_tables_from_env,
    pending_page,
    wait_from_headers,
)
from .limits import AuditCoalescer, CoalesceKey, SlidingWindow
from .oauth import AUDIT_FIELDS, CODE_TTL, SCOPE, OAuthProvider, Store, h
from .settings import RemoteConfig, RemoteConfigError

LOG = logging.getLogger("diego_os.remote")
PRODUCT = "Diego OS MCP"
EXIT_CONFIG = 78  # EX_CONFIG: el unit no reintenta (RestartPreventExitStatus=78)
PUBLIC_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}
# Endpoints sin autenticación con límite propio (cada uno su ventana; adentro, una llave por cliente).
OAUTH_LIMITED = {"/register": "register", "/authorize": "authorize", "/token": "token", "/revoke": "revoke"}
PENDING_PATH = "/pending"
# Únicas rutas del puerto público que aceptan cuerpo (POST). Cualquier otro cuerpo se rechaza sin leerlo.
PUBLIC_BODY_PATHS = frozenset({"/register", "/authorize", "/token", "/revoke", "/mcp"})
CONSENT_BODY_PATHS = frozenset({"/decide"})
CONSENT_MAX_BODY = 8 * 1024
BODYLESS_METHODS = frozenset({"GET", "HEAD", "DELETE", "OPTIONS"})
# Todo el cuerpo (≤ 256 KiB) en 5 s: claude.ai manda unos pocos KiB; quien gotea no retiene la conexión.
BODY_TIMEOUT_SECONDS = 5.0
CLOSE = {"Connection": "close"}
# Sesiones MCP (streamable HTTP con estado, como hermes-mcp/proton-mcp con claude.ai).
SESSION_IDLE_SECONDS = 1800
MAX_SESSIONS_PER_CLIENT = 8
MAX_SESSIONS = 64
# Conexiones simultáneas por puerto (uvicorn cuenta también las que siguen mandando cuerpo). MemoryMax acota el resto.
PUBLIC_CONCURRENCY = 512
CONSENT_CONCURRENCY = 32
PREWARM_DELAY_SECONDS = 1.0
# Cabeceras completas de cada petición en 10 s (al abrir la conexión y en cada reuso keep-alive).
HEADER_TIMEOUT_SECONDS = 10.0
# Eventos sin autenticación que se coalescen (ver AuditSink). Lo demás se sella uno por uno.
COALESCED_EVENTS = frozenset({
    "oauth.consent_pending", "oauth.consent_superseded", "oauth.consent_expired", "oauth.register",
    "oauth.register_rejected", "oauth.client_evicted", "oauth.authorize_rejected", "oauth.consent_refused",
    "remote.rate_limited"})
# De estos, los que llevan el cliente en la llave (solo clientes registrados o autenticados: tool_calls, /token y
# /revoke con secreto, /authorize de un cliente registrado). El resto, una llave "anónima" por evento y motivo.
CLIENT_KEYED_EVENTS = frozenset({"remote.rate_limited"})
COALESCE_WINDOW_SECONDS = 60.0
AUDIT_SWEEP_SECONDS = 15.0


class StartupError(RuntimeError):
    """El servicio no debe arrancar. El mensaje trae motivos cortos, nunca secretos."""


class AuditUnavailable(RuntimeError):
    """Un evento OAuth no se pudo sellar: la operación falla (fail closed)."""


# ------------------------------------------------------------------------------------------------ logging

class RedactingFormatter(logging.Formatter):
    """Una línea por registro. De terceros (mcp, uvicorn, starlette…) NUNCA el mensaje ni el traceback: podrían
    traer argumentos, resultados, encabezados o query strings. Solo nivel, logger, función:línea y la clase de la
    excepción. Los mensajes propios (diego_os.remote) son textos fijos con motivos cortos."""

    def format(self, record: logging.LogRecord) -> str:
        own = record.name == LOG.name or record.name.startswith(LOG.name + ".")
        text = record.getMessage() if own else "(message withheld)"
        text = " ".join(text.split())  # una sola línea en el journal
        exc = record.exc_info[0].__name__ if record.exc_info and record.exc_info[0] else ""
        return (f"{record.levelname} {record.name} {record.funcName}:{record.lineno} {text}"
                + (f" [{exc}]" if exc else ""))


def configure_logging(stream: Any = None) -> logging.Handler:
    """Raíz en WARNING con el formateador que omite mensajes de terceros; access log de uvicorn apagado; los
    avisos de Python pasan por el mismo filtro. Devuelve el handler (los tests lo usan)."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(RedactingFormatter())
    root.addHandler(handler)
    root.setLevel(logging.WARNING)
    for name in ("mcp", "uvicorn", "uvicorn.error", "uvicorn.asgi", "starlette", "httpx", "httpcore", "anyio",
                 "asyncio", "py.warnings"):
        logger = logging.getLogger(name)
        logger.handlers = []
        logger.propagate = True
        logger.setLevel(logging.WARNING)
    access = logging.getLogger("uvicorn.access")
    access.handlers, access.propagate, access.disabled = [], False, True
    LOG.setLevel(logging.INFO)
    logging.captureWarnings(True)
    return handler


# ------------------------------------------------------------------------------------------------ bitácora

def _now() -> str:
    return datetime.now(dos_config.TZ).isoformat(timespec="milliseconds")


def remote_event(log: SealedLog, event: str, client_id: str | None = None, *, reason: str | None = None) -> bool:
    """Evento propio del remoto, sellado sin coalescer (arranque, parada, acciones de la CLI). Nunca levanta.
    Bloquea (age): fuera del loop."""
    record: dict[str, Any] = {"ts": _now(), "event": event}
    if client_id:
        record["client"] = client_id[:8]
    if reason:
        record["reason"] = reason
    return log.append(record)


class AuditSink:
    """La salida del servicio a la bitácora sellada. Todo bloquea (age): se llama desde hilos de trabajo.

    - Eventos que cambian la seguridad de un cliente aprobado o autenticado (emitir, refrescar, revocar, aprobar,
      rechazar, reuso…): uno por uno. Desde el proveedor OAuth, dentro de la transacción del almacén (fail closed).
    - COALESCED_EVENTS (lo que provoca cualquiera sin autenticarse): el primero por llave (evento, motivo y, para
      CLIENT_KEYED_EVENTS, cliente) y ventana de 60 s se sella; los demás solo se cuentan y salen como UN registro
      {"event": "audit.coalesced", "reason": "<evento>[:<motivo>]", "count": n[, "client"]} al cerrar la ventana:
      cuando la llave vuelve a aparecer, en el barrido periódico de serve() o al detenerse. Uno contado también
      falla cerrado si la bitácora no está disponible (un registro de cliente no pasa sin bitácora)."""

    def __init__(self, log: SealedLog, coalescer: AuditCoalescer | None = None):
        self.log = log
        self.coalescer = coalescer or AuditCoalescer(COALESCE_WINDOW_SECONDS)

    def oauth_hook(self, **fields: Any) -> None:
        """Hook del OAuthProvider: {ts, event, client, ref, by, reason}. Si no queda sellado (o, coalescido, si la
        bitácora no está disponible), AuditUnavailable: la operación OAuth falla (registro, aprobación, emisión…)."""
        record: dict[str, Any] = {"ts": _now()}
        record.update({k: str(v) for k, v in fields.items() if k in AUDIT_FIELDS and v is not None})
        if not self._emit(record):
            raise AuditUnavailable("oauth audit record could not be sealed")

    def event(self, event: str, client_id: str | None = None, *, reason: str | None = None) -> bool:
        """Evento propio (límite alcanzado…), coalescido si toca. Nunca levanta."""
        record: dict[str, Any] = {"ts": _now(), "event": event}
        if client_id:
            record["client"] = client_id[:8]
        if reason:
            record["reason"] = reason
        try:
            return self._emit(record)
        except Exception:  # noqa: BLE001 - un evento informativo nunca rompe la petición
            return False

    def flush(self, *, everything: bool = False) -> bool:
        """Sella los resúmenes de las ventanas cerradas (todas, con everything=True, al detenerse)."""
        return self._summaries(self.coalescer.due(everything=everything))

    def _emit(self, record: dict[str, Any]) -> bool:
        event = str(record.get("event", ""))
        if event not in COALESCED_EVENTS:
            return self.log.append(record)
        client = str(record.get("client", "")) if event in CLIENT_KEYED_EVENTS else ""
        key: CoalesceKey = (event, str(record.get("reason", "")), client)
        first, closed = self.coalescer.note(key)
        self._summaries(closed)
        if first:
            return self.log.append(record)
        return self.log.available

    def _summaries(self, closed: list[tuple[CoalesceKey, int]]) -> bool:
        ok = True
        for (event, reason, client), count in closed:
            record: dict[str, Any] = {"ts": _now(), "event": "audit.coalesced",
                                      "reason": f"{event}:{reason}" if reason else event, "count": count}
            if client:
                record["client"] = client
            ok = self.log.append(record) and ok
        return ok


# ------------------------------------------------------------------------------------------------ middlewares

def _refuse(text: str, status: int, headers: Mapping[str, str] | None = None) -> Response:
    """Rechazo que además cierra la conexión: el cliente no conserva un lugar de limit_concurrency."""
    return PlainTextResponse(text, status_code=status, headers={**CLOSE, **(headers or {})})


class HostGuard:
    """Solo los Host esperados (el público y loopback:<puerto>); cualquier otro → 421 sin tocar la app."""

    def __init__(self, app: ASGIApp, allowed: list[str]):
        self.app, self.allowed = app, frozenset(h.lower() for h in allowed)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and Headers(scope=scope).get("host", "").strip().lower() not in self.allowed:
            await _refuse("misdirected request", 421)(scope, receive, send)
            return
        await self.app(scope, receive, send)


class BodyLimit:
    """Antes de la app:
    - GET/HEAD/DELETE/OPTIONS pasan sin leer nada; si declaran cuerpo → 400;
    - solo POST a una de `paths` puede traer cuerpo (otro método → 405, otra ruta → 404, sin leerlo);
    - el cuerpo se lee completo: más de max_bytes (declarado o en chunked) → 413; si no llega entero en `timeout`
      → 408. La app recibe el cuerpo ya leído.
    Todo rechazo lleva Connection: close (uvicorn cierra la conexión aunque falte cuerpo por llegar)."""

    def __init__(self, app: ASGIApp, max_bytes: int, paths: frozenset[str] = PUBLIC_BODY_PATHS,
                 timeout: float = BODY_TIMEOUT_SECONDS):
        self.app, self.max_bytes, self.paths, self.timeout = app, max_bytes, paths, timeout

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        declared = headers.get("content-length")
        chunked = "chunked" in headers.get("transfer-encoding", "").lower()
        if declared is not None and not declared.strip().isdigit():
            await _refuse("bad request", 400)(scope, receive, send)
            return
        method = scope.get("method", "GET")
        if method in BODYLESS_METHODS:
            if chunked or (declared is not None and int(declared) > 0):
                await _refuse("bad request", 400)(scope, receive, send)
                return
            await self.app(scope, receive, send)
            return
        if method != "POST":
            await _refuse("method not allowed", 405)(scope, receive, send)
            return
        if scope.get("path") not in self.paths:
            await _refuse("not found", 404)(scope, receive, send)
            return
        if declared is not None and int(declared) > self.max_bytes:
            await _refuse("request body too large", 413)(scope, receive, send)
            return
        body = bytearray()
        try:
            with anyio.fail_after(self.timeout):
                while True:
                    message = await receive()
                    if message["type"] != "http.request":
                        return  # el cliente se fue antes de terminar de mandar
                    body += message.get("body", b"")
                    if len(body) > self.max_bytes:
                        await _refuse("request body too large", 413)(scope, receive, send)
                        return
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            await _refuse("request timeout", 408)(scope, receive, send)
            return
        await self.app(scope, _replay(bytes(body), receive), send)


def _replay(body: bytes, receive: Receive) -> Receive:
    """receive que entrega primero el cuerpo ya leído (una vez) y luego sigue con el original (desconexión)."""
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


def _pending_limited() -> Response:
    """429 para /pending que se vuelve a intentar sola (sin esto el navegador dejaría de esperar la aprobación)."""
    body = ("<!doctype html><html lang=es><meta charset=utf-8><meta http-equiv=refresh content=10>"
            f"<title>{PRODUCT}</title><p>Demasiadas solicitudes; reintento en 10 s. Too many requests; retrying.")
    return HTMLResponse(body, status_code=429, headers={**PENDING_HEADERS, **CLOSE, "Retry-After": "10"})


# (llave de la ventana, client_id si la llave es de un cliente). La llave anónima se comparte entre todos los demás.
Bucket = tuple[str, str | None]


class RateLimit:
    """Una ventana por endpoint OAuth sin autenticación y otra para /pending; adentro, una llave por cliente
    (`bucket(endpoint, scope, body)`). Pasado el límite → 429 (y Connection: close). Va DESPUÉS de BodyLimit: el
    cuerpo ya está leído y acotado, así que la llave puede salir del formulario (client_id). bucket (lee el
    almacén, con flock) y on_refuse (sella) corren en hilos de trabajo."""

    def __init__(self, app: ASGIApp, limits: Mapping[str, tuple[str, SlidingWindow]],
                 bucket: Callable[[str, Scope, bytes], Bucket], on_refuse: Callable[[str, str | None], Any]):
        self.app, self.limits, self.bucket, self.on_refuse = app, dict(limits), bucket, on_refuse

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        entry = self.limits.get(scope.get("path", "")) if scope["type"] == "http" else None
        if entry is None:
            await self.app(scope, receive, send)
            return
        endpoint, window = entry
        body = b""
        if scope.get("method") == "POST":
            message = await receive()
            body = message.get("body", b"") if message["type"] == "http.request" else b""
            receive = _replay(body, receive) if message["type"] == "http.request" else receive
        try:
            key, client_id = await anyio.to_thread.run_sync(self.bucket, endpoint, scope, body)
        except Exception:  # noqa: BLE001 - una llave que no se pudo calcular va a la ventana anónima
            key, client_id = f"{endpoint}:-", None
        allowed, first = window.hit(key)
        if not allowed:
            if first:
                await anyio.to_thread.run_sync(self.on_refuse, endpoint, client_id)
            response = _pending_limited() if endpoint == "pending" else JSONResponse(
                {"error": "temporarily_unavailable", "error_description": "rate limited, try again later"},
                status_code=429, headers={**CLOSE, "Retry-After": "60"})
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


def _form(scope: Scope, body: bytes) -> dict[str, str]:
    """Campos del formulario (POST urlencoded) o de la query (GET). Repetidos: el primero. Nunca levanta."""
    text = body.decode("latin-1") if scope.get("method") == "POST" else scope.get("query_string", b"").decode(
        "latin-1")
    out: dict[str, str] = {}
    for key, value in parse_qsl(text, keep_blank_values=True, max_num_fields=32):
        out.setdefault(key, value)
    return out


def _basic_credentials(scope: Scope) -> tuple[str, str] | None:
    value = Headers(scope=scope).get("authorization", "")
    if not value.lower().startswith("basic "):
        return None
    try:
        decoded = base64.b64decode(value[6:].strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    client_id, sep, secret = decoded.partition(":")
    return (unquote(client_id), unquote(secret)) if sep else None


def rate_bucket(provider: OAuthProvider) -> Callable[[str, Scope, bytes], Bucket]:
    """Llave de la ventana de cada petición limitada:
    - /register: una sola (no hay nada que identifique al que llega por Funnel);
    - /authorize: el client_id si está registrado; si no, la anónima;
    - /token y /revoke: el client_id solo si además se autentica (secreto correcto, o método none); un atacante
      que conozca el client_id pero no el secreto cae en la anónima y no agota la del conector;
    - /pending: el hash del token de espera de su cookie si está vivo; si no, la anónima."""

    def bucket(endpoint: str, scope: Scope, body: bytes) -> Bucket:
        anonymous: Bucket = (f"{endpoint}:-", None)
        if endpoint == "register":
            return anonymous
        if endpoint == "pending":
            _, wait = wait_from_headers(Headers(scope=scope), scope.get("query_string", b""))
            return (f"pending:{h(wait)[:24]}", None) if provider.wait_known(wait) else anonymous
        form = _form(scope, body)
        client_id, secret = form.get("client_id", ""), form.get("client_secret")
        if endpoint in ("token", "revoke") and (basic := _basic_credentials(scope)) is not None:
            client_id, secret = basic
        if not client_id or len(client_id) > 64:
            return anonymous
        record = provider.store.read()["clients"].get(client_id)
        if record is None:
            return anonymous
        if endpoint in ("token", "revoke"):
            info = record.get("info") or {}
            expected = info.get("client_secret")
            if expected is not None and not (secret and secrets.compare_digest(expected.encode(), secret.encode())):
                return anonymous
        return f"{endpoint}:{client_id}", client_id

    return bucket


class SessionGuard:
    """Delante del gestor de sesiones del SDK (mcp 2.0.0 crea y registra la sesión ANTES de validar la petición y,
    sin session_idle_timeout, nunca la borra):
    - primero la revisión de Host/Origin/Content-Type del SDK (DNS rebinding): el SDK la hace DESPUÉS de crear la
      sesión, así que una petición rechazada también dejaba una sesión viva;
    - una petición sin Mcp-Session-Id solo pasa si es POST con un `initialize` (cualquier otra → 400 sin crear
      nada); las de la era moderna del protocolo (sin sesiones) pasan tal cual;
    - antes de crear una sesión: se quitan las ya terminadas (DELETE) que el SDK deja registradas, y si el cliente
      ya tiene MAX_SESSIONS_PER_CLIENT (o hay MAX_SESSIONS en total) se cierra la más vieja (el cliente recibe 404
      en ella y, como dice el protocolo, abre otra)."""

    def __init__(self, app: ASGIApp, manager: Any, *, per_client: int = MAX_SESSIONS_PER_CLIENT,
                 total: int = MAX_SESSIONS):
        self.app, self.manager, self.per_client, self.total = app, manager, per_client, total
        self.security = TransportSecurityMiddleware(manager.security_settings)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        refused = await self.security.validate_request(Request(scope), is_post=scope.get("method") == "POST")
        if refused is not None:
            await refused(scope, receive, send)
            return
        headers = Headers(scope=scope)
        version = headers.get("mcp-protocol-version")
        if headers.get("mcp-session-id") is not None or (version is not None
                                                         and version not in HANDSHAKE_PROTOCOL_VERSIONS):
            await self.app(scope, receive, send)
            return
        body = b""
        if scope.get("method") == "POST":
            message = await receive()
            body = message.get("body", b"") if message["type"] == "http.request" else b""
        if not _is_initialize(body):
            await JSONResponse({"jsonrpc": "2.0", "id": None,
                                "error": {"code": -32600, "message": "Bad Request: Missing session ID"}},
                               status_code=400)(scope, receive, send)
            return
        user = scope.get("user")
        client_id = getattr(getattr(user, "access_token", None), "client_id", None)
        await self._make_room(client_id)
        await self.app(scope, _replay(body, receive), send)

    async def _make_room(self, client_id: str | None) -> None:
        instances: dict[str, Any] = self.manager._server_instances
        owners: dict[str, Any] = self.manager._session_owners
        for sid in [sid for sid, t in instances.items() if t.is_terminated]:
            instances.pop(sid, None)
            owners.pop(sid, None)
        mine = [sid for sid in instances if (owners.get(sid) or {}).get("client_id") == client_id]
        victims = mine[:max(0, len(mine) - self.per_client + 1)]
        rest = [sid for sid in instances if sid not in victims]
        victims += rest[:max(0, len(rest) - self.total + 1)]
        for sid in victims:
            transport = instances.pop(sid, None)
            owners.pop(sid, None)
            if transport is not None:
                with contextlib.suppress(Exception):
                    await transport.terminate()


def _is_initialize(body: bytes) -> bool:
    try:
        message = json.loads(body)
    except (ValueError, RecursionError):
        return False
    return isinstance(message, dict) and message.get("method") == "initialize"


def public_hosts(cfg: RemoteConfig) -> list[str]:
    """Host aceptados en el puerto público: el de public_url (con y sin puerto) y loopback:<puerto>."""
    parts = urlsplit(cfg.public_url)
    host = (parts.hostname or "").lower()
    return [host, f"{host}:{parts.port or 443}", f"127.0.0.1:{cfg.port}", f"localhost:{cfg.port}"]


def public_origins(cfg: RemoteConfig) -> list[str]:
    parts = urlsplit(cfg.public_url)
    host = (parts.hostname or "").lower()
    origins = [f"https://{host}"] + ([f"https://{host}:{parts.port}"] if parts.port not in (None, 443) else [])
    return origins + [f"http://127.0.0.1:{cfg.port}", f"http://localhost:{cfg.port}"]


class PublicApp:
    """ASGI del puerto público: SecurityHeaders → HostGuard → BodyLimit → RateLimit → WaitCookie → app del SDK
    (MCP + OAuth)."""

    def __init__(self, inner: ASGIApp, *, cfg: RemoteConfig, server: DiegoOSServer, gateway: Gateway | None,
                 audit: SealedLog, tool_audit: AuditLog, provider: OAuthProvider, monotonic: Callable[[], float],
                 sink: AuditSink):
        self.inner, self.server, self.gateway, self.audit, self.tool_audit = inner, server, gateway, audit, tool_audit
        self.sink = sink
        limits: dict[str, tuple[str, SlidingWindow]] = {
            path: (key, SlidingWindow(cfg.limits.oauth_per_minute, monotonic)) for path, key in OAUTH_LIMITED.items()}
        limits[PENDING_PATH] = ("pending", SlidingWindow(cfg.limits.pending_per_minute, monotonic))
        app: ASGIApp = WaitCookie(inner, cfg.public_url, cfg.pending_ttl + CODE_TTL)
        app = RateLimit(app, limits, rate_bucket(provider),
                        lambda key, client: sink.event("remote.rate_limited", client, reason=key))
        app = BodyLimit(app, cfg.max_body_bytes)
        app = HostGuard(app, public_hosts(cfg))
        self._app = SecurityHeaders(app, PUBLIC_HEADERS)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self._app(scope, receive, send)


# ------------------------------------------------------------------------------------------------ arranque

def _owner_ok(st: os.stat_result) -> bool:
    return st.st_uid in (os.geteuid(), 0)


def path_problem(path: Path, *, private_dir: bool = False) -> str | None:
    """None si solo diego (o root) puede cambiar `path` y su carpeta. private_dir: además, nadie más la lee."""
    try:
        st = os.lstat(path)
        parent = os.stat(path.parent)
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unreadable"
    if stat.S_ISLNK(st.st_mode):
        return "symlink"
    if not _owner_ok(st) or not _owner_ok(parent):
        return "foreign_owner"
    if st.st_mode & 0o022 or parent.st_mode & 0o022:
        return "group_or_world_writable"
    if private_dir and (not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o077):
        return "not_private_0700"
    return None


def _nearest_existing(path: Path) -> Path:
    while not path.exists() and path != path.parent:
        path = path.parent
    return path


def startup_problems(cfg: RemoteConfig) -> list[str]:
    """Todo lo que impide arrancar (fail closed). Lista vacía = puede arrancar. Sin secretos en los motivos."""
    problems: list[str] = []
    if cfg.host != settings.LOOPBACK or cfg.consent_host != settings.LOOPBACK:
        problems.append("bind: host and consent.host must be 127.0.0.1")
    try:
        settings.https_url("public_url", cfg.public_url)
        settings.https_url("approval_url", cfg.approval_url)
    except RemoteConfigError as exc:
        problems.append(f"url: {exc}")
    if not cfg.tailnet_login.strip() or not cfg.approval_url.strip():
        problems.append("consent: tailnet_login and approval_url are required")
    if not cfg.allowed_peers:
        problems.append("consent: allowed_peers is empty (nobody could approve)")
    if not cfg.audit_recipient_sha256:
        problems.append("audit: server.audit_recipient_sha256 is empty (no recipient may be used)")
    reason = check_recipients(cfg.audit_recipients, pinned=cfg.audit_recipient_sha256)
    if reason == RECIPIENTS_NOT_PINNED:
        unpinned = [fp for fp in recipient_fingerprints(cfg.audit_recipients) if fp not in cfg.audit_recipient_sha256]
        problems.append(f"audit: {reason} ({cfg.audit_recipients}): sha256 {', '.join(unpinned)} is not in "
                        "server.audit_recipient_sha256; records could not be sealed")
    elif reason is not None:
        problems.append(f"audit: {reason} ({cfg.audit_recipients}); records could not be sealed")
    for label, path in (("config", cfg.path), ("gateway config", cfg.gateway_config)):
        if (problem := path_problem(path)) is not None:
            problems.append(f"{label}: {problem} ({path})")
    if cfg.state_dir.exists() or cfg.state_dir.is_symlink():
        if (problem := path_problem(cfg.state_dir, private_dir=True)) is not None:
            problems.append(f"state_dir: {problem} ({cfg.state_dir})")
    elif (problem := path_problem(_nearest_existing(cfg.state_dir))) not in (None, "missing"):
        problems.append(f"state_dir parent: {problem} ({cfg.state_dir})")
    cache_dir = cfg.cache_path.parent
    target = cache_dir if cache_dir.exists() else _nearest_existing(cache_dir)
    if (problem := path_problem(target)) not in (None, "missing"):
        problems.append(f"cache_path: {problem} ({cache_dir})")
    return problems


class RemoteApps(NamedTuple):
    app: PublicApp           # puerto público; .server, .gateway, .audit, .tool_audit y .sink para serve() y la CLI
    consent_app: ASGIApp     # puerto de aprobaciones (tailnet)
    provider: OAuthProvider


def build(cfg: RemoteConfig, *, conninfo: str | None = None, clock: Callable[[], float] = time.time,
          monotonic: Callable[[], float] = time.monotonic, consent_peer_uid: PeerUid | None = None,
          consent_host_tables: HostTables | None = None) -> RemoteApps:
    """Arma las dos apps ASGI y el proveedor OAuth. StartupError si algo de startup_problems() falla;
    ConfigError si la config del gateway es inválida; ValueError si el puerto de aprobaciones no puede distinguir a
    root (en el unit, sin la vista del sistema de /proc/net/tcp). conninfo: DSN de dos_reader (por omisión,
    1Password). consent_host_tables: los descriptores de OpenFile= (serve()). consent_peer_uid: solo pruebas."""
    problems = startup_problems(cfg)
    if problems:
        raise StartupError("; ".join(problems))
    # UNA instancia para todo (OAuth, límites y cada llamada): un candado, un caché y las mismas huellas fijadas.
    audit = SealedLog(cfg.audit_path, cfg.audit_recipients, pinned=cfg.audit_recipient_sha256)
    sink = AuditSink(audit, AuditCoalescer(COALESCE_WINDOW_SECONDS, monotonic))
    provider = OAuthProvider(
        Store(cfg.oauth_store, clock=clock), cfg.public_url, resource_url=cfg.resource_url,
        allowed_redirect_uris=cfg.allowed_redirect_uris, access_ttl=cfg.access_ttl, refresh_ttl=cfg.refresh_ttl,
        pending_ttl=cfg.pending_ttl, max_clients=cfg.max_clients, max_pending=cfg.max_pending,
        client_idle_ttl=cfg.client_idle_ttl, audit=sink.oauth_hook, clock=clock)
    # Cada llamada a herramienta va a la MISMA bitácora sellada (via=remote, prefijo del cliente), por la misma
    # instancia de SealedLog (fijada).
    tool_audit = AuditLog(cfg.audit_path, via="remote", recipients_path=cfg.audit_recipients)
    tool_audit._log = audit
    gateway = load_gateway(cfg.gateway_config, audit_path=cfg.audit_path, cache_path=cfg.cache_path, via="remote",
                           namespaces=cfg.namespaces)
    try:
        if gateway is not None:
            gateway.audit = tool_audit
        calls = SlidingWindow(cfg.limits.tool_calls_per_minute, monotonic)

        async def call_guard(client_id: str | None) -> None:
            # Fail closed: si la bitácora dejó de poder sellarse (destinatarios borrados, inseguros o no fijados),
            # no hay llamadas sin registro. La revisión (y su sello de prueba) corre en un hilo, nunca en el loop.
            if not await anyio.to_thread.run_sync(lambda: tool_audit.sealed):
                raise MCPError(AUDIT_UNAVAILABLE, "audit_unavailable: tool calls are refused until the sealed "
                                                  "audit log works again")
            allowed, first = calls.hit(client_id or "-")
            if not allowed:
                if first:
                    await anyio.to_thread.run_sync(partial(sink.event, "remote.rate_limited", client_id,
                                                           reason="tool_calls"))
                raise MCPError(RATE_LIMITED, "rate_limited: too many tool calls per minute; try again shortly")

        auth = AuthSettings(
            issuer_url=cfg.public_url, resource_server_url=cfg.resource_url, required_scopes=[SCOPE],
            validate_token_resource=True,
            client_registration_options=ClientRegistrationOptions(enabled=True, valid_scopes=[SCOPE],
                                                                  default_scopes=[SCOPE]),
            revocation_options=RevocationOptions(enabled=True))
        server = create_server(conninfo if conninfo is not None else db.conninfo("dos_reader"), gateway,
                               name_separator="__", audit=tool_audit, call_guard=call_guard, require_audit=True,
                               auth_server_provider=provider, auth=auth, log_level="WARNING")

        # Puerto público: la página de espera NO aprueba nada (no tiene formulario). El token de espera sale de la
        # cookie de este navegador, nunca de la URL.
        @server.custom_route(PENDING_PATH, methods=["GET"])
        async def pending(request: Request) -> Response:
            ref, wait = wait_from_headers(request.headers, request.scope.get("query_string", b""))
            return await anyio.to_thread.run_sync(pending_page, provider, ref, wait, cfg.approval_url, PRODUCT)

        @server.custom_route("/health", methods=["GET"])
        async def health(request: Request) -> Response:
            return PlainTextResponse("ok")

        inner = server.streamable_http_app(
            host=cfg.host, max_request_body_size=cfg.max_body_bytes,
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True,
                                                         allowed_hosts=public_hosts(cfg),
                                                         allowed_origins=public_origins(cfg)))
        # Sesiones acotadas: expiran sin uso y solo un initialize crea una (ver SessionGuard).
        manager = server._lowlevel_server.session_manager
        manager.session_idle_timeout = SESSION_IDLE_SECONDS
        manager.max_sessions = MAX_SESSIONS
        manager.asgi_app = SessionGuard(manager.asgi_app, manager)
    except BaseException:
        if gateway is not None:
            gateway.close()
        raise
    peer_check: dict[str, Any] = {}
    if consent_peer_uid is not None:
        peer_check["peer_uid"] = consent_peer_uid
    try:
        consent_inner = build_consent_app(
            provider, cfg.tailnet_login, allowed_peers=cfg.allowed_peers, allowed_hosts=cfg.approval_hosts,
            title=f"{PRODUCT}: aprobaciones",
            description="Acceso de solo lectura a Diego OS desde claude.ai: eventos, fuentes y las herramientas del "
                        "gateway (Diego Money, Oral-B, Proton, Alexa, Kasa y Hermes).",
            host_tables=consent_host_tables, clock=monotonic, **peer_check)
    except BaseException:
        if gateway is not None:
            gateway.close()
        raise
    app = PublicApp(inner, cfg=cfg, server=server, gateway=gateway, audit=audit, tool_audit=tool_audit,
                    provider=provider, monotonic=monotonic, sink=sink)
    consent_app = BodyLimit(consent_inner, CONSENT_MAX_BODY, CONSENT_BODY_PATHS)
    return RemoteApps(app, consent_app, provider)


# ------------------------------------------------------------------------------------------------ servicio

@functools.cache
def header_deadline_protocol(seconds: float = HEADER_TIMEOUT_SECONDS) -> type[asyncio.Protocol]:
    """Protocolo h11 de uvicorn (se pasa como `http=`) que cierra la conexión si las cabeceras de una petición no
    llegan completas en `seconds`. Se arma al abrir la conexión y cada vez que vuelve a esperar una petición
    (reuso keep-alive, o restos del cliente tras la respuesta); se desarma mientras la app atiende (el cuerpo lo
    acota BodyLimit). uvicorn solo tiene timeout_keep_alive, que el primer byte cancela: alguien que manda las
    cabeceras byte por byte (o que no manda nada) retenía la conexión para siempre."""
    import h11
    from uvicorn.protocols.http.h11_impl import H11Protocol

    class HeaderDeadlineProtocol(H11Protocol):
        header_timeout = float(seconds)
        _deadline: asyncio.TimerHandle | None = None

        def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
            super().connection_made(transport)
            self._sync_deadline()

        def handle_events(self) -> None:
            super().handle_events()
            self._sync_deadline()

        def on_response_complete(self) -> None:
            super().on_response_complete()
            self._sync_deadline()

        def connection_lost(self, exc: Exception | None) -> None:
            self._cancel_deadline()
            super().connection_lost(exc)

        def _waiting(self) -> bool:
            """¿Esperando cabeceras (o restos tras responder), sin que la app esté atendiendo?"""
            if self.transport is None or self.transport.is_closing():
                return False
            if self.conn.their_state is h11.IDLE:
                return True
            return self.cycle is not None and self.cycle.response_complete

        def _sync_deadline(self) -> None:
            if self._waiting():
                if self._deadline is None:  # no se reinicia con cada byte: el plazo es para TODAS las cabeceras
                    self._deadline = self.loop.call_later(self.header_timeout, self._on_deadline)
            else:
                self._cancel_deadline()

        def _cancel_deadline(self) -> None:
            if self._deadline is not None:
                self._deadline.cancel()
                self._deadline = None

        def _on_deadline(self) -> None:
            self._deadline = None
            if self._waiting():
                with contextlib.suppress(h11.LocalProtocolError):
                    self.conn.send(h11.ConnectionClosed())
                self.transport.close()

    return HeaderDeadlineProtocol


class ListeningSocket(socket.socket):
    """Un listener abierto (bind + listen) ANTES de confine(): la capa de confine() niega bind() y listen() a todo el
    árbol. asyncio vuelve a llamar listen() al empezar a atender (Server._start_serving); en este socket, que ya
    escucha, esa llamada no hace nada."""

    def listen(self, backlog: int = 0, /) -> None:
        return None


LISTEN_BACKLOG = 2048  # el de uvicorn


def open_listener(host: str, port: int) -> ListeningSocket:
    """bind + listen de verdad (antes de confine()); OSError si el puerto está ocupado."""
    sock = ListeningSocket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        socket.socket.listen(sock, LISTEN_BACKLOG)
        sock.set_inheritable(False)
    except BaseException:
        sock.close()
        raise
    return sock


def _uvicorn_server(app: ASGIApp, host: str, port: int, *, sock: socket.socket | None = None, **extra: Any) -> Any:
    """uvicorn.Server sin manejo propio de señales (lo hace _run para los dos), sin logs de solicitudes y con plazo
    para las cabeceras (header_deadline_protocol). sock: un listener ya abierto (open_listener): uvicorn atiende ahí
    en vez de hacer bind/listen él (después de confine() no podría)."""
    import uvicorn

    extra.setdefault("http", header_deadline_protocol(HEADER_TIMEOUT_SECONDS))

    class Server(uvicorn.Server):
        @contextlib.contextmanager
        def capture_signals(self) -> Iterator[None]:
            # uvicorn instala sus manejadores y al final RE-LANZA la señal con el manejador por omisión: el proceso
            # moriría antes de cerrar el gateway (hijos stdio) y de sellar remote.stop.
            yield

        async def serve(self, sockets: list[socket.socket] | None = None) -> None:
            await super().serve(sockets=sockets if sockets is not None else ([sock] if sock is not None else None))

    return Server(uvicorn.Config(app, host=host, port=port, log_config=None, log_level="warning", access_log=False,
                                 server_header=False, date_header=False, timeout_keep_alive=5,
                                 timeout_graceful_shutdown=5, ws="none", **extra))


async def _run(servers: list[Any], gateway: Gateway | None, sweep: Callable[[], Any] | None = None) -> bool:
    """Corre los servidores hasta SIGTERM/SIGINT (True) o hasta que uno se detenga solo (False: se detienen
    todos y el proceso sale con error para que systemd lo reinicie). sweep: cada AUDIT_SWEEP_SECONDS, en un hilo
    (sella los resúmenes de la bitácora coalescida)."""
    loop = asyncio.get_running_loop()
    signalled = False

    def on_signal() -> None:
        nonlocal signalled
        force = signalled  # segunda señal: sin esperar conexiones abiertas
        signalled = True
        for server in servers:
            server.should_exit = True
            server.force_exit = server.force_exit or force

    async def prewarm() -> None:
        # Descubre los remotos en segundo plano: el primer tools/list de claude.ai ya no espera el arranque de
        # proton/hermes/oralb. Falla sola (el listado reintenta).
        await asyncio.sleep(PREWARM_DELAY_SECONDS)
        try:
            await gateway.ensure_discovered()  # type: ignore[union-attr]
        except Exception as exc:  # noqa: BLE001
            LOG.warning("gateway prewarm failed (%s)", type(exc).__name__)

    async def sweeping() -> None:
        while True:
            await asyncio.sleep(AUDIT_SWEEP_SECONDS)
            try:
                await anyio.to_thread.run_sync(sweep)  # type: ignore[arg-type]
            except Exception as exc:  # noqa: BLE001
                LOG.warning("audit sweep failed (%s)", type(exc).__name__)

    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, on_signal)
    warm = asyncio.create_task(prewarm()) if gateway is not None else None
    swept = asyncio.create_task(sweeping()) if sweep is not None else None
    tasks = [asyncio.create_task(server.serve()) for server in servers]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for server in servers:  # si uno se detuvo solo, se detienen todos
            server.should_exit = True
        await asyncio.gather(*tasks)
    finally:
        for task in (warm, swept):
            if task is not None:
                task.cancel()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.remove_signal_handler(sig)
    return signalled


# Lo que el sandbox del unit (ProtectHome=tmpfs + lista de BindReadOnlyPaths + InaccessiblePaths) debe esconder. Si
# con systemd algo de esto se ve, el unit no es el endurecido (o se le quitó algo): no arranca.
SANDBOX_HIDDEN_SOCKETS = ("bus", "systemd/private")
# Sockets con ruta de servicios de root (Landlock no restringe connect() a sockets UNIX con ruta): la LocalAPI del
# tailscaled principal (serve/funnel) y el bus del sistema.
SANDBOX_HIDDEN_SYSTEM_SOCKETS = ("/run/tailscale/tailscaled.sock", "/run/dbus/system_bus_socket")
SANDBOX_HIDDEN_PATHS = (".ssh", ".gnupg", ".hermes/.env", ".config/gh", ".local/share/keyrings",
                        ".config/diego-os/tenaz-sshd/ssh_host_ed25519_key", ".local/share/oralb-kpis/session.json",
                        ".local/share/oralb-kpis/discovery.json")


def _socket_reachable(path: Path) -> bool:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(1.0)
        try:
            sock.connect(str(path))
        except OSError:
            return False
    return True


def sandbox_problems(runtime_dir: Path | None = None, home: Path | None = None,
                     system_sockets: tuple[str, ...] = SANDBOX_HIDDEN_SYSTEM_SOCKETS) -> list[str]:
    """Bajo systemd: el bus de sesión real y el socket privado del gestor de usuario (StartTransientUnit = salir
    del sandbox), la LocalAPI de tailscaled y el bus del sistema no deben aceptar conexiones, y los secretos de $HOME
    no deben verse."""
    runtime = runtime_dir or Path(f"/run/user/{os.getuid()}")
    problems = [f"sandbox: {runtime / name} is reachable" for name in SANDBOX_HIDDEN_SOCKETS
                if _socket_reachable(runtime / name)]
    problems += [f"sandbox: {path} is reachable" for path in system_sockets if _socket_reachable(Path(path))]
    base = home or dos_config.HOME
    problems += [f"sandbox: {base / rel} is visible" for rel in SANDBOX_HIDDEN_PATHS if os.path.lexists(base / rel)]
    return problems


# ------------------------------------------------------------------------------------------------ red (Landlock)

# Puertos TCP que solo `op read` usa, y solo al arrancar: HTTPS a 1Password y DNS por TCP (op es Go estático y resuelve
# con los servidores de /etc/resolv.conf; pasa a TCP si la respuesta UDP llega truncada). El ExecStart del unit los
# permite; la capa que confine() agrega, nunca (aunque un remoto los pida: ese remoto queda sin red, falla cerrado).
STARTUP_ONLY_TCP = frozenset({53, 443})
# Tras la capa: un connect() a 127.0.0.1:443 debe fallar con EACCES (Landlock), no con ECONNREFUSED; y bind(),
# listen(), TCP Fast Open, MPTCP, io_uring, UDP y leer el token de la service account, también.
CONFINE_PROBE_PORT = 443
CGROUP_ROOT = Path("/sys/fs/cgroup")
STRAY_KILL_SECONDS = 3.0


def remote_gateway_config(cfg: RemoteConfig) -> Any:
    """La config del gateway tal como la usará build(): solo los namespaces de remote.toml."""
    from ..gateway.config import load as load_gateway_config
    from ..gateway.config import restrict

    return restrict(load_gateway_config(cfg.gateway_config), namespaces=cfg.namespaces, audit_path=cfg.audit_path,
                    cache_path=cfg.cache_path)


def bearer_refs(gcfg: Any) -> dict[str, tuple[str, ...]]:
    """op:// de cada remoto HTTP encendido de los namespaces publicados → los namespaces que lo usan."""
    out: dict[str, tuple[str, ...]] = {}
    for s in gcfg.servers:
        if s.enabled and s.transport == "http" and s.bearer_op_ref:
            out[s.bearer_op_ref] = (*out.get(s.bearer_op_ref, ()), s.namespace)
    return out


def startup_secret_refs(gcfg: Any) -> list[str]:
    """Toda referencia op:// que este proceso va a leer: la contraseña de dos_reader (salvo DSN explícito, como
    db.conninfo) y el bearer de cada remoto HTTP encendido de los namespaces publicados."""
    refs = [] if os.environ.get("DIEGO_OS_DSN_DOS_READER") else [dos_config.OP_REF_DB_PASSWORD["dos_reader"]]
    refs += list(bearer_refs(gcfg))
    return list(dict.fromkeys(refs))


def runtime_tcp_ports(gcfg: Any) -> frozenset[int]:
    """connect() TCP que el árbol necesita DESPUÉS de arrancar: Postgres (misma función que gateway/core.py), cada
    remoto HTTP encendido (puerto de su URL), lo que cada hijo stdio declara en su propio --connect-tcp y --http-get
    (deploy/launchers; los de --http-get los usa el ayudante de readonly_stdio.py, no el hijo: hermes) y el upstream
    de cada imap_proxy (el Bridge: con "imap-proxy" el hijo proton no tiene TCP, se conecta el proxy, que vive en
    ESTE proceso). Nunca STARTUP_ONLY_TCP."""
    ports: set[int] = set(attest.known_tcp_ports(gcfg.servers, strict=True))   # la misma de los puertos de prueba
    if (db_port := db.tcp_port("dos_reader")) is not None:
        ports.add(db_port)
    return frozenset(ports - STARTUP_ONLY_TCP)


def hidden_after_startup() -> tuple[str, ...]:
    """Lo que el árbol ya no puede leer después de confine(): el token de la service account de 1Password (todos los
    secretos ya están en memoria; con él se lee la bóveda entera) y la config de op."""
    return (str(dos_config.OP_TOKEN_FILE), str(dos_config.HOME / ".config" / "op"))


def confine_policy(connect: frozenset[int]) -> Any:
    """La capa de confine(): connect() TCP solo a `connect`, ningún bind() ni listen() (los dos listeners ya están
    abiertos), ningún UDP, --scope y el token escondido."""
    ll = landlock.impl()
    return ll.Policy(connect=connect, bind=frozenset(), scope=True, no_udp=True, hide=hidden_after_startup())


def _network_confined(policy: Any) -> bool:
    """¿La capa está puesta? Todo lo que la política niega tiene que fallar aquí, con connect() a 127.0.0.1:443."""
    ll = landlock.impl()
    try:
        ll.verify(policy, probe_port=CONFINE_PROBE_PORT)
    except ll.LandlockError as exc:
        LOG.error("confinement check failed: %s", exc)
        return False
    return True


class NotAlone(RuntimeError):
    """Queda otro proceso en el cgroup del unit (p. ej. un `op daemon`) y no se pudo detener."""


def _unit_main_process() -> bool:
    """¿Somos el proceso principal de un unit de systemd (INVOCATION_ID y el padre es el gestor)? Solo entonces todo
    el cgroup es nuestro (y matar lo demás es correcto). Un `serve` lanzado a mano desde la shell de otro servicio
    hereda su INVOCATION_ID, pero su padre es la shell."""
    if not os.environ.get("INVOCATION_ID"):
        return False
    try:
        return Path(f"/proc/{os.getppid()}/comm").read_text(encoding="ascii").strip() == "systemd"
    except OSError:
        return False


def cgroup_others(proc: Path = Path("/proc"), root: Path = CGROUP_ROOT) -> list[int]:
    """PIDs vivos de NUESTRO cgroup (v2) que no son este proceso: de su cgroup.procs o, si /sys/fs/cgroup no se ve
    desde aquí, recorriendo /proc/*/cgroup. OSError/ValueError/StopIteration si no se puede saber."""
    mine = (proc / "self" / "cgroup").read_text()
    line = next(line for line in mine.splitlines() if line.startswith("0::"))
    me = os.getpid()
    try:
        pids = [int(p) for p in (root / line[3:].strip().lstrip("/") / "cgroup.procs").read_text().split()]
    except OSError:
        pids = []
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                if (entry / "cgroup").read_text() == mine:
                    pids.append(int(entry.name))
            except OSError:
                continue
    return [pid for pid in pids if pid != me and _alive(pid, proc)]


def _alive(pid: int, proc: Path = Path("/proc")) -> bool:
    try:
        stat_line = (proc / str(pid) / "stat").read_text(encoding="ascii", errors="replace")
    except OSError:
        return False
    return stat_line.rpartition(")")[2].split()[:1] != ["Z"]


def ensure_alone(*, others: Callable[[], list[int]] = cgroup_others, wait: float = STRAY_KILL_SECONDS) -> int:
    """Antes de la capa (después, --scope no deja mandar señales): todo otro proceso del cgroup del unit (el `op
    daemon` que op deja, con red hacia 1Password y un socket en $XDG_RUNTIME_DIR, aunque stop_op_daemon no lo haya
    reconocido) recibe SIGKILL. NotAlone si alguno sigue. Devuelve cuántos se mataron."""
    killed = 0
    for pid in others():
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)
            killed += 1
    deadline = time.monotonic() + wait
    while (left := others()) and time.monotonic() < deadline:
        time.sleep(0.05)
    if left:
        raise NotAlone(f"{len(left)} other process(es) still in this unit's cgroup")
    return killed


def confine(cfg: RemoteConfig, *, alone: bool | None = None) -> frozenset[int]:
    """Antes de build(), de cualquier hilo o hijo, y con los dos listeners ya abiertos: lee de 1Password TODO secreto
    que el proceso usará (caché en memoria de secrets.py), deja a op_read sin 1Password (go_offline), detiene el `op
    daemon` que op deja corriendo y, bajo systemd, mata todo otro proceso del cgroup del unit; y agrega una capa de
    Landlock + seccomp (confine_policy): connect() TCP solo a runtime_tcp_ports (sin 443/53), ni bind() ni listen(),
    ni UDP, --scope y el token de la service account escondido. Desde aquí nada del árbol habla con 1Password ni
    con internet. Devuelve los puertos de connect.
    - La contraseña de dos_reader es obligatoria: SecretUnavailable (systemd reintenta, con espera creciente).
    - El bearer de un remoto HTTP, no: si falla DESPUÉS de leer la contraseña (la red a 1Password funciona, así que
      el problema es ese ítem), solo ese namespace queda sin token hasta el siguiente arranque; los demás atienden.
    - StartupError si la capa no quedó puesta; NotAlone si queda otro proceso en el cgroup.
    alone: matar lo que quede en el cgroup (por omisión, solo si somos el proceso principal de un unit)."""
    gcfg = remote_gateway_config(cfg)
    bearers = bearer_refs(gcfg)
    refs = startup_secret_refs(gcfg)
    prefetch([ref for ref in refs if ref not in bearers])
    loaded, missing = len(refs) - len(bearers), []
    for ref, namespaces in bearers.items():
        try:
            prefetch([ref])
            loaded += 1
        except SecretUnavailable:
            missing += namespaces
    go_offline()
    stop_op_daemon()  # antes de la capa: después, --scope ya no deja mandarle señales
    if alone is None:
        alone = _unit_main_process()
    if alone:
        try:
            ensure_alone()
        except (OSError, ValueError, StopIteration) as exc:
            raise StartupError(f"cannot read this unit's cgroup ({type(exc).__name__})") from None
    ll = landlock.impl()
    connect = runtime_tcp_ports(gcfg)
    policy = confine_policy(connect)
    try:
        ll.restrict(policy)
    except ll.LandlockError as exc:
        raise StartupError(f"landlock: {exc}") from None
    if not _network_confined(policy):
        raise StartupError("landlock: the layer is not in effect (127.0.0.1:443, bind, listen, fast open, mptcp, "
                           "io_uring, udp or the token did not answer EACCES)")
    if missing:
        LOG.warning("startup secret unavailable for namespace(s) %s: they stay down until the next start",
                    ",".join(sorted(set(missing))))
    LOG.info("network confined: %d secrets preloaded; tcp connect %s; no tcp bind/listen; no udp; scoped; "
             "1password token hidden", loaded, ",".join(map(str, sorted(connect))) or "-")
    return connect


def serve(config_path: Path | str | None = None) -> int:
    """Corre los dos puertos en un proceso. 0 al detenerse por señal; EXIT_CONFIG si no debe arrancar (config, sin
    poder sellar, sandbox incompleto bajo systemd, Landlock sin aplicar, sin la vista del sistema de /proc/net/tcp
    para el puerto de aprobaciones); 1 si falta la contraseña de la base (1Password caído), si queda otro proceso en
    el cgroup, o si un puerto no pudo abrirse o se cayó: systemd reintenta."""
    configure_logging()
    # Los descriptores de OpenFile= (/proc/net/tcp{,6} abiertos FUERA del user namespace del unit), antes que nada.
    host_tables = host_tables_from_env()
    if host_tables is not None and not host_tables.sees_root():
        LOG.warning("the host view of /proc/net/tcp shows no root-owned socket: approvals will be refused")
    if os.environ.get("INVOCATION_ID") and (problems := sandbox_problems()):
        LOG.error("refusing to start: %s", "; ".join(problems))
        return EXIT_CONFIG
    try:
        cfg = settings.load(config_path)
        # Las carpetas escribibles existen ANTES de la capa: lo que se crea después en una carpeta que contiene el
        # token escondido (aquí, $HOME) ya no se puede leer (ver landlock_exec --hide). Bajo systemd ya existen.
        private_dir(cfg.state_dir)
        private_dir(cfg.cache_path.parent)
    except (RemoteConfigError, ValueError, OSError) as exc:
        LOG.error("refusing to start: %s", exc)
        return EXIT_CONFIG
    # Los dos listeners se abren ANTES de la capa de confine(), que niega bind() y listen() a todo el árbol.
    listeners: list[socket.socket] = []
    try:
        for host, port in ((cfg.host, cfg.port), (cfg.consent_host, cfg.consent_port)):
            listeners.append(open_listener(host, port))
    except OSError as exc:
        LOG.error("a listener failed to start (%s)", type(exc).__name__)
        for sock in listeners:
            sock.close()
        return 1
    try:
        confine(cfg)
        apps = build(cfg, consent_host_tables=host_tables)
    except (RemoteConfigError, ConfigError, StartupError, ValueError) as exc:
        LOG.error("refusing to start: %s", exc)
        for sock in listeners:
            sock.close()
        return EXIT_CONFIG
    except (SecretUnavailable, NotAlone) as exc:
        LOG.error("refusing to start: %s", "startup secrets unavailable (1Password)"
                  if isinstance(exc, SecretUnavailable) else exc)
        for sock in listeners:
            sock.close()
        return 1
    gateway = apps.app.gateway
    # Un sello REAL antes de atender: si age no puede sellar aquí (sandbox, recursos…), no arranca.
    if not remote_event(apps.app.audit, "remote.start"):
        LOG.error("refusing to start: the sealed audit log cannot be written")
        if gateway is not None:
            gateway.close()
        for sock in listeners:
            sock.close()
        return EXIT_CONFIG
    public = _uvicorn_server(apps.app, cfg.host, cfg.port, sock=listeners[0], proxy_headers=False,
                             limit_concurrency=PUBLIC_CONCURRENCY, lifespan="on")
    # Aprobaciones: el client del scope tiene que ser el par TCP REAL (consent.py busca en /proc el dueño de su
    # socket: solo el tailscaled de root). X-Forwarded-For lo lee consent.py, y solo después de esa revisión.
    consent = _uvicorn_server(apps.consent_app, cfg.consent_host, cfg.consent_port, sock=listeners[1],
                              proxy_headers=False, limit_concurrency=CONSENT_CONCURRENCY, lifespan="off")
    LOG.info("starting on %s:%d (public, via Funnel) and %s:%d (approvals, tailnet only; peer sockets via %s); "
             "namespaces: %s", cfg.host, cfg.port, cfg.consent_host, cfg.consent_port,
             "the host view (OpenFile=)" if host_tables is not None else "/proc", ",".join(cfg.namespaces) or "-")
    clean = False
    try:
        clean = asyncio.run(_run([public, consent], gateway, apps.app.sink.flush))
    except SystemExit:  # uvicorn sale así si un puerto falla al arrancar
        LOG.error("a listener failed to start or stopped")
    finally:
        if gateway is not None:
            gateway.close()
        for sock in listeners:
            sock.close()
        apps.app.sink.flush(everything=True)  # las cuentas de las ventanas abiertas
        remote_event(apps.app.audit, "remote.stop", reason="signal" if clean else "error")
    if not clean:
        LOG.error("stopped without a signal; exiting with an error so systemd restarts it")
    return 0 if clean else 1


# ------------------------------------------------------------------------------------------------ check-config

def describe(cfg: RemoteConfig) -> dict[str, Any]:
    """Lo que se publicaría, sin arrancar nada ni leer secretos: namespaces, nombres publicados (de la allowlist;
    en vivo solo pasan los que el remoto anote como lectura), puertos y URLs. Nunca refs op://, comandos ni
    tokens."""
    out: dict[str, Any] = {
        "config": str(cfg.path), "public_url": cfg.public_url, "connector_url": cfg.resource_url,
        "listen": f"{cfg.host}:{cfg.port}", "approvals_listen": f"{cfg.consent_host}:{cfg.consent_port}",
        "approval_url": cfg.approval_url, "tailnet_login": cfg.tailnet_login,
        "allowed_peers": list(cfg.allowed_peers),
        "state_dir": str(cfg.state_dir), "audit_log": str(cfg.audit_path),
        "audit_recipients": str(cfg.audit_recipients), "audit_recipient_sha256": list(cfg.audit_recipient_sha256),
        "gateway_config": str(cfg.gateway_config),
        "requested_namespaces": list(cfg.namespaces),
        "rate_limits": {"oauth_per_minute_per_client": cfg.limits.oauth_per_minute,
                        "pending_per_minute": cfg.limits.pending_per_minute,
                        "tool_calls_per_minute_per_client": cfg.limits.tool_calls_per_minute},
        "native_tools": list(TOOL_NAMES),
    }
    from ..gateway.config import load as load_gateway_config
    from ..gateway.config import restrict

    gcfg = restrict(load_gateway_config(cfg.gateway_config), namespaces=cfg.namespaces,
                    audit_path=cfg.audit_path, cache_path=cfg.cache_path)
    gateway = Gateway(gcfg, via="remote", secret_reader=lambda ref: "")  # nada se conecta ni se lee aquí
    try:
        server = DiegoOSServer(gateway, TOOL_NAMES, name_separator="__", name="diego-os", log_level="WARNING")
        published: dict[str, list[str]] = {}
        for namespace, remote in sorted(gateway.remotes.items()):
            names = [server.published_name(f"{namespace}.{tool}") for tool in sorted(remote.allowed)]
            published[namespace] = [n for n in names if n]
        for name in gateway.local_tools:
            namespace = name.partition(".")[0] if "." in name else "cross"
            if (published_name := server.published_name(name)) is not None:
                published.setdefault(namespace, []).append(published_name)
    finally:
        gateway.close()
    present = {s.namespace: s.enabled for s in gcfg.servers}
    present.update({"kasa": bool(gcfg.kasa and gcfg.kasa.enabled), "smartlife": bool(gcfg.smartlife
                                                                                       and gcfg.smartlife.enabled)})
    out["gateway_tools"] = published
    out["namespaces_missing_or_disabled"] = [n for n in cfg.namespaces if not present.get(n)]
    return out
