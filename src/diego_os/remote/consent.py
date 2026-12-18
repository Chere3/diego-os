"""Página de aprobación de solicitudes OAuth del MCP remoto de Diego OS (puerto propio, SOLO tailnet).

Origen: ~/proyectos/mcp-common/mcp_common/consent.py (2026-12-13). Copiado, NO importado, y endurecido.

Se publica solo con `tailscale serve` (nunca funnel) y el puerto escucha en 127.0.0.1. Quien marca la conexión es
el tailscaled del SISTEMA (root), que conecta él mismo a 127.0.0.1:<puerto>. Cada petición debe, en este orden:
- venir de un socket de ROOT, uid 0 exacto en el espacio de usuarios inicial: el dueño del socket del otro extremo
  (su entrada en /proc/net/tcp{,6}) tiene que ser 0. Las tablas se leen por descriptores que abrió el gestor de
  servicios FUERA del user namespace del unit (OpenFile=/proc/net/tcp y tcp6: el kernel traduce los uid según
  quien ABRIÓ el archivo): dentro del unit (uid_map "1000 1000 1") un /proc/net/tcp abierto ahí muestra a root y a
  CUALQUIER otro uid (otras cuentas, y los 65536 subuid de diego: newuidmap + /etc/subuid) como 65534, así que no
  distingue a root de un proceso de diego dentro de un user namespace propio. Sin esa vista (en un user namespace
  sin root mapeado) no se arma la app. Si no se encuentra el socket, se rechaza. Así ningún proceso de diego
  (agentes, un hijo comprometido, el tailscaled en espacio de usuario del nodo de Funnel, ni uno con un subuid)
  puede hablarle a este puerto y falsificar las cabeceras de abajo;
- solo ENTONCES se lee X-Forwarded-For (el valor de más a la derecha: el que puso tailscale serve, que descarta los
  X-Forwarded-* que traía la petición). uvicorn no lo interpreta (proxy_headers=False);
- pasar los límites: SlidingWindow por par del tailnet (30/min); y, ya revisada la petición (abajo, sin E/S), la
  global de lo aceptado (60/min) o una aparte, compartida, para lo rechazado. Lo que no pasa el dueño del socket
  no cuenta, y lo que el tailnet manda de otros nodos (o con otro login) no agota la ventana de los dispositivos de
  Diego;
- NO traer la cabecera Tailscale-Funnel-Request (el tráfico de Funnel se rechaza siempre);
- traer un Host de la lista (el de approval_url, con y sin puerto): un rebinding de DNS (attacker.example
  apuntando a una IP del tailnet) trae su propio Host y se rechaza;
- venir de una IP del tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48; IPv4 mapeada en IPv6 incluida);
- traer Tailscale-User-Login igual al login configurado, sin distinguir mayúsculas (lo pone tailscale serve);
- venir de una de las IPs de allowed_peers (los dispositivos de Diego). `tailscale serve` pone el login del dueño
  a TODO nodo sin tags de Diego, incluidos los nodos de Funnel de este mismo servidor (sus llaves viven en
  ~/.local/state): sin esta lista, quien copie el estado de uno de esos nodos podría aprobar su propia solicitud.

Además, frente a mcp-common:
- la única acción es POST /decide: formulario urlencoded de máximo 1 KiB, sin campos repetidos, CSRF por
  transacción, y se rechaza si el navegador dice que viene de otro sitio (Sec-Fetch-Site u Origin de otro host;
  `Origin: null` se acepta porque Referrer-Policy no-referrer hace que el propio formulario lo mande así);
- la página NO muestra el código de cada solicitud: muestra cliente, edad, host de regreso, permiso y expiración,
  y aprobar exige ESCRIBIR el código que muestra la ventana de claude.ai de Diego (la página /pending de SU
  navegador). Un código que no es el de esa fila se rechaza y la solicitud sigue pendiente;
- cabeceras estrictas en TODAS las respuestas (también 403/404/405/413/429), incluido CSP default-src 'none' con
  estilos en línea como única excepción;
- todo lo que se muestra se escapa; cada rechazo se audita con su motivo (sin ruta, cabeceras, cuerpo ni IPs), y
  el hook del servicio los coalesce (el primero por motivo y ventana, más una cuenta): nunca un registro sellado
  por petición;
- nada que bloquee corre en el loop: la búsqueda en /proc, el proveedor (memoria, almacén) y los sellos van en
  hilos de trabajo.

pending_page() es para el puerto PÚBLICO: el navegador que inició /authorize espera ahí sin formulario; cuando Diego
decide, se le redirige (302) al redirect_uri con el código o el error; 410 si ya no existe. El token de espera NO
viaja en la URL: WaitCookie lo saca de la redirección de /authorize y lo deja en una cookie HttpOnly
`__Host-dos_wait_<ref>` de ESE navegador. Un enlace /pending reenviado a otro navegador no trae la cookie: 410, sin
mostrar ningún código (así nadie puede hacer que Diego vea en su dominio un código que coincida con la solicitud de
otro). pending_page() bloquea (memoria del proveedor y, al podar, un sello): el servicio la llama en un hilo.
"""

from __future__ import annotations

import contextlib
import html
import ipaddress
import os
import secrets
import struct
import threading
import time
from collections.abc import Callable, MutableMapping
from functools import partial
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, parse_qsl, urlsplit

import anyio.to_thread
from starlette.applications import Starlette
from starlette.datastructures import Headers, MutableHeaders
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .limits import SlidingWindow
from .oauth import OAuthProvider, valid_ref

_BASE_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
CONSENT_HEADERS = {**_BASE_HEADERS, "Content-Security-Policy": (
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")}
PENDING_HEADERS = {**_BASE_HEADERS, "Content-Security-Policy": (
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")}
MAX_FORM_BYTES = 1024
WAIT_COOKIE_PREFIX = "__Host-dos_wait_"
# Límites del puerto de aprobaciones (ventanas de 60 s): por par del tailnet, lo aceptado en total y, aparte, lo
# rechazado en total (otros nodos del tailnet, login equivocado…): nunca comparten ventana con lo aceptado.
CONSENT_PER_PEER_PER_MINUTE = 30
CONSENT_PER_MINUTE = 60
CONSENT_REFUSED_PER_MINUTE = 60
# Nombres de los descriptores de OpenFile= (deploy/systemd-user/diego-os-remote.service): /proc/net/tcp y tcp6
# abiertos por el gestor de servicios, fuera del user namespace del unit.
HOST_TABLE_FDNAMES = {"tcp4": "tcp", "tcp6": "tcp6"}
SD_LISTEN_FDS_START = 3
PROC = Path("/proc")
_TAILNET = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))
_STYLE = "font-family:system-ui,sans-serif;max-width:42rem;margin:3rem auto;padding:0 1rem;line-height:1.45"
# Estados de /proc/net/tcp que no son un socket vivo con dueño: TIME_WAIT (uid 0, sin inodo) y LISTEN.
_NOT_LIVE = frozenset({"06", "0A"})
CLOSE = {"Connection": "close"}

# (cliente, servidor) del scope ASGI → uid del dueño del socket del cliente (visto desde aquí) o None.
PeerUid = Callable[[Any, Any], int | None]


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def tailnet_ip(host: str | None) -> str | None:
    """La IP normalizada si es del tailnet (100.64.0.0/10 o fd7a:115c:a1e0::/48; una IPv4 mapeada en IPv6 se
    evalúa como IPv4); None si no lo es o no es una IP. Loopback no es tailnet."""
    try:
        ip = ipaddress.ip_address(host or "")
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip) if any(ip.version == net.version and ip in net for net in _TAILNET) else None


def peer_allowed(host: str | None) -> bool:
    """¿Par del tailnet? (loopback no: una petición que no pasó por tailscale serve no trae su X-Forwarded-For)."""
    return tailnet_ip(host) is not None


def forwarded_peer(headers: Headers) -> str | None:
    """La IP del tailnet que tailscale serve pone en X-Forwarded-For: el valor de más a la derecha (lo agregó el
    último salto, el único en el que se confía; serve además descarta los que traía la petición). None si no hay o
    no es del tailnet. Solo tiene sentido DESPUÉS de comprobar que el socket es del tailscaled de root."""
    values = headers.getlist("x-forwarded-for")
    if not values:
        return None
    return tailnet_ip(values[-1].rsplit(",", 1)[-1].strip())


# ------------------------------------------------------------------------------------------------ dueño del socket

def _endpoint(addr: Any) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int] | None:
    try:
        host, port = addr[0], int(addr[1])
        ip = ipaddress.ip_address(str(host))
    except (TypeError, ValueError, IndexError):
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip, port


def _proc_forms(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int) -> frozenset[str]:
    """Cómo escribe el kernel esa dirección en /proc/net/tcp (IPv4: el u32 en orden del host) y en tcp6 (los cuatro
    u32 de la IPv6; una IPv4 aparece ahí como ::ffff:a.b.c.d)."""
    forms = set()
    if ip.version == 4:
        forms.add(f"{struct.unpack('=I', ip.packed)[0]:08X}:{port:04X}")
        ip = ipaddress.IPv6Address(b"\0" * 10 + b"\xff\xff" + ip.packed)
    forms.add("".join(f"{w:08X}" for w in struct.unpack("=4I", ip.packed)) + f":{port:04X}")
    return frozenset(forms)


class HostTables:
    """/proc/net/tcp y tcp6 por descriptores ya abiertos FUERA de nuestro user namespace (OpenFile= del unit). El
    kernel traduce el uid de cada socket al espacio de usuarios de quien abrió el archivo: por aquí se ven los uid
    reales del sistema (root = 0; un subuid de diego, el suyo), aunque este proceso viva en un user namespace donde
    todos ellos son 65534. Cada lectura empieza en 0 (pread) bajo un candado: varios hilos la comparten."""

    def __init__(self, fds: dict[str, int]):
        if set(fds) != {"tcp", "tcp6"}:
            raise ValueError("host tables need both tcp and tcp6")
        self.fds = dict(fds)
        self._lock = threading.Lock()

    def read(self, name: str) -> str:
        fd = self.fds[name]
        chunks: list[bytes] = []
        with self._lock:
            offset = 0
            while True:
                chunk = os.pread(fd, 65536, offset)
                if not chunk:
                    break
                chunks.append(chunk)
                offset += len(chunk)
        return b"".join(chunks).decode("ascii", errors="replace")

    def sees_root(self) -> bool:
        """¿Aparece algún socket con uid 0 (p. ej. el sshd o el tailscaled de root escuchando)? En la vista del
        sistema siempre hay; si no aparece ninguno, los descriptores se abrieron dentro del user namespace (root se
        vería como 65534) y el puerto de aprobaciones rechazaría todo (falla cerrado). Solo para avisar."""
        for name in ("tcp", "tcp6"):
            try:
                lines = self.read(name).splitlines()[1:]
            except OSError:
                continue
            if any(len(f) > 7 and f[7] == "0" for f in (line.split() for line in lines)):
                return True
        return False

    def close(self) -> None:
        for fd in self.fds.values():
            with contextlib.suppress(OSError):
                os.close(fd)


def host_tables_from_env(environ: MutableMapping[str, str] | None = None, *, first_fd: int = SD_LISTEN_FDS_START,
                         pid: int | None = None) -> HostTables | None:
    """Los descriptores tcp4/tcp6 que systemd pasa con OpenFile= (protocolo sd_listen_fds: LISTEN_PID, LISTEN_FDS,
    LISTEN_FDNAMES, desde el 3). None si no vienen (fuera del unit). Se marcan CLOEXEC (ningún hijo los hereda) y
    las variables LISTEN_* se quitan del entorno (tampoco las heredan)."""
    env = os.environ if environ is None else environ
    try:
        if int(env.get("LISTEN_PID", "-1")) != (os.getpid() if pid is None else pid):
            return None
        count = int(env.get("LISTEN_FDS", "0"))
    except ValueError:
        return None
    names = env.get("LISTEN_FDNAMES", "").split(":") if count else []
    found: dict[str, int] = {}
    for index, name in enumerate(names[:count]):
        fd = first_fd + index
        try:
            os.set_inheritable(fd, False)
        except OSError:
            continue
        if name in HOST_TABLE_FDNAMES:
            found[HOST_TABLE_FDNAMES[name]] = fd
    for key in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        env.pop(key, None)
    return HostTables(found) if set(found) == {"tcp", "tcp6"} else None


def socket_peer_uid(client: Any, server: Any, *, proc: Path = PROC, tables: HostTables | None = None) -> int | None:
    """uid del dueño del socket del OTRO extremo de esta conexión: la entrada de /proc/net/tcp{,6} cuya dirección
    local es la del cliente (`client` del scope, el par TCP real) y cuya remota es la nuestra (`server`). Ambos
    extremos viven en esta máquina (el puerto escucha en loopback). Con `tables` (HostTables) se lee la vista del
    sistema (uid reales); si no, `proc` (uid vistos desde nuestro espacio de usuarios). None si no aparece o es
    ambigua: se rechaza (falla cerrado)."""
    local, remote = _endpoint(client), _endpoint(server)
    if local is None or remote is None:
        return None
    want_local, want_remote = _proc_forms(*local), _proc_forms(*remote)
    uids: set[int] = set()
    for name in ("tcp", "tcp6"):
        try:
            if tables is not None:
                text = tables.read(name)
            else:
                text = (proc / "net" / name).read_text(encoding="ascii", errors="replace")
        except OSError:
            continue
        for line in text.splitlines()[1:]:
            fields = line.split()
            if (len(fields) < 10 or fields[1] not in want_local or fields[2] not in want_remote
                    or fields[3] in _NOT_LIVE or fields[9] == "0"):
                continue
            try:
                uids.add(int(fields[7]))
            except ValueError:
                return None
    return uids.pop() if len(uids) == 1 else None


def trusted_proxy_uid(proc: Path = PROC) -> int | None:
    """uid con el que aparecen en /proc/net/tcp (abierto desde este espacio de usuarios) los sockets de root, es
    decir, del tailscaled del sistema: 0 sin user namespace; el uid de adentro si root está mapeado; None si root
    NO está mapeado (dentro del unit, uid_map "1000 1000 1"): ahí root y cualquier otro uid (otra cuenta, un subuid
    de diego) se ven igual (overflowuid) y la tabla no sirve para distinguirlos. ValueError si no se puede saber."""
    try:
        for line in (proc / "self" / "uid_map").read_text().splitlines():
            inside, outside, count = (int(x) for x in line.split())
            if outside <= 0 < outside + count:
                return inside - outside
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot tell how root-owned sockets look from here ({type(exc).__name__})") from None
    return None


# ------------------------------------------------------------------------------------------------ revisión

def check_request(request: Request, tailnet_login: str, allowed_peers: frozenset[str] | set[str] | None = None,
                  allowed_hosts: frozenset[str] | set[str] | None = None) -> str | None:
    """Motivo de rechazo, o None si la petición puede ver o decidir solicitudes pendientes. El par sale de
    X-Forwarded-For: llamar SOLO después de comprobar el dueño del socket (build_consent_app lo hace). allowed_peers
    y allowed_hosts: None = sin esa revisión (solo pruebas); build_consent_app siempre pasa las dos."""
    if "tailscale-funnel-request" in request.headers:
        return "funnel"
    if allowed_hosts is not None and request.headers.get("host", "").strip().lower() not in allowed_hosts:
        return "bad_host"
    peer = forwarded_peer(request.headers)
    if peer is None:
        return "not_tailnet"
    login = request.headers.get("tailscale-user-login", "").strip()
    if not login:
        return "login_missing"
    if not tailnet_login.strip() or login.casefold() != tailnet_login.strip().casefold():
        return "login_mismatch"
    if allowed_peers is not None and peer not in allowed_peers:
        return "peer_not_allowed"
    return None


def cross_site_reason(request: Request) -> str | None:
    """Para el POST: rechaza lo que el navegador marca como de otro sitio (CSRF, además del token)."""
    site = request.headers.get("sec-fetch-site")
    if site is not None and site.strip().lower() not in ("same-origin", "none"):
        return "cross_site"
    origin = (request.headers.get("origin") or "null").strip()
    if origin != "null" and urlsplit(origin).netloc.lower() != request.headers.get("host", "").strip().lower():
        return "cross_origin"
    return None


async def _read_body(request: Request, limit: int) -> bytes | None:
    """Cuerpo completo, o None si pasa de `limit` bytes (se corta sin leer el resto)."""
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > limit:
                return None
        except ValueError:
            return None
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_form(body: bytes) -> dict[str, str] | None:
    try:
        pairs = parse_qsl(body.decode("ascii"), keep_blank_values=True, max_num_fields=8)
    except (UnicodeDecodeError, ValueError):
        return None
    form: dict[str, str] = {}
    for key, value in pairs:
        if key in form:  # campos repetidos: ambiguo, se rechaza
            return None
        form[key] = value
    return form


def _ago(seconds: float) -> str:
    minutes = int(max(0, seconds) // 60)
    return "hace menos de 1 min" if minutes < 1 else f"hace {minutes} min"


class SecurityHeaders:
    """Middleware ASGI: pone las cabeceras de seguridad en toda respuesta HTTP, incluidas las de error del router."""

    def __init__(self, app: ASGIApp, headers: dict[str, str]):
        self.app, self.headers = app, headers

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for key, value in self.headers.items():
                    headers[key] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


def build_consent_app(provider: OAuthProvider, tailnet_login: str, *, allowed_peers: tuple[str, ...] | list[str],
                      allowed_hosts: tuple[str, ...] | list[str] | None = None,
                      title: str = "Diego OS MCP: aprobaciones",
                      description: str = "Acceso de solo lectura a Diego OS (eventos, fuentes y herramientas "
                                         "publicadas por el gateway).",
                      peer_uid: PeerUid | None = None, host_tables: HostTables | None = None,
                      per_minute: int = CONSENT_PER_MINUTE, per_peer_per_minute: int = CONSENT_PER_PEER_PER_MINUTE,
                      refused_per_minute: int = CONSENT_REFUSED_PER_MINUTE,
                      clock: Callable[[], float] = time.monotonic) -> Starlette:
    """App del puerto de aprobación (tailnet). Audita con provider.audit_event (en un hilo). allowed_peers
    (obligatoria): IPs del tailnet de los dispositivos de Diego. allowed_hosts: Host aceptados (el de approval_url);
    None = cualquiera (solo pruebas). Dueño del socket: host_tables (OpenFile= del unit: uid reales, se acepta 0);
    sin ellas, /proc de este proceso, que solo sirve si root está mapeado aquí (si no, ValueError). peer_uid: solo
    pruebas (la búsqueda inyectada; se acepta 0)."""
    if not (tailnet_login or "").strip():
        raise ValueError("tailnet_login es obligatorio (p. ej. Chere3@github)")
    peers = frozenset(ip for ip in (tailnet_ip(p) for p in allowed_peers or ()) if ip)
    if not peers or len(peers) != len(set(allowed_peers)):
        raise ValueError("allowed_peers: una o más IPs del tailnet de los dispositivos que aprueban")
    hosts = frozenset(h.lower() for h in allowed_hosts) if allowed_hosts is not None else None
    trusted = 0
    if peer_uid is None and host_tables is not None:
        peer_uid = partial(socket_peer_uid, tables=host_tables)
    elif peer_uid is None:
        mapped = trusted_proxy_uid()
        if mapped is None:
            raise ValueError("the approval port needs the host view of /proc/net/tcp{,6} (OpenFile= in the unit): "
                             "inside this user namespace root and every other uid (subuids included) look the same")
        trusted, peer_uid = mapped, socket_peer_uid
    if trusted == os.getuid():
        raise ValueError("the approval port cannot tell tailscaled from this service (same uid): do not run as root")
    by_peer = SlidingWindow(per_peer_per_minute, clock)
    overall = SlidingWindow(per_minute, clock)
    refused = SlidingWindow(refused_per_minute, clock)

    async def refuse(reason: str, status: int = 403, text: str = "forbidden", client_id: str | None = None,
                     ref: str | None = None, headers: dict[str, str] | None = None) -> Response:
        await anyio.to_thread.run_sync(partial(provider.audit_event, "oauth.consent_refused", client_id, ref=ref,
                                               reason=reason))
        return PlainTextResponse(text, status_code=status, headers=headers)

    async def limited() -> Response:
        return await refuse("rate_limited", 429, "too many requests", headers={**CLOSE, "Retry-After": "60"})

    async def guard(request: Request) -> Response | None:
        scope = request.scope
        uid = await anyio.to_thread.run_sync(peer_uid, scope.get("client"), scope.get("server"))
        if uid is None or uid != trusted:
            # Un proceso local (de diego o de cualquier otro que no sea root) hablándole directo al puerto: las
            # cabeceras de Tailscale que trae no valen nada.
            return await refuse("not_tailscale_serve", headers=CLOSE)
        peer = forwarded_peer(request.headers)
        if not by_peer.hit(peer or "-")[0]:
            return await limited()
        # Revisión pura (sin E/S) ANTES de la ventana global: lo rechazado (otro nodo del tailnet, otro login, otro
        # Host…) va a su propia ventana compartida y nunca agota la de los dispositivos de Diego.
        reason = check_request(request, tailnet_login, peers, hosts)
        if reason is not None:
            if not refused.hit("all")[0]:
                return await limited()
            if reason == "peer_not_allowed":
                # Solo llega aquí quien ya trae el login de Diego: se le dice qué IP agregar (la suya; no va al log).
                return await refuse(reason, text=f"este dispositivo ({peer}) no está en consent.allowed_peers")
            return await refuse(reason)
        if not overall.hit("all")[0]:
            return await limited()
        return None

    def page(heading: str, body: str, status: int = 200) -> HTMLResponse:
        doc = (f"<!doctype html><html lang=es><meta charset=utf-8><meta name=viewport content='width=device-width'>"
               f"<title>{_e(title)}</title><body style='{_STYLE}'><h1>{_e(heading)}</h1>{body}</body></html>")
        return HTMLResponse(doc, status_code=status)

    async def index(request: Request) -> Response:
        if (r := await guard(request)) is not None:
            return r
        pending = await anyio.to_thread.run_sync(provider.list_pending)
        now = provider.clock()
        rows = []
        for txn, p in pending:
            params = p["params"]
            redirect = urlsplit(str(params.redirect_uri))
            mins = max(1, int((p["expires_at"] - now + 59) // 60))
            name = p["client_name"] or p["client_id"][:8]
            scope = " ".join(params.scopes or [provider.scope])
            hidden = f"<input type=hidden name=txn value='{_e(txn)}'><input type=hidden name=csrf value='{_e(p['csrf'])}'>"
            # Sin el código: Diego escribe el que ve en SU ventana. Si la página lo mostrara, bastaría copiarlo de
            # aquí y aprobar una solicitud ajena.
            rows.append(
                f"<li style='margin-bottom:1.2rem'><b style='font-size:1.15rem'>{_e(name)}</b><br>"
                f"pedida {_ago(now - p.get('created_at', now))} · regresa a "
                f"<code>{_e(redirect.scheme)}://{_e(redirect.netloc)}</code> · permiso <code>{_e(scope)}</code> · "
                f"expira en {mins} min"
                f"<form method=post action=decide style='margin:.4rem 0'>{hidden}"
                "<label>Código que muestra tu ventana de claude.ai: <input name=code required autocomplete=off "
                "maxlength=6 size=7 pattern='[0-9A-Fa-f]{6}' style='font-family:monospace;text-transform:uppercase'>"
                "</label> <button name=decision value=approve>Aprobar</button></form>"
                f"<form method=post action=decide style='margin:.2rem 0'>{hidden}"
                "<button name=decision value=deny>Rechazar</button></form></li>")
        body = (f"<p>{_e(description)}</p><p>Aprueba solo una conexión que acabas de iniciar tú desde claude.ai: "
                "escribe el código de 6 caracteres que muestra <b>tu</b> ventana. Esta página no muestra códigos; "
                "si alguien te dicta uno, no lo escribas. Si no ves tu ventana, rechaza.</p>"
                + (f"<ul style='padding-left:1rem'>{''.join(rows)}</ul>" if rows
                   else "<p>No hay solicitudes pendientes.</p>"))
        return page("Solicitudes pendientes", body)

    async def decide(request: Request) -> Response:
        if (r := await guard(request)) is not None:
            return r
        if (reason := cross_site_reason(request)) is not None:
            return await refuse(reason)
        ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if ctype != "application/x-www-form-urlencoded":
            return await refuse("bad_content_type", 415, "unsupported media type")
        raw = await _read_body(request, MAX_FORM_BYTES)
        if raw is None:
            return await refuse("form_too_large", 413, "form too large")
        form = _parse_form(raw)
        if form is None or form.get("decision") not in ("approve", "deny"):
            return await refuse("bad_form", 400, "bad request")
        txn, csrf, approve = form.get("txn", ""), form.get("csrf", ""), form["decision"] == "approve"
        p = await anyio.to_thread.run_sync(provider.get_pending, txn)
        if p is None or not csrf or not secrets.compare_digest(p["csrf"].encode(), csrf.encode()):
            return await refuse("csrf_or_expired", 400, "solicitud inválida o expirada",
                                client_id=p["client_id"] if p else None, ref=p["ref"] if p else None)
        if approve:
            typed = form.get("code", "").strip().upper()
            if not secrets.compare_digest(typed.encode(), p["ref"].encode()):
                # Sigue pendiente: Diego puede corregir el código (o buscar la fila que sí es suya) o rechazarla.
                return await refuse("code_mismatch", 400, "el código no coincide con el de esta solicitud; no se "
                                    "aprobó", client_id=p["client_id"], ref=p["ref"])
        login = request.headers.get("tailscale-user-login", "").strip()
        try:
            await anyio.to_thread.run_sync(partial(provider.complete_consent, txn, csrf, approve,
                                                   approved_by=login))
        except PermissionError as exc:
            if str(exc) == "client_gone":  # complete_consent ya lo auditó
                return PlainTextResponse("el cliente ya no está registrado", status_code=400)
            return await refuse("csrf_or_expired", 400, "solicitud inválida o expirada",
                                client_id=p["client_id"], ref=p["ref"])
        # El código NO se manda a este navegador: lo recoge la página /pending de la ventana que lo pidió.
        verb = "aprobada" if approve else "rechazada"
        return page(f"Solicitud {verb}",
                    "<p>La ventana que la pidió continuará sola en unos segundos. Puedes cerrar esta pestaña.</p>"
                    "<p><a href='./'>Ver pendientes</a></p>")

    return Starlette(routes=[Route("/", index, methods=["GET"]), Route("/decide", decide, methods=["POST"])],
                     middleware=[Middleware(SecurityHeaders, headers=CONSENT_HEADERS)])


# ------------------------------------------------------------------------------------------------ espera pública

def wait_cookie_name(ref: str) -> str:
    return WAIT_COOKIE_PREFIX + ref


def _cookie_header(ref: str, value: str, max_age: int) -> str:
    return (f"{wait_cookie_name(ref)}={value}; Max-Age={max(0, int(max_age))}; Path=/; Secure; HttpOnly; "
            "SameSite=Lax")


def wait_from_headers(headers: Headers, query_string: bytes | str) -> tuple[str, str]:
    """(ref, token de espera) de una petición a /pending: ref de la query (?ref=XXXXXX), token SOLO de la cookie de
    ese ref. Un `w` en la query se ignora (así un enlace reenviado no sirve en otro navegador)."""
    qs = query_string.decode("latin-1") if isinstance(query_string, bytes) else query_string
    ref = (parse_qs(qs).get("ref") or [""])[0].strip().upper()
    if not valid_ref(ref):
        return "", ""
    cookie = SimpleCookie()
    try:
        cookie.load(headers.get("cookie", ""))
    except Exception:  # noqa: BLE001 - cookie malformada: como si no hubiera
        return ref, ""
    morsel = cookie.get(wait_cookie_name(ref))
    return ref, (morsel.value if morsel is not None else "")


class WaitCookie:
    """Puerto público: en la redirección 302 de /authorize a /pending?ref=…&w=…, saca `w` de la URL y lo pone en la
    cookie `__Host-dos_wait_<ref>` (Secure, HttpOnly, SameSite=Lax, Path=/) de ESE navegador. Es una navegación de
    primer nivel desde claude.ai: la cookie se guarda y viaja en las recargas de /pending (mismo origen)."""

    def __init__(self, app: ASGIApp, public_url: str, max_age: int):
        self.app, self.max_age = app, int(max_age)
        self.public = public_url.rstrip("/")
        self.prefix = self.public + "/pending?"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("path") != "/authorize":
            await self.app(scope, receive, send)
            return

        async def send_bound(message: Message) -> None:
            if message["type"] == "http.response.start" and message.get("status") in (302, 303):
                headers = MutableHeaders(scope=message)
                location = headers.get("location", "")
                if location.startswith(self.prefix):
                    query = parse_qs(location[len(self.prefix):])
                    ref = (query.get("ref") or [""])[0]
                    wait = (query.get("w") or [""])[0]
                    if valid_ref(ref) and wait and all(c.isalnum() or c in "-_" for c in wait):
                        headers["location"] = f"{self.public}/pending?ref={ref}"
                        headers.append("set-cookie", _cookie_header(ref, wait, self.max_age))
                    else:  # nunca se deja un token de espera en la URL
                        headers["location"] = f"{self.public}/pending"
            await send(message)

        await self.app(scope, receive, send_bound)


def pending_page(provider: OAuthProvider, ref: str, wait: str, approval_url: str, product: str) -> Response:
    """Página del puerto PÚBLICO para el navegador que inició /authorize. Sin formulario, sin id de transacción ni
    CSRF. Se recarga sola (meta refresh, sin JS) y, cuando Diego decide en la página del tailnet, redirige a ESTE
    navegador (identificado por su cookie de espera de un solo uso) al redirect_uri con el código o el error. Es el
    ÚNICO lugar que muestra el código de la solicitud. Bloquea: llamar desde un hilo de trabajo."""
    state, info = provider.poll_decision((wait or "")[:128], ref) if valid_ref(ref) else ("gone", None)
    clear = {"Set-Cookie": _cookie_header(ref, "", 0)} if valid_ref(ref) else {}
    if state == "done" and info is not None:
        return RedirectResponse(info["url"], status_code=302, headers={**PENDING_HEADERS, **clear})
    title = _e(product)
    if state == "gone" or info is None:
        body = (f"<!doctype html><html lang=es><meta charset=utf-8><title>{title}</title><body style='{_STYLE}'>"
                "<h1>Solicitud no disponible</h1><p>Expiró, se rechazó, ya se usó o se abrió en otro navegador. "
                "Vuelve a conectar desde claude.ai.</p><p>This request expired, was already used or was opened in "
                "another browser. Start again from claude.ai.</p></body></html>")
        return HTMLResponse(body, status_code=410, headers={**PENDING_HEADERS, **clear})
    shown, url = _e(info["ref"]), _e(approval_url)
    mins = max(1, int((info["expires_at"] - provider.clock() + 59) // 60))
    body = (f"<!doctype html><html lang=es><meta charset=utf-8><meta http-equiv=refresh content=3>"
            f"<title>{title}</title><body style='{_STYLE}'><h1>Solicitud pendiente {shown}</h1>"
            f"<p>Abre <b>{url}</b> desde tu laptop o tu teléfono (red Tailscale), busca esta solicitud y escribe "
            f"este código: <b style='font-family:monospace;font-size:1.2rem'>{shown}</b>. La página de aprobación "
            f"no muestra códigos: solo se aprueba escribiendo el que ves aquí. Expira en {mins} min.</p>"
            "<p>Si no iniciaste tú esta conexión desde claude.ai, no la apruebes.</p>"
            "<p>Esta página se actualiza sola y continuará en cuanto la apruebes.</p>"
            f"<p>Open {url} from your Tailscale network and type the code above on this request (the approval page "
            "does not show codes). This page cannot approve anything; it refreshes itself and continues once "
            "approved.</p></body></html>")
    return HTMLResponse(body, headers=PENDING_HEADERS)
