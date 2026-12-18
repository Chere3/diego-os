"""Servidor de autorización OAuth 2.1 del MCP remoto de Diego OS (protocolo de proveedor de mcp 2.0.0).

Origen: ~/proyectos/mcp-common/mcp_common/oauth.py (2026-12-13). Copiado, NO importado: Diego OS se mantiene
autocontenido y con versiones fijadas. Igual que allá:
- registro dinámico, código de autorización + PKCE (S256, lo verifica el SDK), rotación del refresh token;
- /authorize solo crea una solicitud PENDIENTE (10 min). Se aprueba en la página del tailnet (consent.py), nunca en
  el puerto público. El navegador que pidió /authorize recibe la decisión con un token de espera de un solo uso.

Endurecido para Diego OS:
- Registro: cada redirect_uri debe estar en una lista exacta (producción: los callbacks de claude.ai y claude.com);
  grant_types ⊆ {authorization_code, refresh_token}, response_types ⊆ {code}, scope ⊆ {diego-os.read} y método de
  autenticación ∈ {client_secret_post, client_secret_basic, none}. El nombre se recorta a 60 caracteres imprimibles
  y no se guarda ninguna otra metadata libre (logo, URIs, contactos, software_*). Tope de clientes; al llenarse se
  desaloja el cliente más viejo sin códigos ni tokens vivos (una solicitud pendiente NO lo protege): uno que nunca
  recibió tokens, pasados UNPROVEN_CLIENT_TTL (15 min); uno que sí, pasados client_idle_ttl (claude.ai registra un
  cliente nuevo cada vez que se agrega el conector).
- /authorize exige resource == resource_url (RFC 8707: el token solo sirve para este MCP), un code_challenge S256
  bien formado y tiene tope de solicitudes pendientes: MAX_PENDING_PER_CLIENT por cliente (la nueva reemplaza a la
  más vieja) y max_pending en total.
- Códigos: un solo uso, 300 s, atados a client_id, redirect_uri, code_challenge y resource. Presentar otra vez un
  código ya canjeado revoca la concesión que emitió (RFC 6749 §4.1.2) y se audita "oauth.code_reuse".
- Tokens: access 1 h; refresh 30 días, rotado en cada uso con DETECCIÓN DE REUSO: los hashes de los
  MAX_ROTATED_PER_GRANT (32) refresh rotados más recientes se guardan mientras viva su concesión (más viejos se
  descartan: oauth.json no crece sin tope); si alguien presenta uno otra vez, se revoca la concesión completa
  (todos sus access y refresh) y se audita "oauth.refresh_reuse". El resource vive en el almacén (en mcp 2.0.0
  RefreshToken no tiene resource). load_access_token revisa expiración (con tope), resource, scope y que el cliente
  siga registrado. Revocar cualquier token revoca toda su concesión.
- Almacén: JSON con flock, archivo 0600, directorio 0700 (solo si lo crea), solo hashes SHA-256 de códigos y
  tokens, poda lo expirado en cada acceso. Sin línea de tiempo de uso: el refresh expira en un múltiplo del día
  (refresh_bucket), todos los hashes rotados de una concesión comparten UNA expiración (la de la concesión) y el
  alta de un cliente que ya recibió tokens se guarda por día. Lo único al segundo es el access vivo (≤ 1 h).
- Auditoría: solo los campos event, client (8 caracteres del id), ref, by y reason. Nunca tokens, códigos, state,
  code_challenge ni query strings. El hook (el log sellado con age) es obligatorio en producción: si falla, la
  operación falla (fail closed). Emitir, rotar, aprobar y registrar se sellan DENTRO de la transacción del
  almacén: si el sello falla no se guarda nada (el código o el refresh siguen sirviendo para reintentar). Una
  revocación ya escrita no se deshace. Qué eventos se coalescen (los de tráfico sin autenticar) lo decide el hook
  (remote/server.py, AuditSink), no este módulo.
- Nada de esto corre en el loop de eventos: los métodos async del SDK corren su cuerpo completo (almacén con flock
  + sello con age, la transacción entera) en un hilo de trabajo. Los métodos síncronos (list_pending,
  get_pending, complete_consent, poll_decision, wait_known) bloquean: quien los llame desde async lo hace con
  anyio.to_thread. Las solicitudes en memoria tienen su propio candado. Orden de candados, siempre el mismo:
  memoria → flock del almacén → bitácora (nunca al revés: sin interbloqueos, tampoco con la CLI, que solo toma el
  flock del almacén y luego, ya suelto, el de la bitácora).

Lo único que el almacén guarda en claro es el client_secret: el ClientAuthenticator de mcp 2.0.0 lo compara contra
el registro del cliente y no hay forma de que compare un hash. Sin un refresh vigente ni una aprobación de Diego,
ese secreto no da acceso a nada.
"""

from __future__ import annotations

import fcntl
import hashlib
import itertools
import json
import os
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import anyio.to_thread
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

SCOPE = "diego-os.read"
# Los únicos callbacks de producción. claude.ai registra el cliente con este redirect_uri exacto.
CLAUDE_REDIRECT_URIS = ("https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback")
GRANT_TYPES = frozenset({"authorization_code", "refresh_token"})
RESPONSE_TYPES = frozenset({"code"})
AUTH_METHODS = frozenset({"client_secret_post", "client_secret_basic", "none"})
AUDIT_FIELDS = ("event", "client", "ref", "by", "reason")
SUBJECT = "diego"
CODE_TTL = 300
NAME_MAX = 60
STATE_MAX = 512
WAIT_MAX = 64
DAY = 86400
MAX_PENDING_PER_CLIENT = 2
MAX_ROTATED_PER_GRANT = 32  # hashes de refresh rotados que se guardan por concesión (los más recientes)
UNPROVEN_CLIENT_TTL = 900  # un cliente que nunca recibió tokens se puede desalojar a los 15 min
_REF = re.compile(r"[0-9A-F]{6}")
# Metadata libre del registro (RFC 7591) que NO se guarda ni se devuelve.
DROPPED_METADATA = ("client_uri", "logo_uri", "contacts", "tos_uri", "policy_uri", "jwks_uri", "jwks", "software_id",
                    "software_version", "application_type")
_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")  # base64url(SHA-256) sin relleno: siempre 43 caracteres
_SECTIONS = ("clients", "codes", "spent_codes", "access", "refresh", "rotated")
_EXPIRING = ("codes", "spent_codes", "access", "refresh", "rotated")


def h(value: str) -> str:
    """SHA-256 en hex. Los tokens y códigos tienen ≥256 bits de azar: el hash no se puede invertir."""
    return hashlib.sha256(value.encode()).hexdigest()


def clean_name(value: str | None, limit: int = NAME_MAX) -> str | None:
    """Nombre del cliente para mostrarlo: solo caracteres imprimibles, espacios colapsados, máximo `limit`."""
    if not value:
        return None
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))
    text = " ".join(text.split())[:limit].strip()
    return text or None


def _ceil(value: float, bucket: int) -> int:
    """Hacia arriba al siguiente múltiplo de bucket (expiraciones gruesas: no delatan cuándo se emitió)."""
    return int(-(-int(value) // bucket) * bucket)


def valid_ref(ref: str | None) -> bool:
    return bool(ref) and _REF.fullmatch(ref or "") is not None


async def off_loop[T](fn: Callable[..., T], *args: Any) -> T:
    """Corre fn en un hilo de trabajo: el almacén usa flock y los eventos se sellan con age (un subproceso); nada
    de eso puede bloquear el loop. Si la petición se cancela, el hilo termina igual (la transacción queda entera)."""
    return await anyio.to_thread.run_sync(partial(fn, *args))


def _drop_grant(d: dict, grant: str | None) -> int:
    """Borra todos los access y refresh de una concesión. Devuelve cuántos borró."""
    if not grant:
        return 0
    removed = 0
    for key in ("access", "refresh"):
        keep = {k: v for k, v in d[key].items() if v.get("grant") != grant}
        removed += len(d[key]) - len(keep)
        d[key] = keep
    return removed


class Store:
    """Almacén JSON con flock. Se relee en cada acceso para que la CLI pueda revocar con el servicio corriendo.

    Secciones: clients (registro saneado), codes / access / refresh (por hash), spent_codes y rotated (hashes de
    códigos canjeados y refresh rotados, para detectar reuso hasta su expiración original).
    """

    def __init__(self, path: Path | str, clock: Callable[[], float] = time.time):
        self.path = Path(path)
        self.clock = clock
        parent = self.path.parent
        try:
            parent.mkdir(mode=0o700, parents=True)
        except FileExistsError:
            pass  # directorio existente: no se le cambian permisos
        else:
            os.chmod(parent, 0o700)  # mkdir respeta el umask; se fija explícito solo al crearlo
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.tmp_path = self.path.with_name(self.path.name + ".tmp")

    @contextmanager
    def _locked(self, exclusive: bool) -> Iterator[None]:
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _load(self) -> dict:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            data: Any = {}
        else:
            with os.fdopen(fd, "rb") as f:
                raw = f.read()
            try:
                data = json.loads(raw)
            except ValueError:
                data = {}  # corrupto: se trata como vacío; todas las sesiones mueren (falla segura)
        return self._pruned(data if isinstance(data, dict) else {})

    def _pruned(self, data: dict) -> dict:
        for key in _SECTIONS:
            if not isinstance(data.get(key), dict):
                data[key] = {}
        now = self.clock()
        for key in _EXPIRING:  # sin expires_at válido también se descarta
            data[key] = {k: v for k, v in data[key].items()
                         if isinstance(v, dict) and isinstance(v.get("expires_at"), int | float)
                         and v["expires_at"] > now}
        data["v"] = 1
        return data

    def _save(self, data: dict) -> None:
        data = self._pruned(data)
        fd = os.open(self.tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(data, f, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(self.tmp_path, self.path)

    @contextmanager
    def edit(self) -> Iterator[dict]:
        """Lectura-modificación-escritura bajo candado exclusivo. Si el bloque lanza excepción, NO se guarda nada."""
        with self._locked(exclusive=True):
            data = self._load()
            yield data
            self._save(data)

    def read(self) -> dict:
        """Copia podada bajo candado compartido; no escribe (load_access_token corre en cada llamada al MCP)."""
        with self._locked(exclusive=False):
            return self._load()

    # ----- ayudas para la CLI (no exponen secretos)
    def revoke_all(self) -> dict[str, int]:
        """Borra todos los códigos y tokens (no los clientes). Los hashes rotados se quedan para detectar reuso."""
        with self.edit() as d:
            counts = {k: len(d[k]) for k in ("codes", "access", "refresh")}
            d["codes"], d["spent_codes"], d["access"], d["refresh"] = {}, {}, {}, {}
        return counts

    def list_clients(self) -> list[dict]:
        """Clientes registrados: prefijo del id, nombre, hosts de redirect, alta (UTC) y concesiones vivas."""
        d = self.read()
        out = []
        for cid, rec in sorted(d["clients"].items(), key=lambda kv: kv[1].get("created_at", 0)):
            info = rec.get("info") or {}
            grants = {v.get("grant") for key in ("access", "refresh") for v in d[key].values()
                      if v.get("client_id") == cid}
            hosts = sorted({urlsplit(str(u)).netloc for u in info.get("redirect_uris") or []})
            created = datetime.fromtimestamp(int(rec.get("created_at", 0)), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            out.append({"id": cid[:8], "name": info.get("client_name") or "", "redirect_hosts": hosts,
                        "created_at": created, "active_grants": len(grants)})
        return out

    def delete_client(self, client_id: str) -> dict | None:
        """Borra un cliente (id completo o prefijo único de ≥8 caracteres) y revoca sus concesiones y códigos.

        Devuelve {"client": prefijo, "grants": n}, o None si no existe. ValueError si el prefijo es ambiguo.
        """
        client_id = (client_id or "").strip()
        with self.edit() as d:
            if client_id in d["clients"]:
                matches = [client_id]
            elif len(client_id) >= 8:
                matches = [cid for cid in d["clients"] if cid.startswith(client_id)]
            else:
                matches = []
            if not matches:
                return None
            if len(matches) > 1:
                raise ValueError("prefijo ambiguo: usa más caracteres del id")
            cid = matches[0]
            del d["clients"][cid]
            grants = {v.get("grant") for key in ("access", "refresh") for v in d[key].values()
                      if v.get("client_id") == cid}
            for key in ("codes", "spent_codes", "access", "refresh"):
                d[key] = {k: v for k, v in d[key].items() if v.get("client_id") != cid}
        return {"client": cid[:8], "grants": len(grants)}


class OAuthProvider:
    """Implementa OAuthAuthorizationServerProvider de mcp 2.0.0 para el conector de claude.ai."""

    def __init__(self, store: Store, public_url: str, *, resource_url: str | None = None, scope: str = SCOPE,
                 allowed_redirect_uris: Iterable[str] = CLAUDE_REDIRECT_URIS, access_ttl: int = 3600,
                 refresh_ttl: int = 30 * 86400, pending_ttl: int = 600, max_clients: int = 10,
                 max_pending: int = 20, client_idle_ttl: int = 86400,
                 audit: Callable[..., None] | None = None, clock: Callable[[], float] = time.time):
        self.store = store
        self.public_url = public_url.rstrip("/")
        self.resource_url = resource_url or self.public_url + "/mcp"
        self.scope = scope
        self.allowed_redirect_uris = frozenset(str(u) for u in allowed_redirect_uris)
        for url in (self.public_url, self.resource_url, *self.allowed_redirect_uris):
            parts = urlsplit(url)
            if parts.scheme != "https" or not parts.netloc or parts.query or parts.fragment:
                raise ValueError("public_url, resource_url y redirect_uris deben ser https, sin query ni fragmento")
        if not self.allowed_redirect_uris:
            raise ValueError("allowed_redirect_uris no puede estar vacía")
        if not scope or " " in scope:
            raise ValueError("scope debe ser un solo valor")
        self.access_ttl, self.refresh_ttl, self.pending_ttl = int(access_ttl), int(refresh_ttl), int(pending_ttl)
        self.max_clients, self.max_pending, self.client_idle_ttl = int(max_clients), int(max_pending), client_idle_ttl
        # Granularidad de la expiración del refresh (y de los rotados): un día con los 30 días de producción; con
        # vidas cortas (pruebas, configs raras) una hora, para no estirarlas de más.
        self.refresh_bucket = DAY if self.refresh_ttl >= 7 * DAY else 3600
        self.clock = clock
        self._audit_hook = audit or (lambda **_: None)
        # Transacciones de consentimiento en memoria (expiran a los pending_ttl s).
        self.pending: dict[str, dict] = {}
        # Decisiones esperando a que las recoja la página /pending del navegador que pidió, por h(token de espera).
        # Un solo uso: se sacan en la primera lectura; expiran con el código (300 s).
        self.results: dict[str, dict] = {}
        # pending y results se tocan desde varios hilos de trabajo. Nunca se toma estando dentro del flock del
        # almacén (orden: memoria → almacén → bitácora).
        self._mem = threading.RLock()
        self._seq = itertools.count()  # orden de llegada (con el reloj de prueba, expires_at empata)

    # ----- auditoría
    def audit_event(self, event: str, client_id: str | None = None, *, ref: str | None = None,
                    by: str | None = None, reason: str | None = None) -> None:
        """Único punto de salida a la auditoría: solo campos permitidos y el id del cliente recortado a 8.
        Bloquea (sella con age): llamar desde un hilo de trabajo."""
        fields = {"event": event, "client": client_id[:8] if client_id else None, "ref": ref, "by": by,
                  "reason": reason}
        self._audit_hook(**{k: v for k, v in fields.items() if v is not None})

    # ----- solicitudes pendientes (memoria)
    def _prune(self) -> None:
        with self._mem:
            now = self.clock()
            for k in [k for k, v in self.pending.items() if v["expires_at"] <= now]:
                p = self.pending.pop(k)
                self.audit_event("oauth.consent_expired", p["client_id"], ref=p["ref"])
            for k in [k for k, v in self.results.items() if v["expires_at"] <= now]:
                self.results.pop(k)

    def _drop_pending_of(self, client_id: str) -> None:
        with self._mem:
            for k in [k for k, v in self.pending.items() if v["client_id"] == client_id]:
                self.pending.pop(k, None)

    def wait_known(self, wait: str) -> bool:
        """¿Es un token de espera vivo (pendiente o con decisión por recoger)? Sin efectos (lo usa el límite de
        /pending para darle a cada navegador que espera su propia ventana)."""
        if not wait or len(wait) > WAIT_MAX:
            return False
        key, now = h(wait), self.clock()
        with self._mem:
            r = self.results.get(key)
            if r is not None and r["expires_at"] > now:
                return True
            return any(secrets.compare_digest(p["wait_h"], key) and p["expires_at"] > now
                       for p in self.pending.values())

    def list_pending(self) -> list[tuple[str, dict]]:
        with self._mem:
            self._prune()
            return sorted(self.pending.items(), key=lambda kv: (kv[1]["expires_at"], kv[1].get("seq", 0)))

    def get_pending(self, txn: str) -> dict | None:
        with self._mem:
            self._prune()
            return self.pending.get(txn) if txn else None

    # ----- clientes
    def _client_record(self, client_id: str) -> dict | None:
        return self.store.read()["clients"].get(client_id)

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        rec = await off_loop(self._client_record, client_id)
        return OAuthClientInformationFull.model_validate(rec["info"]) if rec else None

    def _vet_client(self, c: OAuthClientInformationFull) -> dict:
        """Valida el registro contra las listas permitidas y devuelve solo lo que se guarda."""
        uris = list(dict.fromkeys(str(u) for u in (c.redirect_uris or [])))
        if not uris or any(u not in self.allowed_redirect_uris for u in uris):
            raise RegistrationError("invalid_redirect_uri", "redirect_uri is not allowed by this server")
        grants = list(dict.fromkeys(c.grant_types or []))
        if "authorization_code" not in grants or not set(grants) <= GRANT_TYPES:
            raise RegistrationError("invalid_client_metadata",
                                    "grant_types must be authorization_code (+ refresh_token)")
        responses = list(dict.fromkeys(c.response_types or []))
        if responses != ["code"]:
            raise RegistrationError("invalid_client_metadata", "response_types must be ['code']")
        scopes = (c.scope or self.scope).split()
        if not scopes or not set(scopes) <= {self.scope}:
            raise RegistrationError("invalid_client_metadata", f"scope must be {self.scope}")
        method = c.token_endpoint_auth_method or "client_secret_post"
        if method not in AUTH_METHODS:
            raise RegistrationError("invalid_client_metadata", "unsupported token_endpoint_auth_method")
        if (method == "none") != (c.client_secret is None) or (c.client_secret is not None
                                                               and len(c.client_secret) < 32):
            raise RegistrationError("invalid_client_metadata", "client_secret does not match the auth method")
        if not c.client_id or len(c.client_id) > 64 or not c.client_id.isprintable():
            raise RegistrationError("invalid_client_metadata", "bad client_id")
        return {"client_id": c.client_id, "client_secret": c.client_secret,
                "client_id_issued_at": c.client_id_issued_at, "client_secret_expires_at": c.client_secret_expires_at,
                "redirect_uris": uris, "grant_types": grants, "response_types": ["code"], "scope": self.scope,
                "token_endpoint_auth_method": method, "client_name": clean_name(c.client_name)}

    def _evict_idle(self, d: dict, now: float) -> str | None:
        """Con el tope lleno, desaloja el cliente más viejo sin códigos ni tokens vivos. Una solicitud pendiente no
        protege (si protegiera, diez clientes con una pendiente cada uno llenarían el tope para siempre): un cliente
        que nunca recibió tokens se puede desalojar a los UNPROVEN_CLIENT_TTL; uno que sí, a los client_idle_ttl."""
        busy = {v.get("client_id") for key in ("codes", "access", "refresh") for v in d[key].values()}
        idle = []
        for cid, rec in d["clients"].items():
            # El alta de un cliente con concesión se guarda por día (redondeada hacia abajo): un día más de margen.
            ttl = (self.client_idle_ttl + DAY if rec.get("granted")
                   else min(self.client_idle_ttl, UNPROVEN_CLIENT_TTL))
            if cid not in busy and rec.get("created_at", 0) <= now - ttl:
                idle.append((rec.get("created_at", 0), cid))
        if not idle:
            return None
        cid = min(idle)[1]
        del d["clients"][cid]
        return cid

    def _register(self, info: dict) -> str | None:
        """Alta (en un hilo). Devuelve el motivo de rechazo o None."""
        now = self.clock()
        evicted, refusal = None, None
        # Los errores del SDK son dataclasses congeladas: lanzarlos dentro de un @contextmanager truena
        # (contextlib les asigna __traceback__). Se decide aquí y se lanza en register_client.
        with self.store.edit() as d:
            if info["client_id"] in d["clients"]:
                refusal = "duplicate"
            else:
                if len(d["clients"]) >= self.max_clients:
                    evicted = self._evict_idle(d, now)
                if len(d["clients"]) >= self.max_clients:
                    refusal = "full"
                else:
                    d["clients"][info["client_id"]] = {"info": info, "created_at": int(now)}
                    # Sellado DENTRO de la transacción: si falla, ni el alta ni el desalojo se guardan.
                    if evicted:
                        self.audit_event("oauth.client_evicted", evicted, reason="idle")
                    self.audit_event("oauth.register", info["client_id"])
        if evicted and not refusal:
            self._drop_pending_of(evicted)
        if refusal:
            self.audit_event("oauth.register_rejected", info["client_id"], reason=refusal)
        return refusal

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        info = self._vet_client(client_info)
        refusal = await off_loop(self._register, info)
        if refusal:
            raise RegistrationError("invalid_client_metadata", "too many registered clients" if refusal == "full"
                                    else "client_id already registered")
        # La respuesta del registro (RFC 7591 §3.2.1) refleja lo que de verdad se guardó.
        for field in DROPPED_METADATA:
            setattr(client_info, field, None)
        client_info.client_name = info["client_name"]
        client_info.scope = self.scope
        client_info.token_endpoint_auth_method = info["token_endpoint_auth_method"]

    # ----- autorización (redirige a la página de espera; se aprueba en el tailnet)
    def _authorize(self, client: OAuthClientInformationFull,
                   params: AuthorizationParams) -> tuple[str | None, tuple[str, str] | None]:
        """(url, None) o (None, (error, descripción)). En un hilo: audita (sella)."""
        with self._mem:
            self._prune()
            if params.resource != self.resource_url:
                self.audit_event("oauth.authorize_rejected", client.client_id, reason="resource")
                return None, ("invalid_target", "resource must be this server's MCP endpoint")
            scopes = list(params.scopes or [self.scope])
            if not set(scopes) <= {self.scope}:
                self.audit_event("oauth.authorize_rejected", client.client_id, reason="scope")
                return None, ("invalid_scope", f"only {self.scope} is available")
            if str(params.redirect_uri) not in self.allowed_redirect_uris:
                self.audit_event("oauth.authorize_rejected", client.client_id, reason="redirect_uri")
                return None, ("invalid_request", "redirect_uri is not allowed by this server")
            if not _CHALLENGE.fullmatch(params.code_challenge or "") or len(params.state or "") > STATE_MAX:
                self.audit_event("oauth.authorize_rejected", client.client_id, reason="malformed")
                return None, ("invalid_request", "malformed code_challenge or state")
            # Por cliente: la nueva reemplaza a la más vieja (claude.ai reintenta; un atacante no llena el tope
            # global con un solo cliente).
            mine = sorted((v.get("seq", 0), k) for k, v in self.pending.items() if v["client_id"] == client.client_id)
            while len(mine) >= MAX_PENDING_PER_CLIENT:
                old = self.pending.pop(mine.pop(0)[1])
                self.audit_event("oauth.consent_superseded", old["client_id"], ref=old["ref"])
            if len(self.pending) >= self.max_pending:
                self.audit_event("oauth.authorize_rejected", client.client_id, reason="pending_full")
                return None, ("temporarily_unavailable", "too many pending requests, try again later")
            txn = secrets.token_urlsafe(24)
            # Código corto: lo muestra SOLO la página /pending del navegador que pidió; Diego lo escribe en la
            # página de aprobación (que no lo muestra).
            ref = secrets.token_hex(3).upper()
            # wait: impredecible, solo lo conoce el navegador que pasó por /authorize. El puerto público lo saca de
            # la redirección y lo pone en una cookie HttpOnly de ese navegador (consent.WaitCookie): un enlace
            # /pending reenviado no lo trae, así que en otro navegador no muestra nada (410). Es el único lugar
            # donde se entrega la decisión (la redirección con el código).
            wait = secrets.token_urlsafe(24)
            now = self.clock()
            self.pending[txn] = {"client_id": client.client_id, "client_name": clean_name(client.client_name) or "",
                                 "ref": ref, "params": params.model_copy(update={"scopes": scopes}),
                                 "csrf": secrets.token_urlsafe(24), "wait_h": h(wait), "created_at": now,
                                 "expires_at": now + self.pending_ttl, "seq": next(self._seq)}
            self.audit_event("oauth.consent_pending", client.client_id, ref=ref)
        return f"{self.public_url}/pending?ref={ref}&w={wait}", None

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        """Crea SOLO una solicitud pendiente. La aprobación ocurre en el puerto aparte del tailnet."""
        url, error = await off_loop(self._authorize, client, params)
        if error is not None:
            raise AuthorizeError(*error)  # type: ignore[arg-type]
        return url or ""

    def poll_decision(self, wait: str, ref: str | None = None) -> tuple[str, dict | None]:
        """Para la página pública /pending: ("done", {"url", "ref"}) una sola vez, ("pending", {"ref",
        "expires_at"}) mientras no se decide, ("gone", None) si el token no existe, expiró, ya se entregó o no es
        de la solicitud `ref` (si se da)."""
        with self._mem:
            self._prune()
            if not wait or len(wait) > WAIT_MAX:
                return "gone", None
            key = h(wait)
            r = self.results.get(key)
            if r is not None:
                if ref is not None and r["ref"] != ref:
                    return "gone", None
                self.results.pop(key, None)
                return "done", {"url": r["url"], "ref": r["ref"]}
            for p in self.pending.values():
                if secrets.compare_digest(p["wait_h"], key):
                    if ref is not None and p["ref"] != ref:
                        return "gone", None
                    return "pending", {"ref": p["ref"], "expires_at": p["expires_at"]}
            return "gone", None

    def complete_consent(self, txn: str, csrf: str, approve: bool, approved_by: str | None = None) -> str:
        """Aplica la decisión de Diego. PermissionError("invalid_or_expired" | "client_gone") si no procede.
        Bloquea (almacén + sello): llamar desde un hilo de trabajo."""
        with self._mem:
            self._prune()
            p = self.pending.get(txn) if txn else None
            if not p or not csrf or not secrets.compare_digest(p["csrf"].encode(), csrf.encode()):
                raise PermissionError("invalid_or_expired")
            self.pending.pop(txn, None)
        params: AuthorizationParams = p["params"]
        now = self.clock()
        if not approve:
            url = construct_redirect_uri(str(params.redirect_uri), error="access_denied", state=params.state)
            self.audit_event("oauth.consent_denied", p["client_id"], ref=p["ref"], by=approved_by)
            with self._mem:
                self.results[p["wait_h"]] = {"url": url, "ref": p["ref"], "expires_at": now + CODE_TTL}
            return url
        code = secrets.token_urlsafe(32)
        with self.store.edit() as d:
            gone = p["client_id"] not in d["clients"]
            if not gone:
                d["codes"][h(code)] = {
                    "client_id": p["client_id"], "scopes": list(params.scopes or [self.scope]),
                    "code_challenge": params.code_challenge, "redirect_uri": str(params.redirect_uri),
                    "explicit": params.redirect_uri_provided_explicitly, "resource": params.resource,
                    "expires_at": now + CODE_TTL,
                }
                # Fail closed y dentro de la transacción: si no se sella, el código ni se guarda ni se entrega.
                self.audit_event("oauth.consent_approved", p["client_id"], ref=p["ref"], by=approved_by)
        if gone:
            self.audit_event("oauth.consent_refused", p["client_id"], ref=p["ref"], reason="client_gone")
            raise PermissionError("client_gone")
        url = construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)
        with self._mem:
            self.results[p["wait_h"]] = {"url": url, "ref": p["ref"], "expires_at": now + CODE_TTL}
        return url

    # ----- códigos
    def _load_code(self, client_id: str, authorization_code: str) -> dict | None:
        key = h(authorization_code)
        d = self.store.read()
        r = d["codes"].get(key)
        if r is None:
            if key in d["spent_codes"]:
                self._revoke_reused(key, "spent_codes", "oauth.code_reuse")
            return None
        if r["client_id"] != client_id or r["expires_at"] <= self.clock():
            return None
        return r

    async def load_authorization_code(self, client: OAuthClientInformationFull,
                                      authorization_code: str) -> AuthorizationCode | None:
        r = await off_loop(self._load_code, client.client_id, authorization_code)
        if r is None:
            return None
        return AuthorizationCode(code=authorization_code, scopes=r["scopes"], expires_at=r["expires_at"],
                                 client_id=r["client_id"], code_challenge=r["code_challenge"],
                                 redirect_uri=r["redirect_uri"], redirect_uri_provided_explicitly=r["explicit"],
                                 resource=r["resource"], subject=SUBJECT)

    def _issue(self, d: dict, client_id: str, scopes: list[str], grant: str, with_refresh: bool) -> OAuthToken:
        now = self.clock()
        access = secrets.token_urlsafe(32)
        base = {"client_id": client_id, "scopes": list(scopes), "resource": self.resource_url, "grant": grant}
        d["access"][h(access)] = {**base, "expires_at": int(now + self.access_ttl)}
        refresh = None
        if with_refresh:
            refresh = secrets.token_urlsafe(48)
            # Expiración gruesa: el almacén no guarda a qué hora se refrescó.
            d["refresh"][h(refresh)] = {**base, "expires_at": _ceil(now + self.refresh_ttl, self.refresh_bucket)}
        rec = d["clients"].get(client_id)
        if rec is not None and not rec.get("granted"):
            # Ya recibió tokens: su alta se guarda por día (sin hora) y deja de ser desalojable a los 15 min.
            rec["granted"] = True
            rec["created_at"] = int(rec.get("created_at", now)) // DAY * DAY
        return OAuthToken(access_token=access, expires_in=self.access_ttl, refresh_token=refresh,
                          scope=" ".join(scopes))

    def _exchange_code(self, client: OAuthClientInformationFull,
                       authorization_code: AuthorizationCode) -> OAuthToken | None:
        key = h(authorization_code.code)
        now = self.clock()
        tok = None
        with self.store.edit() as d:
            r = d["codes"].pop(key, None)  # un solo uso: se quema aunque no coincida lo demás
            if (r is not None and r["client_id"] == client.client_id == authorization_code.client_id
                    and r["redirect_uri"] == str(authorization_code.redirect_uri)
                    and r["code_challenge"] == authorization_code.code_challenge
                    and r["resource"] == self.resource_url and r["expires_at"] > now):
                grant = secrets.token_hex(16)
                d["spent_codes"][key] = {"grant": grant, "client_id": r["client_id"], "expires_at": r["expires_at"]}
                tok = self._issue(d, r["client_id"], r["scopes"], grant,
                                  with_refresh="refresh_token" in (client.grant_types or []))
                # Sellado ANTES de guardar: si falla (AuditUnavailable), la transacción no se guarda y el código
                # sigue sirviendo para el reintento (si no, el reintento parecería un reuso y revocaría todo).
                self.audit_event("oauth.token_issued", client.client_id)
        return tok

    async def exchange_authorization_code(self, client: OAuthClientInformationFull,
                                          authorization_code: AuthorizationCode) -> OAuthToken:
        tok = await off_loop(self._exchange_code, client, authorization_code)
        if tok is None:
            raise TokenError("invalid_grant", "authorization code is invalid, expired or already used")
        return tok

    # ----- refresh con rotación y detección de reuso
    def _revoke_reused(self, key: str, section: str, event: str) -> None:
        """Un código canjeado o un refresh rotado volvió a aparecer: alguien más lo tiene. Muere la concesión."""
        with self.store.edit() as d:
            rec = d[section].get(key)
            if rec:
                _drop_grant(d, rec.get("grant"))
        if rec:
            self.audit_event(event, rec.get("client_id"), reason="grant_revoked")

    def _load_refresh(self, client_id: str, refresh_token: str) -> dict | None:
        key = h(refresh_token)
        d = self.store.read()
        r = d["refresh"].get(key)
        if r is None:
            if key in d["rotated"]:
                self._revoke_reused(key, "rotated", "oauth.refresh_reuse")
            return None
        now = self.clock()
        if (r["client_id"] != client_id or r["expires_at"] <= now
                or r["expires_at"] > now + self.refresh_ttl + self.refresh_bucket
                or r.get("resource") != self.resource_url or r["client_id"] not in d["clients"]):
            return None
        return r

    async def load_refresh_token(self, client: OAuthClientInformationFull,
                                 refresh_token: str) -> RefreshToken | None:
        r = await off_loop(self._load_refresh, client.client_id, refresh_token)
        if r is None:
            return None
        return RefreshToken(token=refresh_token, client_id=r["client_id"], scopes=r["scopes"],
                            expires_at=int(r["expires_at"]), resource=r["resource"], subject=SUBJECT)

    def _exchange_refresh(self, client: OAuthClientInformationFull, refresh_token: RefreshToken,
                          scopes: list[str]) -> tuple[OAuthToken | None, str]:
        key = h(refresh_token.token)
        now = self.clock()
        tok, reused, error = None, None, "invalid_grant"
        with self.store.edit() as d:
            old = d["refresh"].get(key)
            if old is None:
                reused = d["rotated"].get(key)  # carrera o robo: dos usos del mismo refresh
                if reused:
                    _drop_grant(d, reused.get("grant"))
            elif (old["client_id"] != client.client_id or old["expires_at"] <= now
                    or old.get("resource") != self.resource_url):
                pass
            elif not set(scopes or old["scopes"]) <= set(old["scopes"]):
                error = "invalid_scope"
            else:
                grant = old["grant"]
                del d["refresh"][key]
                # Los access anteriores de la concesión mueren con la rotación.
                d["access"] = {k: v for k, v in d["access"].items() if v.get("grant") != grant}
                tok = self._issue(d, old["client_id"], list(scopes or old["scopes"]), grant, with_refresh=True)
                # Los hashes rotados viven lo que viva la concesión y comparten UNA expiración (la del refresh
                # nuevo): el almacén no guarda a qué hora fue cada rotación. Solo los MAX_ROTATED_PER_GRANT más
                # recientes (el orden de inserción del JSON): oauth.json no crece sin tope.
                expires = d["refresh"][h(tok.refresh_token or "")]["expires_at"]
                d["rotated"][key] = {"grant": grant, "client_id": old["client_id"], "expires_at": expires}
                mine = [k for k, rec in d["rotated"].items() if rec.get("grant") == grant]
                for stale in mine[:-MAX_ROTATED_PER_GRANT]:
                    del d["rotated"][stale]
                for kept in mine[-MAX_ROTATED_PER_GRANT:]:
                    d["rotated"][kept]["expires_at"] = expires
                # Sellado ANTES de guardar: si falla, la rotación no se guarda y el mismo refresh sirve para el
                # reintento (si no, el reintento parecería un reuso y revocaría la concesión).
                self.audit_event("oauth.token_refreshed", client.client_id)
        if reused:
            self.audit_event("oauth.refresh_reuse", reused.get("client_id"), reason="grant_revoked")
        return tok, error

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken,
                                     scopes: list[str]) -> OAuthToken:
        tok, error = await off_loop(self._exchange_refresh, client, refresh_token, scopes)
        if tok is None:
            raise TokenError(error, "refresh token is invalid, expired or already used")  # type: ignore[arg-type]
        return tok

    # ----- access
    def _load_access(self, token: str) -> dict | None:
        d = self.store.read()
        r = d["access"].get(h(token))
        now = self.clock()
        # Además de expiración, resource y scope: el cliente sigue registrado y la expiración no pasa de lo que
        # este servidor emite (una entrada plantada a mano con expiración lejana no sirve).
        if (not r or r["expires_at"] <= now or r["expires_at"] > now + self.access_ttl + 60
                or r.get("resource") != self.resource_url or self.scope not in r.get("scopes", [])
                or r.get("client_id") not in d["clients"]):
            return None
        return r

    async def load_access_token(self, token: str) -> AccessToken | None:
        r = await off_loop(self._load_access, token)
        if r is None:
            return None
        return AccessToken(token=token, client_id=r["client_id"], scopes=r["scopes"], expires_at=int(r["expires_at"]),
                           resource=r["resource"], subject=SUBJECT)

    def _revoke(self, token: str) -> None:
        key = h(token)
        with self.store.edit() as d:
            rec = d["access"].get(key) or d["refresh"].get(key)
            if rec:
                _drop_grant(d, rec.get("grant"))
        if rec:
            self.audit_event("oauth.revoke", rec.get("client_id"))

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        """Revoca la concesión completa del token (todos sus access y refresh)."""
        await off_loop(self._revoke, token.token)

    async def exchange_identity_assertion(self, client, params) -> OAuthToken:
        raise TokenError("unsupported_grant_type", "identity assertions are not supported")
