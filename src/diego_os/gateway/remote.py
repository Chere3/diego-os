"""Un servidor MCP remoto detrás del gateway: descubrimiento, verificación y llamadas.

Todo lo de aquí es síncrono y corre en hilos (el gateway lo envuelve con timeouts). Un candado por servidor
serializa el cliente (sesión, ids, el pipe del hijo stdio). El token se lee de 1Password al primer uso y
vive solo en memoria, dentro del cliente.

Atestación del backend (gateway/attest.py): cada hijo stdio con `attestation = ["launcher"]` se atestigua al
lanzarse, antes de mandarle nada; con "imap-proxy" además recibe un canal nuevo del proxy IMAP de solo lectura (que
vive en ESTE proceso). Un remoto HTTP con "external-file" se ata al id numérico de su bearer (nunca al secreto) en
cuanto el bearer se lee. Con require_attestation, una atestación fallida o vencida (y que no se pudo renovar) deja al
namespace sin herramientas publicadas, mata al hijo y cada llamada devuelve source_unavailable con reason
"attestation_failed". `attest_read_only` de la config sigue siendo solo la excepción de policy.py para herramientas
sin anotaciones (annotation_override): nada de esto la cambia.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime
from typing import Any

from .. import config as dos_config
from ..mcp_client import McpError, ReadOnlyMcpClient, StdioTransport, Transport
from ..secrets import SecretUnavailable, op_read
from . import argrules, attest, policy
from .config import ServerConfig
from .scrub import KeyDropper
from .store import SchemaCache

RETRY_DISCOVERY_SECONDS = 30.0
ATTESTATION_FAILED = "attestation_failed"
# tools/list y gateway_status no esperan a una llamada en curso para renovar una atestación vieja.
REFRESH_LOCK_SECONDS = 0.5

TransportFactory = Callable[[ServerConfig], Transport]


class SourceUnavailable(RuntimeError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class ToolUnavailable(RuntimeError):
    """La herramienta ya no pasa la regla de publicación (verificación en vivo)."""


class RemoteRpcError(RuntimeError):
    def __init__(self, code: int | None):
        super().__init__(f"remote error {code}")
        self.code = code


def client_read_only(tool: Mapping[str, Any], attested: bool) -> bool:
    """Candado del cliente, escrito aparte de policy.read_only_verdict (si una de las dos se equivoca, la
    otra no): readOnlyHint exactamente true y destructiveHint ausente o exactamente false; con atestación,
    solo una herramienta sin anotaciones (o con nada más que título)."""
    annotations = tool.get("annotations")
    if annotations is None or (isinstance(annotations, Mapping) and set(annotations) <= {"title"}):
        return attested
    if not isinstance(annotations, Mapping):
        return False
    return annotations.get("readOnlyHint") is True and annotations.get("destructiveHint", False) is False


def _error_class(exc: BaseException) -> str:
    if isinstance(exc, McpError):
        return f"http_{exc.status}" if exc.kind == "http" and exc.status else exc.kind
    return type(exc).__name__


class RemoteServer:
    def __init__(self, cfg: ServerConfig, cache: SchemaCache, *,
                 secret_reader: Callable[[str], str] = op_read, transport_factory: TransportFactory | None = None,
                 environ: Mapping[str, str] = os.environ, clock: Callable[[], float] = time.monotonic,
                 audit: attest.AuditSink | None = None, known_ports: Iterable[int] = ()):
        self.cfg = cfg
        self._cache = cache
        self._secret_reader = secret_reader
        self._transport_factory = transport_factory
        self._environ = environ
        self._clock = clock
        self._lock = threading.Lock()
        self._client: ReadOnlyMcpClient | None = None
        self._last_attempt: float | None = None
        self.discovering = False
        self.live: dict[str, dict[str, Any]] | None = None
        self.live_excluded: dict[str, str] = {}
        self.reachable: bool | None = None
        self.last_error: str | None = None
        self.last_discovery_at: str | None = None
        self.static_excluded = {t: r for t in cfg.tools if (r := policy.static_reason(cfg.namespace, t))}
        self.allowed = frozenset(t for t in cfg.tools if t not in self.static_excluded)
        # El canario de la atestación vive junto al caché de esquemas (carpeta del gateway que ningún hijo lee).
        # audit: relevo no bloqueante hacia la bitácora sellada (negativas del proxy IMAP; nunca argumentos).
        # known_ports: lo que este proceso alcanza por TCP (de ahí salen los puertos de prueba de cada hijo).
        self.attestation = attest.Attestation(cfg, canary_dir=cache.path.parent / "attest", clock=clock, audit=audit,
                                              known_ports=known_ports)
        self._transport: StdioTransport | None = None
        # Claves que ningún resultado de este remoto entrega (scrub.py); vacío = el resultado pasa como siempre.
        self.drop = KeyDropper(cfg.drop_keys)
        # Límites de argumentos por herramienta (argrules.py), revisados en el gateway ANTES de reenviar.
        self.argument_rules: dict[str, dict[str, str]] = {tool: dict(rules) for tool, rules in cfg.argument_rules}

    @property
    def namespace(self) -> str:
        return self.cfg.namespace

    def bad_argument(self, tool: str, arguments: Mapping[str, Any]) -> tuple[str, str] | None:
        """(argumento, qué se espera) si un argumento no cumple su argument_rule; None si se puede reenviar. Nunca
        devuelve el valor recibido."""
        rules = self.argument_rules.get(tool)
        return argrules.check(rules, arguments) if rules else None

    @property
    def annotation_override(self) -> bool:
        """attest_read_only de la config: SOLO deja pasar herramientas sin anotaciones (policy.py). No atestigua
        nada del backend: eso es self.attestation."""
        return self.cfg.attest_read_only is not None

    # --- estado ---

    def needs_discovery(self) -> bool:
        if self.live is not None or self.discovering:
            return False
        return self._last_attempt is None or self._clock() - self._last_attempt >= RETRY_DISCOVERY_SECONDS

    def listed(self) -> tuple[list[dict[str, Any]], str]:
        """Herramientas a listar: las verificadas en vivo o, si el remoto no respondió, las del caché. Con
        require_attestation y la atestación fallida o vencida: ninguna."""
        if self.attestation.blocked:
            return [], "none"
        if self.live is not None:
            return [policy.schema_entry(t) for t in self.live.values()], "live"
        cached = [t for t in self._cache.get(self.namespace) if t["name"] in self.allowed]
        return cached, ("cache" if cached else "none")

    def status(self) -> dict[str, Any]:
        tools, listing = self.listed()
        excluded = {**self.live_excluded, **self.static_excluded}
        if self.attestation.blocked:
            excluded = {**{t: ATTESTATION_FAILED for t in self.allowed}, **self.static_excluded}
        attestation = self.attestation.status()
        return {
            "namespace": self.namespace, "enabled": True, "transport": self.cfg.transport,
            "reachable": self.reachable, "listing": listing,
            "verified_tools": sorted(self.live) if self.live is not None else [],
            "listed_tools": sorted(t["name"] for t in tools),
            "excluded": dict(sorted(excluded.items())),
            # true SOLO si cada mecanismo de atestación del backend pasó y está fresco (sin mecanismo: false).
            "attested_read_only": attestation["ok"],
            # El motivo escrito en la config para publicar herramientas sin anotaciones (o null): no atestigua nada.
            "annotation_override": self.cfg.attest_read_only,
            "drop_keys": list(self.cfg.drop_keys),
            "argument_rules": {tool: dict(rules) for tool, rules in sorted(self.argument_rules.items())},
            "attestation": attestation,
            "last_error": self.last_error, "last_discovery_at": self.last_discovery_at,
        }

    # --- cliente ---

    def _make_client(self) -> ReadOnlyMcpClient:
        cfg = self.cfg
        attested = self.annotation_override
        transport: Transport | None = self._transport_factory(cfg) if self._transport_factory else None
        token = ""
        if cfg.transport == "stdio" and transport is None:
            env = {k: self._environ[k] for k in cfg.env if k in self._environ}
            # El spawn hook agrega SOLO las variables internas de la atestación (nunca vienen de la config).
            self._transport = StdioTransport(cfg.command, cwd=cfg.cwd, env=env, timeout=cfg.timeout_seconds,
                                             spawn_hook=self.attestation.spawn_hook())
            transport = self._transport
        if cfg.transport == "http" and cfg.bearer_op_ref:
            token = self._secret_reader(cfg.bearer_op_ref)
            # "external-file" se ata al id numérico Sanctum ("<id>|…") o al sha256 del bearer: nunca sale el secreto.
            self.attestation.bearer_read(
                attest.bearer_token_id(token),
                token_sha256=attest.bearer_token_sha256(token),
            )
        return ReadOnlyMcpClient(
            cfg.url or "", token, self.allowed, client_name="diego-os-gateway", transport=transport,
            min_interval=cfg.min_interval_seconds, max_retries=1, max_wait=min(10.0, cfg.timeout_seconds / 2),
            strict=False, read_only=lambda tool: client_read_only(tool, attested),
            timeout=cfg.timeout_seconds,
            # HTTP: el límite del servicio cuenta cada solicitud. stdio: solo se espacian las llamadas.
            throttle_methods=frozenset({"tools/call"}) if cfg.transport == "stdio" else None)

    def _invalidate(self) -> None:
        self.live = None
        if self._client is not None:
            self._client.reset()

    def _fail(self, exc: BaseException) -> SourceUnavailable:
        self.reachable = False
        self.last_error = _error_class(exc)
        self._invalidate()
        reason = "timeout" if isinstance(exc, McpError) and exc.kind == "timeout" else "unreachable"
        return SourceUnavailable(reason)

    def _attestation_failed(self) -> SourceUnavailable:
        """require_attestation y la atestación no pasó: el hijo (quizá sin capa) se mata y nada se publica."""
        self.reachable = False
        self.last_error = ATTESTATION_FAILED
        self._invalidate()
        self.live_excluded = {}
        return SourceUnavailable(ATTESTATION_FAILED)

    def _child_alive(self) -> bool:
        return self._transport is not None and self._transport.alive

    def _child_gone(self) -> bool:
        """Un hijo stdio que ya salió (para relanzarlo y atestiguarlo). Un remoto HTTP no tiene hijo: nunca."""
        return self.cfg.transport == "stdio" and not self._child_alive()

    def _attestation_gate_locked(self) -> None:
        """Antes de una llamada: renueva lo viejo (comprobaciones baratas) y, si es obligatoria y no pasa, corta.
        Un hijo que ya salió no se corta aquí: la llamada lo nota, lo relanza y el nuevo se atestigua desde cero."""
        if not self.attestation.mechanisms:
            return
        self.attestation.ensure_fresh()
        state, _ = self.attestation.state()
        if not self.attestation.required or state == attest.STATE_OK:
            return
        if state == attest.STATE_PENDING and not self._child_alive():
            return
        raise self._attestation_failed()

    def _discover_locked(self) -> None:
        self._last_attempt = self._clock()
        try:
            if self._client is None:
                self._client = self._make_client()
            else:
                self._client.reset()
            offered = self._client.connect()
        except McpError as exc:
            if exc.kind == "attestation":
                raise self._attestation_failed() from None
            raise self._fail(exc) from None
        except (SecretUnavailable, OSError, ValueError, TypeError, KeyError) as exc:
            raise self._fail(exc) from None
        if self.attestation.required and not self.attestation.ok:
            raise self._attestation_failed()             # sin un hijo atestiguado no se publica nada
        published, excluded = policy.evaluate(self.namespace, self.cfg.tools, offered, self.annotation_override)
        # Doble candado: lo publicado debe coincidir con lo que el cliente verificó por su cuenta.
        published = {name: tool for name, tool in published.items() if name in self._client.verified}
        self.live, self.live_excluded = published, excluded
        self.reachable, self.last_error = True, None
        self.last_discovery_at = datetime.now(dos_config.TZ).isoformat(timespec="seconds")
        self._cache.put(self.namespace, [policy.schema_entry(t) for t in published.values()])

    def _acquire(self) -> None:
        if not self._lock.acquire(timeout=self.cfg.timeout_seconds):
            raise SourceUnavailable("timeout")

    def discover(self) -> None:
        self.discovering = True
        try:
            self._acquire()
            try:
                self._discover_locked()
            finally:
                self._lock.release()
        except SourceUnavailable:
            pass
        finally:
            self.discovering = False

    def refresh_attestation(self, *, respawn: bool = False) -> None:
        """Para tools/list y gateway_status: renueva una atestación vieja (si nadie tiene el candado) y, con
        respawn, relanza (y atestigua) un hijo que ya salió. Con require_attestation, si no pasa, corta."""
        if not self.attestation.mechanisms:
            return
        if not self._lock.acquire(timeout=REFRESH_LOCK_SECONDS):
            return
        try:
            self.attestation.ensure_fresh()
            state, _ = self.attestation.state()
            if respawn and self.live is not None and state == attest.STATE_PENDING and self._child_gone():
                try:
                    self._discover_locked()
                except SourceUnavailable:
                    pass
            elif self.attestation.blocked and self.live is not None:
                self._attestation_failed()
        finally:
            self._lock.release()

    def needs_attestation_refresh(self, *, respawn: bool = False) -> bool:
        if not self.attestation.mechanisms:
            return False
        if self.attestation.needs_refresh():
            return True
        return (respawn and self.live is not None and self.attestation.state()[0] == attest.STATE_PENDING
                and self._child_gone())

    def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Resultado MCP crudo. Verifica en vivo antes de la primera llamada; reinicia una vez si el hijo murió
        o la sesión expiró. Nunca reintenta un timeout. Con atestación: renueva lo viejo antes de llamar y, si es
        obligatoria y no pasa, source_unavailable (attestation_failed)."""
        self._acquire()
        try:
            for attempt in (0, 1):
                if self.live is None:
                    self._discover_locked()
                else:
                    self._attestation_gate_locked()
                assert self.live is not None and self._client is not None
                if tool not in self.live:
                    raise ToolUnavailable(tool)
                try:
                    return self._client.call_raw(tool, arguments)
                except McpError as exc:
                    if exc.kind == "attestation":
                        raise self._attestation_failed() from None
                    if exc.kind == "rpc":
                        raise RemoteRpcError(exc.rpc_code) from None
                    if exc.kind == "tool":
                        self._invalidate()
                        raise ToolUnavailable(tool) from None
                    restartable = exc.kind == "connection" or (exc.kind == "http" and exc.status in (400, 404))
                    if attempt == 0 and restartable:
                        self._invalidate()
                        continue
                    raise self._fail(exc) from None
            raise AssertionError("unreachable")
        finally:
            self._lock.release()

    def close(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            client.reset()
        self.attestation.close()                          # p. ej. detiene el hilo del proxy IMAP
