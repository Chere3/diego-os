"""Gateway de Diego OS ("MCP de MCPs"): publica en vivo, como <namespace>.<herramienta>, herramientas de solo
lectura de otros MCP y herramientas locales, detrás de la única conexión stdio `diego-os`.

- Descubrimiento perezoso (primer tools/list o primera llamada), en paralelo y con tope de tiempo: si un
  remoto no contesta, se listan sus herramientas del caché de esquemas y se verifican en vivo antes de llamar.
- Un remoto caído o lento solo afecta a sus herramientas: {"error":"source_unavailable","namespace":…}. Cada remoto
  tiene sus PROPIOS hilos para llamar (REMOTE_CALL_THREADS, un anyio.CapacityLimiter por namespace): sus llamadas en
  cola esperan sin ocupar el grupo compartido de hilos de anyio (el que usan la bitácora sellada, el OAuth del remoto
  y los demás namespaces). Con más de REMOTE_MAX_WAITING llamadas ya esperando ese namespace, la siguiente falla
  enseguida: source_unavailable con reason "busy".
- argument_rules (argrules.py): los argumentos fuera de rango de una herramienta remota se rechazan en el gateway,
  sin tocar al remoto: {"error":"bad_arguments","namespace":…,"argument":…} (nunca el valor recibido).
- Atestación del backend (gateway/attest.py): gateway_status.attested_read_only es true solo si cada mecanismo
  configurado pasó y está fresco; tools/list y gateway_status renuevan antes lo que ya está viejo.
- Cada llamada queda en la bitácora de auditoría SELLADA con age (sin argumentos ni resultados; via y prefijo
  del cliente si se conocen). Sin destinatarios válidos se descarta y gateway_status lo dice (audit.sealed). Las
  negativas del proxy IMAP de proton ("proton.imap_refused:VERBO") llegan por audit_relay (store.AuditRelay); si su
  cola se llenó y descartó registros, gateway_status lo dice en audit.relay_dropped.
  Con require_audit (el remoto) el resultado de una llamada cuyo registro no quedó sellado no se entrega:
  call_tool levanta store.AuditNotSealed.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import date, datetime
from functools import partial
from pathlib import Path
from typing import Any

import anyio
import anyio.to_thread
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import CallToolResult, TextContent, Tool, ToolAnnotations
from pydantic import ValidationError

from .. import config as dos_config
from .. import db
from ..kasa_shared import ECHO_OUTLETS
from ..mcp_format import CHARACTER_LIMIT, compact_json, truncate_call_result, truncate_text
from . import attest, local, policy
from .config import GatewayConfig
from .remote import RemoteRpcError, RemoteServer, SourceUnavailable, ToolUnavailable, TransportFactory
from .scrub import Withheld
from .store import AUDIT_CLIENT, AuditLog, AuditNotSealed, AuditRelay, SchemaCache

REMOTE_READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False)
LOCAL_READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True,
                                  open_world_hint=False)
NO_ARGS = {"type": "object", "properties": {}, "additionalProperties": False}
DAY_ARG = {
    "type": "object",
    "properties": {
        "day": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$", "description": "Día local YYYY-MM-DD"},
    },
    "required": ["day"],
    "additionalProperties": False,
}
DAY_FULL_ARG = {
    "type": "object",
    "properties": {
        "day": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$", "description": "Día local YYYY-MM-DD"},
        "compact_sources": {
            "type": "boolean",
            "default": False,
            "description": "Si true, resume las fuentes ok en sources_ok_count y solo lista las no-ok.",
        },
    },
    "required": ["day"],
    "additionalProperties": False,
}
# Partes en vivo de get_day_full que vienen de remotos: namespace → (herramienta, argumentos por día).
DAY_PARTS: dict[str, tuple[str, Callable[[str], dict[str, Any]]]] = {
    "oralb": ("oralb_daily_summary", lambda day: {"day": day}),
}
# Tope de las partes nativas (Postgres) de get_day_full. Las demás usan el mismo tope que su herramienta
# sola (kasa, timeout_seconds del remoto, smartlife), para que una parte no falle donde la herramienta no.
PART_TIMEOUT_SECONDS = 20.0
KASA_TIMEOUT_SECONDS = 10.0
ECHO_NOTE = " ".join(f"El enchufe \"{name}\" es el Echo." for name in ECHO_OUTLETS)
DAY_LOCAL_PARTS = ("kasa.day", "smartlife.device_states")  # solo si su herramienta está publicada
SMARTLIFE_LOCK = "smartlife-devices.lock"
# Hilos por remoto para sus llamadas (su candado las serializa igual) y cuántas pueden esperar en cola: la siguiente
# es "busy" al instante, en lugar de esperar hasta timeout_seconds.
REMOTE_CALL_THREADS = 1
REMOTE_MAX_WAITING = 3


class _CallGate:
    """Hilos propios de UN remoto (no los del grupo compartido de anyio) y cuántas llamadas suyas hay en curso o en
    cola. Se toca solo desde el loop: revisar y sumar ocurre sin un await en medio."""

    def __init__(self) -> None:
        self.limiter = anyio.CapacityLimiter(REMOTE_CALL_THREADS)
        self.pending = 0

    @property
    def full(self) -> bool:
        return self.pending >= REMOTE_CALL_THREADS + REMOTE_MAX_WAITING


@dataclass(frozen=True)
class LocalTool:
    name: str
    description: str
    input_schema: dict[str, Any]
    namespace: str
    timeout: float


def _remote_annotations(entry: Mapping[str, Any]) -> ToolAnnotations:
    """Preserva idempotentHint y openWorldHint del remoto manteniendo siempre readOnlyHint=True y destructiveHint=False."""
    raw = entry.get("annotations")
    if not isinstance(raw, Mapping):
        return REMOTE_READ_ONLY
    kwargs: dict[str, bool] = {"read_only_hint": True, "destructive_hint": False}
    if isinstance(raw.get("idempotentHint"), bool):
        kwargs["idempotent_hint"] = raw["idempotentHint"]
    if isinstance(raw.get("openWorldHint"), bool):
        kwargs["open_world_hint"] = raw["openWorldHint"]
    return ToolAnnotations(**kwargs)


def _json_result(payload: Any, *, error: bool = False, hint: str | None = None) -> CallToolResult:
    text, _ = truncate_text(compact_json(payload), limit=CHARACTER_LIMIT, hint=hint)
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=error)


def _check_args(arguments: Mapping[str, Any], allowed: set[str]) -> None:
    unknown = set(arguments) - allowed
    if unknown:
        raise local.BadArguments(f"unexpected arguments: {sorted(unknown)}")


class Gateway:
    def __init__(self, cfg: GatewayConfig, *, secret_reader: Callable[[str], str] | None = None,
                 transport_factory: TransportFactory | None = None, environ: Mapping[str, str] = os.environ,
                 today: Callable[[], date] = local.today, via: str = "stdio",
                 clock: Callable[[], float] | None = None):
        self.cfg = cfg
        self.via = via
        self.cache = SchemaCache(cfg.cache_path)
        self.audit = AuditLog(cfg.audit_path, via=via)
        # Registros que nacen fuera de una llamada y en otro hilo (negativas del proxy IMAP): sin bloquear a ese hilo.
        self.audit_relay = AuditRelay(self.audit.record)
        # True en el remoto: sin registro sellado no hay resultado (fail closed). Por stdio se descarta y se avisa.
        self.require_audit = False
        # known_ports: los puertos TCP que ESTE proceso alcanza (su config y Postgres, con la misma función que
        # remote/server.runtime_tcp_ports). De ahí salen los puertos de prueba de la atestación de cada hijo
        # (attest.probe_ports): un connect() que una capa de fuera ya niega no dice nada de la capa del hijo.
        db_port = db.tcp_port("dos_reader")
        known = attest.known_tcp_ports(cfg.servers) | ({db_port} if db_port is not None else frozenset())
        extra: dict[str, Any] = {"transport_factory": transport_factory, "environ": environ,
                                 "audit": self.audit_relay, "known_ports": known}
        if secret_reader is not None:
            extra["secret_reader"] = secret_reader
        if clock is not None:                              # reintentos y edad de la atestación (pruebas)
            extra["clock"] = clock
        self.remotes = {s.namespace: RemoteServer(s, self.cache, **extra) for s in cfg.servers if s.enabled}
        self._gates = {namespace: _CallGate() for namespace in self.remotes}
        self.disabled = [s for s in cfg.servers if not s.enabled]
        self._today = today
        self._timeline: Callable[[str], dict[str, Any]] | None = None
        self._source_status: Callable[[], dict[str, Any]] | None = None
        self._last_tool_signature: tuple[str, ...] | None = None
        self._tools_changed_hook: Callable[[], Awaitable[Any]] | None = None
        self.local_tools = self._local_specs()

    def set_tools_changed_hook(self, hook: Callable[[], Awaitable[Any]] | None) -> None:
        self._tools_changed_hook = hook

    # --- herramientas propias ---

    def _local_specs(self) -> dict[str, LocalTool]:
        specs: list[LocalTool] = []
        kasa, smart = self.cfg.kasa, self.cfg.smartlife
        if kasa and kasa.enabled and "realtime" in kasa.tools:
            specs.append(LocalTool(
                "kasa.realtime", f"Live Kasa HS300 desk power (W/V/A/Wh per outlet). {ECHO_NOTE} Historical Wh: get_desk_energy.",
                NO_ARGS, "kasa", KASA_TIMEOUT_SECONDS))
        if kasa and kasa.enabled and "day" in kasa.tools:
            specs.append(LocalTool(
                "kasa.day", "Local Kasa desk day summary (YYYY-MM-DD): Wh, on-hours, observed_hours, presence. Hourly: get_desk_energy.",
                DAY_ARG, "kasa", KASA_TIMEOUT_SECONDS))
        if smart and smart.enabled and "device_states" in smart.tools:
            specs.append(LocalTool(
                "smartlife.device_states", "Live Smart Life device states (name, category, online, status codes; no ids/keys).",
                NO_ARGS, "smartlife", smart.timeout_seconds + 2))
        if "gateway_status" in self.cfg.cross_tools:
            specs.append(LocalTool(
                "gateway_status", "Live MCP gateway health: reachable remotes, verified/excluded tools, read-only attestation, sealed audit.",
                NO_ARGS, "gateway", 30))
        if "get_day_full" in self.cfg.cross_tools:
            budget = [PART_TIMEOUT_SECONDS, *(s.timeout for s in specs if s.name in DAY_LOCAL_PARTS)]
            budget += [remote.cfg.timeout_seconds for remote, _ in self._remote_day_parts()]
            specs.append(LocalTool(
                "get_day_full", "Integrated day view (YYYY-MM-DD): Postgres timeline + live services (kasa.day, oralb, sources; Smart Life today). History only: get_timeline.",
                DAY_FULL_ARG, "gateway", max(budget) + 5))
        return {s.name: s for s in specs}

    def _remote_day_parts(self) -> list[tuple[RemoteServer, str]]:
        return [(self.remotes[ns], tool) for ns, (tool, _) in DAY_PARTS.items()
                if ns in self.remotes and tool in self.remotes[ns].allowed]

    def _smartlife_lock(self) -> Path:
        return self.cfg.audit_path.with_name(SMARTLIFE_LOCK)

    def attach_native(self, timeline: Callable[[str], dict[str, Any]],
                      source_status: Callable[[], dict[str, Any]]) -> None:
        """Las herramientas nativas que usa get_day_full (historia en Postgres)."""
        self._timeline, self._source_status = timeline, source_status

    def owns(self, name: str) -> bool:
        return name in self.local_tools or name.partition(".")[0] in self.remotes

    # --- descubrimiento y listado ---

    async def ensure_discovered(self, *, _notify: bool = True) -> None:
        pending = [r for r in self.remotes.values() if r.needs_discovery()]
        if not pending:
            return
        with anyio.move_on_after(self.cfg.discovery_timeout_seconds):
            async with anyio.create_task_group() as tg:
                for remote in pending:
                    tg.start_soon(partial(anyio.to_thread.run_sync, remote.discover, abandon_on_cancel=True))
        if _notify and self._tools_changed_hook is not None:
            await self._tools_changed_hook()

    async def refresh_attestations(self, *, respawn: bool = False, _notify: bool = True) -> None:
        """Renueva (comprobaciones baratas) las atestaciones viejas, en paralelo y con el tope del descubrimiento.
        respawn (gateway_status): además relanza y atestigua el hijo de un remoto que ya salió."""
        pending = [r for r in self.remotes.values() if r.needs_attestation_refresh(respawn=respawn)]
        if not pending:
            return
        with anyio.move_on_after(self.cfg.discovery_timeout_seconds):
            async with anyio.create_task_group() as tg:
                for remote in pending:
                    tg.start_soon(partial(anyio.to_thread.run_sync, partial(remote.refresh_attestation,
                                                                            respawn=respawn),
                                          abandon_on_cancel=True))
        if _notify and self._tools_changed_hook is not None:
            await self._tools_changed_hook()

    def tool_signature(self) -> tuple[str, ...]:
        """Firma estable de las herramientas actualmente publicables (para notifications/tools/list_changed)."""
        names: list[str] = []
        for namespace, remote in self.remotes.items():
            for entry in remote.listed()[0]:
                names.append(f"{namespace}.{entry['name']}")
        names.extend(self.local_tools)
        return tuple(sorted(names))

    def check_tools_changed(self) -> bool:
        """True si el conjunto de herramientas publicadas cambió desde la última observación."""
        sig = self.tool_signature()
        prev = self._last_tool_signature
        self._last_tool_signature = sig
        return prev is not None and sig != prev

    async def list_tools(self) -> list[Tool]:
        await self.ensure_discovered(_notify=False)
        await self.refresh_attestations(_notify=False)
        tools: list[Tool] = []
        for namespace, remote in self.remotes.items():
            for raw_entry in remote.listed()[0]:
                entry = policy.schema_entry(raw_entry)
                tools.append(Tool(name=f"{namespace}.{entry['name']}", title=entry.get("title"),
                                  description=entry.get("description"), input_schema=entry["inputSchema"],
                                  annotations=_remote_annotations(entry)))
        for spec in self.local_tools.values():
            tools.append(Tool(name=spec.name, description=spec.description, input_schema=spec.input_schema,
                              annotations=LOCAL_READ_ONLY))
        return tools

    # --- llamadas ---

    async def call_tool(self, name: str, arguments: dict[str, Any], *, client: str | None = None) -> CallToolResult:
        """Llama una herramienta del gateway y la audita. Desconocida → ToolError (como el SDK).
        client: prefijo opaco del cliente remoto (si no, el de AUDIT_CLIENT)."""
        start = time.monotonic()
        outcome = "ok"
        sealed = False
        try:
            result, outcome = await self._dispatch(name, arguments or {})
        except ToolError:
            outcome = "unknown_tool"
            raise
        except BaseException as exc:
            outcome = type(exc).__name__
            raise
        finally:
            sealed = await self.record_audit(self.audit_name(name), outcome,
                                             round((time.monotonic() - start) * 1000), client=client)
        if not sealed and self.require_audit:
            raise AuditNotSealed("the audit record of this call could not be sealed")
        return result

    async def record_audit(self, tool: str, outcome: str, duration_ms: int, *, client: str | None = None) -> bool:
        """Sella el registro en un hilo (age tarda unos ms: no bloquea el loop) y protegido de cancelaciones, para
        que una llamada cancelada también quede auditada."""
        client = client if client is not None else AUDIT_CLIENT.get()
        with anyio.CancelScope(shield=True):
            return await anyio.to_thread.run_sync(
                partial(self.audit.record, tool, outcome, duration_ms, client=client))

    def audit_name(self, name: str) -> str:
        """Nombre para la bitácora: solo nombres que salen de la config. Cualquier otro (lo elige el agente,
        podría traer texto libre) queda como <namespace>:unknown."""
        if name in self.local_tools:
            return name
        namespace, _, tool = name.partition(".")
        remote = self.remotes.get(namespace)
        if remote is None:
            return "unknown"
        return name if tool in remote.cfg.tools else f"{namespace}:unknown"

    async def _dispatch(self, name: str, arguments: dict[str, Any]) -> tuple[CallToolResult, str]:
        spec = self.local_tools.get(name)
        if spec is not None:
            try:
                with anyio.fail_after(spec.timeout):
                    payload = await self._call_local(spec, arguments)
            except local.BadArguments as exc:
                return _json_result({"error": "bad_arguments", "message": str(exc)}, error=True), "bad_arguments"
            except (local.LocalSourceUnavailable, TimeoutError):
                return _json_result({"error": "source_unavailable", "namespace": spec.namespace},
                                    error=True), "source_unavailable"
            return _json_result(payload), "ok"
        namespace, _, tool = name.partition(".")
        remote = self.remotes.get(namespace)
        # Fuera de la allowlist (o con nombre de escritura), o verificada en vivo y no publicada: no existe.
        if remote is None or tool not in remote.allowed or (remote.live is not None and tool not in remote.live):
            raise ToolError(f"Unknown tool: {name}")
        bad = remote.bad_argument(tool, arguments)
        if bad is not None:            # nunca se reenvía; el mensaje es fijo (nunca el valor recibido)
            argument, expected = bad
            return _json_result({"error": "bad_arguments", "namespace": namespace, "argument": argument,
                                 "message": f"{argument} must be {expected}"}, error=True), "bad_arguments"
        try:
            with anyio.fail_after(remote.cfg.timeout_seconds):
                raw = await self._remote_call(remote, tool, arguments)
        except TimeoutError:
            return self._unavailable(namespace, "timeout"), "source_unavailable"
        except SourceUnavailable as exc:
            return self._unavailable(namespace, exc.reason), "source_unavailable"
        except ToolUnavailable:
            return _json_result({"error": "tool_not_available", "namespace": namespace},
                                error=True), "tool_not_available"
        except RemoteRpcError as exc:
            return _json_result({"error": "remote_error", "namespace": namespace, "code": exc.code},
                                error=True), "remote_error"
        return self._wrap_remote(remote, raw)

    async def _remote_call(self, remote: RemoteServer, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """remote.call en un hilo de ESE remoto (su CapacityLimiter): la espera en cola es async y no ocupa el grupo
        compartido de anyio. Cola llena → SourceUnavailable("busy") enseguida."""
        gate = self._gates[remote.namespace]
        if gate.full:
            raise SourceUnavailable("busy")
        gate.pending += 1
        try:
            return await anyio.to_thread.run_sync(partial(remote.call, tool, arguments), abandon_on_cancel=True,
                                                  limiter=gate.limiter)
        finally:
            gate.pending -= 1

    @staticmethod
    def _unavailable(namespace: str, reason: str) -> CallToolResult:
        return _json_result({"error": "source_unavailable", "namespace": namespace, "reason": reason}, error=True)

    @staticmethod
    def _wrap_remote(remote: RemoteServer, raw: dict[str, Any]) -> tuple[CallToolResult, str]:
        namespace = remote.namespace
        payload: dict[str, Any]
        if remote.drop:
            # drop_keys (scrub.py): sin las claves prohibidas; si no se pueden quitar con certeza, nada sale.
            try:
                payload = remote.drop.result(raw)
            except Withheld:
                return _json_result({"error": "withheld", "namespace": namespace}, error=True), "withheld"
        else:
            payload = {"content": raw.get("content") if isinstance(raw.get("content"), list) else [],
                       "isError": raw.get("isError") is True}
            if isinstance(raw.get("structuredContent"), dict):
                payload["structuredContent"] = raw["structuredContent"]
        try:
            result = CallToolResult.model_validate(payload)
        except ValidationError:
            return _json_result({"error": "remote_error", "namespace": namespace, "reason": "bad_response"},
                                error=True), "remote_error"
        # Tope de respuesta aplicado DESPUÉS de drop_keys para no debilitar el fail-closed de scrub.py.
        result = truncate_call_result(
            result,
            limit=CHARACTER_LIMIT,
            hint=f"Narrow the {namespace} query with filters or a smaller limit.",
        )
        return result, ("remote_error" if result.is_error else "ok")

    async def _call_local(self, spec: LocalTool, arguments: dict[str, Any]) -> Any:
        if spec.input_schema is NO_ARGS:
            _check_args(arguments, set())
        elif spec.input_schema is DAY_FULL_ARG:
            _check_args(arguments, {"day", "compact_sources"})
        else:
            _check_args(arguments, {"day"})
        if spec.name == "gateway_status":
            return await self.gateway_status()
        if spec.name == "get_day_full":
            compact_sources = arguments.get("compact_sources", False)
            if not isinstance(compact_sources, bool):
                raise local.BadArguments("compact_sources must be boolean")
            return await self.get_day_full(local.parse_day(arguments.get("day")), compact_sources=compact_sources)
        return await anyio.to_thread.run_sync(partial(self._run_local, spec.name, arguments),
                                              abandon_on_cancel=True)

    def _run_local(self, name: str, arguments: Mapping[str, Any]) -> Any:
        kasa, smart = self.cfg.kasa, self.cfg.smartlife
        if name == "kasa.realtime" and kasa:
            return {"as_of": datetime.now(dos_config.TZ).isoformat(timespec="seconds"),
                    **local.kasa_realtime(kasa.database)}
        if name == "kasa.day" and kasa:
            return local.kasa_day(kasa.database, local.parse_day(arguments.get("day")))
        if name == "smartlife.device_states" and smart:
            return {"as_of": datetime.now(dos_config.TZ).isoformat(timespec="seconds"),
                    **local.smartlife_devices(smart.python, smart.script, smart.timeout_seconds,
                                              self._smartlife_lock())}
        raise local.LocalSourceUnavailable(name)

    # --- herramientas cruzadas ---

    async def gateway_status(self) -> dict[str, Any]:
        await self.ensure_discovered()
        await self.refresh_attestations(respawn=True)
        remotes = [r.status() for r in self.remotes.values()]
        remotes += [{"namespace": s.namespace, "enabled": False, "transport": s.transport} for s in self.disabled]
        kasa, smart = self.cfg.kasa, self.cfg.smartlife
        return {
            "now": datetime.now(dos_config.TZ).isoformat(timespec="seconds"),
            "remotes": remotes,
            "local": {
                "kasa": {"enabled": bool(kasa and kasa.enabled),
                         "tools": [t for t in self.local_tools if t.startswith("kasa.")]},
                "smartlife": {"enabled": bool(smart and smart.enabled),
                              "tools": [t for t in self.local_tools if t.startswith("smartlife.")]},
            },
            "cross_tools": [t for t in self.cfg.cross_tools if t in self.local_tools],
            "audit": self.audit_status(),
        }

    def audit_status(self) -> dict[str, Any]:
        """La de AuditLog y, si la cola del relevo (negativas del proxy IMAP) descartó registros, cuántos: la
        bitácora sellada NO está completa aunque "sealed" sea true."""
        out = self.audit.status()
        if self.audit_relay.dropped:
            out["relay_dropped"] = self.audit_relay.dropped
        return out

    async def _remote_json(self, namespace: str, tool: str, arguments: dict[str, Any]) -> Any:
        remote = self.remotes[namespace]
        if remote.bad_argument(tool, arguments) is not None:
            raise local.LocalSourceUnavailable("bad_arguments")
        raw = await self._remote_call(remote, tool, arguments)
        if raw.get("isError") is True:
            raise local.LocalSourceUnavailable("remote error")
        if remote.drop:
            try:
                raw = remote.drop.result(raw)
            except Withheld:
                raise local.LocalSourceUnavailable("withheld") from None
        if isinstance(raw.get("structuredContent"), dict):
            structured = raw["structuredContent"]
            return structured["result"] if set(structured) == {"result"} else structured
        content = raw.get("content") or []
        if content and isinstance(content[0], dict) and content[0].get("type") == "text":
            return json.loads(content[0]["text"])
        raise local.LocalSourceUnavailable("unexpected content")

    async def get_day_full(self, day: date, *, compact_sources: bool = False) -> dict[str, Any]:
        """Cada parte con su propio tope (el mismo que su herramienta sola). Una herramienta local apagada en
        gateway.toml (kasa.day, smartlife.device_states) tampoco corre aquí."""
        text = day.isoformat()
        parts: dict[str, tuple[Callable[[], Awaitable[Any]], float]] = {}

        def threaded(fn: Callable[[], Any]) -> Callable[[], Awaitable[Any]]:
            return partial(anyio.to_thread.run_sync, fn, abandon_on_cancel=True)

        if self._timeline is not None:
            parts["timeline"] = threaded(partial(self._timeline, text)), PART_TIMEOUT_SECONDS
        if self._source_status is not None:
            parts["source_status"] = threaded(self._source_status), PART_TIMEOUT_SECONDS
        kasa, smart = self.cfg.kasa, self.cfg.smartlife
        if kasa and (spec := self.local_tools.get("kasa.day")) is not None:
            parts["kasa.day"] = threaded(partial(local.kasa_day, kasa.database, day)), spec.timeout
        for remote, tool in self._remote_day_parts():
            args = DAY_PARTS[remote.namespace][1](text)
            parts[f"{remote.namespace}.{tool}"] = (partial(self._remote_json, remote.namespace, tool, args),
                                                   remote.cfg.timeout_seconds)
        if smart and (spec := self.local_tools.get("smartlife.device_states")) is not None \
                and day == self._today():
            parts["smartlife.device_states"] = threaded(partial(
                local.smartlife_devices, smart.python, smart.script, smart.timeout_seconds,
                self._smartlife_lock())), spec.timeout

        results: dict[str, Any] = {}

        async def run(key: str, fn: Callable[[], Awaitable[Any]], timeout: float) -> None:
            try:
                with anyio.fail_after(timeout):
                    results[key] = await fn()
            except Exception:  # noqa: BLE001 - cada parte falla sola y sin detalles (podrían traer datos)
                results[key] = {"error": "source_unavailable"}

        async with anyio.create_task_group() as tg:
            for key, (fn, timeout) in parts.items():
                tg.start_soon(run, key, fn, timeout)
        live = {k: results[k] for k in parts if k not in ("timeline", "source_status")}
        out: dict[str, Any] = {"day": text, "timezone": str(dos_config.TZ)}
        if "timeline" in results:
            out["timeline"] = results["timeline"]
        if "source_status" in results:
            status_val = results["source_status"]
            if compact_sources and isinstance(status_val, dict) and isinstance(status_val.get("sources"), list):
                all_sources = status_val["sources"]
                ok_count = sum(1 for s in all_sources if isinstance(s, dict) and s.get("status") == "ok")
                issues = [s for s in all_sources if not (isinstance(s, dict) and s.get("status") == "ok")]
                out["source_status"] = {
                    "now": status_val.get("now"),
                    "sources_ok_count": ok_count,
                    "non_ok_sources": issues,
                }
            else:
                out["source_status"] = status_val
        out["live"] = live
        return out

    def close(self) -> None:
        for remote in self.remotes.values():
            remote.close()
        self.audit_relay.close()
