"""Diego OS gateway ("MCP of MCPs"): publishes live, as <namespace>.<tool>, read-only tools
from other MCP servers and local tools, behind the single stdio connection `diego-os`.

- Lazy discovery (first tools/list or first call), in parallel and time-capped: if a
  remote does not answer, its tools are listed from the schema cache and verified live before calling.
- A remote that is down or slow only affects its own tools: {"error":"source_unavailable","namespace":…}. Each remote
  has its OWN threads for calls (REMOTE_CALL_THREADS, one anyio.CapacityLimiter per namespace): its queued
  calls wait without taking anyio's shared thread pool (the one used by the sealed log, the remote's OAuth
  and the other namespaces). With more than REMOTE_MAX_WAITING calls already waiting on that namespace, the next one fails
  right away: source_unavailable with reason "busy".
- argument_rules (argrules.py): out-of-range arguments for a remote tool are rejected in the gateway,
  without touching the remote: {"error":"bad_arguments","namespace":…,"argument":…} (never the received value).
- Backend attestation (gateway/attest.py): gateway_status.attested_read_only is true only if every configured
  mechanism passed and is fresh; tools/list and gateway_status renew what is already stale first.
- Every call goes into the audit log SEALED with age (no arguments or results; via and client
  prefix if known). Without valid recipients it is dropped and gateway_status says so (audit.sealed). The
  proton IMAP proxy's refusals ("proton.imap_refused:VERB") arrive through audit_relay (store.AuditRelay); if its
  queue filled up and dropped records, gateway_status says so in audit.relay_dropped.
  With require_audit (the remote) the result of a call whose record was not sealed is not delivered:
  call_tool raises store.AuditNotSealed.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import date, datetime
from functools import partial
from typing import Any

import anyio
import anyio.to_thread
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import CallToolResult, TextContent, Tool, ToolAnnotations
from pydantic import ValidationError

from .. import config as dos_config
from .. import db, teams_session
from .. import secrets as dos_secrets
from ..kasa_shared import ECHO_OUTLETS
from ..mcp_format import CHARACTER_LIMIT, compact_json, truncate_call_result, truncate_text
from . import attest, local, policy, smartlife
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
        "day": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$", "description": "Local day YYYY-MM-DD"},
    },
    "required": ["day"],
    "additionalProperties": False,
}
DEVICE_PROP = {"type": "string", "minLength": 1, "maxLength": 64,
               "description": "Exact device name (case-insensitive); omit = all"}
DEVICE_ARG = {"type": "object", "properties": {"device": DEVICE_PROP}, "additionalProperties": False}
DAY_DEVICE_ARG = {
    "type": "object",
    "properties": {
        "day": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$", "description": "Local day YYYY-MM-DD"},
        "device": DEVICE_PROP,
    },
    "required": ["day"],
    "additionalProperties": False,
}
DAY_FULL_ARG = {
    "type": "object",
    "properties": {
        "day": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$", "description": "Local day YYYY-MM-DD"},
        "compact_sources": {
            "type": "boolean",
            "default": False,
            "description": "If true, sums up the ok sources in sources_ok_count and lists only the non-ok ones.",
        },
    },
    "required": ["day"],
    "additionalProperties": False,
}
# Live parts of get_day_full that come from remotes: namespace → (tool, per-day arguments).
DAY_PARTS: dict[str, tuple[str, Callable[[str], dict[str, Any]]]] = {
    "oralb": ("oralb_daily_summary", lambda day: {"day": day}),
}
# Cap for the native (Postgres) parts of get_day_full. The others use the same cap as their tool
# alone (kasa, the remote's timeout_seconds, smartlife), so a part does not fail where the tool would not.
PART_TIMEOUT_SECONDS = 20.0
KASA_TIMEOUT_SECONDS = 10.0
SMARTLIFE_TIMEOUT_SECONDS = 10.0
ECHO_NOTE = " ".join(f"The \"{name}\" outlet is the Echo." for name in ECHO_OUTLETS)
DAY_LOCAL_PARTS = ("kasa.day", "smartlife.day")  # only if its tool is published
# Threads per remote for its calls (its lock serializes them anyway) and how many may wait in the queue: the next one
# is "busy" at once, instead of waiting until timeout_seconds.
REMOTE_CALL_THREADS = 1
REMOTE_MAX_WAITING = 3


class _CallGate:
    """ONE remote's own threads (not anyio's shared pool) and how many of its calls are running or
    queued. Only touched from the loop: checking and incrementing happen without an await in between."""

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
    """Keeps the remote's idempotentHint and openWorldHint while always keeping readOnlyHint=True and destructiveHint=False."""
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
        # Records born outside a call and on another thread (IMAP proxy refusals): without blocking that thread.
        self.audit_relay = AuditRelay(self.audit.record)
        # True in the remote: no sealed record, no result (fail closed). Over stdio it is dropped and reported.
        self.require_audit = False
        # known_ports: the TCP ports THIS process reaches (its config and Postgres, with the same function as
        # remote/server.runtime_tcp_ports). The probe ports for each child's attestation come from there
        # (attest.probe_ports): a connect() that an outer layer already denies says nothing about the child's layer.
        db_port = db.tcp_port("dos_reader")
        known = attest.known_tcp_ports(cfg.servers) | ({db_port} if db_port is not None else frozenset())
        extra: dict[str, Any] = {"transport_factory": transport_factory, "environ": environ,
                                 "audit": self.audit_relay, "known_ports": known}
        if secret_reader is not None:
            extra["secret_reader"] = secret_reader
        if clock is not None:                              # retries and attestation age (tests)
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

    # --- own tools ---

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
                "smartlife.device_states", "Smart Life device states from a <=5-min snapshot (name, category, online, "
                "status codes; no ids/keys). Optional device filter. Per-day hours/changes: smartlife.day.",
                DEVICE_ARG, "smartlife", SMARTLIFE_TIMEOUT_SECONDS))
        if smart and smart.enabled and "day" in smart.tools:
            specs.append(LocalTool(
                "smartlife.day", "Smart Life day (YYYY-MM-DD): per device observed/online hours, on_hours per switch "
                "and on/off/online changes (5-min samples; unobserved = unknown, not off).",
                DAY_DEVICE_ARG, "smartlife", SMARTLIFE_TIMEOUT_SECONDS))
        if "gateway_status" in self.cfg.cross_tools:
            specs.append(LocalTool(
                "gateway_status", "Live MCP gateway health: reachable remotes, verified/excluded tools, read-only attestation, sealed audit.",
                NO_ARGS, "gateway", 30))
        if "get_day_full" in self.cfg.cross_tools:
            budget = [PART_TIMEOUT_SECONDS, *(s.timeout for s in specs if s.name in DAY_LOCAL_PARTS)]
            budget += [remote.cfg.timeout_seconds for remote, _ in self._remote_day_parts()]
            specs.append(LocalTool(
                "get_day_full", "Integrated day view (YYYY-MM-DD): Postgres timeline + live services (kasa.day, smartlife.day, oralb, sources). History only: get_timeline.",
                DAY_FULL_ARG, "gateway", max(budget) + 5))
        return {s.name: s for s in specs}

    def _remote_day_parts(self) -> list[tuple[RemoteServer, str]]:
        return [(self.remotes[ns], tool) for ns, (tool, _) in DAY_PARTS.items()
                if ns in self.remotes and tool in self.remotes[ns].allowed]

    def attach_native(self, timeline: Callable[[str], dict[str, Any]],
                      source_status: Callable[[], dict[str, Any]]) -> None:
        """The native tools get_day_full uses (history in Postgres)."""
        self._timeline, self._source_status = timeline, source_status

    def owns(self, name: str) -> bool:
        return name in self.local_tools or name.partition(".")[0] in self.remotes

    # --- discovery and listing ---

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
        """Renews (cheap checks) stale attestations, in parallel and with the discovery cap.
        respawn (gateway_status): also relaunches and attests the child of a remote that already exited."""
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
        """Stable signature of the currently publishable tools (for notifications/tools/list_changed)."""
        names: list[str] = []
        for namespace, remote in self.remotes.items():
            for entry in remote.listed()[0]:
                names.append(f"{namespace}.{entry['name']}")
        names.extend(self.local_tools)
        return tuple(sorted(names))

    def check_tools_changed(self) -> bool:
        """True if the set of published tools changed since the last observation."""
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

    # --- calls ---

    async def call_tool(self, name: str, arguments: dict[str, Any], *, client: str | None = None) -> CallToolResult:
        """Calls a gateway tool and audits it. Unknown → ToolError (like the SDK).
        client: opaque prefix of the remote client (otherwise the one in AUDIT_CLIENT)."""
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
        """Seals the record in a thread (age takes a few ms: it does not block the loop) and shielded from
        cancellation, so a cancelled call is audited too."""
        client = client if client is not None else AUDIT_CLIENT.get()
        with anyio.CancelScope(shield=True):
            return await anyio.to_thread.run_sync(
                partial(self.audit.record, tool, outcome, duration_ms, client=client))

    def audit_name(self, name: str) -> str:
        """Name for the log: only names that come from the config. Any other (the agent picks it,
        it could carry free text) becomes <namespace>:unknown."""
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
        # Outside the allowlist (or with a write name), or verified live and not published: it does not exist.
        if remote is None or tool not in remote.allowed or (remote.live is not None and tool not in remote.live):
            raise ToolError(f"Unknown tool: {name}")
        bad = remote.bad_argument(tool, arguments)
        if bad is not None:            # never forwarded; the message is fixed (never the received value)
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
        return self._wrap_remote(remote, raw, tool, self.via)

    async def _remote_call(self, remote: RemoteServer, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """remote.call on a thread of THAT remote (its CapacityLimiter): waiting in the queue is async and does not
        take anyio's shared pool. Queue full → SourceUnavailable("busy") right away."""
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
    def _wrap_remote(remote: RemoteServer, raw: dict[str, Any], tool: str = "",
                     via: str = "") -> tuple[CallToolResult, str]:
        namespace = remote.namespace
        payload: dict[str, Any]
        if remote.drop:
            # drop_keys (scrub.py): without the forbidden keys; if they cannot be removed with certainty, nothing goes out.
            try:
                payload = remote.drop.result(raw)
            except Withheld:
                return _json_result({"error": "withheld", "namespace": namespace}, error=True), "withheld"
        else:
            payload = {"content": raw.get("content") if isinstance(raw.get("content"), list) else [],
                       "isError": raw.get("isError") is True}
            if isinstance(raw.get("structuredContent"), dict):
                payload["structuredContent"] = raw["structuredContent"]
        if via not in ("stdio", "api") and remote.allow:
            # Everything that is not Hermes (stdio) or the dashboard (api) is a claude.ai surface: the per-tool key
            # allowlist runs on what is already cleaned; a key outside it withholds. An unknown `via` fails closed.
            try:
                remote.allow.check(tool, payload)
            except Withheld:
                return _json_result({"error": "withheld", "namespace": namespace}, error=True), "withheld"
        try:
            result = CallToolResult.model_validate(payload)
        except ValidationError:
            return _json_result({"error": "remote_error", "namespace": namespace, "reason": "bad_response"},
                                error=True), "remote_error"
        # Response cap applied AFTER drop_keys so it does not weaken scrub.py's fail-closed.
        result = truncate_call_result(
            result,
            limit=CHARACTER_LIMIT,
            hint=f"Narrow the {namespace} query with filters or a smaller limit.",
        )
        return result, ("remote_error" if result.is_error else "ok")

    async def _call_local(self, spec: LocalTool, arguments: dict[str, Any]) -> Any:
        _check_args(arguments, set(spec.input_schema.get("properties") or {}))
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
            return smartlife.read_states(smart.snapshot_dir, smart.max_age_seconds, arguments.get("device"))
        if name == "smartlife.day" and smart:
            return smartlife.day_summary(smart.snapshot_dir, local.parse_day(arguments.get("day")),
                                         arguments.get("device"))
        raise local.LocalSourceUnavailable(name)

    # --- cross tools ---

    async def gateway_status(self) -> dict[str, Any]:
        await self.ensure_discovered()
        await self.refresh_attestations(respawn=True)
        remotes = [r.status() for r in self.remotes.values()]
        remotes += [{"namespace": s.namespace, "enabled": False, "transport": s.transport} for s in self.disabled]
        for entry in remotes:
            # Health of the Teams SESSION (valid tokens, last teams-session-refresh run), separate from
            # attested_read_only, which only covers the proxy's read-only boundary.
            if entry.get("namespace") == "teams":
                entry["session"] = await anyio.to_thread.run_sync(teams_session.report)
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
            # 1Password for THIS process: backend, last failure, cache warnings and daily limit (secrets.report).
            "secrets": await anyio.to_thread.run_sync(dos_secrets.report),
        }

    def audit_status(self) -> dict[str, Any]:
        """AuditLog's status and, if the relay queue (IMAP proxy refusals) dropped records, how many: the
        sealed log is NOT complete even if "sealed" is true."""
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
        """Each part with its own cap (the same as its tool alone). A local tool turned off in
        gateway.toml (kasa.day, smartlife.day) does not run here either."""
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
        if smart and (spec := self.local_tools.get("smartlife.day")) is not None:
            parts["smartlife.day"] = threaded(partial(smartlife.day_summary, smart.snapshot_dir, day)), spec.timeout

        results: dict[str, Any] = {}

        async def run(key: str, fn: Callable[[], Awaitable[Any]], timeout: float) -> None:
            try:
                with anyio.fail_after(timeout):
                    results[key] = await fn()
            except Exception:  # noqa: BLE001 - each part fails alone and without details (they could carry data)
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
