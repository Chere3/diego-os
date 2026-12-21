"""A remote MCP server behind the gateway: discovery, verification and calls.

Everything here is synchronous and runs in threads (the gateway wraps it with timeouts). One lock per server
serializes the client (session, ids, the stdio child's pipe). The token is read from 1Password on first use and
lives only in memory, inside the client.

Backend attestation (gateway/attest.py): every stdio child with `attestation = ["launcher"]` is attested when
launched, before anything is sent to it; with "imap-proxy" it also gets a new channel to the read-only IMAP proxy (which
lives in THIS process). An HTTP remote with "external-file" is bound to its bearer's numeric id (never the secret) as
soon as the bearer is read. With require_attestation, a failed or expired attestation (that could not be renewed) leaves
the namespace with no published tools, kills the child and every call returns source_unavailable with reason
"attestation_failed". The config's `attest_read_only` is still only policy.py's exception for tools
without annotations (annotation_override): none of this changes it.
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
from .scrub import KeyAllowlist, KeyDropper
from .store import SchemaCache

RETRY_DISCOVERY_SECONDS = 30.0
ATTESTATION_FAILED = "attestation_failed"
# tools/list and gateway_status do not wait for a running call to renew a stale attestation.
REFRESH_LOCK_SECONDS = 0.5

TransportFactory = Callable[[ServerConfig], Transport]


class SourceUnavailable(RuntimeError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class ToolUnavailable(RuntimeError):
    """The tool no longer passes the publication rule (live verification)."""


class RemoteRpcError(RuntimeError):
    def __init__(self, code: int | None):
        super().__init__(f"remote error {code}")
        self.code = code


def client_read_only(tool: Mapping[str, Any], attested: bool) -> bool:
    """Client-side lock, written separately from policy.read_only_verdict (if one of the two is wrong, the
    other is not): readOnlyHint exactly true and destructiveHint absent or exactly false; with attestation,
    only a tool without annotations (or with nothing but a title)."""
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
        # The attestation canary lives next to the schema cache (a gateway folder no child reads).
        # audit: non-blocking relay to the sealed log (IMAP proxy refusals; never arguments).
        # known_ports: what this process reaches over TCP (each child's probe ports come from there).
        self.attestation = attest.Attestation(cfg, canary_dir=cache.path.parent / "attest", clock=clock, audit=audit,
                                              known_ports=known_ports)
        self._transport: StdioTransport | None = None
        # Keys that no result from this remote delivers (scrub.py); empty = the result passes as always.
        self.drop = KeyDropper(cfg.drop_keys, host_keys=cfg.value_host_keys, forbid=cfg.value_forbid,
                               max_length=cfg.value_max_length)
        # Per-tool key allowlist (scrub.KeyAllowlist), enforced only when the gateway runs as the claude.ai remote.
        self.allow = KeyAllowlist({tool: keys for tool, keys in cfg.remote_keys})
        # Per-tool argument limits (argrules.py), checked in the gateway BEFORE forwarding.
        self.argument_rules: dict[str, dict[str, str]] = {tool: dict(rules) for tool, rules in cfg.argument_rules}

    @property
    def namespace(self) -> str:
        return self.cfg.namespace

    def bad_argument(self, tool: str, arguments: Mapping[str, Any]) -> tuple[str, str] | None:
        """(argument, what is expected) if an argument fails its argument_rule; None if it can be forwarded. Never
        returns the received value."""
        rules = self.argument_rules.get(tool)
        return argrules.check(rules, arguments) if rules else None

    @property
    def annotation_override(self) -> bool:
        """The config's attest_read_only: ONLY lets through tools without annotations (policy.py). It attests
        nothing about the backend: that is self.attestation."""
        return self.cfg.attest_read_only is not None

    # --- state ---

    def needs_discovery(self) -> bool:
        if self.live is not None or self.discovering:
            return False
        return self._last_attempt is None or self._clock() - self._last_attempt >= RETRY_DISCOVERY_SECONDS

    def listed(self) -> tuple[list[dict[str, Any]], str]:
        """Tools to list: the ones verified live or, if the remote did not answer, the cached ones. With
        require_attestation and a failed or expired attestation: none."""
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
            # true ONLY if every backend attestation mechanism passed and is fresh (no mechanism: false).
            "attested_read_only": attestation["ok"],
            # The reason written in the config for publishing tools without annotations (or null): attests nothing.
            "annotation_override": self.cfg.attest_read_only,
            "drop_keys": list(self.cfg.drop_keys),
            "value_rules": ({"host_keys": list(self.cfg.value_host_keys), "forbid": list(self.cfg.value_forbid),
                             "max_length": self.cfg.value_max_length}
                            if self.cfg.value_host_keys or self.cfg.value_forbid or self.cfg.value_max_length else None),
            "argument_rules": {tool: dict(rules) for tool, rules in sorted(self.argument_rules.items())},
            # Key counts only (never the key names): the allowlist applies to the claude.ai remote.
            "remote_keys": {tool: len(keys) for tool, keys in sorted(self.cfg.remote_keys)} or None,
            "separate_remote_token": self.cfg.bearer_op_ref_remote is not None,
            "attestation": attestation,
            "last_error": self.last_error, "last_discovery_at": self.last_discovery_at,
        }

    # --- client ---

    def _make_client(self) -> ReadOnlyMcpClient:
        cfg = self.cfg
        attested = self.annotation_override
        transport: Transport | None = self._transport_factory(cfg) if self._transport_factory else None
        token = ""
        if cfg.transport == "stdio" and transport is None:
            env = {k: self._environ[k] for k in cfg.env if k in self._environ}
            # The spawn hook adds ONLY the attestation's internal variables (they never come from the config).
            self._transport = StdioTransport(cfg.command, cwd=cfg.cwd, env=env, timeout=cfg.timeout_seconds,
                                             spawn_hook=self.attestation.spawn_hook())
            transport = self._transport
        if cfg.transport == "http" and cfg.bearer_op_ref:
            token = self._secret_reader(cfg.bearer_op_ref)
            # "external-file" is bound to the Sanctum numeric id ("<id>|…") or the bearer's sha256: the secret never leaves.
            self.attestation.bearer_read(
                attest.bearer_token_id(token),
                token_sha256=attest.bearer_token_sha256(token),
            )
        return ReadOnlyMcpClient(
            cfg.url or "", token, self.allowed, client_name="diego-os-gateway", transport=transport,
            min_interval=cfg.min_interval_seconds, max_retries=1, max_wait=min(10.0, cfg.timeout_seconds / 2),
            strict=False, read_only=lambda tool: client_read_only(tool, attested),
            timeout=cfg.timeout_seconds,
            # HTTP: the service's limit counts every request. stdio: calls are only spaced out.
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
        """require_attestation and the attestation did not pass: the child (maybe without its layer) is killed and nothing is published."""
        self.reachable = False
        self.last_error = ATTESTATION_FAILED
        self._invalidate()
        self.live_excluded = {}
        return SourceUnavailable(ATTESTATION_FAILED)

    def _child_alive(self) -> bool:
        return self._transport is not None and self._transport.alive

    def _child_gone(self) -> bool:
        """A stdio child that already exited (to relaunch and attest it). An HTTP remote has no child: never."""
        return self.cfg.transport == "stdio" and not self._child_alive()

    def _attestation_gate_locked(self) -> None:
        """Before a call: renews what is stale (cheap checks) and, if required and it does not pass, cuts off.
        A child that already exited is not cut off here: the call notices, relaunches it and the new one is attested from scratch."""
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
            raise self._attestation_failed()             # without an attested child nothing is published
        published, excluded = policy.evaluate(self.namespace, self.cfg.tools, offered, self.annotation_override)
        # Double lock: what is published must match what the client verified on its own.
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
        """For tools/list and gateway_status: renews a stale attestation (if nobody holds the lock) and, with
        respawn, relaunches (and attests) a child that already exited. With require_attestation, if it does not pass, cuts off."""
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
        """Raw MCP result. Verifies live before the first call; restarts once if the child died
        or the session expired. Never retries a timeout. With attestation: renews what is stale before calling and, if
        required and it does not pass, source_unavailable (attestation_failed)."""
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
        self.attestation.close()                          # e.g. stops the IMAP proxy thread
