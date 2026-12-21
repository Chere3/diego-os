"""Diego OS gateway: read-only tools from other MCP servers and local ones, behind `diego-os-mcp`.

API for whoever builds a server (Hermes' stdio one or the claude.ai remote one):

    load_gateway(path=None, *, audit_path=None, cache_path=None, via="stdio", namespaces=None,
                 environ=None) -> Gateway | None

- path: TOML config. None → env DIEGO_OS_GATEWAY_CONFIG or deploy/gateway.toml; returns None if the gateway
  is off (empty variable or missing file). An explicit path that does not exist or an invalid config
  raise ConfigError.
- audit_path / cache_path: absolute paths that replace the ones in the config. The log is SEALED with age
  (sealed_log.py, recipients in config.AUDIT_RECIPIENTS); the smartlife lock lives in the same folder.
- via: "stdio" or "remote"; goes into every audit record.
- namespaces: set of namespaces to keep, remote and local (money, oralb, proton, hermes, alexa,
  kasa, smartlife…); None = all. The cross tools (gateway_status, get_day_full) follow cross_tools
  and only see what was kept.

Per-call audit: Gateway.call_tool(name, arguments, *, client=None) and, for native tools,
gateway.audit.record(tool, outcome, duration_ms, *, via=None, client=None). client is a short, opaque prefix
of the client_id (cut to 12 characters); without it, store.AUDIT_CLIENT (ContextVar) is used if the server set it
around the request. Never arguments or results.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from dataclasses import replace
from pathlib import Path

from .config import ConfigError, GatewayConfig, for_remote, load, resolve_path, restrict
from .core import Gateway
from .store import AUDIT_CLIENT

__all__ = ["AUDIT_CLIENT", "ConfigError", "Gateway", "GatewayConfig", "load_gateway"]


def load_gateway(path: Path | str | None = None, *, audit_path: Path | str | None = None,
                 cache_path: Path | str | None = None, via: str = "stdio", namespaces: Iterable[str] | None = None,
                 environ: Mapping[str, str] | None = None) -> Gateway | None:
    """See the module docstring. Without arguments it behaves as before (diego-os-mcp over stdio)."""
    if path is None:
        resolved = resolve_path(os.environ if environ is None else environ)
        if resolved is None:
            return None
    else:
        resolved = Path(path).expanduser()
    full = load(resolved)
    cfg = restrict(full, namespaces=namespaces, audit_path=audit_path, cache_path=cache_path)
    cfg = replace(cfg, servers=tuple(s for s in cfg.servers if s.only_via is None or (s.only_via == "remote") == (via == "remote")))
    if via == "remote":
        cfg = for_remote(cfg, full)
    return Gateway(cfg, via=via)
