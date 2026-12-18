"""Gateway de Diego OS: herramientas de solo lectura de otros MCP y locales, detrás de `diego-os-mcp`.

API para quien arma un servidor (stdio de Hermes o el remoto de claude.ai):

    load_gateway(path=None, *, audit_path=None, cache_path=None, via="stdio", namespaces=None,
                 environ=None) -> Gateway | None

- path: config TOML. None → env DIEGO_OS_GATEWAY_CONFIG o deploy/gateway.toml; None de regreso si el gateway
  está apagado (variable vacía o archivo inexistente). Una ruta explícita que no existe o una config inválida
  levantan ConfigError.
- audit_path / cache_path: rutas absolutas que reemplazan las de la config. La bitácora es SELLADA con age
  (sealed_log.py, destinatarios en config.AUDIT_RECIPIENTS); el candado de smartlife vive en su misma carpeta.
- via: "stdio" o "remote"; va en cada registro de auditoría.
- namespaces: conjunto de namespaces a conservar, remotos y locales (money, oralb, proton, hermes, alexa,
  kasa, smartlife…); None = todos. Las herramientas cruzadas (gateway_status, get_day_full) siguen a cross_tools
  y solo ven lo conservado.

Auditoría por llamada: Gateway.call_tool(name, arguments, *, client=None) y, para herramientas nativas,
gateway.audit.record(tool, outcome, duration_ms, *, via=None, client=None). client es un prefijo corto y opaco
del client_id (se recorta a 12 caracteres); sin él se usa store.AUDIT_CLIENT (ContextVar) si el servidor lo fijó
alrededor de la solicitud. Nunca argumentos ni resultados.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from pathlib import Path

from .config import ConfigError, GatewayConfig, load, resolve_path, restrict
from .core import Gateway
from .store import AUDIT_CLIENT

__all__ = ["AUDIT_CLIENT", "ConfigError", "Gateway", "GatewayConfig", "load_gateway"]


def load_gateway(path: Path | str | None = None, *, audit_path: Path | str | None = None,
                 cache_path: Path | str | None = None, via: str = "stdio", namespaces: Iterable[str] | None = None,
                 environ: Mapping[str, str] | None = None) -> Gateway | None:
    """Ver el docstring del módulo. Sin argumentos se comporta como antes (diego-os-mcp por stdio)."""
    if path is None:
        resolved = resolve_path(os.environ if environ is None else environ)
        if resolved is None:
            return None
    else:
        resolved = Path(path).expanduser()
    cfg = restrict(load(resolved), namespaces=namespaces, audit_path=audit_path, cache_path=cache_path)
    return Gateway(cfg, via=via)
