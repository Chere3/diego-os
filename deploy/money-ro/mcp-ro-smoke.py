"""Diego Money, fase 2: prueba de humo de la instancia MCP de solo lectura (README.md, paso 6).

Llama UNA vez cada herramienta de la allowlist de money del gateway (deploy/gateway.toml) contra la URL dada (por
omisión http://127.0.0.1:18882/mcp) con el token del gateway, y muestra SOLO nombre, ok/ERROR y tamaño de la
respuesta: nunca su contenido (son datos financieros). El cliente es ReadOnlyMcpClient con strict=True: si una
herramienta de la allowlist no se ofrece o no viene marcada de solo lectura, no llama nada. Nunca llama otra cosa.

Uso:  ~/proyectos/diego-os/.venv/bin/python -I ~/proyectos/diego-os/deploy/money-ro/mcp-ro-smoke.py
Sale 0 si todas respondieron sin error. Un ERROR se investiga en `podman logs diego-money-mcp-ro` (p. ej. 1142).
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date, timedelta
from urllib.parse import urlsplit

from diego_os.gateway.config import load, resolve_path
from diego_os.mcp_client import McpError, ReadOnlyMcpClient
from diego_os.secrets import op_read


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default="http://127.0.0.1:18882/mcp")
    args = parser.parse_args()
    if urlsplit(args.url).hostname != "127.0.0.1":
        print("solo loopback (127.0.0.1)", file=sys.stderr)
        return 2
    config_path = resolve_path()
    if config_path is None:
        print("gateway apagado: no hay allowlist", file=sys.stderr)
        return 2
    money = next(s for s in load(config_path).servers if s.namespace == "money")
    client = ReadOnlyMcpClient(args.url, op_read(money.bearer_op_ref or ""), frozenset(money.tools),
                               client_name="diego-money-mcp-ro-smoke", min_interval=1.2, strict=True)
    offered = client.connect()
    today = date.today()
    window = {"from": (today - timedelta(days=30)).isoformat(), "to": today.isoformat()}
    failures = 0
    for name in money.tools:
        required = set((offered[name].get("inputSchema") or {}).get("required") or [])
        if required - set(window):
            print(f"{name}: SKIP (requires {sorted(required - set(window))})")
            failures += 1
            continue
        arguments: dict[str, object] = {key: window[key] for key in required}
        if name == "search_transactions":
            arguments["limit"] = 1
        try:
            result = client.call_raw(name, arguments)
        except McpError as exc:
            print(f"{name}: ERROR ({exc.kind}{' ' + str(exc.status) if exc.status else ''})")
            failures += 1
            continue
        size = len(json.dumps(result.get("content") or [], ensure_ascii=False))
        status = "ERROR" if result.get("isError") else "ok"
        failures += status != "ok"
        print(f"{name}: {status} ({size} bytes)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
