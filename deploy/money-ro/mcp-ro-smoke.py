"""Diego Money, phase 2: smoke test of the read-only MCP instance (README.md, step 6).

Calls each tool in the gateway's money allowlist (deploy/gateway.toml) ONCE against the given URL (default
http://127.0.0.1:18882/mcp) with the gateway's token, and shows ONLY the name, ok/ERROR and the size of the
response: never its content (it is financial data). The client is ReadOnlyMcpClient with strict=True: if a tool in
the allowlist is not offered or is not marked read-only, it calls nothing. It never calls anything else.

Usage:  ~/proyectos/diego-os/.venv/bin/python -I ~/proyectos/diego-os/deploy/money-ro/mcp-ro-smoke.py
Exits 0 if all of them answered without error. Look into an ERROR with `podman logs diego-money-mcp-ro` (e.g. 1142).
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
        print("loopback only (127.0.0.1)", file=sys.stderr)
        return 2
    config_path = resolve_path()
    if config_path is None:
        print("gateway off: there is no allowlist", file=sys.stderr)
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
