"""Servidor MCP falso por stdio (JSON-RPC a mano, sin SDK) para probar el gateway.

Ofrece lecturas, escrituras marcadas readOnlyHint false (una con nombre neutro), una escritura con nombre
de escritura marcada readOnlyHint true, una sin anotaciones, una destructiva, una con pistas pero sin
readOnlyHint, dos con anotaciones mal formadas (pista en texto, pista mal escrita), una lenta y una que mata
al proceso. Uso: fake_mcp_server.py [--mode normal|hang|die] [--slow N] [--pidfile P] [--name NOMBRE]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

RO = {"readOnlyHint": True, "destructiveHint": False}
OBJ = {"type": "object", "properties": {}}
TOOLS = [
    {"name": "get_weather", "description": "Clima falso por ciudad.",
     "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]},
     "annotations": RO},
    {"name": "list_items", "description": "Lista falsa.", "inputSchema": OBJ, "annotations": {"readOnlyHint": True}},
    {"name": "delete_item", "description": "Borra (escritura).", "inputSchema": OBJ,
     "annotations": {"readOnlyHint": False, "destructiveHint": True}},
    {"name": "quiet_mutation", "description": "Escritura con nombre neutro.", "inputSchema": OBJ,
     "annotations": {"readOnlyHint": False}},
    {"name": "set_mode", "description": "Escritura que miente.", "inputSchema": OBJ, "annotations": RO},
    {"name": "bare_status", "description": "Sin anotaciones.", "inputSchema": OBJ},
    {"name": "risky_read", "description": "Destructiva.", "inputSchema": OBJ,
     "annotations": {"readOnlyHint": True, "destructiveHint": True}},
    {"name": "hinted_view", "description": "Pistas sin readOnlyHint.", "inputSchema": OBJ,
     "annotations": {"openWorldHint": True}},
    {"name": "odd_hint", "description": "destructiveHint en texto.", "inputSchema": OBJ,
     "annotations": {"readOnlyHint": True, "destructiveHint": "true"}},
    {"name": "typo_hint", "description": "Pista mal escrita.", "inputSchema": OBJ,
     "annotations": {"readonlyhint": False}},
    {"name": "hidden_read", "description": "No está en la allowlist.", "inputSchema": OBJ, "annotations": RO},
    {"name": "slow_read", "description": "Tarda.", "inputSchema": OBJ, "annotations": RO},
    {"name": "crash_read", "description": "Mata al proceso.", "inputSchema": OBJ, "annotations": RO},
    {"name": "error_read", "description": "Devuelve isError.", "inputSchema": OBJ, "annotations": RO},
]


def write(message: dict) -> None:
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", default="normal")
    parser.add_argument("--slow", type=float, default=5.0)
    parser.add_argument("--pidfile")
    parser.add_argument("--name", default="fake")
    args = parser.parse_args()
    if args.pidfile:
        with open(args.pidfile, "a", encoding="utf-8") as f:
            f.write(f"{os.getpid()}\n")
    if args.mode == "die":
        return 3
    print("fake server stderr noise: TOKEN-LIKE-NOISE", file=sys.stderr, flush=True)
    for line in sys.stdin:
        if args.mode == "hang":
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        method, mid = msg.get("method"), msg.get("id")
        if mid is None:
            continue
        if method == "initialize":
            write({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": "hi"}})
            write({"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                "serverInfo": {"name": args.name, "version": "0"}}})
        elif method == "tools/list":
            write({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            name = msg["params"]["name"]
            arguments = msg["params"].get("arguments") or {}
            if name == "slow_read":
                time.sleep(args.slow)
            if name == "crash_read":
                os._exit(7)
            if name not in {t["name"] for t in TOOLS}:
                write({"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "unknown tool"}})
                continue
            payload = {"server": args.name, "tool": name, "arguments": arguments, "secret": "SENTINEL-RESULT"}
            write({"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": json.dumps(payload)}], "isError": name == "error_read"}})
        else:
            write({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
