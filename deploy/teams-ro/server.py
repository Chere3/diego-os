#!/usr/bin/env python3
"""Proxy HTTP MCP de solo lectura sobre msteams-mcp (127.0.0.1:18883/mcp).

Aislamiento y defensa en profundidad:
- Bindea SOLO en loopback (127.0.0.1) y exige Authorization: Bearer <token> (comparado en tiempo constante;
  leído de 1Password al arrancar y mantenido solo en memoria).
- Expone únicamente una allowlist cerrada de herramientas de lectura de chats, canales, menciones y personas.
- Quita `markRead` del esquema de `teams_get_thread` y lo fuerza a False antes de reenviar al hijo.
- Marca cada herramienta publicada con readOnlyHint=true, destructiveHint=false.
- Lanza el hijo `msteams-mcp` bajo landlock_exec.py (--bind-tcp none --scope --no-dbus --hide del token de 1Password)
  y sin variables OP_*, con TEAMS_EVENTS=0 y TEAMS_UPLOAD_ROOTS="".
"""

from __future__ import annotations

import argparse
import copy
import hmac
import ipaddress
import json
import os
import secrets as py_secrets
import signal
import subprocess
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOL_VERSIONS: frozenset[str] = frozenset({"2025-11-25", "2025-06-18"})
MAX_BODY_BYTES = 65_536
CHILD_TIMEOUT_SECONDS = 45.0
MAX_LINE_BYTES = 16 * 1024 * 1024

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18883
DEFAULT_OP_REF = "op://Hermes Automation/exampleteamsitem0000000001/credential"
DEFAULT_NODE = "/home/user/.local/share/fnm/node-versions/v20.19.6/installation/bin/node"
DEFAULT_ENTRY = "/home/user/proyectos/msteams-mcp/dist/index.js"
LANDLOCK_EXEC = Path(__file__).resolve().parents[1] / "launchers" / "landlock_exec.py"

# Allowlist cerrada: solo lectura de chats, canales, actividad/menciones y directorio de personas.
# Quedan fuera todas las escrituras (send/edit/delete/mark_read/reactions/favorites/sections/save/
# create_group_chat/submission_action), correo (search_email/get_email), descargas (download_file) y login.
ALLOWED_TOOLS: frozenset[str] = frozenset({
    "teams_status",
    "teams_get_me",
    "teams_list_chats",
    "teams_get_unread",
    "teams_get_activity",
    "teams_search",
    "teams_get_thread",
    "teams_get_message",
    "teams_get_new_messages",
    "teams_find_channel",
    "teams_get_sections",
    "teams_get_favorites",
    "teams_search_people",
    "teams_get_frequent_contacts",
    "teams_get_person",
    "teams_get_chat",
})

READ_ONLY_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": True,
}


def sanitize_tool_definition(tool: dict[str, Any]) -> dict[str, Any]:
    """Filtra parámetros mutantes del esquema y adjunta anotaciones explícitas de solo lectura."""
    out = copy.deepcopy(tool)
    if out.get("name") == "teams_get_thread":
        schema = out.get("inputSchema")
        if isinstance(schema, dict):
            props = schema.get("properties")
            if isinstance(props, dict):
                props.pop("markRead", None)
            req = schema.get("required")
            if isinstance(req, list):
                schema["required"] = [item for item in req if item != "markRead"]
    out["annotations"] = dict(READ_ONLY_ANNOTATIONS)
    return out


def sanitize_call_arguments(tool_name: str, arguments: Any) -> dict[str, Any]:
    """Fuerza invariantes de solo lectura antes de reenviar arguments al hijo."""
    clean = dict(arguments) if isinstance(arguments, dict) else {}
    if tool_name == "teams_get_thread":
        clean["markRead"] = False
    return clean


def build_child_command(
    *,
    node_bin: str = DEFAULT_NODE,
    entry_script: str = DEFAULT_ENTRY,
    use_landlock: bool = True,
) -> list[str]:
    base = [node_bin, entry_script]
    if not use_landlock:
        return base
    hide_args = ["--hide", "/home/user/.config/hermes/credentials/op-service-account-token"]
    if Path("/home/user/.config/op").exists():
        hide_args += ["--hide", "/home/user/.config/op"]
    return [
        "/usr/bin/python3", "-I", "-S", str(LANDLOCK_EXEC),
        "--bind-tcp", "none",
        "--scope",
        "--no-dbus",
        *hide_args,
        "--",
        *base,
    ]


def build_child_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    source = os.environ if base_env is None else base_env
    allowed = ("HOME", "PATH", "LANG", "LC_ALL", "TZ", "USER", "LOGNAME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME")
    env = {k: source[k] for k in allowed if k in source}
    env["TEAMS_EVENTS"] = "0"
    env["TEAMS_UPLOAD_ROOTS"] = ""
    return env


class ChildBridge:
    """Gestiona un único subproceso stdio de msteams-mcp serializado bajo candado."""

    def __init__(
        self,
        command: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: float = CHILD_TIMEOUT_SECONDS,
    ) -> None:
        self._command = list(command)
        self._env = build_child_env() if env is None else dict(env)
        self._timeout = timeout
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._next_id = 0
        self._cached_tools: list[dict[str, Any]] | None = None

    def close(self) -> None:
        with self._lock:
            self._stop_locked()

    def _stop_locked(self) -> None:
        proc, self._proc = self._proc, None
        self._cached_tools = None
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            try:
                proc.kill()
                proc.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                pass
        finally:
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass

    def _readline_locked(self, proc: subprocess.Popen[bytes]) -> dict[str, Any]:
        assert proc.stdout is not None
        out: list[bytes] = []
        err: list[BaseException] = []

        def reader() -> None:
            try:
                assert proc.stdout is not None
                out.append(proc.stdout.readline(MAX_LINE_BYTES + 1))
            except BaseException as exc:  # noqa: BLE001
                err.append(exc)

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        thread.join(self._timeout)
        if thread.is_alive():
            self._stop_locked()
            raise TimeoutError("upstream MCP timed out")
        if err:
            self._stop_locked()
            raise RuntimeError(f"upstream read error: {type(err[0]).__name__}") from None
        raw = out[0] if out else b""
        if not raw:
            self._stop_locked()
            raise RuntimeError("upstream MCP closed stdout")
        if len(raw) > MAX_LINE_BYTES:
            self._stop_locked()
            raise RuntimeError("upstream MCP line too large")
        msg = json.loads(raw.decode("utf-8"))
        if not isinstance(msg, dict):
            raise TypeError("upstream MCP invalid JSON object")
        return msg

    def _rpc_locked(self, method: str, params: dict[str, Any] | None = None, *, notify: bool = False) -> dict[str, Any]:
        assert self._proc is not None and self._proc.stdin is not None
        body: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        req_id: int | None = None
        if not notify:
            self._next_id += 1
            req_id = self._next_id
            body["id"] = req_id
        payload = (json.dumps(body, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            self._proc.stdin.write(payload)
            self._proc.stdin.flush()
        except OSError as exc:
            self._stop_locked()
            raise RuntimeError(f"upstream write failed: {type(exc).__name__}") from None
        if notify:
            return {}
        while True:
            msg = self._readline_locked(self._proc)
            if "id" not in msg:
                continue  # notificación del hijo
            if msg.get("id") != req_id:
                continue
            return msg

    def _ensure_started_locked(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        self._stop_locked()
        self._proc = subprocess.Popen(
            self._command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=self._env,
            close_fds=True,
        )
        init_resp = self._rpc_locked(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "teams-mcp-ro", "version": "1.0.0"},
            },
        )
        if "error" in init_resp:
            self._stop_locked()
            raise RuntimeError("upstream initialize failed")
        self._rpc_locked("notifications/initialized", notify=True)

    def ensure_started(self) -> None:
        with self._lock:
            self._ensure_started_locked()

    def list_tools(self) -> list[dict[str, Any]]:
        with self._lock:
            self._ensure_started_locked()
            if self._cached_tools is not None:
                return copy.deepcopy(self._cached_tools)
            resp = self._rpc_locked("tools/list", {})
            if "error" in resp:
                raise RuntimeError("upstream tools/list failed")
            raw_tools = (resp.get("result") or {}).get("tools") or []
            filtered = [
                sanitize_tool_definition(t)
                for t in raw_tools
                if isinstance(t, dict) and t.get("name") in ALLOWED_TOOLS
            ]
            self._cached_tools = filtered
            return copy.deepcopy(filtered)

    def call_tool(self, name: str, arguments: Any) -> dict[str, Any]:
        if name not in ALLOWED_TOOLS:
            raise KeyError(name)
        safe_args = sanitize_call_arguments(name, arguments)
        with self._lock:
            self._ensure_started_locked()
            return self._rpc_locked("tools/call", {"name": name, "arguments": safe_args})


class TeamsRoServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], *, bearer_token: str, bridge: ChildBridge) -> None:
        super().__init__(server_address, _Handler)
        self.bearer_token = bearer_token
        self.bridge = bridge
        self.session_id = py_secrets.token_urlsafe(24)


class _Handler(BaseHTTPRequestHandler):
    server: TeamsRoServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:
        return  # sin logs de peticiones/argumentos en texto plano

    def _send_json(self, status: int, payload: dict[str, Any], *, session: bool = False) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        if session:
            self.send_header("Mcp-Session-Id", self.server.session_id)
        self.end_headers()
        self.wfile.write(raw)

    def _authorized(self) -> bool:
        header = self.headers.get("Authorization") or ""
        if not header.startswith("Bearer "):
            return False
        token = header[7:].strip()
        return bool(token) and hmac.compare_digest(token, self.server.bearer_token)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(HTTPStatus.OK, {"ok": True, "service": "teams-mcp-ro", "tools": len(ALLOWED_TOOLS)})
            return
        self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method_not_allowed"})

    def do_POST(self) -> None:
        if self.path != "/mcp":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        if not self._authorized():
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "bad_content_length"})
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            status = HTTPStatus.REQUEST_ENTITY_TOO_LARGE if length > MAX_BODY_BYTES else HTTPStatus.BAD_REQUEST
            self._send_json(status, {"error": "invalid_body_size"})
            return
        raw = self.rfile.read(length)
        try:
            msg = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.OK, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            return
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            self._send_json(HTTPStatus.OK, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}})
            return

        method = msg.get("method")
        req_id = msg.get("id")
        is_notification = "id" not in msg or req_id is None
        if is_notification and isinstance(method, str) and method.startswith("notifications/"):
            self.send_response(HTTPStatus.ACCEPTED)
            self.send_header("Content-Length", "0")
            self.send_header("Mcp-Session-Id", self.server.session_id)
            self.end_headers()
            return

        if method == "initialize":
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            requested = params.get("protocolVersion")
            negotiated = requested if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS else PROTOCOL_VERSION
            self._send_json(
                HTTPStatus.OK,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": negotiated,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "teams-mcp-ro", "version": "1.0.0"},
                    },
                },
                session=True,
            )
            return

        if method == "ping":
            self._send_json(HTTPStatus.OK, {"jsonrpc": "2.0", "id": req_id, "result": {}}, session=True)
            return

        if method == "tools/list":
            try:
                tools = self.server.bridge.list_tools()
            except Exception as exc:  # noqa: BLE001
                self._send_json(
                    HTTPStatus.OK,
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": type(exc).__name__}},
                    session=True,
                )
                return
            self._send_json(HTTPStatus.OK, {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}, session=True)
            return

        if method == "tools/call":
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            name = params.get("name")
            if not isinstance(name, str) or name not in ALLOWED_TOOLS:
                self._send_json(
                    HTTPStatus.OK,
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "tool not allowed"}},
                    session=True,
                )
                return
            try:
                upstream = self.server.bridge.call_tool(name, params.get("arguments"))
            except Exception as exc:  # noqa: BLE001
                self._send_json(
                    HTTPStatus.OK,
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": type(exc).__name__}},
                    session=True,
                )
                return
            if "error" in upstream:
                err = upstream["error"] if isinstance(upstream["error"], dict) else {}
                code = err.get("code") if isinstance(err.get("code"), int) else -32000
                message = err.get("message") if isinstance(err.get("message"), str) else "upstream error"
                self._send_json(
                    HTTPStatus.OK,
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message[:300]}},
                    session=True,
                )
                return
            self._send_json(
                HTTPStatus.OK,
                {"jsonrpc": "2.0", "id": req_id, "result": upstream.get("result", {})},
                session=True,
            )
            return

        self._send_json(
            HTTPStatus.OK,
            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "method not allowed"}},
            session=True,
        )


def _load_bearer(op_ref: str | None, bearer_env: str | None) -> str:
    if bearer_env:
        token = os.environ.get(bearer_env, "").strip()
        if not token:
            raise RuntimeError(f"missing env var {bearer_env}")
        return token
    from diego_os import secrets as dos_secrets

    ref = op_ref or DEFAULT_OP_REF
    token = dos_secrets.op_read(ref).strip()
    dos_secrets.go_offline()
    dos_secrets.stop_op_daemon()
    if not token:
        raise RuntimeError("empty bearer token")
    return token


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only HTTP MCP wrapper for msteams-mcp")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--bearer-op-ref", default=DEFAULT_OP_REF)
    parser.add_argument("--bearer-env", default=None, help="solo pruebas: leer bearer desde variable de entorno")
    parser.add_argument("--node", default=DEFAULT_NODE)
    parser.add_argument("--entry", default=DEFAULT_ENTRY)
    parser.add_argument("--no-landlock", action="store_true", help="solo pruebas: no envolver el hijo en landlock_exec")
    parser.add_argument("--lazy-start", action="store_true", help="solo pruebas: arrancar el hijo en la primera llamada")
    args = parser.parse_args(argv)

    if not ipaddress.ip_address(args.host).is_loopback:
        print("teams-mcp-ro: host must be loopback", file=sys.stderr)
        return 78

    bearer = _load_bearer(args.bearer_op_ref, args.bearer_env)
    cmd = build_child_command(node_bin=args.node, entry_script=args.entry, use_landlock=not args.no_landlock)
    bridge = ChildBridge(cmd)
    if not args.lazy_start:
        try:
            bridge.ensure_started()
        except Exception as exc:  # noqa: BLE001
            print(f"teams-mcp-ro: child startup failed ({type(exc).__name__})", file=sys.stderr)
            bridge.close()
            return 1
    httpd = TeamsRoServer((args.host, args.port), bearer_token=bearer, bridge=bridge)

    def _shutdown(_signum: int, _frame: Any) -> None:
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
        bridge.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
