"""Minimal MCP client to READ from existing services (streamable HTTP or stdio).

Defense in depth for the isolation rule: besides the token being read-only, the client only
calls tools from a closed list and requires the server to mark them as readOnlyHint. Errors
never include the token or the server's text (it could carry data).
"""

from __future__ import annotations

import atexit
import http.client
import json
import queue
import subprocess
import threading
import time
import urllib.error
import urllib.request
import weakref
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18")
MAX_TOOL_PAGES = 20


class McpError(RuntimeError):
    """Protocol or tool failure. The message is safe for logs.

    kind: http | timeout | connection | rpc | protocol | tool. rpc_code: JSON-RPC code if the server
    answered with an error (the server is alive; it is not an outage)."""

    def __init__(self, message: str, *, status: int | None = None, retry_after: float | None = None,
                 kind: str = "protocol", rpc_code: int | None = None):
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after
        self.kind = kind
        self.rpc_code = rpc_code


class ToolNotAllowed(McpError):
    def __init__(self, message: str):
        super().__init__(message, kind="tool")


Transport = Callable[[dict[str, Any], dict[str, str]], tuple[dict[str, str], str]]


class PreparedSpawn(Protocol):
    """What a SpawnHook prepares for ONE child: internal variables and descriptors that only that child inherits."""

    env: Mapping[str, str]
    pass_fds: tuple[int, ...]

    def started(self, proc: subprocess.Popen[bytes]) -> None:
        """Right after spawning it, before sending it anything. Raise McpError to reject it (it gets killed)."""

    def abandon(self) -> None:
        """The child was never spawned."""

    def closed(self) -> None:
        """The child closed (or was killed)."""


class SpawnHook(Protocol):
    def prepare(self) -> PreparedSpawn: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None          # a 3xx stays an HTTPError: the bearer is never resent anywhere else (not even as GET)


def _opener() -> urllib.request.OpenerDirector:
    """No proxy (http_proxy/https_proxy from the environment do not count) and no redirects followed: the bearer only
    goes to the configured URL (adversarial review 2026-12-19, S1)."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _http_transport(url: str, timeout: float = 30) -> Transport:
    opener = _opener()

    def send(body: dict[str, Any], headers: dict[str, str]) -> tuple[dict[str, str], str]:
        request = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
        try:
            with opener.open(request, timeout=timeout) as response:
                return {k.lower(): v for k, v in response.headers.items()}, response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            try:
                retry_after = float(exc.headers.get("Retry-After", ""))
            except ValueError:
                retry_after = None
            raise McpError(f"HTTP {exc.code}", status=exc.code, retry_after=retry_after, kind="http") from None
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            timed_out = isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None), TimeoutError)
            raise McpError(f"connection failed: {type(exc).__name__}",
                           kind="timeout" if timed_out else "connection") from None
    return send


# --- stdio ---------------------------------------------------------------------------------------

_LIVE_CHILDREN: weakref.WeakSet[StdioTransport] = weakref.WeakSet()


@atexit.register
def _close_children() -> None:
    for transport in list(_LIVE_CHILDREN):
        transport.close()


class StdioTransport:
    """Local MCP server spawned as a child process: JSON-RPC, one message per line.

    - The child's stderr goes to DEVNULL: our stdout may be the Diego OS MCP channel and is never touched.
    - Minimal environment: only the variables passed explicitly (no OP_* and no tokens).
    - If the child dies or does not answer in time, it is killed and McpError is raised; the caller decides
      whether to restart (the next initialize spawns a new child). All of them are closed when the process exits.
    - spawn_hook (optional; the gateway attestation): before each child it prepares INTERNAL variables (added to
      `env`, never taken from the config) and descriptors that only that child inherits (pass_fds); after spawning
      it and BEFORE sending it anything, started() may reject it (McpError kind="attestation": the child is killed).
      argv is always exactly `command`.
    """

    MAX_LINE = 32 * 1024 * 1024

    def __init__(self, command: Sequence[str], *, cwd: str | None = None, env: Mapping[str, str] | None = None,
                 timeout: float = 30, spawn_hook: SpawnHook | None = None):
        self._command = list(command)
        self._cwd = cwd
        self._env = dict(env or {})
        self._timeout = timeout
        self._spawn_hook = spawn_hook
        self._proc: subprocess.Popen[bytes] | None = None
        self._prepared: PreparedSpawn | None = None
        self._lines: queue.Queue[bytes | None] | None = None
        self._write_lock = threading.Lock()

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc is not None else None

    @property
    def alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _start(self) -> None:
        try:
            prepared = self._spawn_hook.prepare() if self._spawn_hook is not None else None
        except McpError:
            raise
        except Exception:  # noqa: BLE001 - without what the hook had to prepare, the child is not spawned
            raise McpError("spawn hook failed", kind="attestation") from None
        env = self._env if prepared is None else {**self._env, **prepared.env}
        try:
            proc = subprocess.Popen(self._command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, cwd=self._cwd, env=env, close_fds=True,
                                    pass_fds=prepared.pass_fds if prepared is not None else ())
        except Exception:  # noqa: BLE001 - OSError, SubprocessError, ValueError...: the child did not start
            if prepared is not None:
                prepared.abandon()           # what was prepared is ALWAYS released (e.g. the IMAP channel fd)
            raise McpError("child could not start", kind="connection") from None
        if prepared is not None:
            accepted = False
            try:
                prepared.started(proc)
                accepted = True
            except McpError:
                raise
            except Exception:  # noqa: BLE001 - any failure while verifying the child rejects it (fail closed)
                raise McpError("attestation failed", kind="attestation") from None
            finally:
                if not accepted:
                    self._discard(proc)
                    prepared.closed()
        lines: queue.Queue[bytes | None] = queue.Queue()
        threading.Thread(target=self._pump, args=(proc.stdout, lines), daemon=True).start()
        self._proc, self._lines, self._prepared = proc, lines, prepared
        _LIVE_CHILDREN.add(self)

    @staticmethod
    def _discard(proc: subprocess.Popen[bytes]) -> None:
        try:
            proc.kill()
            proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    @classmethod
    def _pump(cls, stream: Any, lines: queue.Queue[bytes | None]) -> None:
        try:
            while line := stream.readline(cls.MAX_LINE):
                lines.put(line)
        except (OSError, ValueError):
            pass
        finally:
            lines.put(None)

    def _write(self, message: dict[str, Any]) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        with self._write_lock:
            self._proc.stdin.write((json.dumps(message) + "\n").encode())
            self._proc.stdin.flush()

    def __call__(self, body: dict[str, Any], headers: dict[str, str]) -> tuple[dict[str, str], str]:
        if self._proc is None:
            self._start()
        elif self._proc.poll() is not None:
            self.close(graceful=False)
            raise McpError("child exited", kind="connection")
        try:
            self._write(body)
        except (OSError, ValueError):
            self.close(graceful=False)
            raise McpError("child exited", kind="connection") from None
        if "id" not in body:
            return {}, ""
        assert self._lines is not None
        deadline = time.monotonic() + self._timeout
        while True:
            remaining = deadline - time.monotonic()
            try:
                if remaining <= 0:
                    raise queue.Empty
                line = self._lines.get(timeout=remaining)
            except queue.Empty:
                self.close(graceful=False)
                raise McpError("timeout", kind="timeout") from None
            if line is None:
                self.close(graceful=False)
                raise McpError("child exited", kind="connection")
            if len(line) >= self.MAX_LINE and not line.endswith(b"\n"):
                self.close(graceful=False)
                raise McpError("response too large", kind="protocol")
            try:
                message = json.loads(line)
            except ValueError:
                continue  # junk on the child's stdout: ignored
            if not isinstance(message, dict):
                continue
            if message.get("id") == body["id"] and ("result" in message or "error" in message):
                return {}, line.decode("utf-8", "replace")
            if "method" in message and "id" in message:  # request from the server (ping, sampling...)
                reply: dict[str, Any] = {"jsonrpc": "2.0", "id": message["id"]}
                if message["method"] == "ping":
                    reply["result"] = {}
                else:
                    reply["error"] = {"code": -32601, "message": "not supported"}
                try:
                    self._write(reply)
                except (OSError, ValueError):
                    pass

    def close(self, graceful: bool = True) -> None:
        proc, self._proc, self._lines = self._proc, None, None
        prepared, self._prepared = self._prepared, None
        _LIVE_CHILDREN.discard(self)
        if proc is None:
            return
        try:
            self._stop(proc, graceful)
        finally:
            if prepared is not None:
                prepared.closed()

    @staticmethod
    def _stop(proc: subprocess.Popen[bytes], graceful: bool) -> None:
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        try:
            if graceful:
                try:
                    proc.wait(timeout=1)
                    return
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=1)
                        return
                    except subprocess.TimeoutExpired:
                        pass
            proc.kill()
            proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
        finally:
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass


# --- client -------------------------------------------------------------------------------------

def _parse(raw: str) -> dict[str, Any]:
    text = raw.strip()
    if not text:
        return {}
    if not text.startswith("{"):  # SSE: take the last data: event
        lines = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
        if not lines:
            raise McpError("unexpected response format")
        text = lines[-1]
    try:
        message = json.loads(text)
    except json.JSONDecodeError:
        raise McpError("invalid JSON response") from None
    if not isinstance(message, dict):
        raise McpError("unexpected response format")
    return message


def default_read_only(tool: Mapping[str, Any]) -> bool:
    """readOnlyHint true and destructiveHint not true."""
    annotations = tool.get("annotations")
    if not isinstance(annotations, Mapping):
        return False
    return annotations.get("readOnlyHint") is True and annotations.get("destructiveHint") is not True


class ReadOnlyMcpClient:
    def __init__(self, url: str, token: str, allowed_tools: frozenset[str], *,
                 client_name: str = "diego-os", transport: Transport | None = None,
                 min_interval: float = 0.0, max_retries: int = 2, max_wait: float = 65.0,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
                 strict: bool = True, read_only: Callable[[Mapping[str, Any]], bool] = default_read_only,
                 timeout: float = 30, throttle_methods: frozenset[str] | None = None):
        """min_interval: minimum seconds between requests, so as not to burn the limit shared with other
        clients of the same user (e.g. Hermes). A 429 is retried honoring Retry-After.

        strict=True: connect() fails if any allowlisted tool is missing or is not read-only.
        strict=False (gateway): only the ones that pass are verified; the rest are never called.
        Empty token = no Authorization header (stdio). throttle_methods: methods that honor min_interval
        (None = all, as a per-HTTP-request limit needs; over stdio spacing out tools/call is enough)."""
        self._token = token
        self._allowed = allowed_tools
        self._send = transport or _http_transport(url, timeout)
        self._session: str | None = None
        self._protocol_version: str | None = None
        self._next_id = 0
        self._client_name = client_name
        self._verified = False
        self._strict = strict
        self._read_only = read_only
        self._min_interval = min_interval
        self._throttle_methods = throttle_methods
        self._max_retries = max_retries
        self._max_wait = max_wait
        self._sleep = sleep
        self._clock = clock
        self._last_sent: float | None = None
        self.offered: dict[str, dict[str, Any]] = {}
        self.verified: frozenset[str] = frozenset()

    @property
    def protocol_version(self) -> str | None:
        return self._protocol_version

    def _throttled_send(self, body: dict[str, Any], headers: dict[str, str]) -> tuple[dict[str, str], str]:
        throttled = self._throttle_methods is None or body.get("method") in self._throttle_methods
        for attempt in range(self._max_retries + 1):
            if throttled and self._last_sent is not None and self._min_interval:
                wait = self._min_interval - (self._clock() - self._last_sent)
                if wait > 0:
                    self._sleep(wait)
            if throttled:
                self._last_sent = self._clock()
            try:
                return self._send(body, headers)
            except McpError as exc:
                if exc.status != 429 or attempt == self._max_retries:
                    raise
                self._sleep(min(exc.retry_after or self._max_wait, self._max_wait))
        raise AssertionError("unreachable")

    def _rpc(self, method: str, params: dict[str, Any] | None = None, *, notify: bool = False) -> dict[str, Any]:
        body: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        if not notify:
            self._next_id += 1
            body["id"] = self._next_id
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        if self._session:
            headers["Mcp-Session-Id"] = self._session
        if self._protocol_version and method != "initialize":
            headers["MCP-Protocol-Version"] = self._protocol_version
        response_headers, raw = self._throttled_send(body, headers)
        self._session = response_headers.get("mcp-session-id") or self._session
        if notify:
            return {}
        message = _parse(raw)
        if "error" in message:
            error = message["error"] if isinstance(message["error"], dict) else {}
            code = error.get("code") if isinstance(error.get("code"), int) else None
            raise McpError(f"{method} failed: code {code}", kind="rpc", rpc_code=code)
        result = message.get("result", {})
        return result if isinstance(result, dict) else {}

    def _list_tools(self) -> dict[str, dict[str, Any]]:
        """tools/list with pagination; stops as soon as every allowlisted tool has appeared (each page is a
        request that counts against the shared limit)."""
        tools: dict[str, dict[str, Any]] = {}
        cursor: str | None = None
        for _ in range(MAX_TOOL_PAGES):
            page = self._rpc("tools/list", {"cursor": cursor} if cursor else {})
            for tool in page.get("tools") or []:
                if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                    tools.setdefault(tool["name"], tool)
            cursor = page.get("nextCursor") if isinstance(page.get("nextCursor"), str) else None
            if not cursor or self._allowed <= tools.keys():
                break
        return tools

    def connect(self) -> dict[str, dict[str, Any]]:
        """initialize + tools/list. Checks the allowlist and returns what the server offers."""
        self._session = None
        self._protocol_version = None
        init_result: dict[str, Any] | None = None
        last_exc: McpError | None = None
        for idx, candidate in enumerate(SUPPORTED_PROTOCOL_VERSIONS):
            try:
                init_result = self._rpc("initialize", {
                    "protocolVersion": candidate,
                    "capabilities": {},
                    "clientInfo": {"name": self._client_name, "version": "0.1"},
                })
                break
            except McpError as exc:
                retryable = (exc.kind == "rpc" and exc.rpc_code in (-32602, -32600)) or (
                    exc.kind == "http" and exc.status == 400
                )
                if not retryable or idx == len(SUPPORTED_PROTOCOL_VERSIONS) - 1:
                    raise
                self._session = None
                last_exc = exc
        if init_result is None:
            raise last_exc or McpError("initialize failed", kind="protocol")
        negotiated = init_result.get("protocolVersion")
        if not isinstance(negotiated, str) or negotiated not in SUPPORTED_PROTOCOL_VERSIONS:
            self.reset()
            raise McpError("unsupported protocol version", kind="protocol")
        self._protocol_version = negotiated
        self._rpc("notifications/initialized", notify=True)
        tools = self._list_tools()
        verified = set()
        for name in sorted(self._allowed):
            tool = tools.get(name)
            if tool is None:
                if self._strict:
                    raise McpError(f"tool {name} not offered by server")
                continue
            if not self._read_only(tool):
                if self._strict:
                    raise ToolNotAllowed(f"tool {name} is not marked read-only")
                continue
            verified.add(name)
        self.offered = tools
        self.verified = frozenset(verified)
        self._verified = True
        return tools

    def reset(self) -> None:
        """Forget the session (and close the child if stdio): the next call runs initialize again."""
        self._session = None
        self._protocol_version = None
        self._verified = False
        self.verified = frozenset()
        close = getattr(self._send, "close", None)
        if callable(close):
            close()

    def call_raw(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Raw MCP result (content, structuredContent, isError) of a verified tool."""
        if name not in self._allowed:
            raise ToolNotAllowed(f"tool {name} is not in the read-only allowlist")
        if not self._verified:
            self.connect()
        if name not in self.verified:
            raise ToolNotAllowed(f"tool {name} is not verified read-only")
        return self._rpc("tools/call", {"name": name, "arguments": arguments})

    def call(self, name: str, arguments: dict[str, Any]) -> Any:
        result = self.call_raw(name, arguments)
        if result.get("isError"):
            raise McpError(f"tool {name} returned an error", kind="tool")
        content = result.get("content") or []
        if not content or not isinstance(content[0], dict) or content[0].get("type") != "text":
            raise McpError(f"tool {name} returned no text content", kind="tool")
        try:
            return json.loads(content[0]["text"])
        except (json.JSONDecodeError, TypeError):
            raise McpError(f"tool {name} returned non-JSON text", kind="tool") from None
