"""Gateway local files: schema cache (0600; new folders 0700) and SEALED audit log.

- Cache: only name, title, description and input schema of the tools verified in the last
  successful discovery. Never arguments or results. Used for listing when a remote is down.
- Audit (append-only, sealed_log.SealedLog): ts, tool, result (ok or error class), duration and,
  if known, via ("stdio" | "remote") and client (short, opaque prefix of the OAuth client_id). Never arguments
  or results. Each record is encrypted with age to config.AUDIT_RECIPIENTS (the private key is not on this
  server); without valid recipients the record is dropped (never plain text) and gateway_status says so.
  With require_audit (the claude.ai remote) a call whose record was not sealed does NOT return its result:
  AuditNotSealed.
- AuditRelay: records born on ANOTHER thread that must not block (the IMAP proxy's: "proton.imap_refused:VERB")
  go to AuditLog.record through a bounded queue and a thread of its own. What it drops (queue full) is counted in `dropped` and
  gateway_status shows it in audit.relay_dropped (core.Gateway.audit_status).
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import re
import tempfile
import threading
from collections.abc import Callable
from contextvars import ContextVar
from datetime import datetime
from pathlib import Path
from typing import Any

from .. import config
from ..sealed_log import SEAL_FAILED, SealedLog, private_dir

__all__ = ["AUDIT_CLIENT", "VIA", "AuditLog", "AuditNotSealed", "AuditRelay", "SchemaCache", "private_dir"]

_SAFE = re.compile(r"[^A-Za-z0-9_.:-]")
VIA = frozenset({"stdio", "remote", "api"})
CLIENT_PREFIX_CHARS = 12
# Client of the current request (the remote server sets it around each call). record() uses it if it
# gets no explicit client. Only a short prefix of the client_id: never tokens or names.
AUDIT_CLIENT: ContextVar[str | None] = ContextVar("diego_os_audit_client", default=None)


def _label(value: str, limit: int = 80) -> str:
    cleaned = _SAFE.sub("", value)[:limit]
    return cleaned or "invalid"


class SchemaCache:
    VERSION = 1

    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()

    def _read(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict) or data.get("version") != self.VERSION:
            return {}
        namespaces = data.get("namespaces")
        return namespaces if isinstance(namespaces, dict) else {}

    def get(self, namespace: str) -> list[dict[str, Any]]:
        entry = self._read().get(namespace)
        tools = entry.get("tools") if isinstance(entry, dict) else None
        if not isinstance(tools, list):
            return []
        return [t for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)
                and isinstance(t.get("inputSchema"), dict)]

    def put(self, namespace: str, tools: list[dict[str, Any]]) -> None:
        with self._lock:
            namespaces = self._read()
            current = namespaces.get(namespace)
            if isinstance(current, dict) and current.get("tools") == tools:
                return
            namespaces[namespace] = {"verified_at": datetime.now(config.TZ).isoformat(timespec="seconds"),
                                     "tools": tools}
            try:
                private_dir(self.path.parent)
                fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".gateway-tools.", suffix=".tmp")
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as f:
                        json.dump({"version": self.VERSION, "namespaces": namespaces}, f, ensure_ascii=False)
                    os.chmod(tmp, 0o600)
                    os.replace(tmp, self.path)
                except BaseException:
                    Path(tmp).unlink(missing_ok=True)
                    raise
            except OSError:
                pass  # the cache is optional; it never breaks a call


class AuditNotSealed(RuntimeError):
    """A call's record was not sealed and the caller requires auditing: the result is not delivered."""


class AuditLog:
    """Audit log of the gateway (and of diego-os-mcp's native tools), sealed with age."""

    def __init__(self, path: Path, *, via: str | None = None, recipients_path: Path | None = None):
        if via is not None and via not in VIA:
            raise ValueError(f"via must be one of {sorted(VIA)}")
        self.path = path
        self.via = via
        self._log = SealedLog(path, recipients_path)

    @property
    def sealed(self) -> bool:
        """True if it can seal now (valid recipients and, after a failure, a good test seal)."""
        return self._log.available

    def record(self, tool: str, outcome: str, duration_ms: int, *, via: str | None = None,
               client: str | None = None) -> bool:
        """Seals a record. True if it was written; False if it was dropped (no recipients, age failed…).
        Never raises or writes to stdout."""
        try:
            entry: dict[str, Any] = {"ts": datetime.now(config.TZ).isoformat(timespec="milliseconds"),
                                     "tool": _label(str(tool)), "outcome": _label(str(outcome), 40),
                                     "duration_ms": max(0, int(duration_ms))}
            via = via if via is not None else self.via
            if via is not None:
                entry["via"] = via if via in VIA else "invalid"
            client = client if client is not None else AUDIT_CLIENT.get()
            if client:
                entry["client"] = _label(str(client), CLIENT_PREFIX_CHARS)
        except Exception:  # noqa: BLE001 - the log never breaks a tool
            return False
        return self._log.append(entry)

    def status(self) -> dict[str, Any]:
        """{"sealed": true} or {"sealed": false, "reason": …}; "dropped" if records were dropped."""
        reason = self._log.reason
        if reason is None and self._log.failing:
            reason = SEAL_FAILED
        out: dict[str, Any] = {"sealed": True} if reason is None else {"sealed": False, "reason": reason}
        if self._log.dropped:
            out["dropped"] = self._log.dropped
        return out


class AuditRelay:
    """(tool, result) from a thread that must not block (the IMAP proxy's) to AuditLog.record.

    Sealing with age takes milliseconds: __call__ only enqueues (bounded queue) and a thread of its own seals. The thread
    starts with the first record (in the remote, after confine(): restrict() still sees a single thread). With the queue
    full the record is counted in `dropped` (visible in gateway_status: audit.relay_dropped) and dropped. Never raises or
    blocks the caller."""

    def __init__(self, record: Callable[[str, str, int], object], *, maxsize: int = 256):
        self._record = record
        self._queue: queue.Queue[tuple[str, str] | None] = queue.Queue(maxsize=maxsize)
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self.dropped = 0

    def __call__(self, tool: str, outcome: str) -> None:
        try:
            self._ensure_thread()
            self._queue.put_nowait((str(tool), str(outcome)))
        except Exception:  # noqa: BLE001 - queue full or no thread: counted and dropped, never blocks
            with self._lock:
                self.dropped += 1

    def _ensure_thread(self) -> None:
        with self._lock:
            if self._thread is None:
                thread = threading.Thread(target=self._run, name="audit-relay", daemon=True)
                thread.start()
                self._thread = thread

    def _run(self) -> None:
        while (item := self._queue.get()) is not None:
            with contextlib.suppress(Exception):          # AuditLog.record does not raise; this is just in case
                self._record(item[0], item[1], 0)

    def close(self, timeout: float = 5.0) -> None:
        """Seals what is queued and stops the thread (shutdown and tests)."""
        with self._lock:
            thread, self._thread = self._thread, None
        if thread is None:
            return
        try:
            self._queue.put(None, timeout=timeout)
        except queue.Full:
            return
        thread.join(timeout)
