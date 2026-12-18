"""Archivos locales del gateway: caché de esquemas (0600; carpetas nuevas 0700) y bitácora de auditoría SELLADA.

- Caché: solo nombre, título, descripción y esquema de entrada de las herramientas verificadas en el último
  descubrimiento exitoso. Nunca argumentos ni resultados. Sirve para listar si un remoto está caído.
- Auditoría (append-only, sealed_log.SealedLog): ts, herramienta, resultado (ok o clase de error), duración y,
  si se conocen, via ("stdio" | "remote") y client (prefijo corto y opaco del client_id OAuth). Nunca argumentos
  ni resultados. Cada registro se cifra con age hacia config.AUDIT_RECIPIENTS (la privada no está en este
  servidor); sin destinatarios válidos el registro se descarta (nunca texto plano) y gateway_status lo dice.
  Con require_audit (el remoto de claude.ai) una llamada cuyo registro no quedó sellado NO devuelve su resultado:
  AuditNotSealed.
- AuditRelay: registros que nacen en OTRO hilo que no debe bloquearse (el del proxy IMAP: "proton.imap_refused:VERBO")
  van a AuditLog.record por una cola acotada y un hilo propio. Lo que descarta (cola llena) se cuenta en `dropped` y
  gateway_status lo muestra en audit.relay_dropped (core.Gateway.audit_status).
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
VIA = frozenset({"stdio", "remote"})
CLIENT_PREFIX_CHARS = 12
# Cliente de la solicitud en curso (lo fija el servidor remoto alrededor de cada llamada). record() lo usa si
# no recibe client explícito. Solo un prefijo corto del client_id: nunca tokens ni nombres.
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
                pass  # el caché es opcional; nunca rompe una llamada


class AuditNotSealed(RuntimeError):
    """El registro de una llamada no quedó sellado y quien llama exige auditoría: el resultado no se entrega."""


class AuditLog:
    """Bitácora de auditoría del gateway (y de las herramientas nativas de diego-os-mcp), sellada con age."""

    def __init__(self, path: Path, *, via: str | None = None, recipients_path: Path | None = None):
        if via is not None and via not in VIA:
            raise ValueError(f"via must be one of {sorted(VIA)}")
        self.path = path
        self.via = via
        self._log = SealedLog(path, recipients_path)

    @property
    def sealed(self) -> bool:
        """True si se puede sellar ahora (destinatarios válidos y, tras un fallo, un sello de prueba bueno)."""
        return self._log.available

    def record(self, tool: str, outcome: str, duration_ms: int, *, via: str | None = None,
               client: str | None = None) -> bool:
        """Sella un registro. True si quedó escrito; False si se descartó (sin destinatarios, age falló…).
        Nunca levanta ni escribe a stdout."""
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
        except Exception:  # noqa: BLE001 - la bitácora nunca rompe una herramienta
            return False
        return self._log.append(entry)

    def status(self) -> dict[str, Any]:
        """{"sealed": true} o {"sealed": false, "reason": …}; "dropped" si se descartaron registros."""
        reason = self._log.reason
        if reason is None and self._log.failing:
            reason = SEAL_FAILED
        out: dict[str, Any] = {"sealed": True} if reason is None else {"sealed": False, "reason": reason}
        if self._log.dropped:
            out["dropped"] = self._log.dropped
        return out


class AuditRelay:
    """(herramienta, resultado) desde un hilo que no debe bloquearse (el del proxy IMAP) hacia AuditLog.record.

    Sellar con age tarda milisegundos: __call__ solo encola (cola acotada) y un hilo propio sella. El hilo nace con el
    primer registro (en el remoto, después de confine(): restrict() sigue viendo un solo hilo). Con la cola llena el
    registro se cuenta en `dropped` (visible en gateway_status: audit.relay_dropped) y se descarta. Nunca levanta ni
    bloquea a quien llama."""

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
        except Exception:  # noqa: BLE001 - cola llena o sin hilo: se cuenta y se descarta, nunca se bloquea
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
            with contextlib.suppress(Exception):          # AuditLog.record no levanta; esto es por si acaso
                self._record(item[0], item[1], 0)

    def close(self, timeout: float = 5.0) -> None:
        """Sella lo encolado y detiene el hilo (apagado y pruebas)."""
        with self._lock:
            thread, self._thread = self._thread, None
        if thread is None:
            return
        try:
            self._queue.put(None, timeout=timeout)
        except queue.Full:
            return
        thread.join(timeout)
