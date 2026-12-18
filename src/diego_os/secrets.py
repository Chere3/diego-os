"""Lectura de secretos desde 1Password. Nunca se imprimen, registran ni escriben a disco.

Caché en memoria (solo de este proceso) para los procesos que leen todo al arrancar y después pierden la red hacia
1Password (diego-os-remote: serve() llama prefetch() y luego una capa de Landlock quita el 443 y esconde el token).
op_read() responde desde ahí lo que se precargó; lo demás sigue yendo a `op read` como siempre, salvo después de
go_offline(): entonces lo que no está en el caché falla al instante (SecretUnavailable), sin lanzar `op`.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path

from . import config


class SecretUnavailable(RuntimeError):
    """El secreto no se pudo leer. El mensaje nunca incluye el valor."""


_CACHE: dict[str, str] = {}
_CACHE_LOCK = threading.Lock()
_OFFLINE = threading.Event()
OP_DAEMON_PIDFILE = "op-daemon.pid"
OP_DAEMON_STOP_SECONDS = 3.0


def op_read(reference: str) -> str:
    with _CACHE_LOCK:
        cached = _CACHE.get(reference)
    if cached is not None:
        return cached
    if _OFFLINE.is_set():
        raise SecretUnavailable("1Password is not reachable from this process any more (not preloaded)")
    try:
        token = config.OP_TOKEN_FILE.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SecretUnavailable("1Password service account token unavailable") from exc
    env = {k: v for k, v in os.environ.items() if not k.startswith("OP_")}
    env["OP_SERVICE_ACCOUNT_TOKEN"] = token
    try:
        result = subprocess.run(
            [config.OP_BIN, "read", "--no-newline", reference],
            env=env, capture_output=True, text=True, timeout=30, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SecretUnavailable("1Password read failed") from exc
    finally:
        token = ""
    if result.returncode != 0 or not result.stdout:
        raise SecretUnavailable("1Password read failed")
    return result.stdout


def prefetch(references: Iterable[str], reader: Callable[[str], str] | None = None) -> int:
    """Lee cada referencia UNA vez y la deja en el caché de este proceso (nunca a disco ni a logs). Devuelve cuántas
    quedaron. Todo o nada: si una falla, SecretUnavailable y no queda ninguna de esta llamada (falla cerrado).
    reader: solo pruebas (por omisión, op_read)."""
    read = op_read if reader is None else reader
    loaded: dict[str, str] = {}
    try:
        for ref in dict.fromkeys(references):
            value = read(ref)
            if not isinstance(value, str) or not value:
                raise SecretUnavailable("1Password read failed")
            loaded[ref] = value
    except SecretUnavailable:
        loaded.clear()
        raise
    with _CACHE_LOCK:
        _CACHE.update(loaded)
    return len(loaded)


def cached(reference: str) -> bool:
    with _CACHE_LOCK:
        return reference in _CACHE


def go_offline() -> None:
    """Desde aquí op_read() solo responde del caché: lo demás, SecretUnavailable sin lanzar `op` (que ya no llegaría
    a 1Password y dejaría otro `op daemon`). Para siempre en este proceso."""
    _OFFLINE.set()


def forget() -> None:
    """Vacía el caché y vuelve a permitir `op read` (pruebas)."""
    with _CACHE_LOCK:
        _CACHE.clear()
    _OFFLINE.clear()


def _same_cgroup(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/cgroup").read_bytes() == Path("/proc/self/cgroup").read_bytes()
    except OSError:
        return False


def _alive(pid: int) -> bool:
    """¿Sigue vivo? Un zombi (ya salió, falta que su padre lo recoja) cuenta como terminado."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
    except OSError:
        return False
    return stat.rpartition(")")[2].split()[:1] != ["Z"]


def stop_op_daemon(runtime_dir: Path | None = None, *, wait: float = OP_DAEMON_STOP_SECONDS) -> bool:
    """`op` (2.32) deja corriendo un `op daemon` (caché, socket en $XDG_RUNTIME_DIR, red hacia 1Password) aunque se
    le pida --cache=false. Tras prefetch() ya no sirve: se detiene el NUESTRO (pidfile en nuestra carpeta de
    ejecución, argv "op daemon" y el MISMO cgroup que este proceso: en diego-os-remote, el del unit). Antes de la capa
    de Landlock de serve(): después, --scope ya no deja mandarle señales.
    True si había uno y se detuvo (SIGTERM; SIGKILL si no sale en `wait` s); False si no había ninguno nuestro."""
    base = runtime_dir or (Path(os.environ["XDG_RUNTIME_DIR"]) if os.environ.get("XDG_RUNTIME_DIR") else None)
    if base is None:
        return False
    try:
        pid = int((base / OP_DAEMON_PIDFILE).read_text(encoding="ascii").strip())
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[:-1]
    except (OSError, ValueError):
        return False
    is_op_daemon = len(argv) == 2 and os.path.basename(argv[0]) == b"op" and argv[1] == b"daemon"
    if pid <= 1 or pid == os.getpid() or not is_op_daemon or not _same_cgroup(pid):
        return False
    try:
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + wait
        while _alive(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        if _alive(pid):
            os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        return False
    return True
