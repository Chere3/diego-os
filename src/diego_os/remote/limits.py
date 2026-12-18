"""Ventanas de límite y coalescencia de la bitácora del MCP remoto (sin dependencias de las apps).

- SlidingWindow: ventana deslizante de 60 s por llave (límites del puerto público, de las llamadas por cliente y
  del puerto de aprobaciones).
- AuditCoalescer: lo que hace que el tráfico sin autenticar no multiplique los registros sellados (cada uno es un
  `age` y una línea más). Por llave (evento, motivo[, cliente autenticado]) y ventana de 60 s: el primero se sella,
  los demás solo se cuentan y salen como UN registro con la cuenta cuando la ventana cierra (al repetirse la llave
  después, en el barrido periódico del servicio o al detenerse).

Ambas son seguras entre hilos: el remoto sella en hilos de trabajo, nunca en el loop.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable

# (evento, motivo, cliente) — motivo y cliente "" si no aplican.
CoalesceKey = tuple[str, str, str]
OVERFLOW_KEY: CoalesceKey = ("audit.overflow", "", "")


class SlidingWindow:
    """Ventana deslizante de 60 s por llave. hit() → (permitido, primer_rechazo): el primer rechazo de una racha
    se reporta una vez (auditar cada rechazo dejaría a quien abusa multiplicar el trabajo de age)."""

    def __init__(self, per_minute: int, clock: Callable[[], float] = time.monotonic, *, window: float = 60.0,
                 max_keys: int = 1024):
        self.per_minute, self.clock, self.window, self.max_keys = int(per_minute), clock, window, max_keys
        self._hits: dict[str, deque[float]] = {}
        self._limited: set[str] = set()
        self._lock = threading.Lock()

    def _prune(self, now: float) -> None:
        for key in [k for k, q in self._hits.items() if not q or now - q[-1] >= self.window]:
            self._hits.pop(key, None)
            self._limited.discard(key)

    def hit(self, key: str) -> tuple[bool, bool]:
        with self._lock:
            now = self.clock()
            if key not in self._hits and len(self._hits) >= self.max_keys:
                self._prune(now)
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] >= self.window:
                hits.popleft()
            if len(hits) >= self.per_minute:
                first = key not in self._limited
                self._limited.add(key)
                return False, first
            hits.append(now)
            self._limited.discard(key)
            return True, False


class AuditCoalescer:
    """Decide qué eventos repetitivos se sellan. note(llave) → (sellar_este, ventanas_cerradas): sellar_este es
    True solo para el primero de la llave en su ventana; ventanas_cerradas son (llave, cuenta) de ventanas que
    terminaron con eventos contados (hay que sellar su resumen). due() da las cerradas de todas las llaves (el
    barrido periódico) o, con everything=True, todas (al detenerse).

    Las llaves están acotadas por diseño (pocos eventos × pocos motivos × clientes autenticados); max_keys es solo
    una red: pasado el tope, lo nuevo se cuenta bajo OVERFLOW_KEY."""

    def __init__(self, window: float = 60.0, clock: Callable[[], float] = time.monotonic, *, max_keys: int = 256):
        self.window, self.clock, self.max_keys = float(window), clock, int(max_keys)
        self._open: dict[CoalesceKey, list[float]] = {}   # llave → [inicio de la ventana, contados]
        self._lock = threading.Lock()

    def note(self, key: CoalesceKey) -> tuple[bool, list[tuple[CoalesceKey, int]]]:
        with self._lock:
            now = self.clock()
            entry = self._open.get(key)
            if entry is not None and now - entry[0] < self.window:
                entry[1] += 1
                return False, []
            closed: list[tuple[CoalesceKey, int]] = []
            if entry is not None:
                if entry[1]:
                    closed.append((key, int(entry[1])))
                del self._open[key]
            elif len(self._open) >= self.max_keys:
                closed += self._expire(now)
                if len(self._open) >= self.max_keys:
                    overflow = self._open.setdefault(OVERFLOW_KEY, [now, 0])
                    overflow[1] += 1
                    return False, closed
            self._open[key] = [now, 0]
            return True, closed

    def due(self, *, everything: bool = False) -> list[tuple[CoalesceKey, int]]:
        with self._lock:
            if everything:
                out = [(k, int(e[1])) for k, e in self._open.items() if e[1]]
                self._open.clear()
                return out
            return self._expire(self.clock())

    def _expire(self, now: float) -> list[tuple[CoalesceKey, int]]:
        ended = [k for k, e in self._open.items() if now - e[0] >= self.window]
        out = [(k, int(self._open[k][1])) for k in ended if self._open[k][1]]
        for k in ended:
            del self._open[k]
        return out
