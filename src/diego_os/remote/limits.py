"""Rate-limit windows and audit-log coalescing for the remote MCP (no dependencies on the apps).

- SlidingWindow: 60 s sliding window per key (limits for the public port, per-client calls and the approval
  port).
- AuditCoalescer: keeps unauthenticated traffic from multiplying sealed records (each one is one more `age` run and
  one more line). Per key (event, reason[, authenticated client]) and 60 s window: the first is sealed, the rest are
  only counted and come out as ONE record with the count when the window closes (when the key repeats later, in the
  service's periodic sweep, or on shutdown).

Both are thread-safe: the remote seals in worker threads, never on the loop.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable

# (event, reason, client): reason and client are "" when they do not apply.
CoalesceKey = tuple[str, str, str]
OVERFLOW_KEY: CoalesceKey = ("audit.overflow", "", "")


class SlidingWindow:
    """60 s sliding window per key. hit() -> (allowed, first_rejection): the first rejection of a streak is
    reported once (auditing every rejection would let an abuser multiply the age work)."""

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
    """Decides which repetitive events get sealed. note(key) -> (seal_this, closed_windows): seal_this is True only
    for the first of the key in its window; closed_windows are (key, count) of windows that ended with counted
    events (their summary must be sealed). due() returns the closed ones for every key (the periodic sweep) or,
    with everything=True, all of them (on shutdown).

    Keys are bounded by design (few events x few reasons x authenticated clients); max_keys is only a safety net:
    past the cap, new ones are counted under OVERFLOW_KEY."""

    def __init__(self, window: float = 60.0, clock: Callable[[], float] = time.monotonic, *, max_keys: int = 256):
        self.window, self.clock, self.max_keys = float(window), clock, int(max_keys)
        self._open: dict[CoalesceKey, list[float]] = {}   # key -> [window start, counted]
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
