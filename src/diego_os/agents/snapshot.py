"""Read side of the snapshots (what the MCP children and the history adapter use). Never touches a credential or a log."""

from __future__ import annotations

import json
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import settings

STALE_AFTER_SECONDS = 20 * 60          # the timer runs every 5 min
MAX_BYTES = 8_000_000

_LOCK = threading.Lock()
_MEMO: dict[str, tuple[float, int, dict[str, Any]]] = {}


class SnapshotUnavailable(Exception):
    def __init__(self, word: str):
        super().__init__(word)
        self.word = word


def load(path: Path, *, kind: str) -> dict[str, Any]:
    """The parsed snapshot, memoized on (mtime, size). Raises SnapshotUnavailable with a status word."""
    try:
        st = path.stat()
    except OSError:
        raise SnapshotUnavailable("no_snapshot") from None
    if st.st_size > MAX_BYTES:
        raise SnapshotUnavailable("snapshot_too_large")
    key = str(path)
    with _LOCK:
        hit = _MEMO.get(key)
        if hit and hit[0] == st.st_mtime and hit[1] == st.st_size:
            return hit[2]
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise SnapshotUnavailable("snapshot_unreadable") from None
    if not isinstance(doc, dict) or doc.get("schema") != settings.SCHEMA or doc.get("kind") != kind:
        raise SnapshotUnavailable("snapshot_schema")
    with _LOCK:
        _MEMO[key] = (st.st_mtime, st.st_size, doc)
    return doc


def freshness(doc: dict[str, Any], *, now: float | None = None) -> dict[str, Any]:
    now = now or time.time()
    try:
        generated = datetime.fromisoformat(doc["generated_at"]).astimezone(UTC).timestamp()
    except (KeyError, ValueError, TypeError):
        return {"generated_at": None, "age_seconds": None, "stale": True}
    if generated > now + 300:                  # a snapshot "from the future" is not fresh
        return {"generated_at": doc["generated_at"], "age_seconds": None, "stale": True}
    age = max(int(now - generated), 0)
    return {"generated_at": doc["generated_at"], "age_seconds": age, "stale": age > STALE_AFTER_SECONDS}


def usage() -> dict[str, Any]:
    return load(settings.USAGE_SNAPSHOT, kind="usage")


def projects() -> dict[str, Any]:
    return load(settings.PROJECTS_SNAPSHOT, kind="projects")
