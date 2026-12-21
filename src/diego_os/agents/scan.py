"""Incremental scan of the agents' own session logs (Claude Code JSONL, Codex JSONL).

Only numbers and a few labels leave a log line: timestamp, model, token counts, working directory (reduced to a project
name by projects_map), a hash of the session id and the entrypoint ("t3-code", "cli"...). Message text, prompts, tool
inputs and tool results are never copied anywhere: a line is parsed, its usage read, and the line dropped.

Claude: every `assistant` line with `message.usage`. A streamed message appears several times (same message.id and
requestId, growing output): the global dedupe keeps the largest. Subagent files are included (isSidechain).
Codex: `event_msg/token_count` deltas of `total_token_usage` (the totals repeat on retries, deltas do not), with the model
from the latest `turn_context` and the cwd/originator from `session_meta`. Codex's `input_tokens` INCLUDE the cached ones.

The scan cache (collector-private, gzip JSON, 0600) keeps each file's parsed records and the byte offset it reached, so a
run only reads what was appended. Files not modified within the retention window are never opened.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import math
import os
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import settings
from .labels import safe_word

CACHE_VERSION = 4
# Record layout (a list in the cache): see REC.
REC = ("ts", "provider", "model", "cwd", "session", "surface", "side", "inp", "cw5", "cw1", "cr", "out", "reason", "key")
I = {name: i for i, name in enumerate(REC)}


def _h(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8", "replace")).hexdigest()[:12]


def _iso_ms(value: Any) -> int | None:
    if not isinstance(value, str):
        return None
    try:
        ms = int(datetime.fromisoformat(value).timestamp() * 1000)
    except (ValueError, OverflowError, OSError):
        return None
    return ms if ms < (time.time() + 86400) * 1000 else None        # a record from the future is not usage


_label = safe_word


MAX_COUNT = 10**12            # no real token count is near this; a hostile line must not poison the sums
MAX_LINE_BYTES = 8_000_000


def _int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        return 0
    return int(min(value, MAX_COUNT))


@dataclass
class FileState:
    size: int = 0
    mtime_ns: int = 0
    offset: int = 0
    state: dict[str, Any] = field(default_factory=dict)
    records: list[list[Any]] = field(default_factory=list)

    def dump(self) -> dict[str, Any]:
        return {"s": self.size, "m": self.mtime_ns, "o": self.offset, "st": self.state, "r": self.records}

    @classmethod
    def load(cls, raw: dict[str, Any]) -> FileState:
        return cls(raw["s"], raw["m"], raw["o"], raw.get("st", {}), raw.get("r", []))


class ScanCache:
    def __init__(self, path: Path):
        self.path = path
        self.files: dict[str, FileState] = {}
        self._load()

    def _load(self) -> None:
        try:
            with gzip.open(self.path, "rt", encoding="utf-8") as fh:
                raw = json.load(fh)
            if raw.get("v") == CACHE_VERSION:
                self.files = {k: FileState.load(v) for k, v in raw["files"].items()}
        except (OSError, ValueError, KeyError, EOFError):
            self.files = {}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=3) as gz:
            gz.write(json.dumps({"v": CACHE_VERSION, "files": {k: v.dump() for k, v in self.files.items()}},
                                separators=(",", ":")).encode())
        os.replace(tmp, self.path)


@dataclass
class ScanStats:
    files_seen: int = 0
    files_read: int = 0
    bytes_read: int = 0
    records: int = 0
    malformed: int = 0
    ms: int = 0


def _lines_from(path: Path, offset: int) -> Iterator[tuple[bytes, int]]:
    """(line, end_offset) for each COMPLETE line after `offset`. A trailing partial line is left for the next run. A line
    longer than MAX_LINE_BYTES is skipped (yielded empty) so one hostile line can neither exhaust memory nor wedge the scan."""
    with open(path, "rb") as fh:
        fh.seek(offset)
        pos = offset
        while True:
            line = fh.readline(MAX_LINE_BYTES + 1)
            if not line:
                return
            if len(line) > MAX_LINE_BYTES and not line.endswith(b"\n"):
                while True:                                # drain the rest of the oversized line in chunks
                    chunk = fh.readline(1 << 20)
                    if not chunk:
                        return
                    pos += len(chunk)
                    if chunk.endswith(b"\n"):
                        break
                pos += len(line)
                yield b"", pos
                continue
            if not line.endswith(b"\n"):
                return
            pos += len(line)
            yield line, pos


def _recent_files(root: Path, pattern: str, cutoff_ts: float) -> list[Path]:
    out: list[Path] = []
    if not root.is_dir():
        return out
    for path in root.glob(pattern):
        try:
            if path.is_file() and path.stat().st_mtime >= cutoff_ts:
                out.append(path)
        except OSError:
            continue
    return out


# --- Claude Code --------------------------------------------------------------------------------------------------

def _claude_record(obj: dict[str, Any]) -> list[Any] | None:
    if obj.get("type") != "assistant":
        return None
    msg = obj.get("message")
    if not isinstance(msg, dict):
        return None
    usage = msg.get("usage")
    model = msg.get("model")
    if not isinstance(usage, dict) or not isinstance(model, str) or model.startswith("<"):
        return None
    ts = _iso_ms(obj.get("timestamp"))
    if ts is None:
        return None
    creation = usage.get("cache_creation") if isinstance(usage.get("cache_creation"), dict) else {}
    cw5 = _int(creation.get("ephemeral_5m_input_tokens"))
    cw1 = _int(creation.get("ephemeral_1h_input_tokens"))
    total_creation = _int(usage.get("cache_creation_input_tokens"))
    if cw5 + cw1 == 0 and total_creation:
        cw5 = total_creation
    out = _int(usage.get("output_tokens"))
    inp = _int(usage.get("input_tokens"))
    cr = _int(usage.get("cache_read_input_tokens"))
    if inp + cw5 + cw1 + cr + out == 0:
        return None
    details = usage.get("output_tokens_details") if isinstance(usage.get("output_tokens_details"), dict) else {}
    session = obj.get("sessionId") if isinstance(obj.get("sessionId"), str) else ""
    mid = msg.get("id") if isinstance(msg.get("id"), str) else ""
    rid = obj.get("requestId") if isinstance(obj.get("requestId"), str) else ""
    key = _h(f"{mid}:{rid}") if mid and (rid or session) else _h(f"{session}:{obj.get('uuid')}")
    if mid and not rid:
        key = _h(f"{session}:{mid}")
    entry = _label(obj.get("entrypoint"), 24)
    return [ts, "claude", _label(model), obj.get("cwd") if isinstance(obj.get("cwd"), str) else "",
            _h(session) if session else "", entry[:24], 1 if obj.get("isSidechain") else 0,
            inp, cw5, cw1, cr, out, _int(details.get("thinking_tokens")), key]


def scan_claude(cache: ScanCache, stats: ScanStats, cutoff_ts: float, root: Path | None = None) -> None:
    root = root or settings.CLAUDE_PROJECTS
    for path in _recent_files(root, "**/*.jsonl", cutoff_ts):
        stats.files_seen += 1
        try:
            st = path.stat()
        except OSError:
            continue
        fs = cache.files.get(str(path))
        if fs is None or st.st_size < fs.offset or fs.size > st.st_size:
            fs = FileState()
        if fs.offset == st.st_size and fs.mtime_ns == st.st_mtime_ns:
            continue
        stats.files_read += 1
        try:
            for line, end in _lines_from(path, fs.offset):
                fs.offset = end
                stats.bytes_read += len(line)
                if not line or b'"usage"' not in line:
                    continue
                try:
                    obj = json.loads(line)
                    rec = _claude_record(obj) if isinstance(obj, dict) else None
                except Exception:  # noqa: BLE001 - ValueError, RecursionError, OverflowError...: skip the line, never wedge the scan
                    stats.malformed += 1
                    continue
                if rec is not None:
                    fs.records.append(rec)
        except OSError:
            continue
        fs.size, fs.mtime_ns = st.st_size, st.st_mtime_ns
        cache.files[str(path)] = fs


# --- Codex --------------------------------------------------------------------------------------------------------

def scan_codex(cache: ScanCache, stats: ScanStats, cutoff_ts: float, roots: tuple[Path, ...] | None = None) -> None:
    for root in (settings.CODEX_SESSIONS, settings.CODEX_ARCHIVED) if roots is None else roots:
        for path in _recent_files(root, "**/*.jsonl", cutoff_ts):
            stats.files_seen += 1
            try:
                st = path.stat()
            except OSError:
                continue
            fs = cache.files.get(str(path))
            if fs is None or st.st_size < fs.offset:
                fs = FileState()
            if fs.offset == st.st_size and fs.mtime_ns == st.st_mtime_ns:
                continue
            stats.files_read += 1
            s = fs.state
            try:
                for line, end in _lines_from(path, fs.offset):
                    fs.offset = end
                    stats.bytes_read += len(line)
                    if not line or b'"token_count"' not in line and b'"turn_context"' not in line and b'"session_meta"' not in line:
                        continue
                    try:
                        _codex_line(json.loads(line), s, fs, path)
                    except Exception:  # noqa: BLE001 - one hostile line must not stop the collector
                        stats.malformed += 1
            except OSError:
                continue
            fs.size, fs.mtime_ns = st.st_size, st.st_mtime_ns
            cache.files[str(path)] = fs


def _codex_line(obj: Any, s: dict[str, Any], fs: FileState, path: Path) -> None:
    if not isinstance(obj, dict):
        return
    payload = obj.get("payload")
    if not isinstance(payload, dict):
        return
    kind = obj.get("type")
    if kind == "session_meta":
        s["session"] = _h(str(payload.get("id") or path.name))
        s["cwd"] = payload.get("cwd") if isinstance(payload.get("cwd"), str) else s.get("cwd", "")
        s["surface"] = _label(payload.get("originator") or payload.get("source"), 24, "codex")
    elif kind == "turn_context":
        if isinstance(payload.get("model"), str):
            s["model"] = _label(payload["model"])
        if isinstance(payload.get("cwd"), str):
            s["cwd"] = payload["cwd"]
    elif kind == "event_msg" and payload.get("type") == "token_count":
        info = payload.get("info")
        total = info.get("total_token_usage") if isinstance(info, dict) else None
        ts = _iso_ms(obj.get("timestamp"))
        if not isinstance(total, dict) or ts is None:
            return
        cur = [_int(total.get("input_tokens")), _int(total.get("cached_input_tokens")),
               _int(total.get("output_tokens")), _int(total.get("reasoning_output_tokens"))]
        prev = s.get("prev", [0, 0, 0, 0])
        delta = [c - p for c, p in zip(cur, prev, strict=True)]
        if any(d < 0 for d in delta):          # a counter reset (new thread inside the file): start again from zero
            delta = cur[:]
        s["prev"] = cur
        if not any(delta):
            return
        cached = min(delta[1], delta[0])
        fs.records.append([ts, "codex", s.get("model", "unknown"), s.get("cwd", ""), s.get("session", ""),
                           s.get("surface", "codex"), 0, delta[0] - cached, 0, 0, cached, delta[2], delta[3],
                           _h(f"{s.get('session')}:{cur}")])


# --- Merge --------------------------------------------------------------------------------------------------------

def merged_records(cache: ScanCache, since_ms: int) -> list[list[Any]]:
    """All records newer than `since_ms`, deduplicated across files (the largest output of a repeated key wins)."""
    best: dict[tuple[str, str], list[Any]] = {}
    for fs in cache.files.values():
        for rec in fs.records:
            if rec[I["ts"]] < since_ms:
                continue
            k = (rec[I["provider"]], rec[I["key"]])
            old = best.get(k)
            if old is None or rec[I["out"]] >= old[I["out"]]:
                best[k] = rec
    return list(best.values())


def prune(cache: ScanCache, since_ms: int) -> None:
    """Drop records past the retention window. A file the agent has since deleted (Claude Code cleans old sessions) keeps
    its records here until they age out: the cache is the only copy of that history."""
    for path in list(cache.files):
        fs = cache.files[path]
        fs.records = [r for r in fs.records if r[I["ts"]] >= since_ms]
        if not fs.records and not Path(path).exists():
            del cache.files[path]


def scan_all(cache_dir: Path | None = None, *, retention_days: int = settings.RETENTION_DAYS,
             claude_root: Path | None = None, codex_roots: tuple[Path, ...] | None = None
             ) -> tuple[list[list[Any]], ScanStats]:
    started = time.monotonic()
    cache = ScanCache((cache_dir or settings.CACHE_DIR) / "scan-cache.json.gz")
    stats = ScanStats()
    cutoff = time.time() - retention_days * 86400
    scan_claude(cache, stats, cutoff, claude_root)
    scan_codex(cache, stats, cutoff, codex_roots)
    since_ms = int(cutoff * 1000)
    prune(cache, since_ms)
    cache.save()
    records = merged_records(cache, since_ms)
    stats.records = len(records)
    stats.ms = int((time.monotonic() - started) * 1000)
    return records, stats


def utc(ms: int) -> datetime:
    return datetime.fromtimestamp(ms / 1000, UTC)
