"""Health of the Microsoft Teams (UAG) session that teams-session-refresh keeps alive (deploy/teams-ro/).

Why it exists (docs/diego-os/14-teams-session.md): the Teams web client id is a SPA and Microsoft gives its
refresh tokens a FIXED 24 h lifetime that rotation does not extend. msteams-mcp can only renew it by opening headless
Chrome, and inside the read-only proxy (Landlock with listen() denied) that died with SIGTRAP: the session lasted 24 h.

The refresher (deploy/teams-ro/session_refresh.py, every 30 min) writes on EVERY run
~/.local/state/diego-os/teams-session/status.json (folder 0700, file 0600, atomic replace): only times,
error classes and codes, and counts; never tokens, cookies, emails or content. It is read by gateway_status (teams
block), get_source_status and the watchdog (a re-login alert). It is SEPARATE from the attestation: that one says
whether the proxy is read-only; this one says whether the session works.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import config

STATUS_ENV = "DIEGO_OS_TEAMS_SESSION_STATUS"
STATUS_DIR = config.HOME / ".local" / "state" / "diego-os" / "teams-session"
DEFAULT_STATUS = STATUS_DIR / "status.json"
# HOME of the proxy's msteams-mcp child: its ~/.teams-mcp-server is ONLY the published copy (read-only for it).
PUBLISHED_HOME = config.HOME / ".local" / "state" / "diego-os" / "teams-ro" / "home"
# Where `msteams login` (Diego) and the refresher write: the canonical session and the login browser profile.
CANONICAL_DIR = config.HOME / ".teams-mcp-server"
SESSION_FILE = "session-state.json"
TOKEN_CACHE_FILE = "token-cache.json"
RELOGIN_DOC = "docs/diego-os/setup/teams-relogin.md"
STATUS_VERSION = 1
# The timer runs every 30 min: with no run in 2 h the refresher is stopped (not the session).
REFRESHER_STALE_AFTER = timedelta(hours=2)
EXPIRING_MINUTES = 15
MAX_STATUS_BYTES = 16_384

# Classes the refresher may write (any other one is stored as "Unknown": never free text).
ERROR_CLASSES = frozenset({
    "ReloginRequired",       # Microsoft no longer renews without interaction: sign in again
    "SessionMissing",        # no session-state.json (never signed in, or it was deleted)
    "SessionUnreadable",     # could not be decrypted/read (another machine, damaged file)
    "ConcurrentLogin",       # the canonical session changed during the run (a login): retried on the next one
    "Busy",                  # another run holds the lock
    "NetworkError",
    "Timeout",
    "EgressRefused",         # the child asked for a host outside the allowlist
    "UpstreamError",         # Microsoft answered something unexpected (5xx, invalid JSON)
    "HelperFailed",          # the Node helper exited badly or gave no result
    "SandboxError",          # Landlock/seccomp could not be applied (fails closed)
    "InstallError",          # the new session could not be published
    "Unknown",
})
_CODE_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_ISO_KEYS = ("checked_at", "last_attempt_at", "last_refresh_at", "refresh_token_expires_at", "session_expires_at",
             "rt_renewed_at")


def status_path(environ: Mapping[str, str] = os.environ) -> Path:
    value = environ.get(STATUS_ENV)
    return Path(value).expanduser() if value else DEFAULT_STATUS


def _iso(ts: datetime | None) -> str | None:
    return None if ts is None else ts.astimezone(UTC).isoformat(timespec="seconds")


def _parse(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        ts = datetime.fromisoformat(value)
    except ValueError:
        return None
    return ts if ts.tzinfo is not None else None


def safe_class(value: Any) -> str | None:
    if value is None:
        return None
    return value if isinstance(value, str) and value in ERROR_CLASSES else "Unknown"


def safe_code(value: Any) -> str | None:
    """Short diagnostic code (AADSTS700084, interaction_required, HTTP_503…): never a message."""
    return value if isinstance(value, str) and _CODE_RE.fullmatch(value) else None


def install_atomic(data: bytes, dest: Path, *, mode: int = 0o600) -> None:
    """Replaces `dest` atomically: an O_EXCL temp file in the SAME folder (with `mode` from creation), fsync,
    rename and fsync of the folder. A reader of `dest` sees the whole old file or the whole new one, never half of one.
    Does not follow symlinks at the destination (rename replaces the link, not its target)."""
    parent = dest.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = parent / f".{dest.name}.{os.getpid()}.{os.urandom(6).hex()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        try:
            os.fchmod(fd, mode)          # in case the umask trimmed something (never opens more than `mode`)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, dest)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def load_status(path: Path | None = None) -> dict[str, Any] | None:
    path = path or status_path()
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_STATUS_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_STATUS_BYTES:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return doc if isinstance(doc, dict) and doc.get("v") == STATUS_VERSION else None


def record_attempt(
    *,
    now: datetime,
    ok: bool,
    error_class: str | None = None,
    error_code: str | None = None,
    refresh_token_expires_at: datetime | None = None,
    session_expires_at: datetime | None = None,
    rt_renewed: bool = False,
    needs_relogin: bool = False,
    egress: Mapping[str, int] | None = None,
    path: Path | None = None,
) -> dict[str, Any]:
    """Writes the state of ONE run, keeping from the previous one what this one does not know (last success, known
    expiries). Only values from a closed list: ISO times, ERROR_CLASSES classes, short codes and counts."""
    path = path or status_path()
    prev = load_status(path) or {}
    doc: dict[str, Any] = {
        "v": STATUS_VERSION,
        "checked_at": _iso(now),
        "last_attempt_at": _iso(now),
        "last_attempt_ok": bool(ok),
        "last_refresh_at": _iso(now) if ok else (prev.get("last_refresh_at") if _parse(prev.get("last_refresh_at")) else None),
        "last_refresh_error_class": None if ok else (safe_class(error_class) or "Unknown"),
        "last_refresh_error_code": None if ok else safe_code(error_code),
        "consecutive_failures": 0 if ok else int(prev.get("consecutive_failures") or 0) + 1,
        "needs_relogin": bool(needs_relogin) and not ok,
        "refresh_token_expires_at": _iso(refresh_token_expires_at) if refresh_token_expires_at
        else (prev.get("refresh_token_expires_at") if _parse(prev.get("refresh_token_expires_at")) else None),
        "session_expires_at": _iso(session_expires_at) if session_expires_at
        else (prev.get("session_expires_at") if _parse(prev.get("session_expires_at")) else None),
        "rt_renewed_at": _iso(now) if (ok and rt_renewed)
        else (prev.get("rt_renewed_at") if _parse(prev.get("rt_renewed_at")) else None),
    }
    if egress:
        doc["egress"] = {k: int(v) for k, v in egress.items() if k in ("allowed", "refused") and isinstance(v, int)}
    install_atomic((json.dumps(doc, sort_keys=True, indent=1) + "\n").encode("utf-8"), path)
    return doc


def _minutes(until: datetime | None, now: datetime) -> int | None:
    return None if until is None else int((until - now).total_seconds() // 60)


def report(*, now: datetime | None = None, path: Path | None = None) -> dict[str, Any]:
    """Summary for gateway_status (teams block) and get_source_status. Never raises: if there is no file (or this
    process cannot see it, e.g. a remote without the bind), status "unavailable"."""
    now = now or datetime.now(UTC)
    doc = load_status(path)
    if doc is None:
        return {"status": "unavailable", "session_minutes_remaining": None, "last_refresh_at": None,
                "last_refresh_error_class": None, "needs_relogin": None}
    session_exp = _parse(doc.get("session_expires_at"))
    rt_exp = _parse(doc.get("refresh_token_expires_at"))
    attempt = _parse(doc.get("last_attempt_at"))
    remaining = _minutes(session_exp, now)
    refresher_stale = attempt is None or now - attempt > REFRESHER_STALE_AFTER
    if doc.get("needs_relogin") is True:
        status = "relogin_required"
    elif remaining is None or remaining <= 0:
        status = "expired"
    elif refresher_stale:
        status = "refresher_stale"
    elif remaining < EXPIRING_MINUTES or doc.get("last_attempt_ok") is not True:
        status = "warning"
    else:
        status = "ok"
    return {
        "status": status,
        "session_minutes_remaining": max(remaining, 0) if remaining is not None else None,
        "session_expires_at": _iso(session_exp),
        "refresh_token_minutes_remaining": max(_minutes(rt_exp, now) or 0, 0) if rt_exp else None,
        "last_refresh_at": _iso(_parse(doc.get("last_refresh_at"))),
        "last_attempt_at": _iso(attempt),
        "last_refresh_error_class": safe_class(doc.get("last_refresh_error_class")),
        "last_refresh_error_code": safe_code(doc.get("last_refresh_error_code")),
        "consecutive_failures": int(doc.get("consecutive_failures") or 0),
        "needs_relogin": doc.get("needs_relogin") is True,
        "refresher_stale": refresher_stale,
    }


RELOGIN_MESSAGE = (
    "Teams (UAG): Microsoft no longer renews the session on its own; sign in again on zephyr: "
    "`node ~/proyectos/msteams-mcp/dist/cli.js login` (UAG account, MFA and \"Stay signed in: Yes\") and then "
    "`systemctl --user start teams-session-refresh.service`. Steps: " + RELOGIN_DOC
)


def relogin_problem(*, now: datetime | None = None, path: Path | None = None) -> dict[str, str]:
    """For the watchdog (watchdog.check with extra=…): {"teams:relogin": message} only when the refresher concluded
    that a sign-in is needed. A passing network failure does NOT alert (the next run retries it)."""
    rep = report(now=now, path=path)
    return {"teams:relogin": RELOGIN_MESSAGE} if rep.get("needs_relogin") is True else {}
