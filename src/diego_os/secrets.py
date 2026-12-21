"""Reads secrets from 1Password. They are never printed or logged, and never go to disk (the optional shared cache
lives only on tmpfs: secret_cache.py).

Backends, in order (op_read):
1. In-memory cache (this process only) for processes that read everything at startup and then lose the network to
   1Password (diego-os-remote: serve() calls prefetch() and then a Landlock layer removes 443 and hides the token).
   After go_offline(), anything not here fails at once (SecretUnavailable), without launching `op`.
   Shared in-RAM cache (secret_cache.py), only if the process asked for it with use_shared_cache() (diego-os-mcp and
   the CLI): a fresh entry (TTL, 6 h) answers without 1Password. Never for NEVER_SHARED or any private key.
2. 1Password Connect (config.OP_CONNECT_HOST, loopback only): if the token exists (0600, ours) and /heartbeat answers.
   `op read` with OP_CONNECT_HOST + OP_CONNECT_TOKEN. Does not count against the account's daily limit.
3. The service account (config.OP_TOKEN_FILE): `op read` with OP_SERVICE_ACCOUNT_TOKEN, as always.
If both fail: SecretUnavailable with which backend failed and the failure class (rate_limited, unreachable, not_found,
unauthorized, not_configured, insecure_config, untrusted_listener, error); never the value or `op`'s stderr. Before
giving up, an old shared cache entry (≤ 24 h) is used with a WARNING (log and status()), never silently, and only if
the failure was transient (rate_limited, unreachable…): never if 1Password said not_found or unauthorized.
The Connect token only goes to 127.0.0.1 and only if the socket listening on that port belongs to our uid
(/proc/net/tcp): with the pod down, another local user could take the port.
`op` never receives any OP_* variable other than its backend's.
"""

from __future__ import annotations

import errno
import json
import logging
import os
import re
import signal
import stat
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from . import config
from .secret_cache import CacheUnusable, SharedCache


class SecretUnavailable(RuntimeError):
    """The secret could not be read. The message never includes the value or `op`'s output; only which backend failed
    and the failure class. failures: ((backend, class), …) in the order they were tried."""

    def __init__(self, message: str, failures: tuple[tuple[str, str], ...] = ()):
        super().__init__(message)
        self.failures = failures


_CACHE: dict[str, str] = {}
_CACHE_LOCK = threading.Lock()
_OFFLINE = threading.Event()
OP_DAEMON_PIDFILE = "op-daemon.pid"
OP_DAEMON_STOP_SECONDS = 3.0

CONNECT = "connect"
SERVICE_ACCOUNT = "service_account"
OP_READ_TIMEOUT = 30.0            # service account (as always)
CONNECT_READ_TIMEOUT = 15.0       # Connect is local: if it takes longer, it is hung
HEARTBEAT_TIMEOUT = 2.0
HEARTBEAT_TTL = 30.0              # a process asks /heartbeat at most once every 30 s
# Only 127.0.0.1 (the only thing the pod publishes). And before sending the token, the socket listening on that port
# must be OURS (/proc/net/tcp): if the pod is down, another local user could take the port and receive it.
CONNECT_HOSTS = frozenset({"127.0.0.1"})
PROC_NET_TCP = (Path("/proc/net/tcp"), Path("/proc/net/tcp6"))
# Local addresses (hex from /proc/net/tcp{,6}) from which a LISTEN socket would serve 127.0.0.1:<port>.
_LOOPBACK_LISTEN = frozenset({"0100007F", "00000000", "00000000000000000000000000000000",
                              "0000000000000000FFFF00000100007F", "0000000000000000FFFF000000000000"})
# An old cache entry is only served if 1Password did not answer for a transient reason; never if it said the item no
# longer exists or that access was revoked (unauthorized), nor on anything unknown.
STALE_OK = frozenset({"rate_limited", "unreachable", "not_configured", "untrusted_listener"})
TRANSIENT = frozenset({"rate_limited", "unreachable", "untrusted_listener"})
_HEARTBEAT: dict[str, tuple[float, bool]] = {}
_HEARTBEAT_LOCK = threading.Lock()
CACHE = "cache"
STALE_CACHE = "stale_cache"
# Never in the shared cache (tmpfs): the backup private key (it decrypts ALL of them) nor, just in case, any
# reference that asks for a private key or SSH format.
# The owner API token is never put in the shared cache either.
NEVER_SHARED = frozenset({config.OP_REF_BACKUP_PRIVATE_KEY, config.OP_REF_API_TOKEN})
_SHARED: SharedCache | None = None
_SHARED_LOCK = threading.Lock()
_STATUS_LOCK = threading.Lock()
_STATUS: dict[str, object] = {"backend": None, "last_failure": None, "warnings": [], "cache": "disabled"}
MAX_WARNINGS = 5
log = logging.getLogger("diego_os.secrets")


class _BackendFailed(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def classify_op_error(stderr: str) -> str:
    """Failure class from `op`'s stderr (which never leaves here)."""
    text = (stderr or "").lower()
    if "too many requests" in text or "rate-limit" in text or "rate limit" in text:
        return "rate_limited"
    if any(s in text for s in ("connection refused", "no such host", "i/o timeout", "dial tcp", "connection reset",
                               "network is unreachable", "timeout awaiting", "unexpected eof", "tls handshake")):
        return "unreachable"
    if re.search(r"\b40[13]\b", text) or any(s in text for s in (
            "unauthorized", "forbidden", "invalid bearer", "invalid token", "authentication", "token is expired",
            "token has expired")):
        return "unauthorized"
    if any(s in text for s in ("isn't an item", "isn't a vault", "isn't a field", "not found", "no item",
                               "could not find", "does not have a field", "no vault")) or re.search(r"\b404\b", text):
        return "not_found"
    return "error"


def connect_host() -> str | None:
    """config.OP_CONNECT_HOST normalized if it is http:// to loopback with a port and nothing else; otherwise None (the
    Connect token never leaves the machine)."""
    try:
        parts = urllib.parse.urlsplit(config.OP_CONNECT_HOST)
        port = parts.port
    except ValueError:
        return None
    if (parts.scheme != "http" or parts.hostname not in CONNECT_HOSTS or port is None or parts.username
            or parts.password or parts.path not in ("", "/") or parts.query or parts.fragment):
        return None
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"http://{host}:{port}"


def read_private_file(path: Path) -> str:
    """Contents (stripped) of a credential file: regular, ours, no group/other permissions and without following
    links. FileNotFoundError if it does not exist; PermissionError if it is unsafe."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise PermissionError("credential file must be a regular 0600 file owned by this user")
        with os.fdopen(os.dup(fd), "r", encoding="utf-8") as fh:
            return fh.read(64 * 1024).strip()
    finally:
        os.close(fd)


def loopback_listener_owned(port: int, tables: Iterable[Path] | None = None) -> bool:
    """Is someone listening on 127.0.0.1:<port> and is EVERY LISTEN socket that would serve it owned by our uid? (Rootless
    Podman publishes the port with a process of ours.) False if there is none or if any belongs to another user."""
    found = False
    for table in PROC_NET_TCP if tables is None else tables:
        try:
            lines = table.read_text(encoding="ascii", errors="replace").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 8 or fields[3] != "0A":
                continue
            addr, _, hexport = fields[1].partition(":")
            try:
                if int(hexport, 16) != port or addr.upper() not in _LOOPBACK_LISTEN:
                    continue
                uid = int(fields[7])
            except ValueError:
                return False
            if uid != os.geteuid():
                return False
            found = True
    return found


def _connect_port() -> int | None:
    host = connect_host()
    return urllib.parse.urlsplit(host).port if host else None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None                       # a 3xx stays an HTTPError: never followed elsewhere


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def connect_configured() -> bool:
    return connect_host() is not None and os.path.lexists(config.OP_CONNECT_TOKEN_FILE)


def connect_alive(*, refresh: bool = False) -> bool:
    """Does Connect answer GET /heartbeat? No token (it is not sent), no proxies or redirects, and only if the port
    is ours (loopback_listener_owned). Remembered for HEARTBEAT_TTL s."""
    host = connect_host()
    port = _connect_port()
    if host is None or port is None:
        return False
    now = time.monotonic()
    with _HEARTBEAT_LOCK:
        seen = _HEARTBEAT.get(host)
    if seen is not None and not refresh and now - seen[0] < HEARTBEAT_TTL:
        return seen[1]
    alive = False
    if loopback_listener_owned(port):
        try:
            with _opener().open(f"{host}/heartbeat", timeout=HEARTBEAT_TIMEOUT) as resp:
                alive = resp.status == 200
        except (OSError, urllib.error.URLError, ValueError):
            alive = False
    with _HEARTBEAT_LOCK:
        _HEARTBEAT[host] = (time.monotonic(), alive)
    return alive


def _run_op(reference: str, backend_env: dict[str, str], timeout: float) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("OP_")}
    env.update(backend_env)
    try:
        result = subprocess.run(
            [config.OP_BIN, "read", "--no-newline", reference],
            env=env, capture_output=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        raise _BackendFailed("unreachable") from None
    except OSError:
        raise _BackendFailed("error") from None
    finally:
        env.clear()
        backend_env.clear()
    if result.returncode != 0:
        raise _BackendFailed(classify_op_error(result.stderr.decode("utf-8", errors="replace")))
    try:
        value = result.stdout.decode("utf-8")     # bytes: a UnicodeDecodeError would carry the value in .object
    except UnicodeDecodeError:
        raise _BackendFailed("error") from None
    if not value:
        raise _BackendFailed("error")
    return value


def _read_token(path: Path) -> str:
    """A backend's token (read_private_file) or _BackendFailed with its class."""
    try:
        token = read_private_file(path)
    except FileNotFoundError:
        raise _BackendFailed("not_configured") from None
    except (PermissionError, IsADirectoryError):
        raise _BackendFailed("insecure_config") from None
    except OSError as exc:                       # ELOOP: it is a link (never followed)
        raise _BackendFailed("insecure_config" if exc.errno == errno.ELOOP else "error") from None
    except UnicodeDecodeError:
        raise _BackendFailed("error") from None
    if not token:
        raise _BackendFailed("not_configured")
    return token


def _read_connect(reference: str) -> str:
    host = connect_host()
    port = _connect_port()
    if host is None or port is None:
        raise _BackendFailed("not_configured")
    token = _read_token(config.OP_CONNECT_TOKEN_FILE)
    if not connect_alive():
        token = ""
        raise _BackendFailed("unreachable")
    if not loopback_listener_owned(port):        # again right before sending the token (the heartbeat is remembered 30 s)
        token = ""
        raise _BackendFailed("untrusted_listener")
    try:
        return _run_op(reference, {"OP_CONNECT_HOST": host, "OP_CONNECT_TOKEN": token}, CONNECT_READ_TIMEOUT)
    finally:
        token = ""


def _read_service_account(reference: str) -> str:
    token = _read_token(config.OP_TOKEN_FILE)
    try:
        return _run_op(reference, {"OP_SERVICE_ACCOUNT_TOKEN": token}, OP_READ_TIMEOUT)
    finally:
        token = ""


BACKENDS: tuple[tuple[str, Callable[[str], str]], ...] = ((CONNECT, _read_connect),
                                                          (SERVICE_ACCOUNT, _read_service_account))


def describe_failures(failures: Iterable[tuple[str, str]]) -> str:
    return "; ".join(f"{backend}: {kind}" for backend, kind in failures) or "no backend"


def _read_backends(reference: str) -> tuple[str, str]:
    """(value, backend) of the first backend that answers; SecretUnavailable with all failures if none does."""
    failures: list[tuple[str, str]] = []
    for name, read in BACKENDS:
        try:
            return read(reference), name
        except _BackendFailed as exc:
            failures.append((name, exc.kind))
    raise SecretUnavailable(f"1Password read failed ({describe_failures(failures)})", tuple(failures))


def shareable(reference: str) -> bool:
    lowered = reference.lower()
    return reference not in NEVER_SHARED and "private key" not in lowered and "ssh-format" not in lowered


def use_shared_cache(environ: dict[str, str] | None = None) -> bool:
    """Turns on the shared in-RAM cache for THIS process (short-lived entry points: diego-os-mcp, the CLI). Off with
    DIEGO_OS_SECRET_CACHE=off; TTL with DIEGO_OS_SECRET_CACHE_TTL_SECONDS. True if it ended up on."""
    global _SHARED
    env = os.environ if environ is None else environ
    if env.get("DIEGO_OS_SECRET_CACHE", "").strip().lower() in ("off", "0", "false", "no"):
        shared = None
    else:
        shared = SharedCache.from_env(env)
    with _SHARED_LOCK:
        _SHARED = shared
    _set_status(cache="enabled" if shared is not None else "disabled")
    return shared is not None


def _set_status(**fields: object) -> None:
    with _STATUS_LOCK:
        _STATUS.update(fields)


def _warn(text: str) -> None:
    log.warning("%s", text)
    with _STATUS_LOCK:
        warnings = list(_STATUS["warnings"])  # type: ignore[arg-type]
        warnings.append({"at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "warning": text})
        _STATUS["warnings"] = warnings[-MAX_WARNINGS:]


def _cache_problem(exc: CacheUnusable) -> None:
    """The cache is unusable (not tmpfs, permissions…): it is turned off in this process and reported once."""
    global _SHARED
    with _SHARED_LOCK:
        _SHARED = None
    _set_status(cache=f"unusable: {exc}")
    _warn(f"shared secret cache disabled: {exc}")


def status() -> dict[str, object]:
    """Secret state of THIS process (no values or references): last backend that answered, last failure
    and warnings (e.g. a stale cache entry was used)."""
    with _STATUS_LOCK:
        snapshot = dict(_STATUS)
        snapshot["warnings"] = list(_STATUS["warnings"])  # type: ignore[arg-type]
    return snapshot


def op_read(reference: str) -> str:
    with _CACHE_LOCK:
        cached = _CACHE.get(reference)
    if cached is not None:
        return cached
    if _OFFLINE.is_set():
        raise SecretUnavailable("1Password is not reachable from this process any more (not preloaded)")
    with _SHARED_LOCK:
        shared = _SHARED if shareable(reference) else None
    entry = None
    if shared is not None:
        try:
            entry = shared.get(reference)
        except (CacheUnusable, OSError) as exc:
            _cache_problem(exc if isinstance(exc, CacheUnusable) else CacheUnusable(type(exc).__name__))
            shared = None
        if entry is not None and entry.fresh:
            _set_status(backend=CACHE)
            return entry.value
    try:
        value, backend = _read_backends(reference)
    except SecretUnavailable as exc:
        _set_status(last_failure={"at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                                  "failures": [list(f) for f in exc.failures]})
        kinds = [kind for _, kind in exc.failures]
        if entry is not None and not (all(k in STALE_OK for k in kinds) and any(k in TRANSIENT for k in kinds)):
            entry = None                    # gone, access revoked or unknown failure: the old copy is no good
            if shared is not None and any(k in ("not_found", "unauthorized") for k in kinds):
                try:
                    shared.drop(reference)
                except (CacheUnusable, OSError):
                    pass
        if entry is not None:
            _set_status(backend=STALE_CACHE)
            _warn(f"served a stale cached secret ({entry.age / 3600:.1f} h old) because 1Password is unavailable "
                  f"({describe_failures(exc.failures)})")
            return entry.value
        raise
    _set_status(backend=backend)
    if shared is not None:
        try:
            shared.put(reference, value)
        except (CacheUnusable, OSError) as exc:
            _cache_problem(exc if isinstance(exc, CacheUnusable) else CacheUnusable(type(exc).__name__))
    return value


def prefetch(references: Iterable[str], reader: Callable[[str], str] | None = None) -> int:
    """Reads each reference ONCE and keeps it in this process's cache (never to disk or logs). Returns how many were
    loaded. All or nothing: if one fails, SecretUnavailable and none from this call is kept (fails closed).
    reader: tests only (default, op_read)."""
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
    """From here on op_read() only answers from the cache: anything else, SecretUnavailable without launching `op`
    (which would no longer reach 1Password and would leave another `op daemon`). Permanent in this process."""
    _OFFLINE.set()


def forget() -> None:
    """Empties the cache and allows `op read` again; turns off this process's shared cache (tests)."""
    global _SHARED
    with _CACHE_LOCK:
        _CACHE.clear()
    with _HEARTBEAT_LOCK:
        _HEARTBEAT.clear()
    with _SHARED_LOCK:
        _SHARED = None
    with _STATUS_LOCK:
        _STATUS.update({"backend": None, "last_failure": None, "warnings": [], "cache": "disabled"})
    with _RATELIMIT_LOCK:
        _RATELIMIT.clear()
    _OFFLINE.clear()


# --- visibility (get_source_status, gateway_status, `diego-os secrets status`, watchdog) ------------------------------

RATELIMIT_REFRESH_SECONDS = 30 * 60      # `op service-account ratelimit` at most every 30 min (across processes)
RATELIMIT_RETRY_SECONDS = 5 * 60         # if it failed, not retried before this
RATELIMIT_TIMEOUT = 15.0
QUOTA_WARN_FRACTION = 0.8
_RATELIMIT_LOCK = threading.Lock()
_RATELIMIT: dict[str, Any] = {}
HEALTH_SERVICES = ("sqlite", "account_data", "sync")


def _now_iso() -> str:
    return datetime.now(config.TZ).isoformat(timespec="seconds")


def _parse_ratelimit(raw: str) -> dict[str, Any]:
    rows = json.loads(raw)
    if not isinstance(rows, list):
        raise TypeError("unexpected ratelimit output")
    out: dict[str, Any] = {"checked_at": _now_iso()}
    now = datetime.now(config.TZ)
    for row in rows:
        if not isinstance(row, dict) or row.get("type") not in ("token", "account"):
            continue
        key = f"{row['type']}_{row.get('action')}"
        nums = {k: row.get(k) for k in ("used", "limit", "remaining")}
        if not all(type(v) is int for v in nums.values()):
            continue
        reset = row.get("reset")
        nums["reset_at"] = ((now + timedelta(seconds=reset)).isoformat(timespec="minutes")
                            if type(reset) is int and reset > 0 else None)
        nums["used_fraction"] = round(nums["used"] / nums["limit"], 3) if nums["limit"] else None
        out[key] = nums
    if "account_read_write" not in out:
        raise ValueError("no account bucket in ratelimit output")
    return out


def _fetch_ratelimit() -> dict[str, Any]:
    try:
        token = _read_token(config.OP_TOKEN_FILE)
    except _BackendFailed as exc:
        return {"checked_at": _now_iso(), "error": exc.kind}
    env = {k: v for k, v in os.environ.items() if not k.startswith("OP_")}
    env["OP_SERVICE_ACCOUNT_TOKEN"] = token
    try:
        result = subprocess.run([config.OP_BIN, "service-account", "ratelimit", "--format", "json"], env=env,
                                capture_output=True, text=True, timeout=RATELIMIT_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return {"checked_at": _now_iso(), "error": "unreachable"}
    except OSError:
        return {"checked_at": _now_iso(), "error": "error"}
    finally:
        token = ""
        env.clear()
    if result.returncode != 0:
        return {"checked_at": _now_iso(), "error": classify_op_error(result.stderr)}
    try:
        return _parse_ratelimit(result.stdout)
    except (ValueError, KeyError, TypeError):
        return {"checked_at": _now_iso(), "error": "error"}


def service_account_ratelimit(*, max_age: float = RATELIMIT_REFRESH_SECONDS) -> dict[str, Any] | None:
    """Numbers from `op service-account ratelimit` (used / limit / reset of the ACCOUNT and token buckets),
    at most every `max_age` s: process memory and, with the shared cache, a metadata file (no
    secrets) so all processes share those 30 min. None after go_offline() or with
    DIEGO_OS_OP_RATELIMIT=off (tests)."""
    if _OFFLINE.is_set() or os.environ.get("DIEGO_OS_OP_RATELIMIT", "").strip().lower() in ("off", "0", "no"):
        return None
    now = time.time()
    with _RATELIMIT_LOCK:
        memo = _RATELIMIT.get("doc")
        memo_at = _RATELIMIT.get("at", 0.0)
    if memo is not None and now - memo_at < (RATELIMIT_RETRY_SECONDS if "error" in memo else max_age):
        return memo
    with _SHARED_LOCK:
        shared = _SHARED
    if shared is not None:
        try:
            meta = shared.read_meta("op-ratelimit")
        except (CacheUnusable, OSError):
            meta = None
        at = meta.get("fetched_at") if meta else None
        if (meta and isinstance(at, (int, float)) and isinstance(meta.get("doc"), dict)
                and 0 <= now - at < (RATELIMIT_RETRY_SECONDS if "error" in meta["doc"] else max_age)):
            with _RATELIMIT_LOCK:
                _RATELIMIT.update(doc=meta["doc"], at=float(at))
            return meta["doc"]
    doc = _fetch_ratelimit()
    with _RATELIMIT_LOCK:
        _RATELIMIT.update(doc=doc, at=now)
    if shared is not None:
        try:
            shared.write_meta("op-ratelimit", {"fetched_at": now, "doc": doc})
        except (CacheUnusable, OSError):
            pass
    return doc


def connect_health() -> dict[str, Any]:
    """Connect's GET /health (no token): state of its dependencies (name and state only)."""
    host = connect_host()
    if host is None:
        return {"ok": False, "error": "not_configured"}
    port = _connect_port()
    if port is None or not loopback_listener_owned(port):
        return {"ok": False, "error": "unreachable"}
    try:
        with _opener().open(f"{host}/health", timeout=HEARTBEAT_TIMEOUT) as resp:
            doc = json.loads(resp.read(64 * 1024).decode("utf-8"))
    except (OSError, urllib.error.URLError, ValueError):
        return {"ok": False, "error": "unreachable"}
    if not isinstance(doc, dict):
        return {"ok": False, "error": "error"}
    raw = doc.get("dependencies")
    deps = {d.get("service"): d.get("status") for d in (raw if isinstance(raw, list) else [])
            if isinstance(d, dict) and isinstance(d.get("service"), str) and isinstance(d.get("status"), str)}
    version = doc.get("version")
    return {"ok": deps.get("sqlite") == "ACTIVE", "version": version if isinstance(version, str) else None,
            "dependencies": {k: v for k, v in deps.items() if k in HEALTH_SERVICES}}


def probe_connect(reference: str | None = None) -> str:
    """Reads ONE reference (by default, the dos_reader password) ONLY through Connect and discards it: "ok" or the
    failure class. For `diego-os secrets status --probe` and the watchdog; does not touch the service account."""
    if _OFFLINE.is_set():
        return "offline"
    try:
        _read_connect(reference or config.OP_REF_DB_PASSWORD["dos_reader"])   # the value is discarded right here
    except _BackendFailed as exc:
        return exc.kind
    return "ok"


def report(*, probe: bool = False, ratelimit: bool | None = None) -> dict[str, Any]:
    """The `secrets` block of get_source_status / gateway_status (no values or references):
    - backend: the last one that answered in THIS process (connect | service_account | cache | stale_cache), or the
      one that would be used now if nothing has been read yet (active_backend);
    - last_failure: which backends failed and with what class; warnings: e.g. a stale cache entry was used;
    - connect: configured, reachable and /health; service_account.ratelimit: the account and token numbers
      when the service account is in use (or with ratelimit=True), refreshed at most every 30 min."""
    st = status()
    offline = _OFFLINE.is_set()
    configured = connect_configured()
    reachable = None if offline or not configured else connect_alive(refresh=True)
    active = CONNECT if reachable else SERVICE_ACCOUNT
    connect: dict[str, Any] = {"configured": configured, "reachable": reachable, "host": connect_host()}
    if reachable:
        connect["health"] = connect_health()
    if probe and configured and not offline:
        connect["probe"] = probe_connect()
    out: dict[str, Any] = {
        "backend": st["backend"] or active, "active_backend": active, "offline": offline,
        "last_failure": st["last_failure"], "warnings": st["warnings"], "cache": st["cache"], "connect": connect,
    }
    if ratelimit if ratelimit is not None else SERVICE_ACCOUNT in (active, st["backend"]):
        limits = service_account_ratelimit()
        if limits is not None:
            out["service_account"] = {"ratelimit": limits}
    out["status"] = "warning" if st["warnings"] or st["backend"] == STALE_CACHE else "ok"
    return out


def clear_shared_cache() -> int:
    """`diego-os secrets clear-cache`: after rotating a secret in 1Password. Returns how many entries it deleted."""
    with _SHARED_LOCK:
        shared = _SHARED
    if shared is None:
        return 0
    try:
        return shared.clear()
    except (CacheUnusable, OSError):
        return 0


def _same_cgroup(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/cgroup").read_bytes() == Path("/proc/self/cgroup").read_bytes()
    except OSError:
        return False


def _alive(pid: int) -> bool:
    """Still alive? A zombie (already exited, waiting for its parent to reap it) counts as finished."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
    except OSError:
        return False
    return stat.rpartition(")")[2].split()[:1] != ["Z"]


def stop_op_daemon(runtime_dir: Path | None = None, *, wait: float = OP_DAEMON_STOP_SECONDS) -> bool:
    """`op` (2.32) leaves an `op daemon` running (cache, socket in $XDG_RUNTIME_DIR, network to 1Password) even when
    asked for --cache=false. After prefetch() it is useless: OURS is stopped (pidfile in our runtime folder, argv
    "op daemon" and the SAME cgroup as this process: in diego-os-remote, the unit's). Before serve()'s Landlock
    layer: after it, --scope no longer allows signalling it.
    True if there was one and it was stopped (SIGTERM; SIGKILL if it does not exit within `wait` s); False if there
    was none of ours."""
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
