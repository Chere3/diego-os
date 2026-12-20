"""Places: end-to-end encrypted location history (docs/diego-os/13-places.md).

zephyr NEVER sees a coordinate in clear, not even in memory. Everything arrives already encrypted with the Places key,
a 32-byte symmetric key that exists only on the phone (OwnTracks), in Diego's personal vault (1Password) and, while
the page is unlocked, in browser memory. This module only stores and serves ciphertext:

- **Live points (OwnTracks, HTTP mode with payload encryption):** `{"_type":"encrypted","data":"<base64>"}`, with
  data = nonce(24) || secretbox (XSalsa20-Poly1305). A cleartext message (any other `_type`) is REJECTED (422):
  if the phone does not encrypt, nothing is stored. Each point goes to `owntracks/<local day of arrival>.ndjson`, one
  line `{"r": arrival ms, "d": device|null, "c": base64 of the ciphertext}`. Written only with O_APPEND.
- **Blobs** (Google Timeline import and place labels, encrypted in the browser):
  `blobs/<kind>/<from>_<to>_<ms>_<sha256>.bin`, bytes nonce || secretbox. Created with O_EXCL and never
  rewritten; labels are "newest wins".

The only cleartext: when each point arrived, from which device (X-Limit-D) and its size; the date range each
import declares. No place, no coordinate, no label.

The `diego-os-location` service (main) is WRITE-ONLY: it has no route that reads. Reading (ciphertext)
is in the API (api.py, owner role only, never the family or the public door) and decryption, in the page.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import re
import stat
import sys
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from . import config

LOG = logging.getLogger("diego_os.location")
EX_CONFIG = 78

DEFAULT_PORT = 18795
NONCE_BYTES = 24
MAC_BYTES = 16
MIN_BOX = NONCE_BYTES + MAC_BYTES + 2           # nonce + MAC + at least "{}"
MAX_POINT_BOX = 4 * 1024                        # an encrypted OwnTracks message is ~300-600 bytes
MAX_OWNTRACKS_BODY = 64 * 1024
MAX_BLOB_BOX = 8 * 1024 * 1024                  # one month of Timeline, compressed and encrypted
MAX_DAY_BYTES = 64 * 1024 * 1024                # cap per daily file (≈ 100 000 points)
MAX_BLOBS = {"import": 5000, "labels": 20000, "keyring": 500}
MAX_BLOB_BYTES = {"import": 4 * 1024**3, "labels": 256 * 1024**2, "keyring": 4 * 1024**2}   # total cap per kind
# Keyring (Places key rotation, 13-places.md): the OLD keys, encrypted with the NEW one. ~4 KB with the page's cap of
# 64 keys (keyring.ts); the page ignores larger ones (data.ts, MAX_RING_BOX).
MAX_KEYRING_BOX = 8 * 1024
# No data date: dated with the day they arrive (not with a period the page sends).
UNDATED_KINDS = frozenset({"labels", "keyring"})
MIN_FREE_BYTES = 2 * 1024**3   # the volume also holds Postgres: it never fills up because of this
BLOB_KINDS = tuple(MAX_BLOBS)
MAX_IMPORT_SPAN_DAYS = 400
EARLIEST = date(2005, 1, 1)                     # Google Location History started in 2009; margin
# Per token, per minute. OwnTracks sends its queue in a burst when the connection comes back.
POINTS_PER_MINUTE = 600
BLOBS_PER_MINUTE = 120
FAILED_AUTH_PER_MINUTE = 30

TOKEN_CHARS = re.compile(r"[A-Za-z0-9_-]{32,128}")
DEVICE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
DAY_FILE_RE = re.compile(r"(\d{4}-\d{2}-\d{2})\.ndjson")
BLOB_NAME_RE = re.compile(r"(\d{4}-\d{2}-\d{2})_(\d{4}-\d{2}-\d{2})_(\d{13})_([0-9a-f]{64})\.bin")
TILE_NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}\.pmtiles")


class Rejected(ValueError):
    """Invalid request: the message is a short code, never data from the request."""

    def __init__(self, code: str, status: int = 400) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


def token_problem(token: str, *others: str) -> str | None:
    if not TOKEN_CHARS.fullmatch(token):
        return "not 32-128 characters of A-Z a-z 0-9 _ -"
    for other in others:
        if other and hmac.compare_digest(token.encode(), other.encode()):
            return "equal to another token"
    return None


def device_label(raw: str | None) -> str | None:
    """The phone's X-Limit-D, only if it is a short, simple (lowercase) name; otherwise None (not stored)."""
    if not raw:
        return None
    value = raw.strip().lower()
    return value if DEVICE_RE.fullmatch(value) else None


def decode_owntracks(body: bytes) -> bytes | None:
    """Ciphertext (nonce || secretbox) of an encrypted OwnTracks message. None: empty body (OwnTracks sends it when
    a friend is deleted; ignored). Rejected: anything else, especially a CLEARTEXT message (fails closed)."""
    if not body.strip():
        return None
    if len(body) > MAX_OWNTRACKS_BODY:
        raise Rejected("too_large", 413)
    try:
        message = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        raise Rejected("not_json") from None
    if not isinstance(message, dict):
        raise Rejected("not_an_object")
    if message.get("_type") != "encrypted":
        # Never stored or logged: the location came in clear. The phone has to encrypt.
        raise Rejected("encryption_required", 422)
    data = message.get("data")
    if not isinstance(data, str) or not data or len(data) > (MAX_POINT_BOX * 4) // 3 + 8:
        raise Rejected("bad_ciphertext")
    try:
        box = base64.b64decode(data.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise Rejected("bad_ciphertext") from None
    if not MIN_BOX <= len(box) <= MAX_POINT_BOX:
        raise Rejected("bad_ciphertext")
    return box


def parse_period(start: str | None, end: str | None, today: date) -> tuple[date, date]:
    try:
        ps, pe = date.fromisoformat(start or ""), date.fromisoformat(end or "")
    except ValueError:
        raise Rejected("bad_period") from None
    # Up to the end of the current month (the page uploads by month; the current month ends after today).
    if not (EARLIEST <= ps <= pe <= today + timedelta(days=31)) or ps > today + timedelta(days=1) \
            or (pe - ps).days > MAX_IMPORT_SPAN_DAYS:
        raise Rejected("bad_period")
    return ps, pe


@dataclass(frozen=True)
class BlobInfo:
    kind: str
    name: str
    period_start: str
    period_end: str
    received_ms: int
    sha256: str
    size: int

    def public(self) -> dict[str, Any]:
        return {"kind": self.kind, "name": self.name, "period_start": self.period_start,
                "period_end": self.period_end, "received_at": _iso_ms(self.received_ms), "bytes": self.size}


def _iso_ms(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Store:
    """The on-disk store (inside the LUKS volume). Ciphertext only. Writes: one process (the ingest service),
    serialized with a lock; reads: the API (another process, read-only mount)."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.days = root / "owntracks"
        self.blobs = root / "blobs"
        self._lock = threading.Lock()

    # ---- writes (ingest service) ----
    def _room(self, incoming: int) -> None:
        st = os.statvfs(self.root)
        if st.f_bavail * st.f_frsize - incoming < MIN_FREE_BYTES:
            raise Rejected("disk_full", 507)

    def prepare(self) -> None:
        for folder in (self.root, self.days, self.blobs, *(self.blobs / k for k in BLOB_KINDS)):
            folder.mkdir(mode=0o700, exist_ok=True)
            os.chmod(folder, 0o700)

    def append_point(self, box: bytes, device: str | None, now: datetime) -> None:
        day = now.astimezone(config.TZ).date().isoformat()
        line = json.dumps({"r": int(now.timestamp() * 1000), "d": device, "c": base64.b64encode(box).decode()},
                          separators=(",", ":")) + "\n"
        data = line.encode()
        path = self.days / f"{day}.ndjson"
        with self._lock:
            try:
                size = os.lstat(path).st_size
            except FileNotFoundError:
                size = 0
            if size + len(data) > MAX_DAY_BYTES:
                raise Rejected("day_full", 507)
            self._room(len(data))
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                written = os.write(fd, data)
                if written != len(data):
                    raise OSError("short write")
                os.fsync(fd)
            finally:
                os.close(fd)

    def put_blob(self, kind: str, box: bytes, period: tuple[date, date], now: datetime) -> tuple[BlobInfo, bool]:
        """(info, created). The same ciphertext twice is not duplicated (idempotent on retries)."""
        if kind not in BLOB_KINDS:
            raise Rejected("bad_kind", 404)
        if not MIN_BOX <= len(box) <= (MAX_KEYRING_BOX if kind == "keyring" else MAX_BLOB_BOX):
            raise Rejected("bad_ciphertext" if len(box) < MIN_BOX else "too_large", 400 if len(box) < MIN_BOX else 413)
        sha = hashlib.sha256(box).hexdigest()
        folder = self.blobs / kind
        with self._lock:
            existing = self.list_blobs(kind)
            for info in existing:
                if info.sha256 == sha:
                    return info, False
            if len(existing) >= MAX_BLOBS[kind] or sum(b.size for b in existing) + len(box) > MAX_BLOB_BYTES[kind]:
                raise Rejected("store_full", 507)
            self._room(len(box))
            ms = int(now.timestamp() * 1000)
            name = f"{period[0].isoformat()}_{period[1].isoformat()}_{ms:013d}_{sha}.bin"
            tmp = folder / f".{name}.{os.getpid()}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                view = memoryview(box)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                os.link(tmp, folder / name)  # never overwrites an existing file
            finally:
                os.unlink(tmp)
            dfd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        return BlobInfo(kind, name, period[0].isoformat(), period[1].isoformat(), ms, sha, len(box)), True

    # ---- reads (API) ----
    def list_days(self) -> list[dict[str, Any]]:
        out = []
        try:
            entries = list(os.scandir(self.days))
        except FileNotFoundError:
            return []
        for entry in entries:
            m = DAY_FILE_RE.fullmatch(entry.name)
            if m and entry.is_file(follow_symlinks=False):
                out.append({"day": m.group(1), "bytes": entry.stat(follow_symlinks=False).st_size})
        return sorted(out, key=lambda d: d["day"])

    def list_blobs(self, kind: str) -> list[BlobInfo]:
        out = []
        try:
            entries = list(os.scandir(self.blobs / kind))
        except FileNotFoundError:
            return []
        for entry in entries:
            m = BLOB_NAME_RE.fullmatch(entry.name)
            if m and entry.is_file(follow_symlinks=False):
                out.append(BlobInfo(kind, entry.name, m.group(1), m.group(2), int(m.group(3)), m.group(4),
                                    entry.stat(follow_symlinks=False).st_size))
        return sorted(out, key=lambda b: (b.received_ms, b.name))

    def day_file(self, day: date) -> Path | None:
        path = self.days / f"{day.isoformat()}.ndjson"
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        return path if stat.S_ISREG(st.st_mode) else None

    def read_day(self, day: date) -> bytes | None:
        """The day as it is NOW, only up to the last complete line: today's file grows while it is read
        (with FileResponse the body could exceed Content-Length or cut a line in half)."""
        path = self.day_file(day)
        if path is None:
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            size = min(os.fstat(fd).st_size, MAX_DAY_BYTES)
            chunks, left = [], size
            while left > 0:
                chunk = os.read(fd, min(left, 1 << 20))
                if not chunk:
                    break
                chunks.append(chunk)
                left -= len(chunk)
        finally:
            os.close(fd)
        data = b"".join(chunks)
        return data[: data.rfind(b"\n") + 1]

    def blob_file(self, kind: str, name: str) -> Path | None:
        if kind not in BLOB_KINDS or not BLOB_NAME_RE.fullmatch(name):
            return None
        path = self.blobs / kind / name
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        return path if stat.S_ISREG(st.st_mode) else None


def list_tiles(folder: Path | None) -> list[dict[str, Any]]:
    if folder is None:
        return []
    try:
        entries = list(os.scandir(folder))
    except (FileNotFoundError, NotADirectoryError, PermissionError):
        return []
    return sorted(({"name": e.name, "bytes": e.stat(follow_symlinks=False).st_size} for e in entries
                   if TILE_NAME_RE.fullmatch(e.name) and e.is_file(follow_symlinks=False)), key=lambda t: t["name"])


NAMES_FILE = "names.json.gz"


def names_file(folder: Path | None) -> Path | None:
    """Public OSM names (web/scripts/lugares-names.mjs) for places without a name. Served whole."""
    if folder is None:
        return None
    path = folder / NAMES_FILE
    try:
        return path if stat.S_ISREG(os.lstat(path).st_mode) else None
    except FileNotFoundError:
        return None


def tile_file(folder: Path | None, name: str) -> Path | None:
    if folder is None or not TILE_NAME_RE.fullmatch(name):
        return None
    path = folder / name
    try:
        return path if stat.S_ISREG(os.lstat(path).st_mode) else None
    except FileNotFoundError:
        return None


# ---------------------------------------------------------------- ingest service (write-only)


class _Window:
    """60 s sliding window."""

    def __init__(self, limit: int, clock: Callable[[], float]) -> None:
        self.limit, self.clock, self.hits = limit, clock, deque()

    def allow(self) -> bool:
        now = self.clock()
        while self.hits and now - self.hits[0] >= 60:
            self.hits.popleft()
        if len(self.hits) >= self.limit:
            return False
        self.hits.append(now)
        return True


def _bearer_or_basic(headers: dict[str, str]) -> str | None:
    header = headers.get("authorization", "")
    scheme, _, value = header.partition(" ")
    scheme = scheme.lower()
    if scheme == "bearer":
        return value.strip()
    if scheme == "basic":
        try:
            decoded = base64.b64decode(value.strip(), validate=True).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            return None
        return decoded.partition(":")[2]
    return None


def create_ingest_app(*, store: Store, phone_token: str, owner_token: str | None,
                      app_origins: tuple[str, ...] | None = None,
                      clock: Callable[[], float] = time.monotonic,
                      now: Callable[[], datetime] = lambda: datetime.now(UTC)) -> Any:
    """ASGI app of the ingest service. Routes (also under /os/ingest, in case `tailscale serve` keeps the prefix):

    - POST /owntracks   phone token (Basic: any user + the token as password; or Bearer).
    - POST /blob/{kind}?period_start=&period_end=   Diego's token (Bearer), binary body nonce || secretbox.
    - GET /healthz       {"status":"ok"}; nothing else is read here.
    """
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route

    if token_problem(phone_token, owner_token or ""):
        raise ValueError("phone token invalid or equal to the owner token")
    if owner_token is not None and len(owner_token) < 32:
        raise ValueError("owner token too short")
    # Only the sha256 digests stay in memory: if this process is compromised, the dashboard token (which reads ALL
    # of Diego OS) does not leak.
    phone_digest = hashlib.sha256(phone_token.encode()).digest()
    owner_digest = hashlib.sha256(owner_token.encode()).digest() if owner_token is not None else None
    del phone_token, owner_token
    points_window = _Window(POINTS_PER_MINUTE, clock)
    blobs_window = _Window(BLOBS_PER_MINUTE, clock)
    failed_window = _Window(FAILED_AUTH_PER_MINUTE, clock)

    def refuse(code: str, status: int, **headers: str) -> Response:
        return JSONResponse({"detail": code}, status_code=status, headers=headers or None)

    def matches(supplied: str | None, expected: bytes | None) -> bool:
        # Always a constant-time comparison (of digests), even if something is missing.
        a = hashlib.sha256((supplied or "").encode()).digest()
        ok = hmac.compare_digest(a, expected or b"\0" * 32)
        return ok and expected is not None and supplied is not None

    async def body_limited(request: Request, limit: int) -> bytes:
        declared = request.headers.get("content-length")
        if declared is not None:
            if not declared.isdigit():
                raise Rejected("bad_length")
            if int(declared) > limit:
                raise Rejected("too_large", 413)
        chunks, total = [], 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > limit:
                raise Rejected("too_large", 413)
            chunks.append(chunk)
        return b"".join(chunks)

    def gate(request: Request, expected: bytes | None, window: _Window) -> Response | None:
        if "tailscale-funnel-request" in request.headers:  # never from the internet
            return refuse("forbidden", 403)
        if not matches(_bearer_or_basic(dict(request.headers)), expected):
            if not failed_window.allow():
                return refuse("rate_limited", 429, **{"Retry-After": "60"})
            return refuse("unauthorized", 401, **{"WWW-Authenticate": 'Basic realm="diego-os"'})
        if not window.allow():
            return refuse("rate_limited", 429, **{"Retry-After": "60"})
        return None

    async def owntracks(request: Request) -> Response:
        if (denied := gate(request, phone_digest, points_window)) is not None:
            return denied
        try:
            box = decode_owntracks(await body_limited(request, MAX_OWNTRACKS_BODY))
            if box is not None:
                store.append_point(box, device_label(request.headers.get("x-limit-d")), now())
        except Rejected as exc:
            return refuse(exc.code, exc.status)
        except OSError as exc:
            LOG.warning("location store write failed (%s)", type(exc).__name__)
            return refuse("store_unavailable", 503)
        return JSONResponse([])

    async def blob(request: Request) -> Response:
        if owner_digest is None:
            return refuse("uploads_off", 503)
        if (denied := gate(request, owner_digest, blobs_window)) is not None:
            return denied
        kind = request.path_params["kind"]
        try:
            if kind not in BLOB_KINDS:
                raise Rejected("bad_kind", 404)
            when = now()
            today = when.astimezone(config.TZ).date()
            if kind in UNDATED_KINDS:
                period = (today, today)
            else:
                period = parse_period(request.query_params.get("period_start"),
                                      request.query_params.get("period_end"), today)
            body = await body_limited(request, MAX_KEYRING_BOX if kind == "keyring" else MAX_BLOB_BOX)
            info, created = store.put_blob(kind, body, period, when)
        except Rejected as exc:
            return refuse(exc.code, exc.status)
        except OSError as exc:
            LOG.warning("location store write failed (%s)", type(exc).__name__)
            return refuse("store_unavailable", 503)
        return JSONResponse({"stored": info.public(), "created": created}, status_code=201 if created else 200)

    async def healthz(_: Request) -> Response:
        return JSONResponse({"status": "ok"})

    routes = []
    for prefix in ("", "/os/ingest"):
        routes += [
            Route(f"{prefix}/owntracks", owntracks, methods=["POST"]),
            Route(f"{prefix}/blob/{{kind}}", blob, methods=["POST"]),
            Route(f"{prefix}/healthz", healthz, methods=["GET"]),
        ]
    inner = Starlette(routes=routes)
    extra = [(b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff"),
             (b"referrer-policy", b"no-referrer"),
             (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'")]

    allowed = frozenset(o.encode() for o in (config.APP_ORIGINS if app_origins is None else app_origins))

    async def app(scope: dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope["type"] != "http":
            await inner(scope, receive, send)
            return
        # CORS only for the Mac app (exact origins) and only on /blob/*: uploading encrypted imports, names and
        # keyrings. The phone (/owntracks) is not a browser: never CORS. The dashboard token is still required.
        origin = dict(scope.get("headers") or []).get(b"origin")
        cors = origin is not None and origin in allowed and "/blob/" in scope.get("path", "")
        cors_headers = [(b"access-control-allow-origin", origin), (b"vary", b"Origin")] if cors and origin else []
        if cors and scope.get("method") == "OPTIONS":
            await send({"type": "http.response.start", "status": 204, "headers": extra + cors_headers + [
                (b"access-control-allow-methods", b"POST"),
                (b"access-control-allow-headers", b"Authorization, Content-Type"),
                (b"access-control-max-age", b"600")]})
            await send({"type": "http.response.body", "body": b""})
            return

        async def send_hardened(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                names = {k for k, _ in extra} | {k for k, _ in cors_headers}
                message = {**message, "headers": [h for h in message.get("headers", []) if h[0] not in names]
                           + extra + cors_headers}
            await send(message)

        await inner(scope, receive, send_hardened)

    return app


# ---------------------------------------------------------------- startup and CLI


def _private_file_token(path: Path) -> str | None:
    from .remote.server import path_problem

    problem = path_problem(path)
    if problem is None:
        mode = os.lstat(path).st_mode
        if not stat.S_ISREG(mode) or mode & 0o077:
            problem = "not a private 0600 file"
    if problem:
        LOG.warning("location ingest token file %s", problem)
        return None
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None


def _phone_token() -> str | None:
    from .secrets import SecretUnavailable, op_read

    try:
        return op_read(config.OP_REF_LOCATION_INGEST_TOKEN)
    except SecretUnavailable:
        return _private_file_token(config.LOCATION_INGEST_TOKEN_FILE)


def _fail(message: str) -> int:
    print(f"diego-os-location: {message}", file=sys.stderr)
    return EX_CONFIG


def serve(args: argparse.Namespace) -> int:
    """1. private store (0700, owned by diego) or it does not start; 2. tokens from 1Password (or the phone's 0600
    file); 3. no 1Password afterwards; 4. listener and a Landlock + seccomp layer: NO further connect() or bind(), no
    UDP and the service account token hidden (this process talks to nobody: it only receives and writes)."""
    import asyncio

    from . import landlock
    from .remote.server import (
        NotAlone,
        _network_confined,
        _run,
        _unit_main_process,
        _uvicorn_server,
        configure_logging,
        confine_policy,
        ensure_alone,
        open_listener,
        path_problem,
        sandbox_problems,
    )
    from .secrets import SecretUnavailable, go_offline, op_read, stop_op_daemon

    configure_logging()
    store = Store(args.store)
    if (problem := path_problem(args.store, private_dir=True)) is not None:
        return _fail(f"store {args.store}: {problem}")
    try:
        store.prepare()
    except OSError as exc:
        return _fail(f"store: {type(exc).__name__}")
    if os.environ.get("INVOCATION_ID") and (problems := sandbox_problems()):
        return _fail("; ".join(problems))
    phone = _phone_token()
    if phone is None:
        return _fail("no phone token (1Password field location_ingest_token or a 0600 token file)")
    try:
        owner: str | None = op_read(config.OP_REF_API_TOKEN)
    except SecretUnavailable:
        owner = None
        LOG.warning("owner token unavailable: browser uploads (imports, labels, keyring) stay off until the next start")
    if (problem := token_problem(phone, owner or "")) is not None:
        return _fail(f"phone token {problem}")
    go_offline()
    stop_op_daemon()
    try:
        if _unit_main_process():
            ensure_alone()
        sock = open_listener(args.host, args.port)
    except (OSError, ValueError, StopIteration, NotAlone) as exc:
        return _fail(f"startup: {type(exc).__name__}")
    ll = landlock.impl()
    policy = confine_policy(frozenset())  # also hides the Connect token (hidden_after_startup)
    try:
        ll.restrict(policy)
    except ll.LandlockError as exc:
        return _fail(f"landlock: {exc}")
    if not _network_confined(policy):
        return _fail("landlock: the layer is not in effect")
    app = create_ingest_app(store=store, phone_token=phone, owner_token=owner)
    # The app keeps only digests: the cleartext tokens also leave secrets.py's in-memory cache.
    del phone, owner
    from .secrets import forget
    forget()
    go_offline()
    server = _uvicorn_server(app, args.host, args.port, sock=sock, proxy_headers=False, limit_concurrency=32,
                             lifespan="off")
    return 0 if asyncio.run(_run([server], None)) else 1


def stats(store: Store) -> dict[str, Any]:
    days = store.list_days()
    return {"days": len(days), "first_day": days[0]["day"] if days else None,
            "last_day": days[-1]["day"] if days else None, "point_bytes": sum(d["bytes"] for d in days),
            "blobs": {k: len(store.list_blobs(k)) for k in BLOB_KINDS}}


def purge(store: Store, *, before: date | None, day: date | None, blob: str | None) -> list[str]:
    """Deletes for real (shred -u if present; otherwise unlink). Only by hand, on zephyr: neither the API nor the
    ingest service can delete."""
    import subprocess

    targets: list[Path] = []
    if day is not None and (p := store.day_file(day)) is not None:
        targets.append(p)
    if before is not None:
        targets += [store.days / f"{d['day']}.ndjson" for d in store.list_days() if d["day"] < before.isoformat()]
        for kind in BLOB_KINDS:
            if kind == "keyring":
                continue  # the keyring holds the OLD keys: deleting it by date would leave the remaining old data unreadable
            targets += [store.blobs / kind / b.name for b in store.list_blobs(kind) if b.period_end < before.isoformat()]
    if blob is not None:
        for kind in BLOB_KINDS:
            if (p := store.blob_file(kind, blob)) is not None:
                targets.append(p)
    done = []
    for path in dict.fromkeys(targets):
        if Path(config.SHRED_BIN).exists():
            subprocess.run([config.SHRED_BIN, "-u", "-z", str(path)], check=True, capture_output=True)
        else:
            path.unlink()
        done.append(path.name)
    return done


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="diego-os-location", description=__doc__.splitlines()[0])
    parser.add_argument("--store", type=Path, default=config.LOCATION_STORE)
    sub = parser.add_subparsers(dest="command", required=True)
    sv = sub.add_parser("serve", help="ingest service (writes ciphertext only)")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=DEFAULT_PORT)
    sub.add_parser("stats", help="how many days and blobs there are (no content)")
    pg = sub.add_parser("purge", help="deletes days or blobs (irreversible)")
    pg.add_argument("--before", type=date.fromisoformat)
    pg.add_argument("--day", type=date.fromisoformat)
    pg.add_argument("--blob")
    pg.add_argument("--yes", action="store_true", help="confirm that it is irreversible")
    args = parser.parse_args(argv)
    if args.command == "serve":
        if args.host != "127.0.0.1":
            parser.error("refusing to listen outside 127.0.0.1 (tailscale serve → localhost)")
        return serve(args)
    store = Store(args.store)
    if args.command == "stats":
        print(json.dumps(stats(store), indent=2))
        return 0
    if not (args.before or args.day or args.blob):
        parser.error("purge needs --before, --day or --blob")
    if not args.yes:
        parser.error("purge is irreversible: add --yes")
    for name in purge(store, before=args.before, day=args.day, blob=args.blob):
        print(f"purged {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
