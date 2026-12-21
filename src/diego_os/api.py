"""Read-only HTTP API of Diego OS.

- Listens ONLY on loopback (127.0.0.1 by default). It refuses to start on any other interface: exposure
  to the tailnet, if approved, is done by `tailscale serve` to localhost (G5), never by this process.
- Every endpoint (except /healthz, which reveals nothing) requires `Authorization: Bearer <api_token>`.
  The token comes from 1Password at startup and lives only in memory.
- GET only. The database is opened with the dos_reader role in read-only transactions.
"""

from __future__ import annotations

import argparse
import asyncio
import hmac
import ipaddress
import logging
import os
import re
import stat
import sys
import time
from collections import deque
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import date, datetime
from pathlib import Path
from typing import Any

import psycopg
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi import Path as PathParam
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import Headers
from starlette.staticfiles import NotModifiedResponse

from . import config, db, family, finance_history, location, queries
from .api_live import AUDIT_CLIENT_LABEL, LIVE_NAMESPACES, LiveError, LiveHub
from .secrets import op_read

LOG = logging.getLogger("diego_os.api")
EX_CONFIG = 78  # systemd: RestartPreventExitStatus (invalid config or audit log: retrying fixes nothing)

DEFAULT_PORT = 18794
UI_DIR = Path(__file__).with_name("ui")
# The UI loads nothing from third parties: only its own files.
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")


# UI files with a content hash in the name (Vite: name-<8 characters>.ext): they never change, so the
# browser keeps them for a year without asking again. They carry no data; the HTML and the API stay no-store.
HASHED_ASSET = re.compile(r"(?:/os)?/assets/[A-Za-z0-9_.-]+-[A-Za-z0-9_-]{8}\.(?:js|css|woff2)")
ASSET_CACHE = "public, max-age=31536000, immutable"
# Compressed copies the build leaves next to each js/css (web/vite.config.ts), in order of preference.
PRECOMPRESSED = (("br", ".br"), ("gzip", ".gz"))


def _accepted_encodings(header: str) -> set[str]:
    """Accepted encodings (Accept-Encoding), minus those with q=0."""
    out: set[str] = set()
    for part in header.split(","):
        name, _, params = part.strip().partition(";")
        q = params.replace(" ", "").lower()
        if name and q not in ("q=0", "q=0.0", "q=0.00", "q=0.000"):
            out.add(name.strip().lower())
    return out


class UiFiles(StaticFiles):
    """StaticFiles that, for a js/css in assets/, serves the prebuilt .br or .gz copy if the browser accepts it.
    Only regular files in the same folder (never a link); with no copy, the original as is."""

    def file_response(self, full_path: Any, stat_result: os.stat_result, scope: Any, status_code: int = 200) -> Response:
        response = super().file_response(full_path, stat_result, scope, status_code)
        path = str(full_path)
        if response.status_code != 200 or not path.endswith((".js", ".css")) \
                or os.path.basename(os.path.dirname(path)) != "assets":
            return response
        response.headers["Vary"] = "Accept-Encoding"
        accepted = _accepted_encodings(Headers(scope=scope).get("accept-encoding", ""))
        for encoding, suffix in PRECOMPRESSED:
            if encoding not in accepted:
                continue
            try:
                st = os.lstat(path + suffix)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            encoded = FileResponse(path + suffix, stat_result=st, media_type=response.media_type,
                                   headers={"Content-Encoding": encoding, "Vary": "Accept-Encoding"})
            if self.is_not_modified(encoded.headers, Headers(scope=scope)):
                return NotModifiedResponse(encoded.headers)
            return encoded
        return response


def _today() -> date:
    return datetime.now(config.TZ).date()


OWNER, FAMILY = "owner", "family"
# Requests per minute on the family door (all together). One dashboard view makes ~10-30.
FAMILY_DOOR_PER_MINUTE = 600
ANON_DOOR_PER_MINUTE = 300
FAMILY_CONCURRENCY = 4
FAMILY_SLOT_WAIT_SECONDS = 30
# Connections open at once on the public door: with its own uvicorn server, they take no capacity from Diego.
FAMILY_DOOR_CONNECTIONS = 16
API_PREFIXES = ("/api/", "/os/api/")


FAMILY_TOKEN_CHARS = re.compile(r"[A-Za-z0-9_-]{32,128}")


def family_token_problem(family_token: str, owner_token: str) -> str | None:
    if len(family_token) < 32:
        return "too short"
    if not FAMILY_TOKEN_CHARS.fullmatch(family_token):
        return "not 32-128 characters of A-Z a-z 0-9 _ - (the link only carries those)"
    if hmac.compare_digest(family_token.encode(), owner_token.encode()):
        return "equal to the owner token"
    return None


def create_app(*, token: str, reader_conninfo: str, live: LiveHub | None = None,
               family_token: str | None = None, family_rules: family.Rules | None = None,
               family_port: int | None = None, location_store: location.Store | None = None,
               tiles_dir: Path | None = None, presence_dir: Path | None = None,
               app_origins: tuple[str, ...] | None = None) -> FastAPI:
    """live: live reads from the gateway (api_live.py). None = off: /live/* answers 503 gateway_off.
    family_token: a second token, the family's; family_rules: what is censored for it (family.py). They go together:
    the family sees the same, except what is censored, which is rewritten on the server in every response.
    None = no family access.
    family_port: the local port of the FAMILY door (the one Tailscale Funnel publishes on the internet). There only the
    family token is valid: Diego's is rejected even if valid, requests per minute are capped and indexing is
    disallowed. The port comes from the socket that accepted the connection (scope["server"]), not a client header.
    location_store / tiles_dir: Places (location.py). Only ciphertext and public OSM tiles, and ONLY for the owner
    role: the family (and the public door) gets 404, as if it did not exist. None = off (404)."""
    if len(token) < 32:
        raise ValueError("API token too short")
    if family_token is not None and (family_rules is None or family_token_problem(family_token, token)):
        raise ValueError("family token without rules, too short, not ASCII or equal to the owner token")
    hub = live if live is not None else LiveHub(None)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        async def prewarm() -> None:
            try:
                await hub.prewarm()
            except Exception as exc:  # noqa: BLE001 - without discovery, each read retries
                LOG.warning("gateway prewarm failed (%s)", type(exc).__name__)

        task = asyncio.create_task(prewarm())
        try:
            yield
        finally:
            task.cancel()
            hub.close()

    app = FastAPI(title="Diego OS", version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)

    @contextmanager
    def reader() -> Iterator[psycopg.Connection]:
        with psycopg.connect(reader_conninfo) as conn:
            yield conn

    # Per-minute quotas on the public door: the family (valid token) and everything else (anonymous or bad token)
    # separately, so a third party without a token cannot lock the family out. Funnel always arrives from
    # 127.0.0.1: there is no reliable client IP to split it finer.
    door_hits: dict[str, deque[float]] = {FAMILY: deque(), "anon": deque()}
    # The family uses no more than FAMILY_CONCURRENCY reads at once (Postgres, threads): a leaked link cannot
    # slow down Diego's dashboard.
    family_slots = asyncio.Semaphore(FAMILY_CONCURRENCY)

    def door_allows(bucket: str) -> bool:
        now = time.monotonic()
        hits = door_hits[bucket]
        while hits and now - hits[0] >= 60:
            hits.popleft()
        if len(hits) >= (FAMILY_DOOR_PER_MINUTE if bucket == FAMILY else ANON_DOOR_PER_MINUTE):
            return False
        hits.append(now)
        return True

    def on_family_door(request: Request) -> bool:
        server = request.scope.get("server")
        return family_port is not None and bool(server) and server[1] == family_port

    def role_of(request: Request) -> str | None:
        """owner, family or None. Both tokens are always compared (constant time, no shortcuts). On the family
        door Diego's token is not valid."""
        header = request.headers.get("authorization", "")
        scheme, _, supplied = header.partition(" ")
        if scheme.lower() != "bearer":
            return None
        is_owner = hmac.compare_digest(supplied.encode(), token.encode())
        is_family = family_token is not None and hmac.compare_digest(supplied.encode(), family_token.encode())
        if is_owner and is_family:  # impossible (they are checked to differ); just in case, the lesser role
            return FAMILY
        if on_family_door(request):
            return FAMILY if is_family else None
        return OWNER if is_owner else FAMILY if is_family else None

    def require_token(request: Request) -> str:
        role = role_of(request)
        if role is None:
            raise HTTPException(status_code=401, detail="unauthorized", headers={"WWW-Authenticate": "Bearer"})
        return role

    async def censored_for_family(request: Request, response: Any) -> Any:
        """For the family, every JSON response (from any route) goes through family.censor, and under /api anything
        that is not JSON is withheld. The rest (the static UI: html, js, css, fonts) carries no data and passes as is."""
        if family_rules is None:
            return response
        is_json = "json" in response.headers.get("content-type", "").lower()
        if not is_json and not request.url.path.startswith(API_PREFIXES):
            return response
        body = b"".join([chunk async for chunk in response.body_iterator])
        try:
            clean = family_rules.censor_json_bytes(body) if body else body
        except ValueError:
            return JSONResponse({"detail": "withheld"}, status_code=502)
        headers = {k: v for k, v in response.headers.items() if k.lower() not in ("content-length", "content-type")}
        return Response(clean, status_code=response.status_code, headers=headers, media_type="application/json")

    async def answer(request: Request, call_next: Callable[..., Any], door: bool) -> Any:
        if request.method not in ("GET", "HEAD"):
            return JSONResponse({"detail": "read-only API"}, status_code=405)
        role = role_of(request)
        if door and not door_allows(FAMILY if role == FAMILY else "anon"):
            return JSONResponse({"detail": "rate_limited"}, status_code=429, headers={"Retry-After": "60"})
        if role != FAMILY:
            return await call_next(request)
        try:
            await asyncio.wait_for(family_slots.acquire(), timeout=FAMILY_SLOT_WAIT_SECONDS)
        except TimeoutError:
            return JSONResponse({"detail": "busy"}, status_code=503, headers={"Retry-After": "5"})
        try:
            return await censored_for_family(request, await call_next(request))
        finally:
            family_slots.release()

    allowed_origins = frozenset(config.APP_ORIGINS if app_origins is None else app_origins)

    @app.middleware("http")
    async def harden(request: Request, call_next: Callable[..., Any]):
        door = on_family_door(request)
        # CORS only for the Mac app (exact origins), only under /os/api and never on the family door. It grants no
        # access: the token is still required on every route, and with no cookies there is nothing the browser sends
        # on its own.
        origin = request.headers.get("origin")
        cors = (not door and origin is not None and origin in allowed_origins
                and request.url.path.startswith("/os/api/"))
        if cors and request.method == "OPTIONS":
            response: Any = Response(status_code=204, headers={
                "Access-Control-Allow-Methods": "GET, HEAD", "Access-Control-Allow-Headers": "Authorization, Range",
                "Access-Control-Max-Age": "600"})
        else:
            response = await answer(request, call_next, door)
        if cors:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Expose-Headers"] = "Content-Range, Content-Length, Accept-Ranges, ETag"
            response.headers["Vary"] = "Origin"
        if door:
            response.headers["X-Robots-Tag"] = "noindex, nofollow"
        cacheable = response.status_code in (200, 304) and HASHED_ASSET.fullmatch(request.url.path)
        response.headers["Cache-Control"] = ASSET_CACHE if cacheable else "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = CSP
        return response

    @app.exception_handler(queries.BadQuery)
    async def bad_query(_: Request, exc: queries.BadQuery):
        return JSONResponse({"detail": str(exc)}, status_code=400)

    @app.exception_handler(psycopg.Error)
    async def db_error(_: Request, exc: psycopg.Error):
        return JSONResponse({"detail": f"database error: {type(exc).__name__}"}, status_code=503)

    @app.get("/os", include_in_schema=False)
    def ui_root() -> RedirectResponse:
        return RedirectResponse("/os/")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    router = APIRouter(dependencies=[Depends(require_token)])

    @router.get("/sources")
    def sources() -> dict[str, Any]:
        with reader() as conn:
            return {"sources": queries.source_status(conn)}

    @router.get("/events")
    def events(domain: str | None = None, type: str | None = None, source: str | None = None,
               since: date | None = None, until: date | None = None,
               limit: int = Query(100, ge=1, le=queries.MAX_LIMIT), cursor: str | None = None,
               include_deleted: bool = False, role: str = Depends(require_token)) -> dict[str, Any]:
        with reader() as conn:
            return queries.query_events(conn, domain=domain, type=type, source=source, since=since, until=until,
                                        limit=limit, cursor=cursor, include_deleted=include_deleted,
                                        hide_private=role == FAMILY)

    @router.get("/timeline/{day}")
    def timeline(day: date, role: str = Depends(require_token)) -> dict[str, Any]:
        with reader() as conn:
            return queries.timeline(conn, day, hide_private=role == FAMILY)

    @router.get("/cross/sleep-vs-tenaz")
    def sleep_vs_tenaz(since: date, until: date | None = None) -> dict[str, Any]:
        with reader() as conn:
            return queries.sleep_vs_tenaz(conn, since, until or _today())

    @router.get("/monthly-card/{month}")
    def monthly_card(month: str) -> dict[str, Any]:
        with reader() as conn:
            card = queries.monthly_card(conn, month)
        if card is None:
            raise HTTPException(status_code=404, detail="no card for that month")
        return card

    @router.get("/salud/daily")
    def salud_daily(since: date, until: date | None = None) -> dict[str, Any]:
        with reader() as conn:
            return queries.health_daily(conn, since, until or _today())

    @router.get("/finanzas/monthly")
    def finanzas_monthly(months: int = Query(6, ge=1, le=24)) -> dict[str, Any]:
        with reader() as conn:
            return queries.finance_monthly(conn, months)

    @router.get("/finanzas/debt")
    def finanzas_debt(since: date, until: date | None = None) -> dict[str, Any]:
        with reader() as conn:
            return finance_history.debt_history(conn, since, until or _today())

    @router.get("/hogar/energy")
    def hogar_energy(since: str = Query(..., max_length=16), until: str | None = Query(None, max_length=16),
                     resolution: str = Query("day", max_length=8)) -> dict[str, Any]:
        with reader() as conn:
            return queries.desk_power(conn, since, until, resolution)

    @router.get("/aprendizaje/tenaz-daily")
    def tenaz_daily(since: date, until: date | None = None) -> dict[str, Any]:
        with reader() as conn:
            return queries.tenaz_daily(conn, since, until or _today())

    @router.get("/aprendizaje/uag")
    def uag(status: str = Query("all", max_length=16)) -> dict[str, Any]:
        with reader() as conn:
            return queries.uag_activities(conn, status=status, limit=queries.MAX_LIMIT)

    @router.get("/monthly-cards")
    def monthly_cards() -> dict[str, Any]:
        with reader() as conn:
            rows = conn.execute("SELECT to_char(month, 'YYYY-MM') FROM monthly_cards ORDER BY month DESC").fetchall()
        return {"months": [r[0] for r in rows]}

    def owner_only(role: str = Depends(require_token)) -> None:
        if role != OWNER:  # the family does not even know it exists (same 404 as a missing route)
            raise HTTPException(status_code=404, detail="Not Found")

    def location_on() -> location.Store:
        if location_store is None:
            raise HTTPException(status_code=404, detail="location_off")
        return location_store

    @router.get("/location/index", dependencies=[Depends(owner_only)])
    def location_index() -> dict[str, Any]:
        """What there is (days with points, blobs, base maps), without content."""
        store = location_on()
        return {"days": store.list_days(),
                "blobs": {kind: [b.public() for b in store.list_blobs(kind)] for kind in location.BLOB_KINDS},
                "tiles": location.list_tiles(tiles_dir),
                "names": location.names_file(tiles_dir) is not None}

    @router.get("/location/day/{day}", dependencies=[Depends(owner_only)])
    def location_day(day: date) -> Response:
        """OwnTracks points that arrived that (local) day: ciphertext NDJSON, exactly as stored."""
        data = location_on().read_day(day)
        if data is None:
            raise HTTPException(status_code=404, detail="no points that day")
        return Response(data, media_type="application/x-ndjson")

    @router.get("/location/blob/{kind}/{name}", dependencies=[Depends(owner_only)])
    def location_blob(kind: str = PathParam(..., max_length=16), name: str = PathParam(..., max_length=128)) -> Response:
        path = location_on().blob_file(kind, name)
        if path is None:
            raise HTTPException(status_code=404, detail="no such blob")
        return FileResponse(path, media_type="application/octet-stream")

    @router.get("/location/tiles/{name}", dependencies=[Depends(owner_only)])
    def location_tiles(name: str = PathParam(..., max_length=48)) -> Response:
        """Base map (PMTiles, with Range): the browser asks for tiles here and nowhere else."""
        location_on()
        path = location.tile_file(tiles_dir, name)
        if path is None:
            raise HTTPException(status_code=404, detail="no such map")
        return FileResponse(path, media_type="application/octet-stream")

    @router.get("/location/names", dependencies=[Depends(owner_only)])
    def location_names() -> Response:
        """Full OSM names (streets, neighborhoods, places): the browser searches there, without telling anyone where."""
        location_on()
        path = location.names_file(tiles_dir)
        if path is None:
            raise HTTPException(status_code=404, detail="no names")
        return FileResponse(path, media_type="application/octet-stream")

    @router.get("/presence", dependencies=[Depends(owner_only)])
    def presence_now() -> dict[str, Any]:
        """casa | fuera | desconocido (home | away | unknown), no coordinates (presence.py). Diego only: the family
        gets 404."""
        from . import presence
        from .gateway.smartlife import SNAPSHOT_DIR

        return presence.read_current(presence_dir or SNAPSHOT_DIR)

    @router.get("/live/{name}")
    async def live_read(name: str = PathParam(..., max_length=32, pattern=r"^[a-z_]+$"),
                        day: date | None = None, role: str = Depends(require_token)) -> Any:
        try:
            return await hub.get(name, day, client=AUDIT_CLIENT_LABEL if role == OWNER else "family")
        except LiveError as exc:
            return JSONResponse({"detail": {"error": exc.code}}, status_code=exc.status)

    # Same routes under /api (local clients) and /os/api (the UI, served under /os behind tailscale serve).
    app.include_router(router, prefix="/api")
    app.include_router(router, prefix="/os/api")
    if UI_DIR.is_dir():
        # Under /os (direct access) and at the root (if `tailscale serve --set-path /os` strips the prefix).
        # The page uses absolute /os/… paths, so it works both ways.
        app.mount("/os", UiFiles(directory=UI_DIR, html=True), name="ui")
        app.mount("/", UiFiles(directory=UI_DIR, html=True), name="ui-root")

    return app


def _loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def main(argv: list[str] | None = None) -> int:
    import uvicorn

    parser = argparse.ArgumentParser(prog="diego-os-api")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--gateway", type=Path, default=None,
                        help="gateway.toml: turns on /api/live/* (only " + ", ".join(LIVE_NAMESPACES) + ")")
    parser.add_argument("--audit-recipient-sha256", action="append", default=[], metavar="SHA256",
                        help="pinned fingerprint of an age recipient of the audit log (required with --gateway)")
    parser.add_argument("--family-port", type=int, default=None,
                        help="second local port, ONLY for the family token (published by Tailscale Funnel)")
    parser.add_argument("--state-dir", type=Path, default=config.HOME / ".local" / "state" / "diego-os-api")
    parser.add_argument("--cache-dir", type=Path, default=config.HOME / ".cache" / "diego-os-api")
    args = parser.parse_args(argv)
    if not _loopback(args.host):
        parser.error("refusing to listen on a non-loopback address (use tailscale serve → localhost)")
    if args.family_port is not None and (args.gateway is None or args.family_port == args.port):
        parser.error("--family-port needs --gateway and a port different from --port")
    if args.gateway is not None:
        return _serve_with_gateway(args)
    owner = op_read(config.OP_REF_API_TOKEN)
    family_token, family_rules = _family_access(owner)
    app = create_app(token=owner, reader_conninfo=db.conninfo("dos_reader"),
                     family_token=family_token, family_rules=family_rules,
                     location_store=location.Store(config.LOCATION_STORE), tiles_dir=config.LOCATION_TILES)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning", access_log=False,
                server_header=False, proxy_headers=False)
    return 0


def _family_token_file() -> str | None:
    """The family token from config.FAMILY_TOKEN_FILE: only if Diego owns it and nobody else can read or change it."""
    import stat as _stat

    from .remote.server import path_problem

    path = config.FAMILY_TOKEN_FILE
    problem = path_problem(path)
    if problem is None:
        mode = os.lstat(path).st_mode
        if not _stat.S_ISREG(mode) or mode & 0o077:
            problem = "not a private 0600 file"
    if problem:
        LOG.warning("family access off: no family token in 1Password, token file %s", problem)
        return None
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        LOG.warning("family access off: token file unreadable")
        return None


def _family_access(owner_token: str) -> tuple[str | None, family.Rules | None]:
    """The family token and rules, or (None, None). Any problem keeps the family out (401) with a warning and
    without taking down Diego's dashboard; it never lets the family in uncensored."""
    from .remote.server import path_problem
    from .secrets import SecretUnavailable

    try:
        token = op_read(config.OP_REF_API_FAMILY_TOKEN)
    except SecretUnavailable:
        token = _family_token_file()
        if token is None:
            return None, None
    problem = family_token_problem(token, owner_token)
    if problem:
        LOG.warning("family access off: family token %s", problem)
        return None, None
    problem = path_problem(config.FAMILY_RULES)
    if problem:
        LOG.warning("family access off: rules file %s", problem)
        return None, None
    try:
        return token, family.load_rules(config.FAMILY_RULES)
    except ValueError as exc:
        LOG.warning("family access off: %s", exc)
        return None, None


def _fail(message: str) -> int:
    print(f"diego-os-api: {message}", file=sys.stderr)
    return EX_CONFIG


def _serve_with_gateway(args: argparse.Namespace) -> int:
    """With the gateway, the same startup as diego-os-remote (remote/server.py startup_problems(), confine()):
    1. fail closed before reading secrets (78, no retries): audit log with valid recipients PINNED by
       fingerprint; gateway.toml (it defines commands that run), state and cache folders that only diego can
       change (both private); under systemd, the sandbox (sandbox_problems: no buses, no tailscaled, no ~/.ssh…);
    2. reads EVERY secret from 1Password (API token, dos_reader password and the bearer of each HTTP remote in
       LIVE_NAMESPACES), cuts op_read off from 1Password and stops the `op daemon`; under systemd kills the rest
       of the cgroup;
    3. opens the listener (bind + listen) and adds a Landlock + seccomp layer: TCP connect() only to Postgres and
       the remotes, no bind/listen/UDP and no service account token; checks that the layer is in place;
    4. only then creates the gateway (its stdio children inherit the layer), seals a real api.start record (if it
       is not written, it does not serve) and serves."""

    from . import landlock
    from .gateway import ConfigError, Gateway
    from .gateway.config import load as load_gateway_config
    from .gateway.config import restrict
    from .gateway.store import AuditLog
    from .remote.server import (
        NotAlone,
        _network_confined,
        _run,
        _unit_main_process,
        _uvicorn_server,
        bearer_refs,
        configure_logging,
        confine_policy,
        ensure_alone,
        open_listener,
        path_problem,
        runtime_tcp_ports,
        sandbox_problems,
    )
    from .sealed_log import SealedLog, check_recipients, private_dir
    from .secrets import SecretUnavailable, go_offline, prefetch, stop_op_daemon

    configure_logging()
    pins = sorted({p.strip().lower() for p in args.audit_recipient_sha256 if p.strip()})
    if not pins:
        return _fail("audit: --audit-recipient-sha256 is required with --gateway (no recipient may be used)")
    reason = check_recipients(config.AUDIT_RECIPIENTS, pinned=pins)
    if reason is not None:
        return _fail(f"audit: {reason} ({config.AUDIT_RECIPIENTS}); records could not be sealed")
    gateway_path = args.gateway.expanduser()
    if not gateway_path.is_absolute():
        gateway_path = Path.cwd() / gateway_path
    if (problem := path_problem(gateway_path)) is not None:
        return _fail(f"gateway config: {problem} ({gateway_path})")
    for folder in (args.state_dir, args.cache_dir):
        if not folder.is_absolute():
            return _fail("--state-dir and --cache-dir must be absolute")
        try:
            private_dir(folder)
        except OSError as exc:
            return _fail(f"{folder}: {type(exc).__name__}")
        if (problem := path_problem(folder, private_dir=True)) is not None:
            return _fail(f"{folder}: {problem}")
    if os.environ.get("INVOCATION_ID") and (problems := sandbox_problems()):
        return _fail("; ".join(problems))
    audit_path = args.state_dir / "api-audit.sealed"
    try:
        gcfg = restrict(load_gateway_config(gateway_path), namespaces=LIVE_NAMESPACES, audit_path=audit_path,
                        cache_path=args.cache_dir / "gateway-tools.json")
    except ConfigError as exc:
        return _fail(f"gateway config: {exc}")

    required = [config.OP_REF_API_TOKEN]
    if not os.environ.get("DIEGO_OS_DSN_DOS_READER"):
        required.append(config.OP_REF_DB_PASSWORD["dos_reader"])
    prefetch(required)  # SecretUnavailable: systemd retries (with growing backoff)
    missing: list[str] = []
    for ref, namespaces in bearer_refs(gcfg).items():
        try:
            prefetch([ref])
        except SecretUnavailable:
            missing += namespaces
    family_token, family_rules = _family_access(op_read(config.OP_REF_API_TOKEN))  # before go_offline
    go_offline()
    stop_op_daemon()
    try:
        if _unit_main_process():
            ensure_alone()
        sock = open_listener(args.host, args.port)
        sockets = [sock]
        if args.family_port is not None:
            sockets.append(open_listener(args.host, args.family_port))
    except (OSError, ValueError, StopIteration, NotAlone) as exc:
        return _fail(f"startup: {type(exc).__name__}")
    ll = landlock.impl()
    policy = confine_policy(runtime_tcp_ports(gcfg))
    try:
        ll.restrict(policy)
    except ll.LandlockError as exc:
        return _fail(f"landlock: {exc}")
    if not _network_confined(policy):
        return _fail("landlock: the layer is not in effect")
    if missing:
        LOG.warning("startup secret unavailable for namespace(s) %s: they stay down until the next start",
                    ", ".join(sorted(set(missing))))

    try:
        gateway = Gateway(gcfg, via="api")
    except Exception as exc:  # noqa: BLE001 - never a traceback with config paths or values
        return _fail(f"gateway: {type(exc).__name__}")
    tool_audit = AuditLog(audit_path, via="api")
    tool_audit._log = SealedLog(audit_path, config.AUDIT_RECIPIENTS, pinned=pins)
    gateway.audit = tool_audit
    gateway.require_audit = True
    if not tool_audit.record("api.start", "ok", 0, client=AUDIT_CLIENT_LABEL):
        gateway.close()
        return _fail(f"audit: the start record could not be sealed ({audit_path})")
    try:
        app = create_app(token=op_read(config.OP_REF_API_TOKEN), reader_conninfo=db.conninfo("dos_reader"),
                         live=LiveHub(gateway), family_token=family_token, family_rules=family_rules,
                         family_port=args.family_port, location_store=location.Store(config.LOCATION_STORE),
                         tiles_dir=config.LOCATION_TILES)
    except ValueError as exc:
        gateway.close()
        return _fail(f"tokens: {exc}")
    # One uvicorn server per port (separate connection quotas): filling the public door does not give Diego a 503.
    # Only Diego's runs the lifespan (prewarms and closes the gateway). Shutdown deadline (5 s) < TimeoutStopSec
    # (20 s); deadline to receive headers (header_deadline_protocol) on both. Signals: handled by _run.
    servers = [_uvicorn_server(app, args.host, args.port, sock=sockets[0], proxy_headers=False, limit_concurrency=64)]
    if args.family_port is not None:
        servers.append(_uvicorn_server(app, args.host, args.family_port, sock=sockets[1], proxy_headers=False,
                                       limit_concurrency=FAMILY_DOOR_CONNECTIONS, lifespan="off"))
    signalled = asyncio.run(_run(servers, None))
    return 0 if signalled else 1


if __name__ == "__main__":
    raise SystemExit(main())
