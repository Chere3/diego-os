"""API HTTP de solo lectura de Diego OS.

- Escucha SOLO en loopback (127.0.0.1 por omisión). Se rehúsa a arrancar en otra interfaz: la
  exposición al tailnet, si se aprueba, la hace `tailscale serve` hacia localhost (G5), nunca este proceso.
- Todo endpoint (salvo /healthz, que no revela nada) exige `Authorization: Bearer <api_token>`.
  El token sale de 1Password al arrancar y vive solo en memoria.
- Solo GET. La base se abre con el rol dos_reader en transacciones de solo lectura.
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import date, datetime
from pathlib import Path
from typing import Any

import psycopg
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import config, db, queries
from .secrets import op_read

DEFAULT_PORT = 18794
UI_DIR = Path(__file__).with_name("ui")
# La UI no carga nada de terceros: solo sus propios archivos.
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")


def _today() -> date:
    return datetime.now(config.TZ).date()


def create_app(*, token: str, reader_conninfo: str) -> FastAPI:
    if len(token) < 32:
        raise ValueError("API token too short")
    app = FastAPI(title="Diego OS", version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None)

    @contextmanager
    def reader() -> Iterator[psycopg.Connection]:
        with psycopg.connect(reader_conninfo) as conn:
            yield conn

    def require_token(request: Request) -> None:
        header = request.headers.get("authorization", "")
        scheme, _, supplied = header.partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(supplied.encode(), token.encode()):
            raise HTTPException(status_code=401, detail="unauthorized", headers={"WWW-Authenticate": "Bearer"})

    @app.middleware("http")
    async def harden(request: Request, call_next: Callable[..., Any]):
        if request.method not in ("GET", "HEAD"):
            return JSONResponse({"detail": "read-only API"}, status_code=405)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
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
               include_deleted: bool = False) -> dict[str, Any]:
        with reader() as conn:
            return queries.query_events(conn, domain=domain, type=type, source=source, since=since, until=until,
                                        limit=limit, cursor=cursor, include_deleted=include_deleted)

    @router.get("/timeline/{day}")
    def timeline(day: date) -> dict[str, Any]:
        with reader() as conn:
            return queries.timeline(conn, day)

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

    @router.get("/monthly-cards")
    def monthly_cards() -> dict[str, Any]:
        with reader() as conn:
            rows = conn.execute("SELECT to_char(month, 'YYYY-MM') FROM monthly_cards ORDER BY month DESC").fetchall()
        return {"months": [r[0] for r in rows]}

    # Mismas rutas en /api (clientes locales) y /os/api (la UI, servida bajo /os detrás de tailscale serve).
    app.include_router(router, prefix="/api")
    app.include_router(router, prefix="/os/api")
    if UI_DIR.is_dir():
        # Bajo /os (acceso directo) y en la raíz (si `tailscale serve --set-path /os` quita el prefijo).
        # La página usa rutas absolutas /os/…, así que funciona de las dos formas.
        app.mount("/os", StaticFiles(directory=UI_DIR, html=True), name="ui")
        app.mount("/", StaticFiles(directory=UI_DIR, html=True), name="ui-root")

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
    args = parser.parse_args(argv)
    if not _loopback(args.host):
        parser.error("refusing to listen on a non-loopback address (use tailscale serve → localhost)")
    app = create_app(token=op_read(config.OP_REF_API_TOKEN), reader_conninfo=db.conninfo("dos_reader"))
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning", access_log=False,
                server_header=False, proxy_headers=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
