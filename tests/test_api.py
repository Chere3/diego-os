from __future__ import annotations

import os
import secrets

import psycopg
import pytest
from fastapi.testclient import TestClient

from diego_os import api, db
from tests.seed import seed

TOKEN = secrets.token_urlsafe(32)


@pytest.fixture()
def client(dsns):
    seed()
    app = api.create_app(token=TOKEN, reader_conninfo=db.conninfo("dos_reader"))
    with TestClient(app) as c:
        c.headers["Authorization"] = f"Bearer {TOKEN}"
        yield c


def test_auth_required_and_compared_safely(client):
    anon = TestClient(client.app)
    assert anon.get("/healthz").json() == {"status": "ok"}
    assert anon.get("/api/events").status_code == 401
    assert anon.get("/api/events", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert anon.get("/api/events", headers={"Authorization": f"Basic {TOKEN}"}).status_code == 401


def test_only_get_is_accepted(client):
    for method in ("post", "put", "patch", "delete"):
        assert getattr(client, method)("/api/events").status_code == 405


def test_short_token_is_refused(dsns):
    with pytest.raises(ValueError):
        api.create_app(token="short", reader_conninfo="")


def test_events_filters_pagination_and_deleted(client):
    r = client.get("/api/events", params={"domain": "finanzas"}).json()
    assert [e["source_id"] for e in r["events"]] == ["t1"]          # t-del excluido
    r = client.get("/api/events", params={"domain": "finanzas", "include_deleted": "true"}).json()
    assert {e["source_id"] for e in r["events"]} == {"t1", "t-del"}
    page1 = client.get("/api/events", params={"source": "fitbit", "limit": 2}).json()
    page2 = client.get("/api/events", params={"source": "fitbit", "limit": 2, "cursor": page1["next_cursor"]}).json()
    ids = [e["id"] for e in page1["events"] + page2["events"]]
    assert len(ids) == 4 == len(set(ids)) and page2["next_cursor"] is None
    r = client.get("/api/events", params={"type": "steps_day", "since": "2026-11-15", "until": "2026-11-15"}).json()
    assert [e["data"]["steps"] for e in r["events"]] == [3000]
    assert client.get("/api/events", params={"domain": "nope"}).status_code == 400
    assert client.get("/api/events", params={"limit": 501}).status_code == 422
    assert client.get("/api/events", params={"cursor": "garbage"}).status_code == 400


def test_headers(client):
    r = client.get("/api/sources")
    assert r.headers["cache-control"] == "no-store" and "server" not in r.headers


def test_sources_marks_stale(client):
    status = {s["source"]: s["status"] for s in client.get("/api/sources").json()["sources"]}
    assert status == {"fitbit": "stale", "diego_money": "never_run", "tenaz": "never_run",
                      **{s: "never_run" for s in ("diego_money_balances", "oralb", "kasa_energy", "smart_wake",
                                                  "bedroom_ops", "hidro", "career_ops", "linkedin",
                                                  "whatsapp_bot", "cuadra", "uag_canvas")},
                      "tivra": "disabled"}


def test_timeline_includes_sleep_by_wake_day(client):
    r = client.get("/api/timeline/2026-11-15").json()
    salud = {(e["type"], e["source_id"]) for e in r["domains"]["salud"]}
    assert ("sleep_session", "s1") in salud and ("steps_day", "2026-11-15") in salud
    assert [e["source_id"] for e in r["domains"]["finanzas"]] == ["t1"]


def test_sleep_vs_tenaz_without_tenaz(client):
    r = client.get("/api/cross/sleep-vs-tenaz", params={"since": "2026-11-14", "until": "2026-11-15"}).json()
    assert r["tenaz_connected"] is False
    day = {d["date"]: d for d in r["days"]}
    assert day["2026-11-15"]["sleep"]["minutes_asleep"] == 401      # la siesta no cuenta
    assert day["2026-11-14"]["sleep"] is None and day["2026-11-15"]["tenaz"] is None
    assert client.get("/api/cross/sleep-vs-tenaz", params={"since": "2024-01-01", "until": "2026-01-01"}).status_code == 400


def test_monthly_card_missing_is_404(client):
    assert client.get("/api/monthly-card/2026-10").status_code == 404
    assert client.get("/api/monthly-card/oct").status_code == 400


def test_reader_session_is_read_only_even_if_grants_were_wrong(dsns):
    with psycopg.connect(db.conninfo("dos_reader")) as conn, pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
        conn.execute("CREATE TEMP TABLE x (a int)")


def test_refuses_non_loopback_host(monkeypatch):
    with pytest.raises(SystemExit):
        api.main(["--host", "0.0.0.0"])
    with pytest.raises(SystemExit):
        api.main(["--host", "100.100.10.1"])
    assert api._loopback("127.0.0.1") and api._loopback("::1")
    assert os.environ.get("DIEGO_OS_API_TOKEN") is None


def test_ui_is_served_with_strict_csp(client):
    import re

    anon = TestClient(client.app)
    page = anon.get("/os/")
    assert page.status_code == 200 and "<title>Diego OS</title>" in page.text
    csp = page.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "frame-ancestors 'self'" in csp
    assert "<script>" not in page.text and not re.search(r"<script(?![^>]*\bsrc=)", page.text)  # sin scripts en línea
    assets = re.findall(r'(?:src|href)="(/os/assets/[^"]+)"', page.text)
    assert assets and all(a.startswith("/os/assets/") for a in assets)
    for asset in assets:
        assert anon.get(asset).status_code == 200
        assert anon.get(asset.removeprefix("/os")).status_code == 200      # por si el proxy quita /os
    assert anon.get("/os", follow_redirects=False).headers["location"] == "/os/"
    assert anon.get("/os/api/sources").status_code == 401          # la UI no abre la API sin token
    assert client.get("/os/api/sources").status_code == 200
    assert anon.get("/").status_code == 200
    assert anon.get("/api/sources").status_code == 401 and anon.get("/healthz").json() == {"status": "ok"}


def test_ui_source_never_injects_html():
    from pathlib import Path

    web = Path(api.__file__).parents[2] / "web" / "src"
    sources = [p.read_text() for p in web.rglob("*.ts*")]
    assert sources, "web/src not found"
    for text in sources:
        for bad in ("dangerouslySetInnerHTML", "innerHTML", "insertAdjacentHTML", "eval(", "new Function"):
            assert bad not in text
        assert "https://" not in text and "http://" not in text


def test_health_daily_marks_missing_days_as_null(client):
    r = client.get("/api/salud/daily", params={"since": "2026-11-13", "until": "2026-11-15"}).json()
    days = {d["date"]: d for d in r["days"]}
    assert days["2026-11-13"]["steps"] is None and days["2026-11-14"]["steps"] == 9000
    assert days["2026-11-15"]["sleep_minutes"] == 401 and days["2026-11-15"]["wake"] == "06:47"   # sin la siesta
    assert client.get("/api/salud/daily", params={"since": "2025-01-01", "until": "2026-11-15"}).status_code == 400


def test_finance_monthly_sums_minor_units(client):
    from datetime import date

    from diego_os import queries
    from diego_os.adapters.base import Event, RunStats, upsert_events
    from diego_os.adapters.fitbit import day_start

    extra = [Event("diego_money", "finanzas", "transaction", "t-own", day_start(date(2026, 11, 14)),
                   {"amount_minor": -900000, "currency": "MXN", "category": "Own account", "category_type": "transfer"}),
             Event("diego_money", "finanzas", "transaction", "t-sav", day_start(date(2026, 11, 14)),
                   {"amount_minor": -50000, "currency": "MXN", "category": "Savings", "category_type": "savings"})]
    with db.connect("dos_writer") as conn, conn.transaction():
        upsert_events(conn, extra, RunStats(), {})

    with psycopg.connect(db.conninfo("dos_reader")) as conn:
        r = queries.finance_monthly(conn, 2, today=__import__("datetime").date(2026, 11, 20))
    nov = {m["month"]: m for m in r["months"]}["2026-11"]
    assert nov["expenses_minor"] == 53350 and nov["transactions"] == 3          # el borrado no cuenta
    assert nov["by_category"] == {"Sin categoría": 53350}                      # transferencia y ahorro fuera
    assert nov["transfers_minor"] == 900000 and nov["savings_investment_minor"] == 50000
    assert r["last_transaction_date"] == "2026-11-15"
    assert client.get("/api/finanzas/monthly", params={"months": 30}).status_code == 422
