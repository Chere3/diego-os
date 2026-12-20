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
    assert [e["source_id"] for e in r["events"]] == ["t1"]          # t-del excluded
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
    health = {(e["type"], e["source_id"]) for e in r["domains"]["salud"]}
    assert ("sleep_session", "s1") in health and ("steps_day", "2026-11-15") in health
    assert [e["source_id"] for e in r["domains"]["finanzas"]] == ["t1"]


def test_sleep_vs_tenaz_without_tenaz(client):
    r = client.get("/api/cross/sleep-vs-tenaz", params={"since": "2026-11-14", "until": "2026-11-15"}).json()
    assert r["tenaz_connected"] is False
    day = {d["date"]: d for d in r["days"]}
    assert day["2026-11-15"]["sleep"]["minutes_asleep"] == 401      # the nap does not count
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
    assert "<script>" not in page.text and not re.search(r"<script(?![^>]*\bsrc=)", page.text)  # no inline scripts
    assets = re.findall(r'(?:src|href)="(/os/assets/[^"]+)"', page.text)
    assert assets and all(a.startswith("/os/assets/") for a in assets)
    for asset in assets:
        assert anon.get(asset).status_code == 200
        assert anon.get(asset.removeprefix("/os")).status_code == 200      # in case the proxy strips /os
    assert anon.get("/os", follow_redirects=False).headers["location"] == "/os/"
    assert anon.get("/os/api/sources").status_code == 401          # the UI does not open the API without a token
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
    assert days["2026-11-15"]["sleep_minutes"] == 401 and days["2026-11-15"]["wake"] == "06:47"   # without the nap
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
    assert nov["expenses_minor"] == 53350 and nov["transactions"] == 3          # the deleted one does not count
    assert nov["by_category"] == {"Sin categoría": 53350}                      # transfer and savings left out
    assert nov["transfers_minor"] == 900000 and nov["savings_investment_minor"] == 50000
    assert r["last_transaction_date"] == "2026-11-15"
    assert client.get("/api/finanzas/monthly", params={"months": 30}).status_code == 422


def test_dashboard_history_endpoints(client):
    from datetime import UTC, datetime

    from diego_os.adapters.base import Event, RunStats, upsert_events

    def review(n: int, rating: int | None, ms: int | None) -> Event:
        data: dict = {"card_id": f"c{n}", "state_after": "review"}
        if rating is not None:
            data["rating"] = rating
        if ms is not None:
            data["duration_ms"] = ms
        return Event("tenaz", "aprendizaje", "tenaz_review", str(n), datetime(2026, 11, 14, 18, n, tzinfo=UTC), data)

    with db.connect("dos_writer") as conn, conn.transaction():
        upsert_events(conn, [review(1, 1, 60000), review(2, 3, 30000), review(3, 3, None), review(4, None, 6000)],
                      RunStats(), {})
    r = client.get("/api/aprendizaje/tenaz-daily", params={"since": "2026-11-13", "until": "2026-11-14"}).json()
    days = {d["date"]: d for d in r["days"]}
    assert days["2026-11-13"]["reviews"] is None and days["2026-11-13"]["minutes"] is None   # ausente ≠ cero
    assert days["2026-11-14"] == {"date": "2026-11-14", "reviews": 4, "again": 1, "hard": 0, "good": 2, "easy": 0,
                                  "minutes": None, "timed_reviews": 3, "minutes_timed": 1.6}   # one without duration
    assert "card_id" not in str(r)
    assert client.get("/api/aprendizaje/tenaz-daily", params={"since": "2025-01-01",
                                                              "until": "2026-11-14"}).status_code == 400

    debt = client.get("/api/finanzas/debt", params={"since": "2026-11-13", "until": "2026-11-14"}).json()
    assert [d["total_debt_minor"] for d in debt["days"]] == [None, None]
    assert client.get("/api/finanzas/debt", params={"since": "2026-11-14", "until": "2026-11-13"}).status_code == 400

    assert client.get("/api/hogar/energy", params={"since": "2026-11-13", "resolution": "year"}).status_code == 400
    assert client.get("/api/hogar/energy", params={"since": "2026-11-13", "until": "2026-11-14",
                                                   "resolution": "day"}).status_code == 200

    uag = client.get("/api/aprendizaje/uag").json()
    assert uag["activities"] == [] and "summary" in uag
    assert client.get("/api/aprendizaje/uag", params={"status": "drop"}).status_code == 400


def test_ui_assets_are_cached_and_precompressed(tmp_path, monkeypatch):
    """Hashed files: cached for a year and the .br/.gz copy if the browser accepts it. HTML, API and the rest: no-store."""
    import gzip

    ui = tmp_path / "ui"
    (ui / "assets").mkdir(parents=True)
    (ui / "index.html").write_text("<!doctype html><title>Diego OS</title>")
    js = b"console.log('diego os');" * 200
    (ui / "assets" / "index-AbCd12_-.js").write_bytes(js)
    (ui / "assets" / "index-AbCd12_-.js.gz").write_bytes(gzip.compress(js))
    (ui / "assets" / "index-AbCd12_-.js.br").write_bytes(b"pretend-brotli")
    (ui / "assets" / "geist-latin-wght-normal-BgDaEnEv.woff2").write_bytes(b"font")
    (ui / "assets" / "plain.js").write_bytes(b"1")
    (ui / "assets" / "link-ZZZZZZZZ.css.br").symlink_to(ui / "index.html")
    (ui / "assets" / "link-ZZZZZZZZ.css").write_text("a{}" * 500)
    monkeypatch.setattr(api, "UI_DIR", ui)
    app = api.create_app(token=TOKEN, reader_conninfo="")
    with TestClient(app) as anon:
        for prefix in ("/os", ""):
            asset = f"{prefix}/assets/index-AbCd12_-.js"
            br = anon.get(asset, headers={"Accept-Encoding": "gzip, br"})
            assert br.headers["content-encoding"] == "br" and br.content == b"pretend-brotli"
            assert br.headers["cache-control"] == api.ASSET_CACHE and br.headers["vary"] == "Accept-Encoding"
            assert br.headers["content-type"].startswith("text/javascript")
            gz = anon.get(asset, headers={"Accept-Encoding": "gzip, br;q=0"})
            assert gz.headers["content-encoding"] == "gzip" and gz.content == js  # httpx decompresses it
            plain = anon.get(asset, headers={"Accept-Encoding": "identity"})
            assert "content-encoding" not in plain.headers and plain.content == js
            assert plain.headers["cache-control"] == api.ASSET_CACHE
            again = anon.get(asset, headers={"Accept-Encoding": "br", "If-None-Match": br.headers["etag"]})
            assert again.status_code == 304 and again.headers["cache-control"] == api.ASSET_CACHE
        font = anon.get("/os/assets/geist-latin-wght-normal-BgDaEnEv.woff2")
        assert font.headers["cache-control"] == api.ASSET_CACHE and "content-encoding" not in font.headers
        # No hash in the name, the HTML, what does not exist and the API: nothing is cached.
        assert anon.get("/os/assets/plain.js").headers["cache-control"] == "no-store"
        assert anon.get("/os/").headers["cache-control"] == "no-store"
        missing = anon.get("/os/assets/index-ZZZZZZZZ.js")
        assert missing.status_code == 404 and missing.headers["cache-control"] == "no-store"
        assert anon.get("/os/api/sources").headers["cache-control"] == "no-store"
        # A .br copy that is a symlink is not served: the original goes out.
        css = anon.get("/os/assets/link-ZZZZZZZZ.css", headers={"Accept-Encoding": "br"})
        assert "content-encoding" not in css.headers and css.text == "a{}" * 500


def test_accepted_encodings_honours_q_zero():
    assert api._accepted_encodings("gzip, deflate, br, zstd") == {"gzip", "deflate", "br", "zstd"}
    assert api._accepted_encodings("br;q=0, gzip;q=0.8") == {"gzip"}
    assert api._accepted_encodings("BR ; q=0.0") == set()
    assert api._accepted_encodings("") == set()
