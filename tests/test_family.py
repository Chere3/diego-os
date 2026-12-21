"""Family view: another token, same API, and the censored category/budget folded into "Personal" on the server."""

from __future__ import annotations

import copy
import secrets
from datetime import date

import pytest
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient

from diego_os import api, db, family
from diego_os.api_live import LiveHub
from tests.seed import seed
from tests.test_api_live import FakeGateway, _result

OWNER = secrets.token_urlsafe(32)
FAMILY = secrets.token_urlsafe(32)
SECRET_WORDS = ("hidden", "reservado", "private products", "SECRET-LABEL", "SECRET-MERCHANT", "cat-x", "bud-x", "per-x")

RULES = family.Rules.build(ids=["cat-x", "bud-x"], phrases=["Hidden and private products", "reservado"])
TXN = {"amount_minor": -38820, "currency": "MXN", "category": "Hidden and private products", "category_id": "cat-x",
       "category_type": "expense", "description": "SECRET-MERCHANT", "labels": ["SECRET-LABEL"],
       "account": "BBVA TDD", "account_id": "acc-1", "creditor_name": "SECRET-MERCHANT",
       "charge_match": {"rule": "v1", "statement_line": "per-x"}}
BUDGET = {"budget": "Reservado (480 = fixture)", "budget_id": "bud-x", "period_id": "per-x",
          "allocated_minor": 48000, "spent_minor": 0, "currency": "MXN"}


def leaks(body: str) -> list[str]:
    low = body.casefold()
    return [w for w in SECRET_WORDS if w.casefold() in low]


def test_censor_keeps_only_an_allowlist_of_a_censored_transaction():
    original = copy.deepcopy(TXN)
    out = RULES.censor(TXN)
    assert TXN == original                                   # does not mutate
    assert out == {"amount_minor": -38820, "currency": "MXN", "category": "Personal", "category_type": "expense",
                   "description": "Personal", "account": "BBVA TDD"}   # the amount still counts; nothing else goes out
    by_id = RULES.censor({"category": "Renamed later", "category_id": "CAT-X", "merchant_name": "SECRET-MERCHANT"})
    assert by_id == {"category": "Personal"}                 # by id: survives a rename


def test_censor_event_wrapper_loses_source_id_but_keeps_its_own_id():
    event = {"id": "ev-1", "source": "diego_money_balances", "source_id": "bud-x:per-x", "data": BUDGET}
    out = RULES.censor(event)
    assert out["id"] == "ev-1" and "source_id" not in out
    assert out["data"] == {"budget": "Personal", "allocated_minor": 48000, "spent_minor": 0, "currency": "MXN"}
    other = {"id": "ev-2", "source_id": "t1", "data": {"category": "Food", "category_id": "c1"}}
    assert RULES.censor(other) == other                      # the rest untouched


def test_censor_matches_variants_and_whole_words_only():
    for text in ("Hidden & private products", "hidden  AND private-products", "Hidden\u200b and private products",
                 "\uff32\uff45\uff53\uff45\uff52\uff56\uff41\uff44\uff4f (480)", "error: presupuesto Reservado (480) excedido"):
        assert RULES.censor(text) == "Personal", text
    for text in ("Hiddenness", "Reservados mayores", "private products", "Ocio"):
        assert RULES.censor(text) == text, text


def test_censor_merges_maps_and_nested_shapes():
    by_category = {"Food": 500, "Hidden and private products": 300, "Personal": 250, "Fun": 100}
    assert list(RULES.censor(by_category).items()) == [("Personal", 550), ("Food", 500), ("Fun", 100)]
    rows = {"Personal": {"total": 100, "count": 1}, "Hidden and private products": {"total": 388, "count": 2, "category_id": "cat-x"}}
    assert RULES.censor(rows) == {"Personal": {"total": 488, "count": 3}}
    nested = {"budgets": [{"budget_id": "bud-x", "budget_period_id": "per-x", "name": "Reservado (480)", "spent": 0}],
              "category": {"name": "Hidden and private products", "id": "cat-x"}, "description": "SECRET-MERCHANT"}
    assert RULES.censor(nested) == {"category": {"name": "Personal"}, "description": "Personal"}
    assert RULES.censor({"budgets": nested["budgets"]}) == {"budgets": [{"name": "Personal", "spent": 0}]}
    assert RULES.censor(["Hiddenness", 3, None, True]) == ["Hiddenness", 3, None, True]
    with pytest.raises(ValueError):
        RULES.censor_json_bytes(b"<html>")


def test_rules_file_is_strict(tmp_path):
    good = tmp_path / "family.toml"
    good.write_text('[censor]\nids = ["cat-x"]\nphrases = ["Hidden and private products"]\n')
    assert family.load_rules(good).censored("HIDDEN & PRIVATE PRODUCTS")
    for bad in ('[censor]\nids = []\nphrases = []\n', '[censor]\nids = "cat-x"\n', '[censor]\nphrases = [""]\n',
                '[censor]\nids = ["x"]\nextra = 1\n', 'ids = ["x"]\n', "not toml ["):
        good.write_text(bad)
        with pytest.raises(ValueError):
            family.load_rules(good)
    with pytest.raises(ValueError):
        family.load_rules(tmp_path / "missing.toml")


def test_family_token_must_differ_and_be_long(dsns):
    for bad in (OWNER, "short", "ñ" * 40, "a b" * 20):
        with pytest.raises(ValueError):
            api.create_app(token=OWNER, reader_conninfo="", family_token=bad, family_rules=RULES)
    with pytest.raises(ValueError):                           # token without rules: no
        api.create_app(token=OWNER, reader_conninfo="", family_token=FAMILY)


@pytest.fixture()
def clients(dsns):
    from diego_os.adapters.base import Event, RunStats, upsert_events
    from diego_os.adapters.fitbit import day_start

    seed()
    extra = [Event("diego_money", "finanzas", "transaction", "t-x", day_start(date(2026, 11, 15)), TXN),
             Event("diego_money_balances", "finanzas", "budget_status", "bud-x:per-x", day_start(date(2026, 11, 15)),
                   BUDGET),
             Event("tivra", "atencion", "attention_day", "2026-11-15", day_start(date(2026, 11, 15)),
                   {"screen_minutes": 111, "minutes_by_category": {"SECRET-ATTENTION": 5}})]
    with db.connect("dos_writer") as conn, conn.transaction():
        upsert_events(conn, extra, RunStats(), {})
    cashflow = {"summary": {"current": {"budgets": [{"budget_id": "bud-x", "budget_period_id": "per-x",
                                                     "name": BUDGET["budget"], "allocated": 480, "spent": 0}]}}}
    gw = FakeGateway({"money.get_cashflow": _result(cashflow),
                      "money.spending_by_category": _result({"categories": [{"category": "Hidden and private products",
                                                                             "category_id": "cat-x", "total": 388}]})})
    app = api.create_app(token=OWNER, reader_conninfo=db.conninfo("dos_reader"), family_token=FAMILY,
                         family_rules=RULES, live=LiveHub(gw, today=lambda: date(2026, 11, 20)))

    def plain() -> PlainTextResponse:                         # only to check that non-JSON is withheld
        return PlainTextResponse("Hidden and private products SECRET-MERCHANT")

    app.add_api_route("/api/zz-plain", plain)
    app.router.routes.insert(0, app.router.routes.pop())    # before the UI mounts

    with TestClient(app) as owner, TestClient(app) as fam:
        owner.headers["Authorization"] = f"Bearer {OWNER}"
        fam.headers["Authorization"] = f"Bearer {FAMILY}"
        yield owner, fam, gw


PATHS = ["/api/events?source=diego_money", "/os/api/events?domain=finanzas", "/api/timeline/2026-11-15",
         "/api/finanzas/monthly?months=2", "/api/live/money_cashflow", "/os/api/live/money_spending", "/api/sources"]


def test_family_sees_everything_but_the_censored_category(clients, monkeypatch):
    from diego_os import queries

    owner, fam, gw = clients
    real = queries.finance_monthly
    monkeypatch.setattr(queries, "finance_monthly", lambda conn, months, today=None: real(conn, months,
                                                                                            today=date(2026, 11, 20)))
    assert fam.get("/api/live/money_savings").status_code == 200         # first read: made by the family
    for path in PATHS:
        mine, theirs = owner.get(path), fam.get(path)
        assert mine.status_code == theirs.status_code == 200, path
        assert theirs.headers["cache-control"] == "no-store"
        assert leaks(theirs.text) == [], path
    assert leaks(owner.get("/api/events?source=diego_money").text)          # Diego sees it as is
    nov = {m["month"]: m for m in fam.get("/api/finanzas/monthly?months=2").json()["months"]}["2026-11"]
    assert nov["by_category"] == {"Sin categoría": 53350, "Personal": 38820}  # counted in totals, under another name
    assert nov["expenses_minor"] == 53350 + 38820
    txn = next(e for e in fam.get("/api/events?source=diego_money").json()["events"] if e["data"].get("category"))
    assert txn["data"]["category"] == "Personal" and "source_id" not in txn
    assert set(txn["data"]) == {"amount_minor", "currency", "category", "category_type", "description", "account"}
    assert {c for _n, _a, c in gw.calls} == {"dashboard", "family"}         # the audit log tells the roles apart
    assert ("money.get_monthly_savings", {}, "family") in gw.calls


ATTENTION_PATHS = ["/api/events?domain=atencion", "/api/events?source=tivra", "/os/api/events?type=attention_day",
                   "/api/events?limit=500", "/api/timeline/2026-11-15", "/api/sources"]


def test_family_never_sees_tivra_history_in_any_route(clients):
    """The attention history (domain atencion, source tivra) is Diego's alone: not as an event, not in the day's
    timeline, not as a source row. Diego sees it."""
    owner, fam, _gw = clients
    assert "SECRET-ATTENTION" in owner.get("/api/events?domain=atencion").text
    assert "attention_day" in owner.get("/api/events?source=tivra").text
    assert any(r["source"] == "tivra" for r in owner.get("/api/sources").json()["sources"])
    for path in ATTENTION_PATHS:
        theirs = fam.get(path)
        assert theirs.status_code == 200, path
        text = theirs.text.casefold()
        assert "secret-attention" not in text and "attention_day" not in text and "atencion" not in text, path
        assert '"tivra"' not in text, path
    assert fam.get("/api/events?domain=atencion").json()["events"] == []


def test_censor_drops_hidden_domain_and_source_at_any_depth():
    rules = family.Rules.build(ids=["cat-x"], phrases=[])
    event = {"id": "e1", "domain": "atencion", "source": "tivra", "type": "attention_day", "data": {"screen_minutes": 5}}
    kept = {"id": "e2", "domain": "salud", "source": "fitbit", "type": "steps_day", "data": {"steps": 3}}
    out = rules.censor({"events": [event, kept], "domains": {"atencion": [event], "salud": [kept]},
                        "sources": [{"source": "tivra", "status": "ok"}, {"source": "fitbit", "status": "ok"}],
                        "names": ["Atencion", "salud"], "one": event})
    assert out == {"events": [kept], "domains": {"salud": [kept]}, "sources": [{"source": "fitbit", "status": "ok"}],
                   "names": ["salud"], "one": {}}
    assert rules.censor(event) == {}


def test_family_never_gets_a_non_json_body(clients):
    owner, fam, _gw = clients
    assert owner.get("/api/zz-plain").text.startswith("Hidden")
    r = fam.get("/api/zz-plain")
    assert r.status_code == 502 and r.json() == {"detail": "withheld"} and leaks(r.text) == []


def test_without_family_token_the_family_is_out(dsns):
    app = api.create_app(token=OWNER, reader_conninfo="")
    with TestClient(app) as c:
        assert c.get("/api/sources", headers={"Authorization": f"Bearer {FAMILY}"}).status_code == 401


def test_family_access_fails_closed_without_taking_the_api_down(tmp_path, monkeypatch):
    from diego_os import config
    from diego_os.secrets import SecretUnavailable

    rules = tmp_path / "family.toml"
    rules.write_text('[censor]\nids = ["cat-x"]\n')
    rules.chmod(0o600)
    monkeypatch.setattr(config, "FAMILY_RULES", rules)
    monkeypatch.setattr(config, "FAMILY_TOKEN_FILE", tmp_path / "no-token-file")

    def reader(value):
        def read(ref):
            if isinstance(value, BaseException):
                raise value
            return value
        return read

    monkeypatch.setattr(api, "op_read", reader(FAMILY))
    token, got = api._family_access(OWNER)
    assert token == FAMILY and got is not None and got.censored("CAT-X")
    for value in (SecretUnavailable("no field"), "short", OWNER, "ñ" * 40):
        monkeypatch.setattr(api, "op_read", reader(value))
        assert api._family_access(OWNER) == (None, None)
    monkeypatch.setattr(api, "op_read", reader(FAMILY))
    rules.chmod(0o666)                                      # anyone could change what is censored
    assert api._family_access(OWNER) == (None, None)
    rules.unlink()
    assert api._family_access(OWNER) == (None, None)


def test_family_token_file_is_the_fallback_and_must_be_private(tmp_path, monkeypatch):
    from diego_os import config
    from diego_os.secrets import SecretUnavailable

    rules = tmp_path / "family.toml"
    rules.write_text('[censor]\nids = ["cat-x"]\n')
    rules.chmod(0o600)
    token_file = tmp_path / "family-token"
    token_file.write_text(FAMILY + "\n")
    monkeypatch.setattr(config, "FAMILY_RULES", rules)
    monkeypatch.setattr(config, "FAMILY_TOKEN_FILE", token_file)

    def no_op(ref):
        raise SecretUnavailable("no field")

    monkeypatch.setattr(api, "op_read", no_op)
    token_file.chmod(0o600)
    assert api._family_access(OWNER)[0] == FAMILY
    for mode in (0o640, 0o604, 0o620):
        token_file.chmod(mode)
        assert api._family_access(OWNER) == (None, None), oct(mode)
    token_file.chmod(0o600)
    token_file.write_text(OWNER)                             # same as Diego's: out
    assert api._family_access(OWNER) == (None, None)
    token_file.unlink()
    assert api._family_access(OWNER) == (None, None)


def test_family_door_refuses_the_owner_token_and_is_capped(dsns, monkeypatch):
    """On the family door (the one facing the internet) only the family token gets in, with a per-minute cap."""
    seed()
    app = api.create_app(token=OWNER, reader_conninfo=db.conninfo("dos_reader"), family_token=FAMILY,
                         family_rules=RULES, family_port=18797)
    door = TestClient(app, base_url="http://127.0.0.1:18797")
    inside = TestClient(app, base_url="http://127.0.0.1:18794")
    with door, inside:
        def get(client, token, path="/os/api/sources"):
            return client.get(path, headers={"Authorization": f"Bearer {token}"})
        assert get(door, OWNER).status_code == 401                 # Diego's is not valid on the public door
        r = get(door, FAMILY)
        assert r.status_code == 200 and r.headers["x-robots-tag"] == "noindex, nofollow"
        assert get(inside, OWNER).status_code == 200 and "x-robots-tag" not in get(inside, OWNER).headers
        assert get(inside, FAMILY).status_code == 200
        assert door.get("/os/").status_code == 200                 # the page (no data) does load
        monkeypatch.setattr(api, "FAMILY_DOOR_PER_MINUTE", 0)
    app = api.create_app(token=OWNER, reader_conninfo=db.conninfo("dos_reader"), family_token=FAMILY,
                         family_rules=RULES, family_port=18797)
    with TestClient(app, base_url="http://127.0.0.1:18797") as door2:
        r = door2.get("/os/api/sources", headers={"Authorization": f"Bearer {FAMILY}"})
        assert r.status_code == 429 and r.headers["retry-after"] == "60"
    with TestClient(app, base_url="http://127.0.0.1:18794") as inside2:  # the cap applies only to the door
        assert inside2.get("/os/api/sources", headers={"Authorization": f"Bearer {OWNER}"}).status_code == 200


def test_anonymous_flood_does_not_lock_out_the_family(dsns, monkeypatch):
    seed()
    monkeypatch.setattr(api, "ANON_DOOR_PER_MINUTE", 3)
    app = api.create_app(token=OWNER, reader_conninfo=db.conninfo("dos_reader"), family_token=FAMILY,
                         family_rules=RULES, family_port=18797)
    with TestClient(app, base_url="http://127.0.0.1:18797") as door:
        codes = [door.get("/os/api/sources").status_code for _ in range(5)]
        assert codes == [401, 401, 401, 429, 429]
        assert door.get("/healthz").status_code == 429            # all anonymous traffic shares its quota
        assert door.get("/os/api/sources", headers={"Authorization": f"Bearer {FAMILY}"}).status_code == 200
        r = door.options("/os/api/sources")                        # the 405 also carries the headers
        assert r.status_code == 405 and r.headers["x-robots-tag"] == "noindex, nofollow"
        assert r.headers["cache-control"] == "no-store" and "content-security-policy" in r.headers


def test_family_token_must_fit_the_link():
    assert api.family_token_problem("a" * 31, OWNER)
    assert api.family_token_problem("a" * 40 + "+", OWNER)          # the link (#k=) only carries A-Za-z0-9_-
    assert api.family_token_problem(FAMILY, OWNER) is None


def test_family_port_needs_gateway_and_its_own_port():
    for argv in (["--family-port", "18797"], ["--gateway", "x.toml", "--port", "18797", "--family-port", "18797"]):
        with pytest.raises(SystemExit):
            api.main(argv)


def test_family_pagination_never_hints_at_hidden_rows(clients):
    """next_cursor used to survive censoring: following it listed the days that have a Tivra row. Now the hidden rows
    are excluded in SQL, so the family's pages and cursors are exactly as if they did not exist."""
    owner, fam, _gw = clients
    every = owner.get("/api/events?limit=500").json()["events"]
    assert any(e["source"] == "tivra" for e in every)
    seen, cursor = [], None
    for _ in range(60):
        r = fam.get("/api/events?limit=1" + (f"&cursor={cursor}" if cursor else "")).json()
        seen += r["events"]
        cursor = r["next_cursor"]
        if cursor is None:
            break
    assert cursor is None and len(seen) == len([e for e in every if e["source"] != "tivra"])
    assert all(e["source"] != "tivra" and e["domain"] != "atencion" for e in seen)
    assert fam.get("/api/events?source=tivra&limit=1").json() == {"events": [], "next_cursor": None}
    assert "atencion" not in fam.get("/api/timeline/2026-11-15").json()["domains"]
