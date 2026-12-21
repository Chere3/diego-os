"""Dashboard live reads (api_live.LiveHub) with a fake gateway: allowlist, days, cache, rate cap and fail closed."""

from __future__ import annotations

import asyncio
import json
from datetime import date
from types import SimpleNamespace
from typing import Any

import pytest

from diego_os import api_live
from diego_os.api_live import LIVE, LiveError, LiveHub
from diego_os.gateway.store import AuditNotSealed

TODAY = date(2026, 12, 17)


def _result(payload: Any, *, error: bool = False, raw: str | None = None) -> Any:
    text = raw if raw is not None else json.dumps(payload)
    return SimpleNamespace(content=[SimpleNamespace(type="text", text=text)], structured_content=None, is_error=error)


class FakeGateway:
    def __init__(self, results: dict[str, Any] | None = None, *, sealed: bool = True,
                 owned: set[str] | None = None):
        self.results = results or {}
        self.calls: list[tuple[str, dict[str, Any], str | None]] = []
        self.audit = SimpleNamespace(sealed=sealed)
        self.owned = owned
        self.closed = False

    def owns(self, name: str) -> bool:
        return name in self.owned if self.owned is not None else True

    async def call_tool(self, name: str, arguments: dict[str, Any], *, client: str | None = None) -> Any:
        self.calls.append((name, arguments, client))
        await asyncio.sleep(0)
        value = self.results.get(name, _result({"ok": True}))
        if isinstance(value, BaseException):
            raise value
        return value

    async def ensure_discovered(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def hub(gateway: Any, clock: Clock | None = None, **kw: Any) -> LiveHub:
    return LiveHub(gateway, clock=clock or Clock(), today=lambda: TODAY, **kw)


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def _err(coro: Any) -> LiveError:
    with pytest.raises(LiveError) as info:
        run(coro)
    return info.value


def test_only_allowlisted_namespaces_and_no_message_sources():
    namespaces = {s.tool.partition(".")[0] for s in LIVE.values() if s.tool != "gateway_status"}
    assert namespaces <= set(api_live.LIVE_NAMESPACES)
    assert not namespaces & {"proton", "teams"}
    assert "proton" not in api_live.LIVE_NAMESPACES and "teams" not in api_live.LIVE_NAMESPACES
    assert api_live.OWNER_ONLY_NAMESPACES == {"tivra", "usage", "projects"} <= set(api_live.LIVE_NAMESPACES)
    # Owner only. Spans and minutes are read ONLY by the composed day summary (aggregates, never raw rows).
    assert {s.tool for s in LIVE.values() if s.namespace == "tivra"} == {
        "tivra.tivra_health", "tivra.tivra_adherence_day", "tivra.tivra_adherence_range", "tivra.tivra_blocks",
        "tivra.tivra_spans"}
    assert [k for k, s in LIVE.items() if s.tool == "tivra.tivra_spans"] == ["tivra_day"]
    assert LIVE["tivra_day"].compose is not None and LIVE["tivra_day"].needs_day


def test_tivra_is_owner_only_and_the_family_door_never_reaches_it():
    gw = FakeGateway()
    h = hub(gw)
    for key in ("tivra_health", "tivra_adherence_week"):
        assert _err(h.get(key, client="family")).code == "unknown_key"          # as if it did not exist
    assert _err(h.get("tivra_blocks", date(2026, 12, 16), client="family")).status == 404
    assert gw.calls == []
    run(h.get("tivra_health"))                                                   # Diego's role
    assert gw.calls == [("tivra.tivra_health", {}, "dashboard")]


def test_tivra_arguments_are_built_by_the_server():
    gw = FakeGateway()
    h = hub(gw)
    run(h.get("tivra_adherence_day", date(2026, 12, 16)))
    run(h.get("tivra_blocks", date(2026, 12, 16)))
    run(h.get("tivra_adherence_week"))
    assert gw.calls[0][:2] == ("tivra.tivra_adherence_day", {"date": "2026-12-16"})
    assert gw.calls[1][:2] == ("tivra.tivra_blocks", {"date": "2026-12-16"})
    assert gw.calls[2][:2] == ("tivra.tivra_adherence_range", {"from": "2026-12-11", "to": "2026-12-17"})
    assert _err(h.get("tivra_adherence_day")).code == "day_required"


@pytest.mark.parametrize("payload", [
    {"aviso": "x", "data": {"error": "no_derived_data"}},     # Tivra 0.3.x wraps its errors
    {"error": "no_derived_data"},
    {"aviso": "x", "data": {"error": "locked"}},
    {"error": "paused"},
])
def test_tivra_gaps_arrive_as_a_fixed_word_never_as_tivra_text(payload):
    word = payload.get("error") or payload["data"]["error"]
    for is_error in (True, False):
        gw = FakeGateway({"tivra.tivra_health": _result(payload, error=is_error)})
        out = run(hub(gw).get("tivra_health"))
        assert out["data"] == {"gap": word}


def test_tivra_other_errors_are_a_gap_in_the_source_not_a_word_from_tivra():
    gw = FakeGateway({"tivra.tivra_health": _result({"aviso": "x", "data": {"error": "SECRET text"}}, error=True)})
    assert _err(hub(gw).get("tivra_health")).code == "source_unavailable"
    gw = FakeGateway({"tivra.tivra_health": _result({"state": "unlocked", "database": "ok"})})
    assert run(hub(gw).get("tivra_health"))["data"] == {"state": "unlocked", "database": "ok"}


def test_unknown_key_and_gateway_off():
    assert _err(hub(FakeGateway()).get("money_raw_sql")).code == "unknown_key"
    assert _err(hub(None).get("kasa_realtime")).status == 503
    gw = FakeGateway(owned={"kasa.realtime"})
    assert _err(hub(gw).get("money_net_worth")).code == "gateway_off"   # namespace outside the restricted gateway
    assert gw.calls == []


def test_day_rules():
    gw = FakeGateway()
    h = hub(gw)
    assert _err(h.get("kasa_day")).code == "day_required"
    assert _err(h.get("kasa_realtime", date(2026, 12, 16))).code == "day_not_allowed"
    assert _err(h.get("smartlife_day", date(2026, 12, 18))).code == "day_out_of_range"    # future
    assert _err(h.get("smartlife_day", date(2026, 10, 1))).code == "day_out_of_range"     # > 40 days
    out = run(h.get("smartlife_day", date(2026, 12, 16)))
    assert gw.calls == [("smartlife.day", {"day": "2026-12-16"}, "dashboard")] and out["cached"] is False


def test_server_builds_the_arguments():
    gw = FakeGateway()
    h = hub(gw)
    run(h.get("money_net_worth"))
    run(h.get("money_cashflow"))
    run(h.get("oralb_sessions"))
    assert gw.calls[0][1] == {"from": "2026-01-01", "to": "2026-12-17", "granularity": "monthly"}
    assert gw.calls[1][1] == {"from": "2026-12-01", "to": "2026-12-17"}
    assert gw.calls[2][1] == {"limit": 25}


def test_cache_ttl_and_single_flight():
    gw = FakeGateway({"kasa.realtime": _result({"outlets": []})})
    clock = Clock()
    h = hub(gw, clock)

    async def burst() -> list[dict[str, Any]]:
        return list(await asyncio.gather(*(h.get("kasa_realtime") for _ in range(5))))

    outs = run(burst())
    assert len(gw.calls) == 1 and sum(not o["cached"] for o in outs) == 1
    assert outs[0]["data"] == {"outlets": []} and outs[0]["tool"] == "kasa.realtime"
    clock.now += LIVE["kasa_realtime"].ttl + 1
    run(h.get("kasa_realtime"))
    assert len(gw.calls) == 2


def test_rate_limit_counts_only_real_calls():
    gw = FakeGateway()
    clock = Clock()
    h = hub(gw, clock, per_minute=2)
    run(h.get("kasa_realtime"))
    run(h.get("kasa_realtime"))           # cache: does not count
    run(h.get("kasa_day", date(2026, 12, 16)))
    assert _err(h.get("kasa_day", date(2026, 12, 15))).status == 429
    clock.now += 61
    run(h.get("kasa_day", date(2026, 12, 15)))
    assert [c[0] for c in gw.calls] == ["kasa.realtime", "kasa.day", "kasa.day"]


def test_fail_closed_without_sealed_audit():
    gw = FakeGateway(sealed=False)
    assert _err(hub(gw).get("kasa_realtime")).code == "audit_unavailable"
    assert gw.calls == []
    gw = FakeGateway({"kasa.realtime": AuditNotSealed("x")})
    assert _err(hub(gw).get("kasa_realtime")).code == "audit_unavailable"


def test_remote_errors_are_gaps_and_cached_briefly():
    clock = Clock()
    gw = FakeGateway({"money.get_credit_card_usage": _result({"error": "source_unavailable"}, error=True),
                      "alexa.get_bedroom_state": RuntimeError("secret text from the remote")})
    h = hub(gw, clock)
    for key in ("money_card_usage", "alexa_bedroom"):
        err = _err(h.get(key))
        assert (err.status, err.code) == (503, "source_unavailable") and "secret" not in str(err)
        _err(h.get(key))
    assert len(gw.calls) == 2                       # the error was cached
    clock.now += api_live.ERROR_TTL_SECONDS + 1
    _err(h.get("money_card_usage"))
    assert len(gw.calls) == 3


def test_text_results_only_where_expected():
    gw = FakeGateway({"hermes.listar_jobs": _result(None, raw="id | nombre\nabc | Job"),
                      "hermes.estado_hermes": SimpleNamespace(content=[], is_error=False,
                                                              structured_content={"result": '{"health": "ok"}'}),
                      "oralb.oralb_status": SimpleNamespace(content=[], is_error=False,
                                                            structured_content={"result": "plain remote text"})})
    h = hub(gw)
    assert run(h.get("hermes_jobs"))["data"] == {"result": "id | nombre\nabc | Job"}
    assert run(h.get("hermes_status"))["data"] == {"health": "ok"}          # JSON text wrapped by the SDK
    err = _err(h.get("oralb_status"))                                        # bare text where JSON is expected
    assert err.code == "source_unavailable" and "plain" not in str(err)


def test_lists_and_blocks():
    one_block = _result(None, raw='{\n "a": 1\n}\n{"a": 2}')
    two_blocks = SimpleNamespace(content=[SimpleNamespace(text="12"), SimpleNamespace(text="34")],
                                 structured_content=None, is_error=False)
    gw = FakeGateway({"oralb.oralb_sessions": one_block, "money.get_monthly_savings": two_blocks})
    h = hub(gw)
    assert run(h.get("oralb_sessions"))["data"] == [{"a": 1}, {"a": 2}]
    assert run(h.get("money_savings"))["data"] == [12, 34]                  # never 1234
    assert api_live._parse_block('{"a": 1} trailing') is api_live._NOT_JSON


def test_error_shapes():
    gw = FakeGateway({
        "alexa.get_bedroom_state": _result({"error": None, "temperature": {"status": "unknown"}}),   # data
        "alexa.get_all_sensor_data": _result({"error": "source_unavailable", "namespace": "alexa"}),
        "oralb.oralb_sessions": _result(None, raw='{"a": [1, 2\n...[TRUNCATED: showed 1 of 9 chars.]'),
        "hermes.listar_jobs": _result(None, raw="x ...[TRUNCATED: showed 1 of 9 chars.]"),
    })
    h = hub(gw)
    assert run(h.get("alexa_bedroom"))["data"]["error"] is None
    assert _err(h.get("alexa_sensors")).code == "source_unavailable"
    assert _err(h.get("oralb_sessions")).code == "too_large"
    assert _err(h.get("hermes_jobs")).code == "too_large"


def test_rate_limit_is_per_namespace():
    gw = FakeGateway()
    clock = Clock()
    h = hub(gw, clock, per_minute=1)
    run(h.get("kasa_day", date(2026, 12, 16)))
    assert _err(h.get("kasa_day", date(2026, 12, 15))).status == 429      # same namespace: no quota left
    run(h.get("money_savings"))                                           # money keeps its own


def test_cache_and_locks_are_pruned():
    clock = Clock()
    h = hub(FakeGateway(), clock, per_minute=10_000)
    for n in range(api_live.MAX_DAY_BACK + 1):
        run(h.get("smartlife_day", date.fromordinal(TODAY.toordinal() - n)))
        clock.now += 400                                                  # expires before the next one
    for n in range(api_live.MAX_DAY_BACK + 1):
        run(h.get("kasa_day", date.fromordinal(TODAY.toordinal() - n)))
        clock.now += 400
    assert len(h._cache) <= api_live.PRUNE_ABOVE + 1 and len(h._locks) <= api_live.PRUNE_ABOVE + 1


def test_waiting_on_a_slow_call_times_out():
    class Slow(FakeGateway):
        async def call_tool(self, name, arguments, *, client=None):
            await asyncio.sleep(0.5)
            return _result({"ok": True})

    h = LiveHub(Slow(), today=lambda: TODAY, lock_wait=0.05)

    async def two() -> list[Any]:
        return await asyncio.gather(h.get("alexa_bedroom"), h.get("alexa_bedroom"), return_exceptions=True)

    first, second = run(two())
    assert first["data"] == {"ok": True}
    assert isinstance(second, LiveError) and second.code == "busy"


def test_api_endpoint_maps_errors(monkeypatch):
    from fastapi.testclient import TestClient

    from diego_os import api

    token = "t" * 40
    gw = FakeGateway({"kasa.realtime": _result({"outlets": [{"outlet": "Mac", "power_w": 12.6}]})})
    app = api.create_app(token=token, reader_conninfo="", live=LiveHub(gw, today=lambda: TODAY))
    with TestClient(app) as c:
        anon = c.get("/api/live/kasa_realtime")
        assert anon.status_code == 401 and gw.calls == []
        c.headers["Authorization"] = f"Bearer {token}"
        ok = c.get("/os/api/live/kasa_realtime").json()
        assert ok["data"]["outlets"][0]["power_w"] == 12.6
        assert c.get("/api/live/nope").json() == {"detail": {"error": "unknown_key"}}
        assert c.get("/api/live/kasa_day").status_code == 400
        assert c.get("/api/live/kasa_day", params={"day": "not-a-day"}).status_code == 422
        assert c.get("/api/live/Bad-Key").status_code == 422
    assert gw.closed                                 # the gateway closes with the app
    app = api.create_app(token=token, reader_conninfo="")
    with TestClient(app) as c:
        r = c.get("/api/live/kasa_realtime", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 503 and r.json() == {"detail": {"error": "gateway_off"}}


def test_api_tivra_live_keys_are_owner_only_over_http():
    """The family token (a public door) gets the same 404 as for a key that does not exist, and Tivra is never called."""
    from fastapi.testclient import TestClient

    from diego_os import api, family

    owner, fam = "o" * 40, "f" * 40
    gw = FakeGateway({"tivra.tivra_health": _result({"aviso": "x", "data": {"state": "unlocked", "database": "ok"}})})
    rules = family.Rules.build(["zzzz-no-match"], ["zzzz no match"])
    app = api.create_app(token=owner, reader_conninfo="", family_token=fam, family_rules=rules,
                         live=LiveHub(gw, today=lambda: TODAY))
    with TestClient(app) as c:
        denied = c.get("/os/api/live/tivra_health", headers={"Authorization": f"Bearer {fam}"})
        assert denied.status_code == 404 and denied.json() == {"detail": {"error": "unknown_key"}}
        assert gw.calls == []
        ok = c.get("/os/api/live/tivra_health", headers={"Authorization": f"Bearer {owner}"})
        assert ok.status_code == 200 and ok.json()["data"]["data"]["state"] == "unlocked"
        assert gw.calls == [("tivra.tivra_health", {}, "dashboard")]


def test_gateway_status_hides_owner_only_namespaces_from_the_family_and_is_cached_per_role():
    status = {"remotes": [{"namespace": "money", "reachable": True}, {"namespace": "tivra", "reachable": True,
                                                                      "verified_tools": ["tivra_spans"]}], "audit": {"sealed": True}}
    gw = FakeGateway({"gateway_status": _result(status)})
    h = hub(gw)
    owner = run(h.get("gateway_status"))
    assert [r["namespace"] for r in owner["data"]["remotes"]] == ["money", "tivra"]
    family = run(h.get("gateway_status", client="family"))
    assert [r["namespace"] for r in family["data"]["remotes"]] == ["money"] and "tivra" not in json.dumps(family)
    assert len(gw.calls) == 2                                    # the owner's cached copy was not served to the family
    again = run(h.get("gateway_status", client="family"))
    assert again["cached"] is True and "tivra" not in json.dumps(again)
    assert run(h.get("gateway_status"))["data"]["remotes"][1]["namespace"] == "tivra"


@pytest.mark.parametrize("payload", [{"error": "something_else"}, {"aviso": "x", "data": {"error": "internal SECRET"}}])
def test_tivra_unknown_error_words_are_a_source_gap_even_without_is_error(payload):
    gw = FakeGateway({"tivra.tivra_health": _result(payload)})
    assert _err(hub(gw).get("tivra_health")).code == "source_unavailable"


def test_api_unit_network_layer_matches_the_restricted_gateway():
    """The ExecStart of diego-os-api.service allows EXACTLY what the live namespaces need (Postgres, money, alexa and
    the hermes helper) plus 443/53 at startup; bind only to 18794 and the family door 18797; never 1143 (proton) or
    18883 (teams)."""
    import shlex
    import tomllib
    from pathlib import Path

    from diego_os.gateway.config import load, restrict
    from diego_os.remote import server

    root = Path(api_live.__file__).parents[2]
    unit = (root / "deploy" / "systemd-user" / "diego-os-api.service").read_text()
    exec_start = next(line for line in unit.replace("\\\n", " ").splitlines() if line.startswith("ExecStart="))
    args = shlex.split(exec_start.removeprefix("ExecStart="))
    ll = server.landlock.impl()
    assert args[:3] == ["/usr/bin/python3", "-I", "/home/user/proyectos/diego-os/deploy/launchers/landlock_exec.py"]
    opts, cmd = ll.split(args[3:])
    policy = ll.parse_policy(opts)
    gcfg = restrict(load(root / "deploy" / "gateway.toml"), namespaces=api_live.LIVE_NAMESPACES)
    runtime = server.runtime_tcp_ports(gcfg)
    assert runtime == {15432, 18882, 18787, 8642, 8644, 4251}   # 4251: tivra-server's loopback MCP (owner-only keys)
    assert policy.connect == runtime | server.STARTUP_ONLY_TCP | {server.OP_CONNECT_TCP}   # Connect: only at startup
    assert policy.bind == {18794, 18797} and policy.scope
    assert cmd[0].endswith("/.venv/bin/diego-os-api") and "--gateway" in cmd
    assert cmd[cmd.index("--port") + 1] == "18794" and cmd[cmd.index("--family-port") + 1] == "18797"
    pins = [cmd[i + 1] for i, a in enumerate(cmd) if a == "--audit-recipient-sha256"]
    remote_pins = tomllib.loads((root / "deploy" / "remote.toml").read_text())["server"]["audit_recipient_sha256"]
    assert pins and set(pins) <= set(remote_pins)
    service = "\n".join(line for line in unit.split("[Service]")[1].splitlines() if not line.startswith("#"))
    for forbidden in ("proton", "himalaya", "teams", "remote-dbus", "1143", "18883"):
        assert forbidden not in service.lower()


def test_gateway_startup_fails_closed_before_reading_secrets(tmp_path, audit_keys, monkeypatch, capsys):
    """No fingerprint, a fingerprint that is not the key's, gateway.toml as a symlink or a state folder others can
    read: 78 and not a single `op read`."""
    from pathlib import Path

    from diego_os import api, sealed_log, secrets

    audit_keys.require()
    reads: list[str] = []
    monkeypatch.setattr(secrets, "op_read", lambda ref: reads.append(ref) or "x")
    monkeypatch.setattr(secrets, "prefetch", lambda refs, reader=None: reads.extend(refs) or len(refs))
    monkeypatch.delenv("INVOCATION_ID", raising=False)
    root = Path(api_live.__file__).parents[2]
    good_pin = sealed_log.recipient_fingerprints(audit_keys.recipients)[0]
    state, cache = tmp_path / "state", tmp_path / "cache"
    base = ["--port", "18999", "--state-dir", str(state), "--cache-dir", str(cache)]
    gateway = str(root / "deploy" / "gateway.toml")

    def refused(*extra: str) -> str:
        assert api.main([*base, *extra]) == api.EX_CONFIG
        return capsys.readouterr().err

    assert "is required" in refused("--gateway", gateway)
    assert "audit:" in refused("--gateway", gateway, "--audit-recipient-sha256", "0" * 64)
    link = tmp_path / "gateway.toml"
    link.symlink_to(gateway)
    assert "symlink" in refused("--gateway", str(link), "--audit-recipient-sha256", good_pin)
    state.mkdir(mode=0o755)
    state.chmod(0o755)
    assert str(state) in refused("--gateway", gateway, "--audit-recipient-sha256", good_pin)
    assert reads == []


def test_one_call_in_flight_per_namespace():
    """The gateway rejects ("busy") the fifth simultaneous call to a remote: the hub never sends more than one."""
    class Counting(FakeGateway):
        def __init__(self) -> None:
            super().__init__()
            self.now = self.peak = 0

        async def call_tool(self, name, arguments, *, client=None):
            self.calls.append((name, arguments, client))
            self.now += 1
            self.peak = max(self.peak, self.now)
            await asyncio.sleep(0.01)
            self.now -= 1
            return _result({"ok": name})

    gw = Counting()
    h = hub(gw)
    keys = ["money_net_worth", "money_cashflow", "money_spending", "money_card_usage", "money_savings"]

    async def page() -> list[Any]:
        return await asyncio.gather(*(h.get(k) for k in keys), h.get("kasa_realtime"))

    outs = run(page())
    assert all(o["cached"] is False for o in outs) and len(gw.calls) == 6
    assert gw.peak == 2                                  # one money + one kasa, never two money
