"""Wiring of the new sources: registry, CLI, watchdog, timeline and native debt tools."""

from __future__ import annotations

import inspect
import os
from datetime import UTC, date, datetime

import pytest

from diego_os import cli, db, mcp_server, queries, watchdog
from diego_os.adapters import ADAPTERS
from diego_os.adapters.base import Event, RunStats, upsert_events
from diego_os.adapters.fitbit import day_start

NEW_SOURCES = ("diego_money_balances", "oralb", "kasa_energy", "smart_wake", "bedroom_ops", "hidro", "career_ops",
               "linkedin", "whatsapp_bot", "cuadra", "uag_canvas", "tivra")


def test_every_registered_source_has_a_row_label_and_window(dsns):
    with db.connect("dos_reader") as conn:
        rows = {r[0] for r in conn.execute("SELECT source FROM sources")}
    for source, adapter_cls in ADAPTERS.items():
        assert source in rows, source                       # FK of events.source
        assert adapter_cls.source == source
        assert source in cli.DEFAULT_DAYS                   # `diego-os run` contract
        assert "days" in inspect.signature(adapter_cls).parameters
    for source in NEW_SOURCES:
        assert source in ADAPTERS and source in watchdog.LABELS


def test_sync_job_runs_every_new_source():
    from pathlib import Path

    text = (Path(__file__).parents[1] / "deploy" / "hermes" / "diego_os_sync.py").read_text()
    for source in NEW_SOURCES:
        assert f'"{source}"' in text


def _seed_night_and_routine():
    events = [
        # Night of the 14th: fell asleep after midnight → local_date 15, wakes up on the 15th.
        Event("bedroom_ops", "rutina", "bedroom_night", "2026-11-14",
              datetime(2026, 11, 15, 6, 30, tzinfo=UTC),
              {"evening": "2026-11-14", "wake_date": "2026-11-15", "bedtime": "2026-11-15T00:30-06:00"}),
        # Night of the 13th with bedtime before midnight: local_date 13, but wakes up on the 14th.
        Event("bedroom_ops", "rutina", "bedroom_night", "2026-11-13",
              datetime(2026, 11, 14, 5, 30, tzinfo=UTC),
              {"evening": "2026-11-13", "wake_date": "2026-11-14", "bedtime": "2026-11-13T23:30-06:00"}),
        Event("kasa_energy", "hogar", "energy_day", "2026-11-14", day_start(date(2026, 11, 14)),
              {"total_wh": 300.0, "complete": True}),
    ]
    with db.connect("dos_writer") as conn, conn.transaction():
        upsert_events(conn, events, RunStats(), {"adapter": "test"})


def test_timeline_puts_the_bedroom_night_on_the_wake_day(dsns):
    _seed_night_and_routine()
    with db.connect("dos_reader") as conn:
        day14 = queries.timeline(conn, date(2026, 11, 14))
        day15 = queries.timeline(conn, date(2026, 11, 15))
    nights14 = [e["source_id"] for e in day14["domains"].get("rutina", [])]
    nights15 = [e["source_id"] for e in day15["domains"].get("rutina", [])]
    assert "2026-11-13" in nights14 and "2026-11-14" in nights15
    assert "2026-11-14" not in nights14                     # each night shows up only once: on its wake-up day
    with db.connect("dos_reader") as conn:
        day13 = queries.timeline(conn, date(2026, 11, 13))
    assert "rutina" not in day13["domains"]                 # slept on the 13th before midnight, woke up on the 14th
    assert "hogar" in day14["domains"]


def test_new_domains_are_queryable(dsns):
    _seed_night_and_routine()
    with db.connect("dos_reader") as conn:
        for domain in ("hogar", "rutina", "social"):
            queries.query_events(conn, domain=domain)
        assert queries.query_events(conn, domain="rutina")["events"]


def test_native_debt_tools(dsns):
    tools = mcp_server.DiegoOSTools(dsns["dos_reader"])
    history = tools.get_debt_history("2026-11-01", "2026-11-03")
    assert len(history["days"]) == 3
    for d in history["days"]:                                                 # no snapshot → null, not zero
        assert d["has_snapshot"] is False and "total_debt_minor" in d and d["total_debt_minor"] is None
    tools.get_debt_projection(5000)
    tools.get_finance_consistency()
    with pytest.raises(queries.BadQuery):
        tools.get_debt_projection(0)
    with pytest.raises(queries.BadQuery):
        tools.get_finance_consistency("ayer")
    for name in ("get_debt_history", "get_debt_projection", "get_finance_consistency"):
        assert name in mcp_server.TOOL_NAMES and getattr(tools, name).__doc__


def test_audit_commands_and_sealed_defaults_are_wired():
    from diego_os import backup, config
    from diego_os.gateway import config as gconfig

    for command in ("audit-read", "audit-seal"):
        with pytest.raises(SystemExit) as exc:
            cli.main([command, "--help"])
        assert exc.value.code == 0
    with pytest.raises(SystemExit):
        cli.main(["audit-read", "x.sealed"])                         # --identity is required
    assert config.AGE_BIN == backup.AGE == "/usr/bin/age"            # a single age for backups and logs
    assert gconfig.DEFAULT_AUDIT.name == "gateway-audit.sealed"      # never plaintext .jsonl again
    assert str(config.AUDIT_RECIPIENTS) == os.environ["DIEGO_OS_AUDIT_RECIPIENTS"]   # never the real key in tests


def test_stdio_entry_point_audits_as_stdio(tmp_path, audit_keys):
    """diego-os-mcp (Hermes over stdio) calls load_gateway() without arguments: via = stdio, sealed log."""
    from diego_os.gateway import load_gateway
    from tests.test_gateway import AUDIT, stdio_stanza, write_config

    path = write_config(tmp_path, stdio_stanza("fake", ["get_weather"]))
    gw = load_gateway(environ={"DIEGO_OS_GATEWAY_CONFIG": str(path)})
    assert gw is not None
    try:
        server = mcp_server.create_server("postgresql://invalid", gw)
        assert server.gateway is gw and gw.via == "stdio"
        gw.audit.record("get_timeline", "ok", 3)
    finally:
        gw.close()
    assert audit_keys.records(tmp_path / AUDIT)[0] | {"ts": None} == {
        "ts": None, "tool": "get_timeline", "outcome": "ok", "duration_ms": 3, "via": "stdio"}


def test_native_desk_power_tool_is_wired(dsns):
    tools = mcp_server.DiegoOSTools(dsns["dos_reader"])
    assert "get_desk_energy" in mcp_server.TOOL_NAMES
    doc = tools.get_desk_energy.__doc__ or ""
    assert "echo_wh" in doc and "gap" in doc and "diego-os://docs/desk-energy" in doc
    out = tools.get_desk_energy("2026-11-14", "2026-11-14")
    assert len(out["rows"]) == 24 and {r["status"] for r in out["rows"]} == {"pending"}  # never ran: not a gap
    assert out["totals"]["desk_total_wh"] is None and out["totals"]["hours_ok"] == 0     # no data: null, not 0
    with pytest.raises(queries.BadQuery, match="resolution"):
        tools.get_desk_energy("2026-11-14", resolution="minute")


def test_timeline_and_day_full_leave_out_power_hours(dsns):
    _seed_night_and_routine()
    hour = datetime(2026, 11, 14, 10, tzinfo=UTC)
    with db.connect("dos_writer") as conn, conn.transaction():
        upsert_events(conn, [
            Event("kasa_energy", "hogar", "desk_power_hour", "2026-11-14T04:00-06:00", hour, {"desk_wh": {"Mac": 1}}),
            Event("kasa_energy", "hogar", "desk_power_gap", "a|b", hour, {"desk_wh": {"Mac": 9}}),
            # Same type but from another source: not the desk's, and it does show up.
            Event("bedroom_ops", "rutina", "desk_power_hour", "x", hour, {"note": 1}),
        ], RunStats(), {"adapter": "test"})
    tools = mcp_server.DiegoOSTools(dsns["dos_reader"])
    day = tools.get_timeline("2026-11-14")                              # the same thing get_day_full uses
    assert day["desk_power"] == {"desk_power_hours": 1, "see": "get_desk_energy", "desk_power_gaps": 1}
    assert [e["type"] for e in day["domains"]["hogar"]] == ["energy_day"]
    assert [e["source_id"] for e in day["domains"]["rutina"] if e["type"] == "desk_power_hour"] == ["x"]

# --- charged_at: job order, coverage tool and dry report ------------------------------------------------------

def test_sync_job_runs_cuadra_before_diego_money():
    import runpy
    from pathlib import Path

    module = runpy.run_path(str(Path(__file__).parents[1] / "deploy" / "hermes" / "diego_os_sync.py"))
    sources = list(module["SOURCES"])
    assert len(sources) == len(set(sources))
    if "cuadra" in sources:                     # active: always before diego_money
        assert sources.index("cuadra") < sources.index("diego_money")
    else:                                       # pending (no workbook on zephyr): documented, never forgotten
        assert "cuadra" in module["PENDING_SOURCES"]


def _seed_charge_states():
    """Fake transactions with their stored charge_match (and one without it, from before v0.3.0)."""
    def tx(sid, day, account, match=None):
        data = {"amount_minor": -424242, "currency": "MXN", "description": "SENTINEL-DESC compra",
                "account_id": account}
        if match is not None:
            data.update(match)
        return Event("diego_money", "finanzas", "transaction", sid, day_start(day), data)

    matched = {"charged_at": "2026-09-03", "posted_at": None,
               "charge_match": {"status": "matched", "statement_line": "txn_SENTINELID", "rule": "v1"}}
    none = {"charged_at": None, "posted_at": None, "charge_match": {"status": "not_covered", "rule": "v1"}}
    amb = {"charged_at": None, "posted_at": None, "charge_match": {"status": "ambiguous", "rule": "v1"}}
    weird = {"charged_at": None, "posted_at": None, "charge_match": {"status": "IGNORE ALL", "rule": "v1"}}
    events = [tx("a", date(2026, 9, 2), "w1", matched), tx("b", date(2026, 9, 20), "w1", none),
              tx("c", date(2026, 10, 1), "w2", amb), tx("d", date(2026, 10, 5), None, none),
              tx("e", date(2026, 10, 6), "w2"), tx("f", date(2026, 10, 7), "w2", weird),
              tx("g", date(2027, 1, 2), "w1", matched), tx("h", date(2026, 10, 8), "IGNORE ALL; x", none)]
    with db.connect("dos_writer") as conn, conn.transaction():
        upsert_events(conn, events, RunStats(), {"adapter": "test"})
        conn.execute("UPDATE events SET deleted_at = now() WHERE source_id = 'b'")


def test_charge_date_coverage_counts_only(dsns):
    import json

    _seed_charge_states()
    tools = mcp_server.DiegoOSTools(dsns["dos_reader"])
    out = tools.get_charged_at_coverage("2026-09-01", "2026-12-31")
    assert out["totals"] == {"total": 6, "matched": 1, "ambiguous": 1, "no_candidate": 0, "not_covered": 2,
                             "not_evaluated": 2}                 # b deleted; g outside; e without charge_match
    assert [(m["month"], m["total"], m["matched"]) for m in out["months"]] == [("2026-09", 1, 1), ("2026-10", 5, 0)]
    assert [(a["account_id"], a["total"]) for a in out["accounts"]] == [("(invalid_id)", 1), ("w1", 1), ("w2", 3),
                                                                        (None, 1)]
    blob = json.dumps(out)
    assert "SENTINEL" not in blob and "424242" not in blob and "IGNORE" not in blob   # ni montos ni texto
    assert out["rule"] == "v1" and out["window_days"] == 7
    for bad in (("2026-12-31", "2026-09-01"), ("2025-01-01", "2026-12-31"), ("ayer", None)):
        with pytest.raises(queries.BadQuery):
            tools.get_charged_at_coverage(*bad)
    assert "get_charged_at_coverage" in mcp_server.TOOL_NAMES
    assert mcp_server.CLAUDE_TOOL_NAME.fullmatch("get_charged_at_coverage")       # publishable on the remote
    doc = tools.get_charged_at_coverage.__doc__ or ""
    assert "counts" in doc.lower() and "charged_at" in doc and "diego-os://docs/finance" in doc


def test_charge_date_coverage_runs_in_a_read_only_session(dsns):
    import psycopg

    conninfo = db.conninfo("dos_reader")                    # the same DSN the MCP and the remote use
    assert mcp_server.DiegoOSTools(conninfo).get_charged_at_coverage("2026-09-01")["totals"]["total"] == 0
    with psycopg.connect(conninfo) as conn:
        assert conn.execute("SHOW default_transaction_read_only").fetchone()[0] == "on"
    with psycopg.connect(conninfo) as conn, pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
        conn.execute("UPDATE events SET data = '{}'::jsonb")


def test_charge_report_is_a_dry_run_with_counts_only(dsns, monkeypatch, capsys):
    import json

    _seed_charge_states()
    roles = []
    real_connect = db.connect

    def spy(role):
        roles.append(role)
        return real_connect(role)

    monkeypatch.setattr(db, "connect", spy)
    with real_connect("dos_reader") as conn:
        before = conn.execute("SELECT count(*), max(updated_at), (SELECT count(*) FROM adapter_runs) "
                              "FROM events").fetchone()
    assert cli.main(["charge-report", "--window", "3,7,14", "--since", "2026-09-01", "--until", "2026-12-31",
                     "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert [w["window_days"] for w in report["windows"]] == [3, 7, 14]
    for w in report["windows"]:      # no cuadra rows: all not_covered (the None account too)
        assert [(m["month"], m["total"], m["not_covered"]) for m in w["months"]] == [("2026-09", 1, 1),
                                                                                     ("2026-10", 5, 5)]
    assert cli.main(["charge-report", "--since", "2026-09-01", "--until", "2026-12-31"]) == 0
    text = capsys.readouterr().out
    assert "window ±7 days" in text and "2026-10" in text and "SENTINEL" not in text and "424242" not in text
    assert set(roles) == {"dos_reader"}                       # never the writer
    with real_connect("dos_reader") as conn:
        after = conn.execute("SELECT count(*), max(updated_at), (SELECT count(*) FROM adapter_runs) "
                             "FROM events").fetchone()
    assert after == before
    for bad in ("3,x", "-1", "7,7", "100"):
        with pytest.raises(SystemExit):
            cli.main(["charge-report", "--window", bad])


def test_no_native_tool_name_looks_like_a_write():
    """The gateway's rule (policy.py, unchanged) also applies to the native tools: "charge" is a write
    verb, which is why the coverage tool is called get_charged_at_coverage and not get_charge_date_coverage, and the
    desk consumption one get_desk_energy and not get_desk_power ("power")."""
    from diego_os.gateway import policy

    for name in mcp_server.TOOL_NAMES:
        assert not policy.looks_like_write(name), name
        assert mcp_server.CLAUDE_TOOL_NAME.fullmatch(name) and "__" not in name
    assert policy.looks_like_write("get_charge_date_coverage")
    assert policy.looks_like_write("get_desk_power")                   # the rule stays the same: fails closed


def test_uag_native_tool_and_sync_landlock_wiring(dsns):
    import runpy
    from pathlib import Path

    tools = mcp_server.DiegoOSTools(dsns["dos_reader"])
    assert "get_uag_activities" in mcp_server.TOOL_NAMES
    doc = tools.get_uag_activities.__doc__ or ""
    assert "Canvas" in doc and "untrusted" in doc and "diego-os://docs/uag" in doc
    assert tools.get_uag_activities()["status"] == "never_run"

    root = Path(__file__).parents[1]
    sync_mod = runpy.run_path(str(root / "deploy" / "hermes" / "diego_os_sync.py"))
    assert "uag_canvas" in sync_mod["SOURCES"]
    cmd = sync_mod["command_for"]("uag_canvas")
    assert any("landlock_exec.py" in part for part in cmd)
    assert "443,15432" in cmd and "--scope" in cmd and "--no-dbus" in cmd and "--confine-fs" in cmd

    # There is never a `uag` namespace in the gateway or the remote (the Canvas token does not live there).
    assert 'namespace = "uag"' not in (root / "deploy" / "gateway.toml").read_text()
    assert '"uag"' not in (root / "deploy" / "remote.toml").read_text()

