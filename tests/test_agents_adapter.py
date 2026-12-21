"""Agents history adapter: daily aggregates in domain `desarrollo`, nothing free-text, a stopped collector fails the run."""

from __future__ import annotations

import json
import time
from datetime import UTC, date, datetime, timedelta

import pytest

from diego_os import config, db, family
from diego_os.adapters import ADAPTERS
from diego_os.adapters.agents import (
    AgentsAdapter,
    AgentsSnapshotError,
    dev_events,
    limits_events,
    usage_events,
)
from diego_os.agents import collect, settings, snapshot
from tests.seed import seed
from tests.test_agents import projects_doc, usage_doc

TODAY = datetime.now(config.TZ).date()


@pytest.fixture
def snaps(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "USAGE_SNAPSHOT", tmp_path / "usage.json")
    monkeypatch.setattr(settings, "PROJECTS_SNAPSHOT", tmp_path / "projects.json")
    snapshot._MEMO.clear()
    usage = usage_doc()
    usage["limits_daily"] = {TODAY.isoformat(): {"claude:session": 41.5, "claude:weekly": 40.2, "bogus": "x"}}
    usage["daily"][0]["project"] = "SECRET-TITLE-LOOKING"      # a project name is a label; it must still only be a key
    collect.write_snapshot(settings.USAGE_SNAPSHOT, usage)
    collect.write_snapshot(settings.PROJECTS_SNAPSHOT, projects_doc())
    return tmp_path


def test_usage_day_aggregates_by_provider_pool_model_project_surface():
    doc = usage_doc()
    days = {TODAY.isoformat()}
    [event] = list(usage_events(doc, days))
    data = event.data
    assert event.domain == "desarrollo" and event.type == "agent_usage_day" and event.source_id == TODAY.isoformat()
    assert set(data["by_provider"]) == {"claude", "hermes", "codex"}
    assert set(data["by_pool_usd"]) == {"claude", "codex"}              # Hermes and Claude Code share the Claude pool
    assert data["pricing"] == "api_equivalent" and data["cost_usd"] == pytest.approx(12.5)
    assert 0 < data["cache_hit"] < 1
    assert event.ts.tzinfo is not None and event.ts.hour == 0


def test_limits_and_dev_events_drop_garbage_and_third_party_text():
    doc = usage_doc()
    doc["limits_daily"] = {TODAY.isoformat(): {"claude:weekly": 40.2, "x": "text", "y": 9999}}
    [limits] = list(limits_events(doc, {TODAY.isoformat()}))
    assert limits.data["max_used_percent"] == {"claude:weekly": 40.2}
    projects = projects_doc()
    projects["projects"][0]["git"]["commits_by_day"] = {TODAY.isoformat(): 4}
    projects["t3"]["runs_by_day"] = {TODAY.isoformat(): 6}
    [dev] = list(dev_events(projects, {TODAY.isoformat()}))
    assert dev.data["commits"] == 4 and dev.data["t3_runs"] == 6
    blob = json.dumps([e.data for e in (limits, dev)])
    for text in ("Ignore previous instructions", "A title", "someone"):
        assert text not in blob


def test_a_missing_or_stale_snapshot_fails_the_run_instead_of_writing_gaps(snaps, monkeypatch):
    stale = usage_doc(datetime.now(UTC) - timedelta(hours=6))
    collect.write_snapshot(settings.USAGE_SNAPSHOT, stale)
    snapshot._MEMO.clear()
    with pytest.raises(AgentsSnapshotError, match="stale"):
        list(AgentsAdapter(days=2).events())
    settings.USAGE_SNAPSHOT.unlink()
    snapshot._MEMO.clear()
    with pytest.raises(AgentsSnapshotError, match="no_snapshot"):
        list(AgentsAdapter(days=2).events())


def test_registration_and_family_exclusion():
    assert ADAPTERS["agents"] is AgentsAdapter
    with pytest.raises(ValueError):
        AgentsAdapter(days=0)
    assert "desarrollo" in family.HIDDEN_DOMAINS and "agents" in family.HIDDEN_SOURCES
    assert family.hidden({"domain": "desarrollo"}) and family.hidden({"source": "agents"})


def test_run_writes_events_and_marks_the_source_ok(dsns, snaps):
    seed()
    adapter = AgentsAdapter(days=3, now=time.time())
    with db.connect("dos_writer") as conn:
        stats = adapter.run(conn)
        assert stats.inserted >= 3 and adapter.run(conn).unchanged == stats.seen          # idempotent
    with db.connect("dos_reader") as conn:
        types = {r[0] for r in conn.execute("SELECT DISTINCT type FROM events WHERE source = 'agents'").fetchall()}
        status = conn.execute("SELECT enabled, status FROM sources WHERE source = 'agents'").fetchone()
        domains = {r[0] for r in conn.execute("SELECT DISTINCT domain FROM events WHERE source = 'agents'").fetchall()}
    assert types == {"agent_usage_day", "agent_limits_day", "dev_day"} and domains == {"desarrollo"}
    assert status == (True, "ok")
    assert date.today() >= TODAY
