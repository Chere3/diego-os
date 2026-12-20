"""Presence (presence.py, docs/diego-os/15-presence.md): casa | fuera | desconocido from the Smart Life flag."""

import json
import os
from datetime import date, datetime, timedelta

import pytest

from diego_os import config, presence
from diego_os.gateway import smartlife

TZ = config.TZ
DAY = date(2026, 12, 19)


def at(hour: int, minute: int = 0) -> datetime:
    return datetime(DAY.year, DAY.month, DAY.day, hour, minute, tzinfo=TZ)


def devs(usb: bool | None = False, online: bool = True, name: str = "Flag strip") -> list[dict]:
    status = {"switch_1": True, "switch_2": True, "switch_3": True}
    if usb is not None:
        status["switch_9"] = usb
    return [
        {"name": name, "category": "pc", "online": online, "status": status},
        {"name": "Sala", "category": "kg", "online": True, "status": {"switch_1": True}},
    ]


FLAG = presence.Flag("Flag strip", "switch_9", True)


@pytest.fixture()
def flag_file(tmp_path, monkeypatch):
    path = tmp_path / "presence.toml"
    path.write_text('device = "Flag strip"\ncode = "switch_9"\nhome = true\n')
    path.chmod(0o600)
    monkeypatch.setattr(presence, "CONFIG", path)
    return path


def test_config_is_validated_and_must_be_private(tmp_path):
    path = tmp_path / "p.toml"
    assert presence.load_flag(path) is None                      # no file: no presence
    path.write_text('device = "Flag strip"\ncode = "switch_9"\nhome = true\n')
    path.chmod(0o600)
    assert presence.load_flag(path) == FLAG
    path.chmod(0o666)
    with pytest.raises(presence.PresenceConfigError):
        presence.load_flag(path)
    path.chmod(0o600)
    for bad in ('device = ""\ncode = "switch_9"\nhome = true\n', 'device = "x"\ncode = "temp_set"\nhome = true\n',
                'device = "x"\ncode = "switch_9"\nhome = "yes"\n', "not toml ["):
        path.write_text(bad)
        with pytest.raises(presence.PresenceConfigError):
            presence.load_flag(path)
    link = tmp_path / "link.toml"
    link.symlink_to(path)
    with pytest.raises(presence.PresenceConfigError):
        presence.load_flag(link)


def test_derive_is_unknown_unless_sure():
    assert presence.derive(devs(True), FLAG) == "casa"
    assert presence.derive(devs(False), FLAG) == "fuera"
    assert presence.derive(devs(True, online=False), FLAG) == "desconocido"
    assert presence.derive(devs(None), FLAG) == "desconocido"
    assert presence.derive(devs(True, name="Otra"), FLAG) == "desconocido"
    assert presence.derive(devs(True) + devs(False)[:1], FLAG) == "desconocido"   # two with the same name
    assert presence.derive(devs(True, name=" flag strip "), FLAG) == "casa"


def test_first_reading_is_a_baseline_and_changes_are_sealed_never_stored_in_clear(tmp_path):
    sealed: list[dict] = []
    seal = lambda rec: sealed.append(rec) or True
    doc = presence.record(tmp_path, devs(False), FLAG, at(17, 32), seal=seal)
    assert doc["state"] == "fuera" and doc["since"] is None and not doc["changed"] and sealed == []
    doc = presence.record(tmp_path, devs(False), FLAG, at(17, 37), seal=seal)
    assert not doc["changed"] and sealed == []
    doc = presence.record(tmp_path, devs(True), FLAG, at(18, 43), seal=seal)
    assert doc["changed"] and doc["since"] == "2026-12-19T18:40-06:00"
    assert sealed == [{"ts": "2026-12-19T18:43:00-06:00", "from": "fuera", "to": "casa"}]
    # Offline for a while: desconocido, but it is not a change and does not lose "since".
    doc = presence.record(tmp_path, devs(True, online=False), FLAG, at(18, 48), seal=seal)
    assert doc["state"] == "desconocido" and not doc["changed"] and doc["since"] == "2026-12-19T18:40-06:00"
    doc = presence.record(tmp_path, devs(True), FLAG, at(18, 53), seal=seal)
    assert not doc["changed"] and len(sealed) == 1
    assert oct((tmp_path / presence.STATE).stat().st_mode & 0o777) == "0o600"
    # The cleartext file only holds the current state: no times of each departure, no history.
    raw = json.loads((tmp_path / presence.STATE).read_text())
    assert set(raw) == {"v", "state", "known", "since", "sampled_at", "changed"}


def test_a_failed_seal_drops_the_record_but_keeps_the_current_state(tmp_path):
    presence.record(tmp_path, devs(False), FLAG, at(9), seal=lambda r: True)
    doc = presence.record(tmp_path, devs(True), FLAG, at(10), seal=lambda r: False)
    assert doc["state"] == "casa" and doc["changed"]
    assert not any(p.name.endswith(".jsonl") for p in tmp_path.rglob("*"))


def test_read_current_ages_out_to_unknown(tmp_path):
    assert presence.read_current(tmp_path, now=at(10))["state"] == "desconocido"
    presence.record(tmp_path, devs(False), FLAG, at(9), seal=lambda r: True)
    presence.record(tmp_path, devs(True), FLAG, at(10), seal=lambda r: True)
    now = presence.read_current(tmp_path, now=at(10, 4))
    assert now == {"state": "casa", "since": "2026-12-19T10:00-06:00", "sampled_at": "2026-12-19T10:00:00-06:00"}
    stale = presence.read_current(tmp_path, now=at(10, 20))
    assert stale["state"] == "desconocido" and stale["since"] is None and stale["reason"] == "stale"
    (tmp_path / presence.STATE).write_text('{"v":1,"state":"__proto__"}')
    assert presence.read_current(tmp_path, now=at(10, 4))["state"] == "desconocido"
    os.unlink(tmp_path / presence.STATE)
    (tmp_path / presence.STATE).symlink_to(tmp_path / "elsewhere")
    assert presence.read_current(tmp_path, now=at(10, 4))["state"] == "desconocido"


def test_sealed_months_are_pruned(tmp_path):
    folder = tmp_path / presence.SEALED
    folder.mkdir()
    for m in ("2026-08", "2026-09", "2026-10", "2026-12"):
        (folder / f"{m}.sealed").write_text("x")
    presence._prune_sealed(tmp_path, DAY)
    assert sorted(p.name for p in folder.iterdir()) == ["2026-09.sealed", "2026-10.sealed", "2026-12.sealed"]


def test_snapshot_hides_the_flag_device_and_writes_presence(tmp_path, flag_file, monkeypatch):
    sealed: list[dict] = []
    monkeypatch.setattr(presence, "default_sealer", lambda d, n: lambda rec: sealed.append(rec) or True)
    snap = tmp_path / "snap"
    smartlife.write_snapshot(devs(False), snap, now=at(17, 30))
    out = smartlife.write_snapshot(devs(True), snap, now=at(18, 0))
    assert out["presence"] == "changed" and sealed[0]["to"] == "casa"
    states = (snap / "states.json").read_text()
    history = "".join(p.read_text() for p in (snap / "history").iterdir())
    assert "Flag strip" not in states and "Flag strip" not in history and "Sala" in states
    readers = smartlife.read_states(snap, 600, now=at(18, 1))
    assert [d["name"] for d in readers["devices"]] == ["Sala"]
    assert presence.read_current(snap, now=at(18, 1))["state"] == "casa"


def test_bad_config_keeps_the_snapshot_going(tmp_path, flag_file, capsys):
    flag_file.write_text("broken = [")
    out = smartlife.write_snapshot(devs(True), tmp_path / "snap", now=at(18))
    assert "presence" not in out and "presence off" in capsys.readouterr().err


def test_get_presence_exists_only_over_local_stdio():
    from diego_os import mcp_server

    local = mcp_server.create_server("", None, local_only=True)
    remote = mcp_server.create_server("", None, name_separator="__")
    assert "get_presence" in local._native and "get_presence" not in remote._native
    assert "get_presence" not in mcp_server.TOOL_NAMES


def test_api_presence_is_owner_only(tmp_path):
    from fastapi.testclient import TestClient

    from diego_os import api, family

    presence.record(tmp_path, devs(False), FLAG, datetime.now(TZ) - timedelta(minutes=1), seal=lambda r: True)
    owner, fam = "o" * 40, "f" * 40
    rules = family.Rules.build(["zzzz-no-match"], ["zzzz no match"])
    app = api.create_app(token=owner, reader_conninfo="", family_token=fam, family_rules=rules, presence_dir=tmp_path)
    with TestClient(app) as c:
        r = c.get("/os/api/presence", headers={"Authorization": f"Bearer {owner}"})
        assert r.status_code == 200 and r.json()["state"] == "fuera"
        assert c.get("/os/api/presence", headers={"Authorization": f"Bearer {fam}"}).status_code == 404
        assert c.get("/os/api/presence").status_code == 401
