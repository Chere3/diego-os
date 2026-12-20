"""Places: ingest only writes ciphertext (and rejects anything in clear); the API serves it only to Diego."""

from __future__ import annotations

import base64
import json
import os
import secrets
from datetime import UTC, date, datetime

import pytest
from fastapi.testclient import TestClient

from diego_os import api, family, location

OWNER = secrets.token_urlsafe(32)
FAMILY = secrets.token_urlsafe(32)
PHONE = secrets.token_urlsafe(32)
RULES = family.Rules.build(ids=["cat-x"], phrases=["reservado"])
NOW = datetime(2026, 12, 18, 20, 30, tzinfo=UTC)          # 14:30 in Mexico City: local day 2026-12-18
PLAIN = {"_type": "location", "lat": 20.6736, "lon": -103.344, "tst": 1797000000, "tid": "dg"}


def box(n: int = 120) -> bytes:
    return secrets.token_bytes(n)                       # to the server, ciphertext is just opaque bytes


def envelope(data: bytes) -> dict:
    return {"_type": "encrypted", "data": base64.b64encode(data).decode()}


def basic(password: str, user: str = "diego") -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


@pytest.fixture()
def store(tmp_path):
    root = tmp_path / "location"
    root.mkdir(mode=0o700)
    s = location.Store(root)
    s.prepare()
    return s


@pytest.fixture()
def ingest(store):
    app = location.create_ingest_app(store=store, phone_token=PHONE, owner_token=OWNER, now=lambda: NOW)
    with TestClient(app) as c:
        yield c


def stored_lines(store) -> list[dict]:
    path = store.days / "2026-12-18.ndjson"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


# ---------------------------------------------------------------- ingest


def test_encrypted_point_is_stored_as_ciphertext_only(ingest, store):
    data = box()
    r = ingest.post("/owntracks", json=envelope(data), headers={**basic(PHONE), "X-Limit-D": "Pixel-8"})
    assert r.status_code == 200 and r.json() == []
    [line] = stored_lines(store)
    assert set(line) == {"r", "d", "c"}
    assert base64.b64decode(line["c"]) == data and line["d"] == "pixel-8"
    assert line["r"] == int(NOW.timestamp() * 1000)
    assert oct(os.stat(store.days / "2026-12-18.ndjson").st_mode & 0o777) == "0o600"


def test_plaintext_location_is_refused_and_never_written(ingest, store):
    r = ingest.post("/owntracks", json=PLAIN, headers=basic(PHONE))
    assert r.status_code == 422 and r.json() == {"detail": "encryption_required"}
    assert stored_lines(store) == []
    assert not any(store.days.iterdir())
    for bad in ([envelope(box())], {"_type": "encrypted"}, {"_type": "encrypted", "data": "%%%"},
                {"_type": "encrypted", "data": base64.b64encode(b"x" * 10).decode()}, "text"):
        assert ingest.post("/owntracks", json=bad, headers=basic(PHONE)).status_code == 400
    assert ingest.post("/owntracks", content=b"{no json", headers=basic(PHONE)).status_code == 400
    assert stored_lines(store) == []


def test_empty_body_is_ignored(ingest, store):
    assert ingest.post("/owntracks", content=b"", headers=basic(PHONE)).json() == []
    assert stored_lines(store) == []


def test_tokens_are_separate_and_checked(ingest, store):
    assert ingest.post("/owntracks", json=envelope(box())).status_code == 401
    assert ingest.post("/owntracks", json=envelope(box()), headers=basic("x" * 40)).status_code == 401
    assert ingest.post("/owntracks", json=envelope(box()), headers=basic(OWNER)).status_code == 401
    assert ingest.post("/owntracks", json=envelope(box()), headers={"Authorization": f"Bearer {PHONE}"}).status_code == 200
    # the phone token does not upload blobs; Diego's does
    q = "?period_start=2024-01-01&period_end=2024-01-31"
    assert ingest.post(f"/blob/import{q}", content=box(), headers={"Authorization": f"Bearer {PHONE}"}).status_code == 401
    assert ingest.post(f"/blob/import{q}", content=box(), headers={"Authorization": f"Bearer {OWNER}"}).status_code == 201


def test_funnel_requests_are_refused(ingest, store):
    r = ingest.post("/owntracks", json=envelope(box()), headers={**basic(PHONE), "Tailscale-Funnel-Request": "?1"})
    assert r.status_code == 403 and stored_lines(store) == []


def test_device_label_is_sanitized(ingest, store):
    for raw in ("../../etc", "a" * 40, "TEL_1", "-x"):
        ingest.post("/owntracks", json=envelope(box()), headers={**basic(PHONE), "X-Limit-D": raw})
    assert [line["d"] for line in stored_lines(store)] == [None, None, None, None]


def test_service_is_write_only(ingest, store):
    ingest.post("/owntracks", json=envelope(box()), headers=basic(PHONE))
    for path in ("/owntracks", "/blob/import", "/os/ingest/owntracks", "/", "/location/index"):
        assert ingest.get(path, headers=basic(PHONE)).status_code in (404, 405)
    assert ingest.get("/healthz").json() == {"status": "ok"}
    assert ingest.post("/os/ingest/owntracks", json=envelope(box()), headers=basic(PHONE)).status_code == 200


def test_body_and_ciphertext_limits(ingest, store):
    big = {"_type": "encrypted", "data": "A" * (location.MAX_OWNTRACKS_BODY + 10)}
    assert ingest.post("/owntracks", json=big, headers=basic(PHONE)).status_code == 413
    huge = {"_type": "encrypted", "data": base64.b64encode(box(location.MAX_POINT_BOX + 1)).decode()}  # > 4 KiB
    assert ingest.post("/owntracks", json=huge, headers=basic(PHONE)).status_code in (400, 413)
    r = ingest.post("/blob/import?period_start=2024-01-01&period_end=2024-01-31", content=b"x" * 30,
                    headers={"Authorization": f"Bearer {OWNER}"})
    assert r.status_code == 400


def test_failed_auth_is_rate_limited(store, monkeypatch):
    monkeypatch.setattr(location, "FAILED_AUTH_PER_MINUTE", 3)
    app = location.create_ingest_app(store=store, phone_token=PHONE, owner_token=OWNER, now=lambda: NOW)
    with TestClient(app) as c:
        codes = [c.post("/owntracks", json=envelope(box()), headers=basic("bad" * 12)).status_code for _ in range(5)]
        assert codes == [401, 401, 401, 429, 429]
        assert c.post("/owntracks", json=envelope(box()), headers=basic(PHONE)).status_code == 200


def test_blobs_are_append_only_and_idempotent(ingest, store):
    data = box(4000)
    hdr = {"Authorization": f"Bearer {OWNER}"}
    r1 = ingest.post("/blob/import?period_start=2024-01-01&period_end=2024-01-31", content=data, headers=hdr)
    r2 = ingest.post("/blob/import?period_start=2024-01-01&period_end=2024-01-31", content=data, headers=hdr)
    assert r1.status_code == 201 and r2.status_code == 200 and r1.json()["stored"] == r2.json()["stored"]
    [info] = store.list_blobs("import")
    assert info.period_start == "2024-01-01" and info.size == 4000
    assert (store.blobs / "import" / info.name).read_bytes() == data
    lab = ingest.post("/blob/labels", content=box(300), headers=hdr)
    assert lab.status_code == 201 and lab.json()["stored"]["period_start"] == "2026-12-18"
    assert ingest.post("/blob/other", content=box(300), headers=hdr).status_code == 404
    for q in ("", "?period_start=2024-02-01&period_end=2024-01-01", "?period_start=1999-01-01&period_end=1999-02-01",
              "?period_start=2020-01-01&period_end=2022-01-01", "?period_start=2027-06-01&period_end=2027-06-02"):
        assert ingest.post(f"/blob/import{q}", content=box(300), headers=hdr).status_code == 400


def test_store_never_follows_symlinks(store, tmp_path):
    target = tmp_path / "elsewhere"
    target.write_text("")
    os.symlink(target, store.days / "2026-12-18.ndjson")
    with pytest.raises(OSError):
        store.append_point(box(), None, NOW)
    assert target.read_text() == ""
    assert store.day_file(date(2026, 12, 18)) is None
    assert store.list_days() == []


def test_day_file_cap(store, monkeypatch):
    monkeypatch.setattr(location, "MAX_DAY_BYTES", 400)
    store.append_point(box(100), None, NOW)
    with pytest.raises(location.Rejected) as exc:
        for _ in range(5):
            store.append_point(box(100), None, NOW)
    assert exc.value.status == 507


def test_purge_removes_days_and_blobs(store):
    store.append_point(box(), None, NOW)
    store.put_blob("import", box(500), (date(2024, 1, 1), date(2024, 1, 31)), NOW)
    assert location.stats(store)["days"] == 1
    ring, _ = store.put_blob("keyring", box(200), (date(2026, 12, 18), date(2026, 12, 18)), NOW)
    done = location.purge(store, before=date(2027, 1, 1), day=None, blob=None)
    # The keyring is not deleted by date (it holds the old keys): only on purpose, by name.
    assert len(done) == 2 and location.stats(store) == {
        "days": 0, "first_day": None, "last_day": None, "point_bytes": 0,
        "blobs": {"import": 0, "labels": 0, "keyring": 1}}
    assert location.purge(store, before=None, day=None, blob=ring.name) == [ring.name]
    assert location.stats(store)["blobs"]["keyring"] == 0


def test_keyring_blobs_are_small_and_dated_on_arrival(ingest, store):
    hdr = {"Authorization": f"Bearer {OWNER}"}
    r = ingest.post("/blob/keyring?period_start=2005-01-01&period_end=2005-01-02", content=box(400), headers=hdr)
    assert r.status_code == 201 and r.json()["stored"]["period_start"] == "2026-12-18"  # the period is ignored
    assert ingest.post("/blob/keyring", content=box(location.MAX_KEYRING_BOX + 1), headers=hdr).status_code == 413
    assert ingest.post("/blob/keyring", content=box(400), headers=basic(PHONE)).status_code == 401  # not the phone
    with pytest.raises(location.Rejected):
        store.put_blob("keyring", box(location.MAX_KEYRING_BOX + 1), (date(2026, 12, 18),) * 2, NOW)


def test_ingest_refuses_bad_tokens(store):
    with pytest.raises(ValueError):
        location.create_ingest_app(store=store, phone_token="short", owner_token=OWNER)
    with pytest.raises(ValueError):
        location.create_ingest_app(store=store, phone_token=OWNER, owner_token=OWNER)


# ---------------------------------------------------------------- API (reads, Diego only)


@pytest.fixture()
def tiles(tmp_path):
    folder = tmp_path / "tiles"
    folder.mkdir()
    (folder / "mexico.pmtiles").write_bytes(bytes(range(256)) * 8)
    (folder / "notes.txt").write_text("no")
    (folder / "names.json.gz").write_bytes(b"\x1f\x8bnames")
    return folder


def _app(store, tiles, **extra):
    return api.create_app(token=OWNER, reader_conninfo="", family_token=FAMILY, family_rules=RULES,
                          location_store=store, tiles_dir=tiles, **extra)


def test_owner_reads_ciphertext_and_tiles(store, tiles):
    data = box()
    store.append_point(data, "pixel", NOW)
    info, _ = store.put_blob("import", box(500), (date(2024, 1, 1), date(2024, 1, 31)), NOW)
    with TestClient(_app(store, tiles)) as c:
        c.headers["Authorization"] = f"Bearer {OWNER}"
        idx = c.get("/os/api/location/index").json()
        assert idx["days"] == [{"day": "2026-12-18", "bytes": os.path.getsize(store.days / "2026-12-18.ndjson")}]
        assert [b["name"] for b in idx["blobs"]["import"]] == [info.name] and idx["blobs"]["labels"] == []
        assert idx["tiles"] == [{"name": "mexico.pmtiles", "bytes": 2048}] and idx["names"] is True
        assert c.get("/os/api/location/names").content == b"\x1f\x8bnames"
        assert c.get("/os/api/location/tiles/names.json.gz").status_code == 404
        day = c.get("/os/api/location/day/2026-12-18")
        assert day.status_code == 200 and day.headers["cache-control"] == "no-store"
        assert base64.b64decode(json.loads(day.text.splitlines()[0])["c"]) == data
        assert c.get(f"/api/location/blob/import/{info.name}").content == (store.blobs / "import" / info.name).read_bytes()
        part = c.get("/os/api/location/tiles/mexico.pmtiles", headers={"Range": "bytes=10-19"})
        assert part.status_code == 206 and part.content == bytes(range(10, 20))
        for bad in ("/os/api/location/day/2026-12-19", "/os/api/location/blob/import/x.bin",
                    "/os/api/location/blob/../etc/passwd", "/os/api/location/tiles/notes.txt",
                    "/os/api/location/tiles/..%2Fnotes.txt", "/os/api/location/day/..%2F..%2Fetc"):
            assert c.get(bad).status_code in (404, 422), bad
        assert c.post("/os/api/location/index").status_code == 405


def test_family_and_strangers_never_see_location(store, tiles):
    store.append_point(box(), None, NOW)
    paths = ["/os/api/location/index", "/os/api/location/day/2026-12-18", "/os/api/location/tiles/mexico.pmtiles",
             "/os/api/location/names"]
    app = _app(store, tiles, family_port=18797)
    inside = TestClient(app, base_url="http://127.0.0.1:18794")
    door = TestClient(app, base_url="http://127.0.0.1:18797")
    with inside, door:
        for path in paths:
            assert inside.get(path).status_code == 401
            assert inside.get(path, headers={"Authorization": f"Bearer {FAMILY}"}).status_code == 404
            assert door.get(path, headers={"Authorization": f"Bearer {FAMILY}"}).status_code == 404
            assert door.get(path, headers={"Authorization": f"Bearer {OWNER}"}).status_code == 401


def test_location_off_without_store():
    with TestClient(api.create_app(token=OWNER, reader_conninfo="")) as c:
        assert c.get("/os/api/location/index", headers={"Authorization": f"Bearer {OWNER}"}).status_code == 404


def test_day_read_stops_at_the_last_complete_line(store):
    store.append_point(box(), None, NOW)
    path = store.days / "2026-12-18.ndjson"
    with path.open("ab") as f:
        f.write(b'{"r":1,"d":null,"c":"AAAA')          # a half-finished write
    data = store.read_day(date(2026, 12, 18))
    assert data.endswith(b"\n") and data.count(b"\n") == 1
    assert store.read_day(date(2026, 12, 19)) is None


def test_current_month_import_is_accepted(ingest, store):
    hdr = {"Authorization": f"Bearer {OWNER}"}
    r = ingest.post("/blob/import?period_start=2026-12-01&period_end=2026-12-31", content=box(300), headers=hdr)
    assert r.status_code == 201
    assert ingest.post("/blob/import?period_start=2027-01-01&period_end=2027-01-31", content=box(301),
                       headers=hdr).status_code == 400


def test_disk_floor_and_byte_quota(store, monkeypatch):
    monkeypatch.setattr(location, "MIN_FREE_BYTES", 1 << 62)          # "disk full"
    with pytest.raises(location.Rejected) as exc:
        store.append_point(box(), None, NOW)
    assert exc.value.code == "disk_full" and not (store.days / "2026-12-18.ndjson").exists()
    monkeypatch.setattr(location, "MIN_FREE_BYTES", 0)
    monkeypatch.setattr(location, "MAX_BLOB_BYTES", {"import": 1000, "labels": 1000})
    store.put_blob("import", box(600), (date(2024, 1, 1), date(2024, 1, 31)), NOW)
    with pytest.raises(location.Rejected) as exc:
        store.put_blob("import", box(600), (date(2024, 2, 1), date(2024, 2, 28)), NOW)
    assert exc.value.code == "store_full"


def test_ingest_keeps_only_token_digests(store):
    app = location.create_ingest_app(store=store, phone_token=PHONE, owner_token=OWNER)
    import gc
    cells = [c.cell_contents for f in gc.get_referrers(app) if hasattr(f, "__closure__") and f.__closure__
             for c in f.__closure__ if isinstance(c.cell_contents, str)]
    assert PHONE not in cells and OWNER not in cells
    closure = [c.cell_contents for c in (app.__closure__ or ())]
    flat = repr(closure)
    assert PHONE not in flat and OWNER not in flat


def test_hidden_after_startup_includes_connect_token_when_mounted(tmp_path, monkeypatch):
    from diego_os import config
    from diego_os.remote import server

    token = tmp_path / "op-connect-token"
    monkeypatch.setattr(config, "OP_CONNECT_TOKEN_FILE", token)
    assert str(token) not in server.hidden_after_startup()
    token.write_text("x")
    assert str(token) in server.hidden_after_startup()
    assert server.OP_CONNECT_TCP not in server.STARTUP_ONLY_TCP
