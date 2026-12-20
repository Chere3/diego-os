"""Mac app (docs/diego-os/16-mac-app.md): exact CORS on the API and the ingest, the mac-app snapshot and the
local server (deploy/mac/diego-os-mac)."""

import hashlib
import importlib.machinery
import importlib.util
import io
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from diego_os import api, family, location

APP = "http://localhost:4317"
OWNER, FAM = "o" * 40, "f" * 40
ROOT = Path(__file__).resolve().parents[1]


def make_api(**kw):
    return api.create_app(token=OWNER, reader_conninfo="", family_token=FAM,
                          family_rules=family.Rules.build(["zzzz-no-match"], ["zzzz no match"]),
                          app_origins=(APP,), **kw)


def test_api_cors_only_for_the_mac_app_origin(tmp_path):
    with TestClient(make_api(presence_dir=tmp_path)) as c:
        pre = c.options("/os/api/presence", headers={"Origin": APP, "Access-Control-Request-Method": "GET",
                                                     "Access-Control-Request-Headers": "authorization"})
        assert pre.status_code == 204 and pre.headers["access-control-allow-origin"] == APP
        assert "Authorization" in pre.headers["access-control-allow-headers"]
        assert "access-control-allow-credentials" not in pre.headers
        ok = c.get("/os/api/presence", headers={"Origin": APP, "Authorization": f"Bearer {OWNER}"})
        assert ok.status_code == 200 and ok.headers["access-control-allow-origin"] == APP and ok.headers["vary"] == "Origin"
        # No token: a 401 the app CAN read (to show the login); CORS does not grant access.
        no = c.get("/os/api/presence", headers={"Origin": APP})
        assert no.status_code == 401 and no.headers["access-control-allow-origin"] == APP
        for other in ("http://localhost:4318", "https://evil.example", "null", "http://127.0.0.1:4317"):
            r = c.get("/os/api/presence", headers={"Origin": other, "Authorization": f"Bearer {OWNER}"})
            assert "access-control-allow-origin" not in r.headers
            assert c.options("/os/api/presence", headers={"Origin": other}).status_code == 405
        # zephyr's static UI is not shared with other origins.
        assert "access-control-allow-origin" not in c.get("/os/", headers={"Origin": APP}).headers


def test_api_cors_never_on_the_family_door(tmp_path):
    with TestClient(make_api(presence_dir=tmp_path, family_port=80)) as c:   # TestClient: the server is :80
        r = c.options("/os/api/presence", headers={"Origin": APP})
        assert r.status_code == 405 and "access-control-allow-origin" not in r.headers


def test_api_without_origins_has_no_cors(tmp_path):
    app = api.create_app(token=OWNER, reader_conninfo="", presence_dir=tmp_path, app_origins=())
    with TestClient(app) as c:
        assert c.options("/os/api/presence", headers={"Origin": APP}).status_code == 405


def test_ingest_cors_only_on_blob_uploads(tmp_path):
    store = location.Store(tmp_path / "loc")
    store.root.mkdir(mode=0o700)
    store.prepare()
    app = location.create_ingest_app(store=store, phone_token="p" * 40, owner_token=OWNER, app_origins=(APP,),
                                      now=lambda: datetime(2026, 12, 19, 20, tzinfo=UTC))
    with TestClient(app) as c:
        pre = c.options("/os/ingest/blob/labels", headers={"Origin": APP, "Access-Control-Request-Method": "POST"})
        assert pre.status_code == 204 and pre.headers["access-control-allow-origin"] == APP
        assert pre.headers["access-control-allow-methods"] == "POST"
        up = c.post("/os/ingest/blob/labels", content=b"\x01" * 300,
                    headers={"Origin": APP, "Authorization": f"Bearer {OWNER}"})
        assert up.status_code == 201 and up.headers["access-control-allow-origin"] == APP
        assert up.headers["content-security-policy"].startswith("default-src 'none'")
        # The phone is not a browser: /owntracks never has CORS. Neither does another origin.
        assert "access-control-allow-origin" not in c.options("/os/ingest/owntracks", headers={"Origin": APP}).headers
        bad = c.post("/os/ingest/blob/labels", content=b"\x02" * 300,
                     headers={"Origin": "https://evil.example", "Authorization": f"Bearer {OWNER}"})
        assert "access-control-allow-origin" not in bad.headers


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), "-c", "commit.gpgsign=false", *args], check=True,
                          capture_output=True, text=True).stdout.strip()


def test_mac_snapshot_never_touches_head_index_or_files(tmp_path):
    from diego_os import mac_snapshot

    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "t@t")
    git(repo, "config", "user.name", "t")
    (repo / "web").mkdir()
    (repo / "web" / "a.ts").write_text("v1")
    (repo / "src.py").write_text("s1")
    (repo / ".gitignore").write_text("web/node_modules/\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    head = git(repo, "rev-parse", "HEAD")
    (repo / "web" / "a.ts").write_text("v2")              # uncommitted: included
    (repo / "web" / "new.ts").write_text("n")              # untracked: included
    (repo / "web" / "node_modules").mkdir()
    (repo / "web" / "node_modules" / "x.js").write_text("x")   # ignored: not included
    (repo / "src.py").write_text("s2")                     # outside web/: not included
    (repo / "staged.txt").write_text("st")
    git(repo, "add", "staged.txt")                         # another session's real index
    before_status = git(repo, "status", "--porcelain")
    out = mac_snapshot.snapshot(repo)
    assert out["changed"] and git(repo, "rev-parse", "HEAD") == head
    assert git(repo, "status", "--porcelain") == before_status
    files = git(repo, "ls-tree", "-r", "--name-only", out["commit"]).splitlines()
    assert "web/new.ts" in files and "web/node_modules/x.js" not in files and "staged.txt" not in files
    assert git(repo, "show", f"{out['commit']}:web/a.ts") == "v2" and git(repo, "show", f"{out['commit']}:src.py") == "s1"
    assert mac_snapshot.snapshot(repo) == {"ref": mac_snapshot.REF, "commit": out["commit"], "changed": False}
    (repo / "web" / "a.ts").write_text("v3")
    again = mac_snapshot.snapshot(repo)
    assert again["changed"] and git(repo, "rev-parse", f"{again['commit']}^") == out["commit"]


@pytest.fixture()
def mac(tmp_path, monkeypatch):
    loader = importlib.machinery.SourceFileLoader("diego_os_mac", str(ROOT / "deploy" / "mac" / "diego-os-mac"))
    spec = importlib.util.spec_from_loader("diego_os_mac", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    base = tmp_path / "DiegoOS"
    monkeypatch.setattr(mod, "BASE", base)
    monkeypatch.setattr(mod, "RELEASES", base / "releases")
    monkeypatch.setattr(mod, "STATE", base / "state.json")
    rel = base / "releases" / "abc"
    (rel / "assets").mkdir(parents=True)
    (rel / "index.html").write_text("<!doctype html><title>Diego OS</title>")
    (rel / "assets" / "index-AbCd1234.js").write_text("console.log(1)")
    (rel / "diego-os-mac").write_text("#!/usr/bin/env python3\n")
    manifest = mod.manifest_of(rel)
    (rel / "MANIFEST.json").write_text(json.dumps(manifest))
    mod.save_state({"pinned": "abc", "manifest_sha256": mod.sha256(rel / "MANIFEST.json")})
    return mod, rel


def request(mod, method: str, path: str, host: str = "localhost:4317"):
    class Fake(mod.Handler):
        def __init__(self):  # no socket: built by hand
            self.rfile, self.wfile = io.BytesIO(), io.BytesIO()
            self.command, self.path, self.request_version = method, path, "HTTP/1.1"
            self.headers = {"Host": host}
            self.client_address, self.requestline = ("127.0.0.1", 1), f"{method} {path} HTTP/1.1"
    h = Fake()
    getattr(h, f"do_{method}")()
    head, _, body = h.wfile.getvalue().partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    headers = dict(line.split(": ", 1) for line in lines[1:])
    return int(lines[0].split()[1]), headers, body


def test_mac_server_serves_only_the_verified_build(mac):
    mod, _rel = mac
    mod.Handler.files = mod.load_release()
    status, headers, body = request(mod, "GET", "/os/")
    assert status == 200 and b"Diego OS" in body and headers["Cache-Control"] == "no-store"
    assert "connect-src 'self' https://zephyr-vps.tailnet-example.ts.net" in headers["Content-Security-Policy"]
    status, headers, _ = request(mod, "GET", "/os/assets/index-AbCd1234.js")
    assert status == 200 and "immutable" in headers["Cache-Control"] and headers["Content-Type"].startswith("text/javascript")
    assert request(mod, "GET", "/")[0] == 302
    assert request(mod, "GET", "/os/../MANIFEST.json")[0] == 404
    assert request(mod, "GET", "/os/diego-os-mac")[0] == 404           # the program is not served
    assert request(mod, "GET", "/os/", host="evil.example:4317")[0] == 421   # DNS rebinding
    assert request(mod, "POST", "/os/")[0] == 405


@pytest.mark.parametrize("tamper", ["file", "extra", "manifest"])
def test_mac_server_refuses_a_tampered_build(mac, tamper):
    mod, rel = mac
    if tamper == "file":
        (rel / "assets" / "index-AbCd1234.js").write_text("fetch('https://evil.example')")
    elif tamper == "extra":
        (rel / "assets" / "evil-ZZZZZZZZ.js").write_text("x")
    else:
        m = json.loads((rel / "MANIFEST.json").read_text())
        m["index.html"] = hashlib.sha256(b"other").hexdigest()
        (rel / "MANIFEST.json").write_text(json.dumps(m))
    with pytest.raises(SystemExit) as exc:
        mod.load_release()
    assert exc.value.code == 78
