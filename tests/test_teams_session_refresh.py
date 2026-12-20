"""teams-session-refresh (deploy/teams-ro/session_refresh.py + session_refresh.mjs) and teams_session.

- End to end against a FAKE Microsoft (TLS with a test CA): the launcher runs in a subprocess WITH its
  sandbox (Landlock + seccomp) and the Node helper under landlock_exec.py. Checks the refresh token renewal
  (prompt=none flow), the HTTP refresh, the atomic 0600 replace of the canonical session and of the proxy copy, that
  the proxy copy does NOT carry the refresh token or login cookies, and that no token shows up in the output or status.
- Landlock probes: the proxy's child (server.py) writes nowhere (only /dev/null), does not read the canonical
  session or the 1Password token, only connects to 443, does not listen and opens no UNIX sockets; the helper has no
  TCP, UDP or listen() and only writes its two files; the launcher only connects to 443.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
import urllib.parse
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from diego_os import landlock, teams_session, watchdog

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "deploy" / "teams-ro" / "session_refresh.py"
SERVER = ROOT / "deploy" / "teams-ro" / "server.py"
LANDLOCK_EXEC = ROOT / "deploy" / "launchers" / "landlock_exec.py"
MSTEAMS = Path("/home/user/proyectos/msteams-mcp")
NODE = Path("/home/user/.local/share/fnm/node-versions/v20.19.6/installation/bin/node")
TENANT = "11111111-2222-3333-4444-555555555555"

needs_node = pytest.mark.skipif(not (MSTEAMS / "dist" / "index.js").exists() or not NODE.exists(),
                                reason="msteams-mcp/node not installed locally")
needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI missing")


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _landlock_abi() -> int:
    try:
        return landlock.impl().abi()
    except Exception:  # noqa: BLE001
        return 0


needs_landlock = pytest.mark.skipif(_landlock_abi() < 6, reason="Landlock ABI >= 6 needed (net + scope)")


# ── teams_session (status, report, atomic install, watchdog) ─────────────────────────────────────────────────

def test_install_atomic_is_0600_and_readers_never_see_partial_files(tmp_path: Path):
    dest = tmp_path / "d" / "session-state.json"
    old = b"A" * 200_000
    new = b"B" * 300_000
    teams_session.install_atomic(old, dest)
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    assert stat.S_IMODE(dest.parent.stat().st_mode) == 0o700
    seen: set[bytes] = set()
    stop = threading.Event()

    def reader() -> None:
        while not stop.is_set():
            data = dest.read_bytes()
            seen.add(data[:1] + str(len(data)).encode())

    t = threading.Thread(target=reader)
    t.start()
    for i in range(60):
        teams_session.install_atomic(new if i % 2 == 0 else old, dest)
    stop.set()
    t.join()
    assert seen <= {b"A200000", b"B300000"}
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    assert not [p for p in dest.parent.iterdir() if p.name.endswith(".tmp")]


def test_record_attempt_keeps_last_success_and_closed_vocabulary(tmp_path: Path):
    path = tmp_path / "status.json"
    t0 = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
    ok = teams_session.record_attempt(now=t0, ok=True, path=path, session_expires_at=t0 + timedelta(minutes=70),
                                      refresh_token_expires_at=t0 + timedelta(hours=24), rt_renewed=True)
    assert ok["last_refresh_at"] == t0.isoformat() and ok["rt_renewed_at"] == t0.isoformat()
    fail = teams_session.record_attempt(now=t0 + timedelta(minutes=30), ok=False, path=path,
                                        error_class="Token refresh failed: eyJsecret", error_code="has spaces!")
    assert fail["last_refresh_at"] == t0.isoformat()            # the last success is kept
    assert fail["last_refresh_error_class"] == "Unknown"         # never free text
    assert fail["last_refresh_error_code"] is None
    assert fail["consecutive_failures"] == 1 and fail["session_expires_at"] == ok["session_expires_at"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "eyJ" not in path.read_text()


def test_report_statuses(tmp_path: Path):
    path = tmp_path / "status.json"
    t0 = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
    assert teams_session.report(now=t0, path=path)["status"] == "unavailable"
    teams_session.record_attempt(now=t0, ok=True, path=path, session_expires_at=t0 + timedelta(minutes=70),
                                 refresh_token_expires_at=t0 + timedelta(hours=20))
    rep = teams_session.report(now=t0 + timedelta(minutes=10), path=path)
    assert rep["status"] == "ok" and rep["session_minutes_remaining"] == 60
    assert rep["last_refresh_at"] == t0.isoformat() and rep["last_refresh_error_class"] is None
    assert teams_session.report(now=t0 + timedelta(minutes=60), path=path)["status"] == "warning"
    assert teams_session.report(now=t0 + timedelta(minutes=71), path=path)["status"] == "expired"
    teams_session.record_attempt(now=t0, ok=True, path=path, session_expires_at=t0 + timedelta(hours=5))
    assert teams_session.report(now=t0 + timedelta(hours=3), path=path)["status"] == "refresher_stale"
    teams_session.record_attempt(now=t0, ok=False, error_class="ReloginRequired", needs_relogin=True, path=path)
    rep = teams_session.report(now=t0, path=path)
    assert rep["status"] == "relogin_required" and rep["needs_relogin"] is True


def test_watchdog_relogin_alert_is_sent_once_then_resolved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    status = tmp_path / "status.json"
    state = tmp_path / "watchdog.json"
    monkeypatch.setattr(watchdog, "problems", lambda conn, **kw: {})
    t0 = datetime.now(UTC)
    teams_session.record_attempt(now=t0, ok=False, error_class="NetworkError", path=status)
    extra = lambda: teams_session.relogin_problem(path=status)
    assert watchdog.check(None, state=state, extra=extra) == ""       # a transient failure does not alert
    teams_session.record_attempt(now=t0, ok=False, error_class="ReloginRequired", needs_relogin=True, path=status)
    first = watchdog.check(None, state=state, extra=extra)
    assert "msteams-mcp/dist/cli.js login" in first and "teams-session-refresh.service" in first
    assert teams_session.RELOGIN_DOC in first
    assert len([ln for ln in first.splitlines() if ln.startswith("•")]) == 1
    assert watchdog.check(None, state=state, extra=extra) == ""       # not on every run
    teams_session.record_attempt(now=t0, ok=True, path=status, session_expires_at=t0 + timedelta(hours=1))
    resolved = watchdog.check(None, state=state, extra=extra)
    assert "Teams" in resolved and "renewing" in resolved


# ── egress proxy ──────────────────────────────────────────────────────────────────────────────────────────────

def _connect_via(sock_path: Path, target: str) -> tuple[bytes, socket.socket]:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(str(sock_path))
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(1024)
        if not chunk:
            break
        buf += chunk
    return buf.split(b"\r\n", 1)[0], s


def test_egress_proxy_allows_only_listed_hosts_on_443(tmp_path: Path):
    mod = _load("teams_refresh_launcher", LAUNCHER)
    echo = socket.socket()
    echo.bind(("127.0.0.1", 0))
    echo.listen(4)
    port = echo.getsockname()[1]

    def serve_echo() -> None:
        while True:
            try:
                c, _ = echo.accept()
            except OSError:
                return
            data = c.recv(100)
            c.sendall(b"echo:" + data)
            c.close()

    threading.Thread(target=serve_echo, daemon=True).start()
    proxy = mod.EgressProxy(tmp_path / "e.sock", resolve=lambda h, p: ("127.0.0.1", port))
    proxy.start_listening()
    assert stat.S_IMODE(os.stat(tmp_path / "e.sock").st_mode) == 0o600
    proxy.serve()
    try:
        for bad in ("evil.example.com:443", "login.microsoftonline.com:80", "login.microsoftonline.com.evil.com:443",
                    "LOGIN.microsoftonline.com:8443", "graph.microsoft.com:443", "127.0.0.1:443"):
            line, s = _connect_via(tmp_path / "e.sock", bad)
            s.close()
            assert line.startswith(b"HTTP/1.1 403"), bad
        line, s = _connect_via(tmp_path / "e.sock", "login.microsoftonline.com:443")
        assert line == b"HTTP/1.1 200 Connection Established"
        s.sendall(b"hi")
        assert s.recv(100) == b"echo:hi"
        s.close()
        assert proxy.counts == {"allowed": 1, "refused": 6}
    finally:
        proxy.close()
        echo.close()


def test_resolve_public_refuses_loopback_lan_and_tailnet(monkeypatch: pytest.MonkeyPatch):
    mod = _load("teams_refresh_launcher2", LAUNCHER)
    for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.2", "100.101.102.103", "169.254.1.1", "::1", "fd00::1"):
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        monkeypatch.setattr(socket, "getaddrinfo", lambda *a, _ip=ip, _f=fam, **k: [(_f, 1, 6, "", (_ip, 443))])
        with pytest.raises(OSError):
            mod.resolve_public("login.microsoftonline.com", 443)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, 1, 6, "", ("20.190.151.7", 443))])
    assert mod.resolve_public("login.microsoftonline.com", 443) == ("20.190.151.7", 443)


# ── fake Microsoft ────────────────────────────────────────────────────────────────────────────────────────────

def _jwt(claims: dict[str, Any]) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'none', 'typ': 'JWT'})}.{enc(claims)}.sig"


SCOPES = {
    "substrate.office.com": "https://substrate.office.com/SubstrateSearch-Internal.ReadWrite",
    "api.spaces.skype.com": "https://api.spaces.skype.com/Authorization.ReadWrite",
    "chatsvcagg.teams.microsoft.com": "https://chatsvcagg.teams.microsoft.com/user_impersonation",
}


class FakeMicrosoft:
    """login.microsoftonline.com (authorize + token) and authsvc.teams.microsoft.com on a single TLS server."""

    def __init__(self, cert: Path, key: Path) -> None:
        self.valid_rts = {"RT-CANARY-0"}
        self.valid_ests = {"ESTS-CANARY-1"}
        self.sso_ok = True
        self.issued: set[str] = set(self.valid_rts) | set(self.valid_ests)
        self.hits: dict[str, int] = {"authorize": 0, "token_rt": 0, "token_code": 0, "authz": 0}
        self.codes: dict[str, str] = {}
        self.on_token: Any = None
        self.n = 0
        self.lock = threading.Lock()
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                return

            def _json(self, status: int, doc: dict[str, Any], extra: list[tuple[str, str]] = ()) -> None:
                raw = json.dumps(doc).encode()
                self.send_response(status)
                for k, v in extra:
                    self.send_header(k, v)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # authorize
                u = urllib.parse.urlsplit(self.path)
                q = dict(urllib.parse.parse_qsl(u.query))
                assert u.path == f"/{TENANT}/oauth2/v2.0/authorize" and q["prompt"] == "none"
                outer.hits["authorize"] += 1
                cookies = dict(p.strip().split("=", 1) for p in (self.headers.get("Cookie") or "").split(";") if "=" in p)
                base = "https://teams.microsoft.com/v2/authv2#"
                if outer.sso_ok and cookies.get("ESTSAUTHPERSISTENT") in outer.valid_ests:
                    code = outer._new("CODE-CANARY")
                    outer.codes[code] = q["code_challenge"]
                    ests = outer._new("ESTS-CANARY")
                    outer.valid_ests.add(ests)
                    frag = urllib.parse.urlencode({"code": code, "state": q["state"], "client_info": "x"})
                    self.send_response(302)
                    self.send_header("Location", base + frag)
                    self.send_header("Set-Cookie", f"ESTSAUTHPERSISTENT={ests}; domain=.login.microsoftonline.com; "
                                                   "path=/; expires=Wed, 17 Mar 2027 18:51:20 GMT; secure; HttpOnly; SameSite=None")
                else:
                    frag = urllib.parse.urlencode({"error": "interaction_required", "state": q["state"],
                                                   "error_description": "AADSTS50058: silent sign-in failed for ESTS-CANARY"})
                    self.send_response(302)
                    self.send_header("Location", base + frag)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
                if self.path == "/v1.0/authz":
                    outer.hits["authz"] += 1
                    skype = outer._jwt_token({"skypeid": "orgid:abc", "exp": int(time.time()) + 86400})
                    self._json(200, {"tokens": {"skypeToken": skype, "expiresIn": 86400}})
                    return
                assert self.path == f"/{TENANT}/oauth2/v2.0/token"
                assert self.headers.get("Origin") == "https://teams.microsoft.com"
                form = dict(urllib.parse.parse_qsl(body))
                if outer.on_token:
                    hook, outer.on_token = outer.on_token, None
                    hook()
                if form["grant_type"] == "authorization_code":
                    outer.hits["token_code"] += 1
                    challenge = outer.codes.pop(form["code"], None)
                    digest = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=").decode()
                    if challenge != digest:
                        self._json(400, {"error": "invalid_grant", "error_description": "AADSTS70008 bad code"})
                        return
                    rt = outer._new("RT-CANARY")
                    outer.valid_rts.add(rt)
                    self._json(200, {"access_token": outer._jwt_token({"aud": "spaces", "exp": int(time.time()) + 3600}),
                                     "refresh_token": rt, "refresh_token_expires_in": 86400, "token_type": "Bearer",
                                     "expires_in": 3600, "scope": SCOPES["api.spaces.skype.com"], "id_token": "x"})
                    return
                outer.hits["token_rt"] += 1
                if form["refresh_token"] not in outer.valid_rts:
                    self._json(400, {"error": "invalid_grant", "error_description":
                                     "AADSTS700084: The refresh token was issued to a single page app (SPA), RT-CANARY"})
                    return
                resource = next(r for r in SCOPES if r in form["scope"])
                rt = outer._new("RT-CANARY")
                outer.valid_rts.add(rt)
                self._json(200, {"access_token": outer._jwt_token({"aud": resource, "exp": int(time.time()) + 3600}),
                                 "refresh_token": rt, "token_type": "Bearer", "expires_in": 3600,
                                 "scope": SCOPES[resource]})

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def _new(self, prefix: str) -> str:
        with self.lock:
            self.n += 1
            value = f"{prefix}-{self.n}-{os.urandom(4).hex()}"
            self.issued.add(value)
            return value

    def _jwt_token(self, claims: dict[str, Any]) -> str:
        token = _jwt({**claims, "n": self._new("JWT-CANARY")})
        self.issued.add(token)
        return token

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture(scope="module")
def fake_ca(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    if shutil.which("openssl") is None:
        pytest.skip("openssl CLI missing")
    d = tmp_path_factory.mktemp("ca")
    run = lambda *a: subprocess.run(["openssl", *a], cwd=d, check=True, capture_output=True)
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
        "-subj", "/CN=Diego OS test CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=login.microsoftonline.com")
    (d / "ext.cnf").write_text("subjectAltName=DNS:login.microsoftonline.com,DNS:authsvc.teams.microsoft.com\n"
                               "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
    run("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem",
        "-days", "2", "-extfile", "ext.cnf")
    return {"ca": d / "ca.pem", "cert": d / "srv.pem", "key": d / "srv.key"}


@pytest.fixture()
def fake_ms(fake_ca: dict[str, Path]):
    server = FakeMicrosoft(fake_ca["cert"], fake_ca["key"])
    yield server
    server.close()


NODE_SESSION = f"""
const [mode, file] = process.argv.slice(2);
const ss = await import('{MSTEAMS}/dist/auth/session-store.js');
const fs = await import('node:fs');
if (mode === 'write') {{
  ss.writeSessionState(JSON.parse(fs.readFileSync(0, 'utf8')));
}} else {{
  const {{ decrypt }} = await import('{MSTEAMS}/dist/auth/crypto.js');
  process.stdout.write(decrypt(JSON.parse(fs.readFileSync(file, 'utf8'))));
}}
"""


def _node(home: Path, mode: str, file: Path | None = None, stdin: str = "") -> str:
    script = home.parent / "node_session.mjs"
    script.write_text(NODE_SESSION)
    res = subprocess.run([str(NODE), str(script), mode, str(file or "")], input=stdin, capture_output=True,
                         text=True, env={"HOME": str(home), "PATH": "/usr/bin"}, timeout=30, check=True)
    return res.stdout


def _seed_session(home: Path, *, rt_expires_in: timedelta, rt: str = "RT-CANARY-0", ests: str = "ESTS-CANARY-1") -> None:
    now = int(time.time())
    expired = now - 600
    acct = "uid.utid"
    ls = [
        {"name": f"{acct}-login.windows.net-refreshtoken-5e3ce6c0-2b1f-4285-8d4b-75ee78787346----",
         "value": json.dumps({"credentialType": "RefreshToken", "homeAccountId": acct, "environment": "login.windows.net",
                              "clientId": "5e3ce6c0-2b1f-4285-8d4b-75ee78787346", "secret": rt,
                              "expiresOn": str(int(now + rt_expires_in.total_seconds())), "lastUpdatedAt": str(now * 1000)})},
        {"name": f"{acct}-login.windows.net-idtoken-5e3ce6c0-{TENANT}---",
         "value": json.dumps({"credentialType": "IdToken", "homeAccountId": acct, "realm": TENANT,
                              "secret": _jwt({"tid": TENANT, "login_hint": "HINT-CANARY", "exp": expired})})},
    ]
    for resource, target in SCOPES.items():
        ls.append({"name": f"{acct}-login.windows.net-accesstoken-5e3ce6c0-{TENANT}-{target.lower()}",
                   "value": json.dumps({"credentialType": "AccessToken", "homeAccountId": acct,
                                        "environment": "login.windows.net", "clientId": "5e3ce6c0", "realm": TENANT,
                                        "target": target, "tokenType": "Bearer",
                                        "secret": _jwt({"aud": resource, "exp": expired}), "expiresOn": str(expired),
                                        "extendedExpiresOn": str(expired), "cachedAt": str(expired - 3600)})})
    state = {"cookies": [{"name": "ESTSAUTHPERSISTENT", "value": ests, "domain": ".login.microsoftonline.com",
                          "path": "/", "expires": now + 80 * 86400, "httpOnly": True, "secure": True, "sameSite": "None"}],
             "origins": [{"origin": "https://teams.microsoft.com", "localStorage": ls}]}
    _node(home, "write", stdin=json.dumps(state))


def _read_session(home: Path, path: Path) -> dict[str, Any]:
    return json.loads(_node(home, "read", path))


DRIVER = """
import importlib.util, json, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("sr", sys.argv[1]); mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
cfg = json.loads(sys.argv[2]); port = cfg["port"]
doc = mod.refresh_once(canonical_dir=Path(cfg["canonical"]), published_home=Path(cfg["published"]),
                       status=Path(cfg["status"]), work_root=Path(cfg["work_root"]), sandbox=cfg["sandbox"],
                       node_bin=cfg["node"], msteams_dir=cfg["msteams"],
                       resolve=lambda h, p: ("127.0.0.1", port), upstream_ports=frozenset({port}),
                       helper_extra_env={"NODE_EXTRA_CA_CERTS": cfg["ca"]}, helper_extra_read=(cfg["ca"],),
                       retry_delay=-1)
print(mod._summary(doc))
"""


def _run_refresher(tmp: Path, fake: FakeMicrosoft, ca: Path, *, sandbox: bool = True) -> tuple[subprocess.CompletedProcess, dict]:
    (tmp / "work").mkdir(exist_ok=True)
    cfg = {"port": fake.port, "canonical": str(tmp / "home" / ".teams-mcp-server"), "published": str(tmp / "pub"),
           "status": str(tmp / "state" / "status.json"), "work_root": str(tmp / "work"), "sandbox": sandbox,
           "node": str(NODE), "msteams": str(MSTEAMS), "ca": str(ca)}
    driver = tmp / "driver.py"
    driver.write_text(DRIVER)
    proc = subprocess.run([sys.executable, str(driver), str(LAUNCHER), json.dumps(cfg)], capture_output=True,
                          text=True, timeout=120, cwd=tmp, check=False)
    status = json.loads((tmp / "state" / "status.json").read_text()) if (tmp / "state" / "status.json").exists() else {}
    return proc, status


def _assert_no_secret(fake: FakeMicrosoft, *texts: str) -> None:
    for text in texts:
        assert "eyJ" not in text and "CANARY" not in text, "token material leaked"
        for secret in fake.issued:
            assert secret not in text


def _has_rt(state: dict[str, Any]) -> bool:
    return any('"RefreshToken"' in item["value"] or "-refreshtoken-" in item["name"]
               for o in state["origins"] for item in o["localStorage"])


@needs_node
@needs_openssl
@needs_landlock
def test_refresh_renews_rt_and_replaces_session_atomically_0600(tmp_path: Path, fake_ms: FakeMicrosoft,
                                                                 fake_ca: dict[str, Path]):
    home = tmp_path / "home"
    home.mkdir()
    _seed_session(home, rt_expires_in=timedelta(hours=1))            # < 3 h: time to renew the RT
    canonical = home / ".teams-mcp-server" / "session-state.json"
    inode_before = canonical.stat().st_ino

    proc, status = _run_refresher(tmp_path, fake_ms, fake_ca["ca"])
    assert proc.returncode == 0, proc.stderr[-500:]
    assert "ok" in proc.stdout and "renewed" in proc.stdout
    assert status["last_attempt_ok"] is True and status["needs_relogin"] is False
    assert status["egress"] == {"allowed": fake_ms.hits["authorize"] + fake_ms.hits["token_code"]
                                + fake_ms.hits["token_rt"] + fake_ms.hits["authz"], "refused": 0}
    assert fake_ms.hits["authorize"] == 1 and fake_ms.hits["token_code"] == 1 and fake_ms.hits["token_rt"] == 3
    rt_exp = datetime.fromisoformat(status["refresh_token_expires_at"])
    assert timedelta(hours=23) < rt_exp - datetime.now(UTC) <= timedelta(hours=24, minutes=1)
    assert 50 <= teams_session.report(path=tmp_path / "state" / "status.json")["session_minutes_remaining"] <= 60

    # Canonical: replaced (rename: new inode), 0600, with the rotated RT and the new SSO cookie.
    assert canonical.stat().st_ino != inode_before
    assert stat.S_IMODE(canonical.stat().st_mode) == 0o600
    full = _read_session(home, canonical)
    rts = [json.loads(i["value"]) for o in full["origins"] for i in o["localStorage"] if "-refreshtoken-" in i["name"]]
    assert len(rts) == 1 and rts[0]["secret"] in fake_ms.valid_rts and rts[0]["secret"] != "RT-CANARY-0"
    ests = [c["value"] for c in full["cookies"] if c["name"] == "ESTSAUTHPERSISTENT"]
    assert ests and ests[0] != "ESTS-CANARY-1" and ests[0] in fake_ms.valid_ests

    # Proxy copy: 0600 in its 0700 folder, WITHOUT the refresh token or login cookies; token-cache → /dev/null.
    pub_dir = tmp_path / "pub" / ".teams-mcp-server"
    published = pub_dir / "session-state.json"
    assert stat.S_IMODE(published.stat().st_mode) == 0o600 and stat.S_IMODE(pub_dir.stat().st_mode) == 0o700
    assert os.readlink(pub_dir / "token-cache.json") == "/dev/null"
    proxy_state = _read_session(home, published)
    assert not _has_rt(proxy_state)
    assert not [c for c in proxy_state["cookies"] if "microsoftonline" in c.get("domain", "")]
    assert [c for c in proxy_state["cookies"] if c["name"] == "skypetoken_asm"]

    # Nothing temporary is left and no token shows up in the output or the status.
    assert not list((tmp_path / "work").iterdir())
    _assert_no_secret(fake_ms, proc.stdout, proc.stderr, (tmp_path / "state" / "status.json").read_text())

    # Second run: the RT now has ~24 h → only the HTTP refresh, no authorize.
    proc2, status2 = _run_refresher(tmp_path, fake_ms, fake_ca["ca"])
    assert proc2.returncode == 0 and status2["last_attempt_ok"] is True
    assert fake_ms.hits["authorize"] == 1 and fake_ms.hits["token_rt"] == 6


@needs_node
@needs_openssl
@needs_landlock
def test_revoked_session_needs_relogin_and_leaves_files_untouched(tmp_path: Path, fake_ms: FakeMicrosoft,
                                                                   fake_ca: dict[str, Path]):
    home = tmp_path / "home"
    home.mkdir()
    _seed_session(home, rt_expires_in=timedelta(hours=-1), rt="RT-CANARY-dead")
    fake_ms.sso_ok = False                                           # Microsoft revoked the SSO: interaction_required
    canonical = home / ".teams-mcp-server" / "session-state.json"
    before = canonical.read_bytes()

    proc, status = _run_refresher(tmp_path, fake_ms, fake_ca["ca"])
    assert proc.returncode == 0                                      # the driver does not fail; the status does
    assert status["last_attempt_ok"] is False and status["needs_relogin"] is True
    assert status["last_refresh_error_class"] == "ReloginRequired"
    assert status["last_refresh_error_code"] in {"AADSTS50058", "interaction_required"}
    assert canonical.read_bytes() == before
    assert not (tmp_path / "pub" / ".teams-mcp-server" / "session-state.json").exists()
    msg = teams_session.relogin_problem(path=tmp_path / "state" / "status.json")
    assert list(msg) == ["teams:relogin"]
    _assert_no_secret(fake_ms, proc.stdout, proc.stderr, (tmp_path / "state" / "status.json").read_text(),
                      json.dumps(msg))


@needs_node
@needs_openssl
@needs_landlock
def test_concurrent_login_is_never_overwritten(tmp_path: Path, fake_ms: FakeMicrosoft, fake_ca: dict[str, Path]):
    home = tmp_path / "home"
    home.mkdir()
    _seed_session(home, rt_expires_in=timedelta(hours=20))
    canonical = home / ".teams-mcp-server" / "session-state.json"
    login_bytes = b'{"iv":"aa","content":"bb","tag":"cc","version":1}'
    fake_ms.on_token = lambda: teams_session.install_atomic(login_bytes, canonical)   # a "login" in the middle of the run

    proc, status = _run_refresher(tmp_path, fake_ms, fake_ca["ca"])
    assert status["last_refresh_error_class"] == "ConcurrentLogin" and status["needs_relogin"] is False
    assert canonical.read_bytes() == login_bytes
    _assert_no_secret(fake_ms, proc.stdout, proc.stderr)


def test_missing_session_asks_for_login_without_network(tmp_path: Path):
    mod = _load("teams_refresh_launcher3", LAUNCHER)
    doc = mod.refresh_once(canonical_dir=tmp_path / "nope", published_home=tmp_path / "pub",
                           status=tmp_path / "s" / "status.json", work_root=tmp_path, sandbox=False,
                           resolve=lambda h, p: (_ for _ in ()).throw(AssertionError("no network")))
    assert doc["last_refresh_error_class"] == "SessionMissing" and doc["needs_relogin"] is True


# ── Landlock probes ───────────────────────────────────────────────────────────────────────────────────────────

PROBE = r"""
import errno, json, os, socket, sys
cfg = json.loads(sys.argv[1]); out = {}
def attempt(name, fn):
    try:
        fn(); out[name] = "ok"
    except OSError as e:
        out[name] = errno.errorcode.get(e.errno, str(e.errno))
def create(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.close(fd); os.unlink(path)
def append(path):
    with open(path, "ab") as f: f.write(b"")
def read(path):
    with open(path, "rb") as f: f.read(1)
def tcp(port):
    s = socket.socket(); s.settimeout(2)
    try: s.connect(("127.0.0.1", port))
    finally: s.close()
def listen_tcp():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1); s.close()
def listen_unbound():
    s = socket.socket(); s.listen(1); s.close()
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"x", ("127.0.0.1", 53)); s.close()
def unix_connect(path):
    s = socket.socket(socket.AF_UNIX); s.connect(path); s.close()
for name, path in cfg.get("create", {}).items(): attempt("create:" + name, lambda p=path: create(p))
for name, path in cfg.get("append", {}).items(): attempt("append:" + name, lambda p=path: append(p))
for name, path in cfg.get("read", {}).items(): attempt("read:" + name, lambda p=path: read(p))
for port in cfg.get("tcp", []): attempt(f"tcp:{port}", lambda p=port: tcp(p))
attempt("listen_tcp", listen_tcp); attempt("listen_unbound", listen_unbound); attempt("udp", udp)
if cfg.get("unix"): attempt("unix", lambda: unix_connect(cfg["unix"]))
print(json.dumps(out))
"""


def _probe(cmd_prefix: list[str], cfg: dict[str, Any], env: dict[str, str] | None = None) -> dict[str, str]:
    cmd = cmd_prefix + ["/usr/bin/python3", "-I", "-S", "-c", PROBE, json.dumps(cfg)]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=env or {"PATH": "/usr/bin"}, check=False)
    assert res.returncode == 0, res.stderr[-800:]
    return json.loads(res.stdout.strip().splitlines()[-1])


DENIED = {"EACCES", "EPERM"}


@needs_node
@needs_landlock
def test_proxy_child_is_write_less_and_443_only(tmp_path: Path):
    mod = _load("teams_ro_server_probe", SERVER)
    cmd = mod.build_child_command(use_landlock=True)
    prefix = cmd[:cmd.index("--") + 1]
    flags = prefix[4:-1]
    assert "--hide" not in flags and flags.count("--write") == 1 and flags[flags.index("--write") + 1] == "/dev/null"
    assert {"--no-unix-socket", "--scope", "--no-dbus"} <= set(flags)
    assert flags[flags.index("--connect-tcp") + 1] == "443" and flags[flags.index("--bind-tcp") + 1] == "none"
    canonical = Path.home() / ".teams-mcp-server"
    rand = os.urandom(4).hex()
    unix_path = tmp_path / "u.sock"
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(unix_path))
    srv.listen(1)
    published_dir = Path(str(mod.PUBLISHED_HOME)) / ".teams-mcp-server"
    cfg = {
        "create": {"tmp": str(tmp_path / f"x{rand}"), "canonical_dir": str(canonical / f".probe-{rand}"),
                   "home": str(Path.home() / f".probe-{rand}"),
                   **({"published_dir": str(published_dir / f".probe-{rand}")} if published_dir.is_dir() else {})},
        "read": {"canonical_session": str(canonical / "session-state.json"),
                 "op_token": "/home/user/.config/hermes/credentials/op-service-account-token",
                 "etc_hosts": "/etc/hosts"},
        "tcp": [22, 80, 5432, 8443],
        "unix": str(unix_path),
    }
    try:
        out = _probe(prefix, cfg)
    finally:
        srv.close()
    for key in ("create:tmp", "create:canonical_dir", "create:home", "create:published_dir"):
        if key in out:
            assert out[key] in DENIED, (key, out[key])
    assert out["read:etc_hosts"] == "ok"
    if (canonical / "session-state.json").exists():
        assert out["read:canonical_session"] in DENIED      # neither the RT nor the 90-day SSO cookie
    if Path(cfg["read"]["op_token"]).exists():
        assert out["read:op_token"] in DENIED
    for port in cfg["tcp"]:
        assert out[f"tcp:{port}"] in DENIED, port
    assert out["listen_tcp"] in DENIED and out["listen_unbound"] in DENIED
    assert out["unix"] in DENIED                                 # --no-unix-socket: no D-Bus, no systemd


@needs_node
@needs_landlock
def test_refresh_helper_has_no_network_and_writes_only_its_two_files(tmp_path: Path):
    mod = _load("teams_refresh_launcher_probe", LAUNCHER)
    work_home = tmp_path / "home"
    session_dir = work_home / ".teams-mcp-server"
    session_dir.mkdir(parents=True)
    for name in ("session-state.json", mod.PROXY_COPY):
        (session_dir / name).write_bytes(b"")
    cmd = mod.build_helper_command(node_bin=str(NODE), msteams_dir=str(MSTEAMS), work_home=work_home)
    prefix = cmd[:cmd.index("--") + 1]
    egress = tmp_path / "egress.sock"
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(egress))
    srv.listen(1)
    rand = os.urandom(4).hex()
    cfg = {
        "create": {"session_dir": str(session_dir / f"new{rand}"), "tmp": str(tmp_path / f"x{rand}"),
                   "canonical_dir": str(Path.home() / ".teams-mcp-server" / f".probe-{rand}")},
        "append": {"session": str(session_dir / "session-state.json"), "proxy_copy": str(session_dir / mod.PROXY_COPY),
                   "msteams_dist": str(MSTEAMS / "dist" / "index.js")},
        "read": {"canonical_session": str(Path.home() / ".teams-mcp-server" / "session-state.json")},
        "tcp": [443, 80, 53],
        "unix": str(egress),
    }
    try:
        out = _probe(prefix, cfg)
    finally:
        srv.close()
    assert out["append:session"] == "ok" and out["append:proxy_copy"] == "ok"
    assert out["append:msteams_dist"] in DENIED
    for key in ("create:session_dir", "create:tmp", "create:canonical_dir"):
        assert out[key] in DENIED, key
    if (Path.home() / ".teams-mcp-server" / "session-state.json").exists():
        assert out["read:canonical_session"] in DENIED
    for port in (443, 80, 53):
        assert out[f"tcp:{port}"] in DENIED, port                 # not even 443: only the launcher's tunnel
    assert out["udp"] in DENIED and out["listen_tcp"] in DENIED and out["listen_unbound"] in DENIED
    assert out["unix"] == "ok"                                     # its only way out: the proxy's UNIX socket


@needs_landlock
def test_launcher_self_policy_connects_only_to_443(tmp_path: Path):
    code = r"""
import errno, json, socket, sys, importlib.util
spec = importlib.util.spec_from_file_location("sr", sys.argv[1]); mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
from diego_os import landlock
landlock.impl().restrict(mod.self_policy())
out = {}
def attempt(name, fn):
    try: fn(); out[name] = "ok"
    except OSError as e: out[name] = errno.errorcode.get(e.errno, str(e.errno))
def tcp(port):
    s = socket.socket(); s.settimeout(2)
    try: s.connect(("127.0.0.1", port))
    finally: s.close()
for p in (443, 80, 22): attempt(f"tcp:{p}", lambda p=p: tcp(p))
attempt("listen", lambda: socket.socket().listen(1))
attempt("udp", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("127.0.0.1", 53)))
print(json.dumps(out))
"""
    res = subprocess.run([sys.executable, "-c", code, str(LAUNCHER)], capture_output=True, text=True, timeout=30,
                         check=False)
    assert res.returncode == 0, res.stderr[-800:]
    out = json.loads(res.stdout.strip().splitlines()[-1])
    assert out["tcp:443"] not in DENIED                            # ECONNREFUSED or ok: allowed
    assert out["tcp:80"] in DENIED and out["tcp:22"] in DENIED
    assert out["listen"] in DENIED and out["udp"] in DENIED


# ── visibility: gateway_status (teams block), get_source_status and its markdown ───────────────────────────

def test_gateway_status_teams_entry_carries_session_health_not_attestation(tmp_path: Path,
                                                                           monkeypatch: pytest.MonkeyPatch):
    import anyio

    from diego_os.gateway import Gateway
    from diego_os.gateway.config import load
    from tests.test_gateway import stdio_stanza, write_config

    status_file = tmp_path / "ts" / "status.json"
    monkeypatch.setenv(teams_session.STATUS_ENV, str(status_file))
    now = datetime.now(UTC)
    teams_session.record_attempt(now=now, ok=False, error_class="ReloginRequired", needs_relogin=True,
                                 path=status_file, session_expires_at=now - timedelta(minutes=5))
    gw = Gateway(load(write_config(tmp_path / "gw", stdio_stanza("teams", enabled=False))))
    try:
        data = anyio.run(gw.gateway_status)
    finally:
        gw.close()
    teams = next(r for r in data["remotes"] if r["namespace"] == "teams")
    session = teams["session"]
    assert session["status"] == "relogin_required" and session["needs_relogin"] is True
    assert session["session_minutes_remaining"] == 0 and session["last_refresh_error_class"] == "ReloginRequired"
    assert "last_refresh_at" in session and "attested_read_only" not in session


def test_get_source_status_carries_teams_session(dsns, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from diego_os import mcp_format, mcp_server

    status_file = tmp_path / "status.json"
    monkeypatch.setenv(teams_session.STATUS_ENV, str(status_file))
    now = datetime.now(UTC)
    teams_session.record_attempt(now=now, ok=True, path=status_file, session_expires_at=now + timedelta(minutes=61))
    tools = mcp_server.DiegoOSTools(dsns["dos_reader"])
    data = tools.get_source_status()
    ts = data["teams_session"]
    assert ts["status"] == "ok" and 59 <= ts["session_minutes_remaining"] <= 61
    assert ts["last_refresh_at"] and ts["last_refresh_error_class"] is None
    md = mcp_format.format_markdown("get_source_status", data)
    assert "Teams (UAG) session: **ok**" in md


def test_markdown_teams_line_tells_diego_to_sign_in():
    from diego_os import mcp_format

    md = mcp_format.format_markdown("get_source_status", {"now": "x", "sources": [], "teams_session": {
        "status": "relogin_required", "session_minutes_remaining": 0, "last_refresh_at": None,
        "last_refresh_error_class": "ReloginRequired", "needs_relogin": True}})
    assert "relogin_required" in md and "teams-relogin.md" in md and "ReloginRequired" in md
