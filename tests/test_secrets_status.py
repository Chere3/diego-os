"""1Password visibility (part D): secrets.report(), get_source_status, `diego-os secrets` and the watchdog.

Fake `op` (tests/fake_op.py) and a real /heartbeat on loopback; 1Password is never touched.
"""

from __future__ import annotations

import json

import pytest

from diego_os import config, mcp_format, secret_cache, secrets, watchdog
from tests.test_secrets_backends import REF, SA_TOKEN, VALUE, FakeOp, Heartbeat, _unused_port

RATELIMIT = [
    {"type": "token", "action": "write", "limit": 100, "used": 0, "remaining": 100, "reset": 0},
    {"type": "token", "action": "read", "limit": 1000, "used": 12, "remaining": 988, "reset": 0},
    {"type": "account", "action": "read_write", "limit": 1000, "used": 850, "remaining": 150, "reset": 3600},
]


@pytest.fixture()
def fake_op(tmp_path, monkeypatch):
    secrets.forget()
    monkeypatch.delenv("DIEGO_OS_OP_RATELIMIT", raising=False)
    fake = FakeOp(tmp_path, monkeypatch)
    fake.set(connect="ok", service_account="ok", ratelimit=RATELIMIT)
    yield fake
    secrets.forget()


@pytest.fixture()
def no_connect(monkeypatch):
    monkeypatch.setattr(config, "OP_CONNECT_HOST", f"http://127.0.0.1:{_unused_port()}")


@pytest.fixture()
def heartbeat(monkeypatch):
    hb = Heartbeat()
    monkeypatch.setattr(config, "OP_CONNECT_HOST", f"http://127.0.0.1:{hb.port}")
    yield hb
    hb.close()


def ratelimit_calls(fake: FakeOp) -> list[dict]:
    return [c for c in fake.calls() if c["backend"] == "ratelimit"]


def test_service_account_in_use_reports_the_daily_numbers(fake_op, no_connect):
    secrets.op_read(REF)
    rep = secrets.report()
    assert rep["backend"] == "service_account" and rep["active_backend"] == "service_account"
    assert rep["connect"] == {"configured": True, "reachable": False, "host": config.OP_CONNECT_HOST}
    account = rep["service_account"]["ratelimit"]["account_read_write"]
    assert account["used"] == 850 and account["limit"] == 1000 and account["used_fraction"] == 0.85
    assert account["reset_at"] is not None
    assert rep["service_account"]["ratelimit"]["token_read"]["used"] == 12
    (call,) = ratelimit_calls(fake_op)
    assert call["argv"] == ["service-account", "ratelimit", "--format", "json"]
    assert call["op_env"] == ["OP_SERVICE_ACCOUNT_TOKEN"] and call["token_ok"]
    text = json.dumps(rep)
    assert VALUE not in text and SA_TOKEN not in text and REF not in text


def test_ratelimit_is_refreshed_at_most_every_30_minutes(fake_op, no_connect):
    for _ in range(3):
        secrets.report(ratelimit=True)
    assert len(ratelimit_calls(fake_op)) == 1


def test_ratelimit_memo_is_shared_between_processes(fake_op, no_connect, tmp_path, monkeypatch):
    if secret_cache.filesystem_type(tmp_path) not in secret_cache.RAM_FILESYSTEMS:
        pytest.skip("tmp_path is not on tmpfs")
    run = tmp_path / "run"
    run.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(run))
    monkeypatch.delenv("DIEGO_OS_SECRET_CACHE", raising=False)
    secrets.use_shared_cache()
    secrets.report(ratelimit=True)
    secrets._RATELIMIT.clear()                        # "another process": no memory, same file
    assert secrets.report(ratelimit=True)["service_account"]["ratelimit"]["account_read_write"]["used"] == 850
    assert len(ratelimit_calls(fake_op)) == 1
    meta = run / "diego-os" / "secret-cache" / "meta-op-ratelimit.json"
    assert oct(meta.stat().st_mode & 0o777) == "0o600" and SA_TOKEN not in meta.read_text()


def test_ratelimit_failure_is_reported_by_class(fake_op, no_connect):
    fake_op.set(service_account="ok", ratelimit_mode="rate_limited")
    rate = secrets.report(ratelimit=True)["service_account"]["ratelimit"]
    assert rate["error"] == "rate_limited" and "account_read_write" not in rate


def test_connect_in_use_reports_health_and_skips_ratelimit(fake_op, heartbeat):
    secrets.op_read(REF)
    rep = secrets.report(probe=True)
    assert rep["backend"] == "connect" and rep["active_backend"] == "connect"
    assert rep["connect"]["reachable"] is True and rep["connect"]["probe"] == "ok"
    assert "health" in rep["connect"] and "service_account" not in rep
    assert ratelimit_calls(fake_op) == []
    assert [c["backend"] for c in fake_op.calls()] == ["connect", "connect"]      # the read and the probe


def test_probe_reports_the_failure_class(fake_op, heartbeat):
    fake_op.set(connect="unauthorized", service_account="ok")
    assert secrets.probe_connect() == "unauthorized"
    assert "service_account" not in [c["backend"] for c in fake_op.calls()]      # the probe never uses the SA


def test_last_failure_and_stale_warning_are_visible(fake_op, no_connect):
    fake_op.set(service_account="rate_limited", ratelimit=RATELIMIT)
    with pytest.raises(secrets.SecretUnavailable):
        secrets.op_read(REF)
    rep = secrets.report()
    assert rep["last_failure"]["failures"] == [["connect", "unreachable"], ["service_account", "rate_limited"]]


def test_offline_process_never_probes_or_runs_op(fake_op, heartbeat):
    secrets.go_offline()
    rep = secrets.report(probe=True, ratelimit=True)
    assert rep["offline"] is True and rep["connect"]["reachable"] is None and "service_account" not in rep
    assert fake_op.calls() == [] and heartbeat.hits == 0


def test_markdown_source_status_shows_the_secrets_line():
    data = {"now": "2026-12-18T12:00:00-06:00", "sources": [], "secrets": {
        "backend": "stale_cache", "status": "warning", "cache": "enabled",
        "service_account": {"ratelimit": {"account_read_write": {"used": 1000, "limit": 1000,
                                                                 "reset_at": "2026-12-18T19:36-06:00"}}},
        "last_failure": {"failures": [["connect", "unreachable"], ["service_account", "rate_limited"]]},
        "warnings": [{"at": "x", "warning": "served a stale cached secret (7.0 h old)"}]}}
    md = mcp_format.format_markdown("get_source_status", data)
    assert "backend **stale_cache**" in md and "account reads 1000/1000" in md
    assert "service_account: rate_limited" in md and "⚠️ served a stale cached secret" in md


def test_get_source_status_carries_the_secrets_block(dsns):
    from diego_os import mcp_server

    data = mcp_server.DiegoOSTools(dsns["dos_reader"]).get_source_status()
    assert {"backend", "active_backend", "connect", "cache", "status"} <= set(data["secrets"])


def test_cli_secrets_status_prints_json_without_values(fake_op, no_connect, capsys, monkeypatch):
    from diego_os import cli

    monkeypatch.setenv("DIEGO_OS_SECRET_CACHE", "off")
    assert cli.main(["secrets", "status", "--ratelimit"]) == 0
    out = capsys.readouterr().out
    doc = json.loads(out)
    assert doc["service_account"]["ratelimit"]["account_read_write"]["used"] == 850
    assert SA_TOKEN not in out and VALUE not in out


# --- watchdog ---

def test_watchdog_alerts_once_at_80_percent_and_once_when_resolved(fake_op, no_connect, tmp_path, monkeypatch):
    fake_op.connect_token.unlink()                    # no Connect configured: only the quota
    found = watchdog.secret_problems()
    assert set(found) == {"secrets:quota"}
    assert "850 of 1000" in found["secrets:quota"] and "85 %" in found["secrets:quota"]
    monkeypatch.setattr(watchdog, "problems", lambda conn, **kw: {})     # no Postgres: only 1Password
    state = tmp_path / "watchdog.json"
    first = watchdog.check(object(), state=state, extra=watchdog.secret_problems)
    assert "something stopped arriving" in first and "850 of 1000" in first
    assert watchdog.check(object(), state=state, extra=watchdog.secret_problems) == ""     # does not repeat
    secrets.forget()
    fake_op.set(service_account="ok", ratelimit=[dict(RATELIMIT[2], used=100)])
    resolved = watchdog.check(object(), state=state, extra=watchdog.secret_problems)
    assert "back below 80 %" in resolved


def test_watchdog_alerts_when_connect_stops_working(fake_op, no_connect):
    fake_op.set(service_account="ok", ratelimit=[dict(RATELIMIT[2], used=10)])
    found = watchdog.secret_problems()
    assert set(found) == {"secrets:connect"} and "(unreachable)" in found["secrets:connect"]
    assert watchdog._resolved_text("secrets:connect") == "1Password Connect is working again."


def test_watchdog_is_quiet_when_connect_is_not_set_up_and_quota_is_low(fake_op, no_connect):
    fake_op.connect_token.unlink()
    fake_op.set(service_account="ok", ratelimit=[dict(RATELIMIT[2], used=10)])
    assert watchdog.secret_problems() == {}


def test_a_broken_extra_check_does_not_silence_the_watchdog(monkeypatch, tmp_path):
    monkeypatch.setattr(watchdog, "problems", lambda conn, **kw: {"backup": "The last backup failed."})

    def broken():
        raise TypeError("bad numbers")

    text = watchdog.check(object(), state=tmp_path / "w.json", extra=broken)
    assert "The last backup failed." in text and "Could not check 1Password (TypeError)." in text


def test_quota_check_ignores_malformed_numbers(fake_op, no_connect, monkeypatch):
    fake_op.connect_token.unlink()
    monkeypatch.setattr(secrets, "service_account_ratelimit",
                        lambda: {"account_read_write": {"used": "999", "limit": 1000, "reset_at": "junk"}})
    assert watchdog.secret_problems() == {}
    monkeypatch.setattr(secrets, "service_account_ratelimit",
                        lambda: {"account_read_write": {"used": 990, "limit": 1000, "reset_at": "junk"}})
    assert "990 of 1000" in watchdog.secret_problems()["secrets:quota"]


def test_health_that_is_not_an_object_is_not_ok(monkeypatch):
    import http.server
    import threading

    class Weird(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"[1, 2]" if self.path == "/health" else b"."
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Weird)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setattr(config, "OP_CONNECT_HOST", f"http://127.0.0.1:{server.server_address[1]}")
        assert secrets.connect_health() == {"ok": False, "error": "error"}
    finally:
        server.shutdown()
        server.server_close()
