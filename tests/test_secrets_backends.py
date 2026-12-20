"""secrets.op_read: 1Password Connect first, the fallback service account, and failures with a class (never values).

All with a fake `op` (tests/fake_op.py) and a real /heartbeat on 127.0.0.1: 1Password is never touched.
"""

from __future__ import annotations

import http.server
import json
import os
import socket
import threading
from pathlib import Path

import pytest

from diego_os import config, secrets

FAKE_OP = Path(__file__).with_name("fake_op.py")
REF = "op://Hermes Automation/Diego OS/db_reader_password"
VALUE = "s3cr3t-value-never-logged"
SA_TOKEN = "ops_fake-service-account-token"
CONNECT_TOKEN = "fake-connect-jwt-token"


class Heartbeat:
    """Fake Connect: only /heartbeat (and /health). Counts the requests."""

    def __init__(self) -> None:
        self.hits = 0
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.hits += 1
                body = b"." if self.path == "/heartbeat" else b'{"name":"1Password Connect API"}'
                self.send_response(200 if self.path in ("/heartbeat", "/health") else 404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _unused_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class FakeOp:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        self.tmp = tmp_path
        self.log = tmp_path / "op-calls.jsonl"
        self.scenario_file = tmp_path / "scenario.json"
        self.sa_token = tmp_path / "op-service-account-token"
        self.connect_token = tmp_path / "op-connect-token"
        self.sa_token.write_text(SA_TOKEN + "\n")
        self.sa_token.chmod(0o600)
        self.connect_token.write_text(CONNECT_TOKEN + "\n")
        self.connect_token.chmod(0o600)
        monkeypatch.setattr(config, "OP_BIN", str(FAKE_OP))
        monkeypatch.setattr(config, "OP_TOKEN_FILE", self.sa_token)
        monkeypatch.setattr(config, "OP_CONNECT_TOKEN_FILE", self.connect_token)
        monkeypatch.setenv("FAKE_OP_SCENARIO", str(self.scenario_file))
        monkeypatch.setenv("FAKE_OP_LOG", str(self.log))
        monkeypatch.setenv("FAKE_OP_EXPECT_SA_TOKEN", SA_TOKEN)
        monkeypatch.setenv("FAKE_OP_EXPECT_CONNECT_TOKEN", CONNECT_TOKEN)
        self.set(connect="ok", service_account="ok")

    def set(self, **scenario) -> None:
        scenario.setdefault("values", {REF: VALUE})
        self.scenario_file.write_text(json.dumps(scenario))

    def calls(self) -> list[dict]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def backends(self) -> list[str]:
        return [c["backend"] for c in self.calls()]


@pytest.fixture()
def heartbeat(monkeypatch):
    hb = Heartbeat()
    monkeypatch.setattr(config, "OP_CONNECT_HOST", f"http://127.0.0.1:{hb.port}")
    yield hb
    hb.close()


@pytest.fixture()
def fake_op(tmp_path, monkeypatch):
    secrets.forget()
    yield FakeOp(tmp_path, monkeypatch)
    secrets.forget()


def test_connect_is_used_first_with_only_its_own_variables(fake_op, heartbeat, monkeypatch):
    monkeypatch.setenv("OP_SERVICE_ACCOUNT_TOKEN", "leaked-from-parent")
    monkeypatch.setenv("OP_SESSION_abc", "leaked-session")
    assert secrets.op_read(REF) == VALUE
    (call,) = fake_op.calls()
    assert call["backend"] == "connect" and call["token_ok"] and call["ref"] == REF
    assert call["argv"] == ["read", "--no-newline"]
    assert call["op_env"] == ["OP_CONNECT_HOST", "OP_CONNECT_TOKEN"]      # nothing from the parent


def test_connect_down_falls_back_to_the_service_account_without_launching_op_for_connect(fake_op, monkeypatch):
    monkeypatch.setattr(config, "OP_CONNECT_HOST", f"http://127.0.0.1:{_unused_port()}")
    assert secrets.op_read(REF) == VALUE
    (call,) = fake_op.calls()
    assert call["backend"] == "service_account" and call["token_ok"]
    assert call["op_env"] == ["OP_SERVICE_ACCOUNT_TOKEN"]


def test_heartbeat_is_remembered_per_process(fake_op, heartbeat):
    for _ in range(3):
        assert secrets.op_read(REF) == VALUE
    assert heartbeat.hits == 1
    assert fake_op.backends() == ["connect"] * 3


@pytest.mark.parametrize("mode,kind", [("down", "unreachable"), ("not_found", "not_found"),
                                       ("unauthorized", "unauthorized"), ("rate_limited", "rate_limited"),
                                       ("empty", "error")])
def test_any_connect_failure_falls_back(fake_op, heartbeat, mode, kind):
    fake_op.set(connect=mode, service_account="ok")
    assert secrets.op_read(REF) == VALUE
    assert fake_op.backends() == ["connect", "service_account"]


def test_without_a_connect_token_only_the_service_account_is_tried(fake_op, heartbeat):
    fake_op.connect_token.unlink()
    assert secrets.op_read(REF) == VALUE
    assert fake_op.backends() == ["service_account"] and heartbeat.hits == 0


def test_an_insecure_connect_token_is_never_used(fake_op, heartbeat):
    fake_op.connect_token.chmod(0o644)
    fake_op.set(connect="ok", service_account="rate_limited")
    with pytest.raises(secrets.SecretUnavailable) as exc:
        secrets.op_read(REF)
    assert exc.value.failures == (("connect", "insecure_config"), ("service_account", "rate_limited"))
    assert fake_op.backends() == ["service_account"]


def test_a_symlinked_connect_token_is_never_followed(fake_op, heartbeat):
    real = fake_op.tmp / "elsewhere"
    fake_op.connect_token.rename(real)
    fake_op.connect_token.symlink_to(real)
    assert secrets.op_read(REF) == VALUE
    assert fake_op.backends() == ["service_account"]


@pytest.mark.parametrize("host", ["http://example.com:18890", "https://127.0.0.1:18890", "http://127.0.0.1",
                                  "http://user:pw@127.0.0.1:18890", "http://127.0.0.1:18890/v1", "nonsense",
                                  "http://10.0.0.5:18890"])
def test_the_connect_token_never_leaves_loopback(fake_op, monkeypatch, host):
    monkeypatch.setattr(config, "OP_CONNECT_HOST", host)
    assert secrets.connect_host() is None
    assert secrets.op_read(REF) == VALUE
    assert fake_op.backends() == ["service_account"]


def test_rate_limited_everywhere_says_so_without_the_value_or_tokens(fake_op, monkeypatch):
    monkeypatch.setattr(config, "OP_CONNECT_HOST", f"http://127.0.0.1:{_unused_port()}")
    fake_op.set(connect="ok", service_account="rate_limited")
    with pytest.raises(secrets.SecretUnavailable) as exc:
        secrets.op_read(REF)
    message = str(exc.value)
    assert message == "1Password read failed (connect: unreachable; service_account: rate_limited)"
    assert exc.value.failures == (("connect", "unreachable"), ("service_account", "rate_limited"))
    for secret in (VALUE, SA_TOKEN, CONNECT_TOKEN, "Too many requests"):
        assert secret not in message and secret not in repr(exc.value)
    assert exc.value.__cause__ is None or SA_TOKEN not in repr(exc.value.__cause__)


def test_both_backends_failing_lists_both_classes(fake_op, heartbeat):
    fake_op.set(connect="not_found", service_account="down")
    with pytest.raises(secrets.SecretUnavailable) as exc:
        secrets.op_read(REF)
    assert exc.value.failures == (("connect", "not_found"), ("service_account", "unreachable"))


def test_no_tokens_at_all_is_not_configured(fake_op, heartbeat):
    fake_op.connect_token.unlink()
    fake_op.sa_token.unlink()
    with pytest.raises(secrets.SecretUnavailable) as exc:
        secrets.op_read(REF)
    assert exc.value.failures == (("connect", "not_configured"), ("service_account", "not_configured"))
    assert fake_op.calls() == []


def test_a_hung_op_is_cut_and_reported_unreachable(fake_op, heartbeat, monkeypatch):
    monkeypatch.setattr(secrets, "CONNECT_READ_TIMEOUT", 0.5)
    fake_op.set(connect="slow", service_account="rate_limited", sleep=5)
    with pytest.raises(secrets.SecretUnavailable) as exc:
        secrets.op_read(REF)
    assert exc.value.failures == (("connect", "unreachable"), ("service_account", "rate_limited"))


def test_go_offline_still_never_launches_op(fake_op, heartbeat):
    secrets.go_offline()
    with pytest.raises(secrets.SecretUnavailable):
        secrets.op_read(REF)
    assert fake_op.calls() == [] and heartbeat.hits == 0


@pytest.mark.parametrize("stderr,kind", [
    ("could not get item: Too many requests. Your client has been rate-limited. Try again in  seconds",
     "rate_limited"),
    ('Get "http://127.0.0.1:18890/v1/vaults": dial tcp 127.0.0.1:18890: connect: connection refused', "unreachable"),
    ("'op://x/y/z' isn't an item in the \"x\" vault", "not_found"),
    ("\"Hermes Automation\" isn't a vault in this account", "not_found"),
    ("(401) Invalid bearer token", "unauthorized"),
    ("something else entirely", "error"),
    ("", "error"),
])
def test_classify_op_error(stderr, kind):
    assert secrets.classify_op_error(stderr) == kind


def test_cli_failure_line_names_the_backends_and_class(fake_op, monkeypatch, capsys):
    from diego_os import cli

    monkeypatch.setattr(config, "OP_CONNECT_HOST", f"http://127.0.0.1:{_unused_port()}")
    fake_op.set(connect="ok", service_account="rate_limited")
    for role in ("DOS_OWNER", "DOS_WRITER", "DOS_READER"):
        monkeypatch.delenv(f"DIEGO_OS_DSN_{role}", raising=False)
    assert cli.main(["watchdog"]) == 1
    err = capsys.readouterr().err.strip()
    assert err == ("Diego OS watchdog watchdog failed: SecretUnavailable "
                   "(1Password read failed (connect: unreachable; service_account: rate_limited))")
    assert VALUE not in err and SA_TOKEN not in err


def test_the_real_token_files_are_not_touched_by_tests():
    assert "no-op-connect" in str(config.OP_CONNECT_TOKEN_FILE)
    assert "no-op-connect" in os.environ["DIEGO_OS_OP_CONNECT_TOKEN_FILE"]


# --- hardening after the adversarial review (2026-12-18) ---

def _fake_proc_net(tmp_path: Path, port: int, uid: int, addr: str = "0100007F") -> Path:
    table = tmp_path / "tcp"
    table.write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        f"   0: {addr}:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  {uid}        0 1\n")
    return table


def test_a_port_held_by_another_user_never_gets_the_connect_token(fake_op, heartbeat, tmp_path, monkeypatch):
    """If the pod is down and another local user holds 127.0.0.1:18890, neither the heartbeat nor the token goes there."""
    monkeypatch.setattr(secrets, "PROC_NET_TCP", (_fake_proc_net(tmp_path, heartbeat.port, os.geteuid() + 1),))
    assert secrets.op_read(REF) == VALUE
    assert fake_op.backends() == ["service_account"] and heartbeat.hits == 0


def test_another_users_wildcard_listener_also_counts(tmp_path):
    ours = _fake_proc_net(tmp_path, 18890, os.geteuid())
    theirs = tmp_path / "tcp6"
    theirs.write_text("header\n   0: 00000000000000000000000000000000:49CA 00000000000000000000000000000000:0000 "
                      f"0A 00000000:00000000 00:00000000 00000000  {os.geteuid() + 1}        0 2\n")
    assert secrets.loopback_listener_owned(18890, [ours]) is True
    assert secrets.loopback_listener_owned(18890, [ours, theirs]) is False
    assert secrets.loopback_listener_owned(18891, [ours]) is False                # nobody listening


def test_the_real_listener_check_sees_our_own_socket(heartbeat):
    assert secrets.loopback_listener_owned(heartbeat.port) is True


def test_localhost_and_ipv6_hosts_are_refused(monkeypatch):
    for host in ("http://localhost:18890", "http://[::1]:18890"):
        monkeypatch.setattr(config, "OP_CONNECT_HOST", host)
        assert secrets.connect_host() is None


def test_heartbeat_redirects_are_not_followed(fake_op, monkeypatch):
    import http.server
    import threading

    class Redirect(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/heartbeat")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setattr(config, "OP_CONNECT_HOST", f"http://127.0.0.1:{server.server_address[1]}")
        assert secrets.connect_alive(refresh=True) is False
        assert secrets.connect_health()["ok"] is False
    finally:
        server.shutdown()
        server.server_close()


def test_non_utf8_output_from_op_is_a_clean_failure(fake_op, heartbeat):
    fake_op.set(connect="binary", service_account="rate_limited")
    with pytest.raises(secrets.SecretUnavailable) as exc:
        secrets.op_read(REF)
    assert exc.value.failures == (("connect", "error"), ("service_account", "rate_limited"))
    assert exc.value.__context__ is None and exc.value.__cause__ is None


def test_an_insecure_service_account_token_is_refused(fake_op, monkeypatch):
    monkeypatch.setattr(config, "OP_CONNECT_HOST", f"http://127.0.0.1:{_unused_port()}")
    fake_op.sa_token.chmod(0o644)
    with pytest.raises(secrets.SecretUnavailable) as exc:
        secrets.op_read(REF)
    assert exc.value.failures == (("connect", "unreachable"), ("service_account", "insecure_config"))
    assert fake_op.calls() == []
