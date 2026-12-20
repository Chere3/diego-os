"""Tests for out-of-band Teams read-only attestation (`teams_ro/1`, `attest_teams.py`, `attest_file.py`, `attest.py`)."""

from __future__ import annotations

import json
import os
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from diego_os import attest_money, attest_teams
from diego_os.gateway import attest, attest_file
from diego_os.gateway import config as gw_config

REPO_ROOT = Path(__file__).resolve().parents[1]
PROXY_SCRIPT = REPO_ROOT / "deploy" / "teams-ro" / "server.py"
BEARER = "teams-test-bearer-secret-value-not-real"
TOKEN_SHA = attest.bearer_token_sha256(BEARER)
NOW = datetime(2026, 12, 17, 22, 0, tzinfo=UTC)


def _ipv4_hex(ip: str, port: int) -> str:
    raw = socket.inet_pton(socket.AF_INET, ip)[::-1]
    return f"{raw.hex().upper()}:{port:04X}"


def _write_fake_gateway_toml(path: Path, *, port: int = 18883, tools: tuple[str, ...] = ("teams_status", "teams_get_unread")) -> Path:
    tools_toml = ", ".join(f'"{t}"' for t in tools)
    path.write_text(
        f"""
[[servers]]
namespace = "teams"
label = "Teams test"
enabled = true
transport = "http"
url = "http://127.0.0.1:{port}/mcp"
bearer_op_ref = "op://Test/teams/credential"
attestation = ["external-file"]
attestation_file = "{path.parent / 'teams.json'}"
attestation_layers = ["proxy_policy", "child_sandbox"]
attestation_max_age_seconds = 28800
require_attestation = true
tools = [{tools_toml}]
""",
        encoding="utf-8",
    )
    return path


def _build_fake_proc(
    tmp_path: Path,
    *,
    proxy_pid: int = 1001,
    child_pid: int = 1002,
    proxy_script: Path = PROXY_SCRIPT,
    node_bin: Path,
    entry_script: Path,
    proxy_flags: tuple[str, ...] = ("--host", "127.0.0.1", "--port", "18883"),
    proxy_nnp: str = "1",
    listen_ip: str = "127.0.0.1",
    listen_port: int = 18883,
    child_nnp: str = "1",
    child_seccomp: str = "2",
    child_filters: str = "8",
    child_env: dict[str, str] | None = None,
    create_child: bool = True,
    child_listens: bool = False,
) -> Path:
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)

    # Proxy proc entry
    pdir = proc / str(proxy_pid)
    (pdir / "fd").mkdir(parents=True)
    argv = ["/usr/bin/python3", str(proxy_script), *proxy_flags]
    (pdir / "cmdline").write_bytes(b"\x00".join(a.encode() for a in argv) + b"\x00")
    (pdir / "status").write_text(f"Name:\tpython3\nPid:\t{proxy_pid}\nPPid:\t1\nNoNewPrivs:\t{proxy_nnp}\n", encoding="utf-8")
    os.symlink("socket:[55501]", pdir / "fd" / "3")

    tcp_lines = [
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
        f"   0: {_ipv4_hex(listen_ip, listen_port)} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 55501 1 0",
    ]
    if create_child:
        cdir = proc / str(child_pid)
        (cdir / "fd").mkdir(parents=True)
        os.symlink(str(node_bin), cdir / "exe")
        c_argv = [str(node_bin), str(entry_script)]
        (cdir / "cmdline").write_bytes(b"\x00".join(a.encode() for a in c_argv) + b"\x00")
        (cdir / "status").write_text(
            f"Name:\tnode\nPid:\t{child_pid}\nPPid:\t{proxy_pid}\n"
            f"NoNewPrivs:\t{child_nnp}\nSeccomp:\t{child_seccomp}\nSeccomp_filters:\t{child_filters}\n",
            encoding="utf-8",
        )
        env_map = (
            {"HOME": "/home/user/.local/state/diego-os/teams-ro/home", "PATH": "/usr/bin", "TEAMS_EVENTS": "0", "TEAMS_UPLOAD_ROOTS": ""}
            if child_env is None
            else child_env
        )
        (cdir / "environ").write_bytes(b"\x00".join(f"{k}={v}".encode() for k, v in env_map.items()) + b"\x00")
        if child_listens:
            os.symlink("socket:[55502]", cdir / "fd" / "4")
            tcp_lines.append(
                f"   1: {_ipv4_hex('127.0.0.1', 19999)} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 55502 1 0"
            )
    (proc / "net" / "tcp").write_text("\n".join(tcp_lines) + "\n", encoding="utf-8")
    (proc / "net" / "tcp6").write_text("  sl  local_address rem_address st\n", encoding="utf-8")
    return proc


def _fake_systemctl(active: str = "active", sub: str = "running", pid: int = 1001):
    def _run(argv, _stdin, _timeout):
        assert argv[0] == attest_teams.SYSTEMCTL
        return attest_money.Proc(0, f"{active}\n{sub}\n{pid}\n".encode())
    return _run


def _fake_http(health_status: int = 200, mcp_status: int = 401):
    def _probe(host: str, port: int, method: str, path: str, _body: bytes | None, _timeout: float) -> tuple[int, bytes]:
        assert host == "127.0.0.1" and port == 18883
        if method == "GET" and path == "/health":
            return health_status, json.dumps({"ok": True, "service": "teams-mcp-ro", "tools": 16}).encode()
        if method == "POST" and path == "/mcp":
            return mcp_status, b'{"error":"unauthorized"}'
        return 404, b"{}"
    return _probe


def _make_target(tmp_path: Path, **proc_kw: Any) -> attest_teams.Target:
    node_bin = tmp_path / "node"
    node_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    entry = tmp_path / "index.js"
    entry.write_text("// fake compiled dist\n", encoding="utf-8")
    gw_toml = _write_fake_gateway_toml(tmp_path / "gateway.toml")
    proc_root = _build_fake_proc(tmp_path, node_bin=node_bin, entry_script=entry, **proc_kw)
    return attest_teams.Target(
        service_name="teams-mcp-ro.service",
        proxy_script=proc_kw.get("proxy_script", PROXY_SCRIPT),
        node_bin=node_bin,
        entry_script=entry,
        gateway_config=gw_toml,
        proc_root=proc_root,
    )


def test_verify_and_external_file_loader_pass_end_to_end(tmp_path: Path):
    target = _make_target(tmp_path)
    doc = attest_teams.verify(
        target,
        runner=_fake_systemctl(),
        secret_reader=lambda _ref: BEARER,
        http_probe=_fake_http(),
        now=lambda: NOW,
    )
    assert doc["verifier_version"] == attest_file.TEAMS_RO_V1
    assert doc["token_sha256"] == TOKEN_SHA
    assert all(doc["layers"][layer]["ok"] is True for layer in attest_file.TEAMS_LAYERS)
    assert attest_file.validate_document(doc) is None

    out_dir = tmp_path / "attest"
    out_path = attest_money.write_attestation(doc, out_dir / "teams.json")
    loaded = attest_file.load_external_attestation(
        out_path,
        expected_endpoint="http://127.0.0.1:18883/mcp",
        expected_token_sha256=TOKEN_SHA,
        required_layers=("proxy_policy", "child_sandbox"),
        max_age_seconds=28800,
        now=NOW + timedelta(minutes=5),
    )
    assert loaded["ok"] is True and loaded["reason"] == "ok"
    assert [c["layer"] for c in loaded["checks"]] == ["binding", "proxy_policy", "child_sandbox"]

    # Token mismatch fails closed
    bad_tok = attest_file.load_external_attestation(
        out_path,
        expected_endpoint="http://127.0.0.1:18883/mcp",
        expected_token_sha256="0" * 64,
        required_layers=("proxy_policy", "child_sandbox"),
        max_age_seconds=28800,
        now=NOW + timedelta(minutes=5),
    )
    assert bad_tok["ok"] is False and bad_tok["reason"] == "token_sha256_mismatch"

    # Stale attestation fails closed
    stale = attest_file.load_external_attestation(
        out_path,
        expected_endpoint="http://127.0.0.1:18883/mcp",
        expected_token_sha256=TOKEN_SHA,
        required_layers=("proxy_policy", "child_sandbox"),
        max_age_seconds=28800,
        now=NOW + timedelta(hours=9),
    )
    assert stale["ok"] is False and stale["reason"] == "stale"


@pytest.mark.parametrize(
    ("label", "proc_kw", "http_kw", "failed_layer"),
    [
        ("no_landlock_flag", {"proxy_flags": ("--no-landlock",)}, {}, "binding"),
        ("non_loopback_bind", {"listen_ip": "0.0.0.0"}, {}, "binding"),
        ("unauth_mcp_200", {}, {"mcp_status": 200}, "binding"),
        ("missing_child", {"create_child": False}, {}, "child_sandbox"),
        ("child_no_seccomp", {"child_seccomp": "0", "child_filters": "0"}, {}, "child_sandbox"),
        ("child_listens_tcp", {"child_listens": True}, {}, "child_sandbox"),
        (
            "child_leaked_op_env",
            {"child_env": {"HOME": "/home/user/.local/state/diego-os/teams-ro/home", "TEAMS_EVENTS": "0", "TEAMS_UPLOAD_ROOTS": "", "OP_SERVICE_ACCOUNT_TOKEN": "x"}},
            {},
            "child_sandbox",
        ),
        (
            "child_events_enabled",
            {"child_env": {"HOME": "/home/user/.local/state/diego-os/teams-ro/home", "TEAMS_EVENTS": "1", "TEAMS_UPLOAD_ROOTS": ""}},
            {},
            "child_sandbox",
        ),
        (
            "child_home_is_canonical_session",
            {"child_env": {"HOME": "/home/user", "TEAMS_EVENTS": "0", "TEAMS_UPLOAD_ROOTS": ""}},
            {},
            "child_sandbox",
        ),
    ],
)
def test_verify_fails_closed_on_security_regressions(tmp_path: Path, label: str, proc_kw: dict[str, Any], http_kw: dict[str, Any], failed_layer: str):
    target = _make_target(tmp_path, **proc_kw)
    doc = attest_teams.verify(
        target,
        runner=_fake_systemctl(),
        secret_reader=lambda _ref: BEARER,
        http_probe=_fake_http(**http_kw),
        now=lambda: NOW,
    )
    assert attest_file.validate_document(doc) is None, label
    assert doc["layers"][failed_layer]["ok"] is False, f"{label} should have failed {failed_layer}"


def test_gateway_attestation_lifecycle_for_teams_external_file(tmp_path: Path):
    target = _make_target(tmp_path)
    doc = attest_teams.verify(
        target,
        runner=_fake_systemctl(),
        secret_reader=lambda _ref: BEARER,
        http_probe=_fake_http(),
        now=lambda: datetime.now(UTC),
    )
    out_path = attest_money.write_attestation(doc, tmp_path / "attest" / "teams.json")

    cfg_path = tmp_path / "gateway.toml"
    cfg_path.write_text(
        f"""
[[servers]]
namespace = "teams"
label = "Teams"
enabled = true
transport = "http"
url = "http://127.0.0.1:18883/mcp"
bearer_op_ref = "op://Test/teams/credential"
attestation = ["external-file"]
attestation_file = "{out_path}"
attestation_layers = ["proxy_policy", "child_sandbox"]
attestation_max_age_seconds = 28800
require_attestation = true
tools = ["teams_status"]
""",
        encoding="utf-8",
    )
    cfg = gw_config.load(cfg_path)
    att = attest.Attestation(cfg.servers[0], canary_dir=tmp_path)
    # Before bearer is read, attestation is pending (never passes prematurely)
    before = att.status()
    assert att.ok is False
    assert before["ok"] is False
    assert before["reason"] == "not_checked_yet"

    # After bearer SHA-256 is recorded, external-file verifies cleanly
    att.bearer_read(None, token_sha256=TOKEN_SHA)
    att.ensure_fresh()
    after = att.status()
    assert att.ok is True
    assert after["ok"] is True
    assert after["reason"] is None
    assert after["mechanisms"] == ["external-file"]

    # Wrong bearer SHA-256 fails closed immediately
    att.bearer_read(None, token_sha256="0" * 64)
    att.ensure_fresh()
    assert att.ok is False
    assert att.blocked is True


def test_mixed_money_and_teams_external_layers_rejected_in_config(tmp_path: Path):
    cfg_path = tmp_path / "bad.toml"
    cfg_path.write_text(
        """
[[servers]]
namespace = "teams"
label = "Teams"
enabled = true
transport = "http"
url = "http://127.0.0.1:18883/mcp"
bearer_op_ref = "op://Test/teams/credential"
attestation = ["external-file"]
attestation_file = "/tmp/teams.json"
attestation_layers = ["database", "proxy_policy"]
require_attestation = true
tools = ["teams_status"]
""",
        encoding="utf-8",
    )
    with pytest.raises(gw_config.ConfigError):
        gw_config.load(cfg_path)


def test_deploy_gateway_toml_enforces_teams_external_file_attestation():
    cfg = gw_config.load(REPO_ROOT / "deploy" / "gateway.toml")
    teams = next(s for s in cfg.servers if s.namespace == "teams")
    assert teams.attestation == ("external-file",)
    assert teams.attestation_layers == ("proxy_policy", "child_sandbox")
    assert teams.attestation_max_age_seconds == 28800
    assert teams.require_attestation is True
    assert teams.attestation_file == "/home/user/.local/state/diego-os/attest/teams.json"


def test_secret_outage_keeps_the_previous_teams_verdict(tmp_path: Path):
    """1Password out of reads (2026-12-18): the bearer could not be read; the previous verdict is kept."""
    from diego_os.secrets import SecretUnavailable

    target = _make_target(tmp_path)
    kwargs = {"runner": _fake_systemctl(), "http_probe": _fake_http(), "now": lambda: NOW}
    good = attest_teams.verify(target, secret_reader=lambda _ref: BEARER, **kwargs)
    out = attest_money.write_attestation(good, tmp_path / "attest" / "teams.json")
    before = out.read_bytes()

    def outage(_ref):
        raise SecretUnavailable("1Password read failed (connect: unreachable; service_account: rate_limited)")

    bad = attest_teams.verify(target, secret_reader=outage, **kwargs)
    assert attest_money.secret_inconclusive(bad)
    with pytest.raises(attest_money.AttestError, match="inconclusive"):
        attest_money.write_unless_inconclusive(bad, out)
    assert out.read_bytes() == before


@pytest.mark.parametrize(
    ("label", "mutate"),
    [
        ("hide_instead_of_read", lambda c: [*c[:4], "--hide", "/x", *c[4:]]),
        ("extra_write", lambda c: [*c[:4], "--write", "/home/user/.teams-mcp-server/session-state.json", *c[4:]]),
        ("reads_canonical", lambda c: [*c[:4], "--read", "/home/user/.teams-mcp-server", *c[4:]]),
        ("reads_home", lambda c: [*c[:4], "--read", "/home/user", *c[4:]]),
        ("reads_op", lambda c: [*c[:4], "--read", "-/home/user/.config/op", *c[4:]]),
        ("no_unix_dropped", lambda c: [a for a in c if a != "--no-unix-socket"]),
        ("any_port", lambda c: [("80,443" if a == "443" else a) for a in c]),
        ("no_published", lambda c: [a for a in c if "teams-ro/home" not in a]),
    ],
)
def test_child_filesystem_policy_rejects_widening(label: str, mutate: Any):
    mod = attest_teams._load_proxy_module(attest_teams.DEFAULT_PROXY_SCRIPT)
    cmd = mod.build_child_command(use_landlock=True)
    attest_teams._check_child_filesystem(cmd)                      # the real policy passes
    with pytest.raises(attest_teams.CheckFailed):
        attest_teams._check_child_filesystem(mutate(cmd))
