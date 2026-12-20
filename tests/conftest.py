"""Throwaway Postgres for tests: podman container on tmpfs, random port on 127.0.0.1.

Passwords are generated on every run and die with the container (they are not real secrets).
If DIEGO_OS_TEST_ADMIN_DSN is set, that server is used instead of starting one.

Sealed logs: `audit_keys` (session-scoped, automatic) creates a disposable age identity in a temporary
folder and points DIEGO_OS_AUDIT_RECIPIENTS (and config.AUDIT_RECIPIENTS) at its public key. No test ever uses
Diego's real key. `audit_keys.records(path)` decrypts a sealed log to inspect it.
"""

from __future__ import annotations

import os
import secrets
import socket
import subprocess
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg
import pytest
from psycopg import sql

from diego_os import config, db

AGE_KEYGEN = "/usr/bin/age-keygen"


@dataclass(frozen=True)
class AuditKeys:
    """Disposable age identity for the session. identity is None if age is not installed."""

    folder: Path
    recipients: Path
    identity: Path | None
    recipient: str | None

    def require(self) -> Path:
        if self.identity is None or not Path(config.AGE_BIN).exists():
            pytest.skip("age/age-keygen not installed")
        return self.identity

    def records(self, path: Path | str) -> list[dict[str, Any]]:
        """Decrypted records (in order). Fails if any line is damaged."""
        from diego_os.sealed_log import read_sealed

        records = list(read_sealed(path, self.require()))
        assert not [r for r in records if r.get("_corrupt")], "corrupt sealed lines"
        return records


@pytest.fixture(scope="session", autouse=True)
def audit_keys(tmp_path_factory) -> Iterator[AuditKeys]:
    folder = tmp_path_factory.mktemp("audit-keys")
    folder.chmod(0o700)
    recipients = folder / "audit-recipients.txt"
    identity: Path | None = None
    recipient: str | None = None
    if Path(AGE_KEYGEN).exists():
        identity = folder / "audit-identity.txt"
        subprocess.run([AGE_KEYGEN, "-o", str(identity)], check=True, capture_output=True)
        recipient = subprocess.run([AGE_KEYGEN, "-y", str(identity)], check=True, capture_output=True,
                                   text=True).stdout.strip()
        recipients.write_text(f"# disposable, tests only\n{recipient}\n", encoding="utf-8")
        recipients.chmod(0o600)
    mp = pytest.MonkeyPatch()
    mp.setenv("DIEGO_OS_AUDIT_RECIPIENTS", str(recipients))  # children (diego-os-mcp end to end)
    mp.setattr(config, "AUDIT_RECIPIENTS", recipients)        # this process (config was already imported)
    try:
        yield AuditKeys(folder, recipients, identity, recipient)
    finally:
        mp.undo()

@pytest.fixture(scope="session", autouse=True)
def no_real_1password_connect(tmp_path_factory) -> Iterator[None]:
    """No test (nor its children) uses the real 1Password Connect token (it points to a file that does not exist) or
    the real shared secret cache."""
    missing = tmp_path_factory.mktemp("no-op-connect") / "op-connect-token"
    mp = pytest.MonkeyPatch()
    mp.setenv("DIEGO_OS_OP_CONNECT_TOKEN_FILE", str(missing))
    # Nor the real shared secret cache ($XDG_RUNTIME_DIR/diego-os/secret-cache): cli.main() and diego-os-mcp turn it
    # on; the cache tests turn it on by hand in their own folder.
    mp.setenv("DIEGO_OS_SECRET_CACHE", "off")
    # Nor the real `op service-account ratelimit` (get_source_status and gateway_status query it): the visibility
    # tests turn it on with the fake `op`.
    mp.setenv("DIEGO_OS_OP_RATELIMIT", "off")
    mp.setattr(config, "OP_CONNECT_TOKEN_FILE", missing)
    try:
        yield
    finally:
        mp.undo()


IMAGE = "docker.io/library/postgres:16"


# Production launcher folder (the one deploy/gateway.toml names).
DEPLOY_LAUNCHERS = "/home/user/proyectos/diego-os/deploy/launchers"


@pytest.fixture(scope="session", autouse=True)
def deploy_launchers_from_another_copy() -> Iterator[None]:
    """The gateway only attests launchers from ITS folder (attest.trusted_launcher_dirs: the one of the code under
    test). From another copy of the repo (a worktree) deploy/gateway.toml still names the production one: only then
    is that one added (from the production copy nothing changes). The pin tests use paths outside both."""
    from diego_os.gateway import attest

    own = attest.trusted_launcher_dirs()
    extra = os.path.realpath(DEPLOY_LAUNCHERS)
    if extra in own or not os.path.isdir(extra):
        yield
        return
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(attest, "trusted_launcher_dirs", lambda: own | {extra})
        yield


# Tests that verify the reference deployment itself (deploy/*.toml names sibling repos, venvs and launchers under
# /home/user/proyectos). Elsewhere (a fork, CI) that layout does not exist, so they skip with a clear reason.
# DIEGO_OS_TEST_HOST_DEPLOYMENT=1 forces them on; =0 forces them off.
HOST_DEPLOYMENT_TESTS = Path(__file__).with_name("host_deployment_tests.txt")


def _host_deployment_present() -> bool:
    forced = os.environ.get("DIEGO_OS_TEST_HOST_DEPLOYMENT")
    if forced in ("0", "1"):
        return forced == "1"
    return os.path.isdir(DEPLOY_LAUNCHERS)


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if _host_deployment_present():
        return
    listed = {line.strip() for line in HOST_DEPLOYMENT_TESTS.read_text(encoding="utf-8").splitlines()
              if line.strip() and not line.startswith("#")}
    skip = pytest.mark.skip(reason="needs the reference deployment layout (see tests/host_deployment_tests.txt)")
    for item in items:
        if item.nodeid.split("[", 1)[0] in listed:
            item.add_marker(skip)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def pg_admin_dsn():
    existing = os.environ.get("DIEGO_OS_TEST_ADMIN_DSN")
    if existing:
        yield existing
        return
    port = _free_port()
    password = secrets.token_hex(16)
    name = f"diego-os-test-{secrets.token_hex(4)}"
    subprocess.run(
        ["podman", "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:5432",
         "-e", f"POSTGRES_PASSWORD={password}", "--tmpfs", "/var/lib/postgresql/data", IMAGE],
        check=True, capture_output=True,
    )
    dsn = f"postgresql://postgres:{password}@127.0.0.1:{port}/postgres"
    try:
        deadline = time.time() + 60
        while True:
            try:
                with psycopg.connect(dsn, connect_timeout=2) as conn:
                    conn.execute("SELECT 1")
                break
            except psycopg.OperationalError:
                if time.time() > deadline:
                    raise
                time.sleep(0.5)
        os.environ["DIEGO_OS_TEST_PG_CONTAINER"] = name
        yield dsn
    finally:
        subprocess.run(["podman", "stop", "-t", "2", name], capture_output=True, check=False)


@pytest.fixture(scope="session")
def role_dsns(pg_admin_dsn):
    base = psycopg.conninfo.conninfo_to_dict(pg_admin_dsn)
    passwords = {role: secrets.token_hex(12) for role in db.ROLES}
    with psycopg.connect(pg_admin_dsn, autocommit=True) as conn:
        conn.execute("DROP DATABASE IF EXISTS diego_os_test")
        for role in db.ROLES:
            conn.execute(f"DROP ROLE IF EXISTS {role}")
            conn.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(passwords[role])))
        conn.execute("CREATE DATABASE diego_os_test OWNER dos_owner")
    dsns = {}
    for role in db.ROLES:
        dsns[role] = psycopg.conninfo.make_conninfo(
            **{**base, "dbname": "diego_os_test", "user": role, "password": passwords[role]})
    admin_test = psycopg.conninfo.make_conninfo(**{**base, "dbname": "diego_os_test"})
    with psycopg.connect(admin_test, autocommit=True) as conn:
        conn.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        conn.execute("GRANT USAGE ON SCHEMA public TO dos_writer, dos_reader")
        conn.execute("GRANT ALL ON SCHEMA public TO dos_owner")
    with psycopg.connect(dsns["dos_owner"]) as conn:
        db.migrate(conn)
    dsns["admin"] = admin_test
    return dsns


@pytest.fixture()
def dsns(role_dsns, monkeypatch):
    for role in db.ROLES:
        monkeypatch.setenv(f"DIEGO_OS_DSN_{role.upper()}", role_dsns[role])
    with psycopg.connect(role_dsns["admin"], autocommit=True) as conn:
        conn.execute("TRUNCATE events, adapter_runs, metrics_monthly, monthly_cards")
        conn.execute("UPDATE sources SET last_attempt_at = NULL, last_success_at = NULL, last_event_ts = NULL, "
                     "status = 'never_run', last_error_class = NULL, adapter_version = NULL")
    return role_dsns


@pytest.fixture(scope="session", autouse=True)
def no_real_presence_config(tmp_path_factory) -> Iterator[None]:
    """The Smart Life snapshot reads ~/.config/diego-os/presence.toml: no test uses the real one (nor seals with age)."""
    from diego_os import presence

    mp = pytest.MonkeyPatch()
    mp.setattr(presence, "CONFIG", tmp_path_factory.mktemp("no-presence") / "presence.toml")
    yield
    mp.undo()
