"""Postgres connection per role. Tests use DIEGO_OS_TEST_DSN (throwaway password, not a real secret)."""

from __future__ import annotations

import os
from collections.abc import Mapping
from importlib import resources

import psycopg

from . import config
from .secrets import op_read

ROLES = ("dos_owner", "dos_writer", "dos_reader")


# The reader opens read-only transactions by default: one more lock on top of the GRANTs.
READ_ONLY_OPTIONS = "-c default_transaction_read_only=on -c statement_timeout=15000"


def tcp_port(role: str = "dos_reader", environ: Mapping[str, str] | None = None) -> int | None:
    """Postgres TCP port for `role` (honors DIEGO_OS_DSN_<ROLE>, like conninfo). None if it goes over a UNIX
    socket. Shared by gateway/core.py (test ports) and remote/server.py (confine)."""
    if role not in ROLES:
        raise ValueError(f"unknown role: {role}")
    env = os.environ if environ is None else environ
    override = env.get(f"DIEGO_OS_DSN_{role.upper()}")
    if not override:
        return config.DB_PORT
    params = psycopg.conninfo.conninfo_to_dict(override)
    if str(params.get("host") or "").startswith("/"):
        return None  # UNIX socket: no TCP
    return int(params.get("port") or 5432)


def conninfo(role: str) -> str:
    """DSN for a role. Resolves the password from 1Password; the caller keeps it in memory only."""
    if role not in ROLES:
        raise ValueError(f"unknown role: {role}")
    override = os.environ.get(f"DIEGO_OS_DSN_{role.upper()}")
    if override:
        base = override
    else:
        base = psycopg.conninfo.make_conninfo(
            host=config.DB_HOST, port=config.DB_PORT, dbname=config.DB_NAME, user=role,
            password=op_read(config.OP_REF_DB_PASSWORD[role]), connect_timeout=10, application_name="diego-os")
    if role == "dos_reader":
        base = psycopg.conninfo.make_conninfo(base, options=READ_ONLY_OPTIONS)
    return base


def connect(role: str) -> psycopg.Connection:
    return psycopg.connect(conninfo(role))


def migrations() -> list[tuple[str, str]]:
    folder = resources.files("diego_os") / "migrations"
    files = sorted(p for p in folder.iterdir() if p.name.endswith(".sql"))
    return [(p.name.removesuffix(".sql"), p.read_text(encoding="utf-8")) for p in files]


def migrate(conn: psycopg.Connection) -> list[str]:
    """Apply pending migrations in order, each in its own transaction. Returns the ones applied."""
    with conn.transaction():
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations "
            "(version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
        )
    done = {row[0] for row in conn.execute("SELECT version FROM schema_migrations")}
    applied = []
    for version, sql in migrations():
        if version in done:
            continue
        with conn.transaction():
            conn.execute(sql)
            conn.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (version,))
        applied.append(version)
    return applied
