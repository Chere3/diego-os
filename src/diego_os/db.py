"""Conexión a Postgres por rol. En tests se usa DIEGO_OS_TEST_DSN (contraseña efímera, no es un secreto real)."""

from __future__ import annotations

import os
from collections.abc import Mapping
from importlib import resources

import psycopg

from . import config
from .secrets import op_read

ROLES = ("dos_owner", "dos_writer", "dos_reader")


# El lector abre transacciones de solo lectura por defecto: un candado más además de los GRANT.
READ_ONLY_OPTIONS = "-c default_transaction_read_only=on -c statement_timeout=15000"


def tcp_port(role: str = "dos_reader", environ: Mapping[str, str] | None = None) -> int | None:
    """Puerto TCP de Postgres para `role` (honra DIEGO_OS_DSN_<ROLE>, igual que conninfo). None si va por socket
    UNIX. Lo comparten gateway/core.py (puertos de prueba) y remote/server.py (confine)."""
    if role not in ROLES:
        raise ValueError(f"unknown role: {role}")
    env = os.environ if environ is None else environ
    override = env.get(f"DIEGO_OS_DSN_{role.upper()}")
    if not override:
        return config.DB_PORT
    params = psycopg.conninfo.conninfo_to_dict(override)
    if str(params.get("host") or "").startswith("/"):
        return None  # socket UNIX: sin TCP
    return int(params.get("port") or 5432)


def conninfo(role: str) -> str:
    """DSN para un rol. Resuelve la contraseña desde 1Password; quien la llame la guarda solo en memoria."""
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
    """Aplica migraciones pendientes en orden, cada una en su transacción. Devuelve las aplicadas."""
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
