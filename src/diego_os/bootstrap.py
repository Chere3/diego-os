"""Crea (o re-sincroniza) los roles y la base de producción.

Corre como superusuario `postgres` por el socket local del contenedor (`podman exec`, auth peer).
Las contraseñas salen de 1Password y nunca llegan en claro a Postgres: se envía solo el verificador
SCRAM-SHA-256 calculado aquí, por stdin (no aparece en argv ni en logs del servidor).
Es idempotente: correrlo de nuevo solo vuelve a fijar las contraseñas.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import subprocess

from psycopg import sql

from . import config, db
from .secrets import op_read

CONTAINER = "diego-os-postgres"
SCRAM_ITERATIONS = 4096


def scram_verifier(password: str, *, salt: bytes | None = None, iterations: int = SCRAM_ITERATIONS) -> str:
    """Verificador en el formato de pg_authid (RFC 5802/7677). Contraseñas ASCII: SASLprep es la identidad."""
    if not password.isascii():
        raise ValueError("only ASCII passwords are supported")
    salt = salt or os.urandom(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    client_key = hmac.digest(salted, b"Client Key", "sha256")
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.digest(salted, b"Server Key", "sha256")
    b64 = lambda b: base64.b64encode(b).decode()
    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}"


def bootstrap_sql(verifiers: dict[str, str], dbname: str = config.DB_NAME) -> tuple[str, str]:
    """(SQL en la base postgres, SQL dentro de la base nueva). Literales escapados por psycopg."""
    lit = lambda v: sql.Literal(v).as_string(None)
    ident = lambda v: sql.Identifier(v).as_string(None)
    cluster = []
    for role in db.ROLES:
        cluster.append(
            f"SELECT 'CREATE ROLE {ident(role)} LOGIN' WHERE NOT EXISTS "
            f"(SELECT 1 FROM pg_roles WHERE rolname = {lit(role)}) \\gexec")
        cluster.append(f"ALTER ROLE {ident(role)} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                       f"PASSWORD {lit(verifiers[role])};")
    cluster.append(
        f"SELECT 'CREATE DATABASE {ident(dbname)} OWNER dos_owner ENCODING ''UTF8''' WHERE NOT EXISTS "
        f"(SELECT 1 FROM pg_database WHERE datname = {lit(dbname)}) \\gexec")
    cluster.append(f"REVOKE ALL ON DATABASE {ident(dbname)} FROM PUBLIC;")
    cluster.append(f"GRANT CONNECT ON DATABASE {ident(dbname)} TO dos_owner, dos_writer, dos_reader;")
    inner = [
        "REVOKE ALL ON SCHEMA public FROM PUBLIC;",
        "GRANT ALL ON SCHEMA public TO dos_owner;",
        "GRANT USAGE ON SCHEMA public TO dos_writer, dos_reader;",
    ]
    return "\n".join(cluster) + "\n", "\n".join(inner) + "\n"


def _psql(dbname: str, script: str) -> None:
    subprocess.run(
        ["podman", "exec", "-i", "-u", "postgres", CONTAINER,
         "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", dbname],
        input=script.encode(), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )


def bootstrap() -> None:
    verifiers = {role: scram_verifier(op_read(config.OP_REF_DB_PASSWORD[role])) for role in db.ROLES}
    cluster, inner = bootstrap_sql(verifiers)
    _psql("postgres", cluster)
    _psql(config.DB_NAME, inner)
