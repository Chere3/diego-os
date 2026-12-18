"""Respaldo diario cifrado de Postgres y prueba de restauración.

Respaldo:
- Una conexión dos_reader abre una transacción REPEATABLE READ y exporta su snapshot.
  En ese mismo snapshot se calcula la huella (conteos y hash de eventos) y `pg_dump --snapshot` vuelca
  exactamente esos datos.
- `pg_dump` corre dentro del contenedor. Su salida va por tubería a `age`, cifrada hacia la llave pública
  `Diego OS Backup`: el texto plano nunca toca disco.
- Escribe `diego-os-<stamp>.dump.age` (0600) y `diego-os-<stamp>.manifest.json`. El manifest no tiene
  secretos: conteos, huella, sha256 del archivo cifrado y versión del esquema.

Prueba de restauración:
- Levanta un Postgres efímero (tmpfs, puerto aleatorio en 127.0.0.1) con la misma imagen fijada.
- Descifra con la llave privada leída de 1Password; pasa por un pipe a `age`, nunca a disco.
- Restaura y compara la huella con el manifest. Cualquier diferencia es un fallo.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import socket
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg

from . import config, db
from .secrets import op_read

AGE = config.AGE_BIN  # un solo age para respaldos y bitácoras selladas
PODMAN = "/usr/bin/podman"
AGE_HEADER = b"age-encryption.org/v1\n"
NAME_RE = re.compile(r"^diego-os-(\d{8})-(\d{6})\.dump\.age$")
KEEP_DAILY = 14
KEEP_MONTHLY = 12

FINGERPRINT_SQL = {
    "events": "SELECT count(*), md5(coalesce(string_agg(id || ':' || data_hash || ':' || coalesce(deleted_at::text, ''), "
              "',' ORDER BY id), '')) FROM events",
    "sources": "SELECT count(*), md5(coalesce(string_agg(source || ':' || status, ',' ORDER BY source), '')) FROM sources",
    "adapter_runs": "SELECT count(*), md5(coalesce(string_agg(run_id::text || ':' || status, ',' ORDER BY run_id), '')) "
                    "FROM adapter_runs",
    "metrics_monthly": "SELECT count(*), md5(coalesce(string_agg(month::text || metric || coalesce(value::text, ''), "
                       "',' ORDER BY month, metric), '')) FROM metrics_monthly",
    "monthly_cards": "SELECT count(*), md5(coalesce(string_agg(month::text || md5(text), ',' ORDER BY month), '')) "
                     "FROM monthly_cards",
    "schema_migrations": "SELECT count(*), md5(coalesce(string_agg(version, ',' ORDER BY version), '')) "
                         "FROM schema_migrations",
}


class BackupError(RuntimeError):
    """Mensaje seguro para logs/WhatsApp (sin secretos ni datos)."""


@dataclass(frozen=True)
class Target:
    container: str = "diego-os-postgres"
    dbname: str = config.DB_NAME
    image: str = "docker.io/library/postgres@sha256:2d5c77ae9b0e0944ffb92f8d8fc2fa2edb215cb0976da8bac34df917af417e87"


def fingerprint(conn: psycopg.Connection) -> dict[str, list]:
    return {name: list(conn.execute(sql).fetchone()) for name, sql in FINGERPRINT_SQL.items()}


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def backup(out_dir: Path = config.BACKUP_DIR, *, recipient_file: Path = config.BACKUP_RECIPIENT,
           target: Target = Target(), reader_conninfo: str | None = None, now: datetime | None = None) -> Path:
    if not recipient_file.is_file():
        raise BackupError("backup recipient not configured")
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    stamp = (now or datetime.now(config.TZ)).strftime("%Y%m%d-%H%M%S")
    final = out_dir / f"diego-os-{stamp}.dump.age"
    partial = final.with_name(final.name + ".partial")
    with psycopg.connect(reader_conninfo or db.conninfo("dos_reader")) as conn:
        conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        snapshot = conn.execute("SELECT pg_export_snapshot()").fetchone()[0]
        prints = fingerprint(conn)
        fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as out:
                dump = subprocess.Popen(
                    [PODMAN, "exec", "-u", "postgres", target.container, "pg_dump", "-d", target.dbname, "-Fc",
                     "--snapshot", snapshot], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                enc = subprocess.Popen([AGE, "-R", str(recipient_file)], stdin=dump.stdout, stdout=out,
                                       stderr=subprocess.PIPE)
                dump.stdout.close()
                enc.communicate(timeout=1800)  # stderr se descarta: nunca se registra
                dump.stderr.read()
                dump.wait(timeout=60)
            if dump.returncode != 0:
                raise BackupError(f"pg_dump failed (exit {dump.returncode})")
            if enc.returncode != 0:
                raise BackupError(f"age failed (exit {enc.returncode})")
            with partial.open("rb") as f:
                if f.read(len(AGE_HEADER)) != AGE_HEADER:
                    raise BackupError("output is not an age file")
            if partial.stat().st_size < 1024:
                raise BackupError("backup suspiciously small")
            conn.execute("COMMIT")
        except BaseException:
            partial.unlink(missing_ok=True)
            raise
    os.replace(partial, final)
    manifest = {
        "file": final.name, "created_at": datetime.now(UTC).isoformat(), "format": "pg_dump custom + age",
        "recipient_sha256": hashlib.sha256(recipient_file.read_bytes().strip()).hexdigest(),
        "ciphertext_sha256": _sha256(final), "bytes": final.stat().st_size, "image": target.image,
        "fingerprint": prints,
    }
    manifest_path = final.with_name(final.name.removesuffix(".dump.age") + ".manifest.json")
    fd = os.open(manifest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
    return final


def latest(out_dir: Path = config.BACKUP_DIR) -> Path | None:
    files = sorted(p for p in out_dir.glob("diego-os-*.dump.age") if NAME_RE.match(p.name))
    return files[-1] if files else None


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def ephemeral_postgres(image: str) -> Iterator[tuple[str, str]]:
    """(nombre del contenedor, DSN de superusuario). Datos en tmpfs; se borra al salir."""
    name = f"diego-os-restore-{secrets.token_hex(4)}"
    password = secrets.token_hex(16)
    port = _free_port()
    subprocess.run([PODMAN, "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:5432",
                    "-e", f"POSTGRES_PASSWORD={password}", "--tmpfs", "/var/lib/postgresql/data", image],
                   check=True, capture_output=True, timeout=120)
    dsn = f"postgresql://postgres:{password}@127.0.0.1:{port}/postgres"
    try:
        deadline = time.monotonic() + 90
        while True:
            try:
                with psycopg.connect(dsn, connect_timeout=2) as conn:
                    conn.execute("SELECT 1")
                break
            except psycopg.OperationalError:
                if time.monotonic() > deadline:
                    raise BackupError("ephemeral postgres did not start") from None
                time.sleep(0.5)
        yield name, dsn
    finally:
        subprocess.run([PODMAN, "stop", "-t", "2", name], capture_output=True, check=False, timeout=60)


def restore_test(path: Path | None = None, *, private_key: Callable[[], str] | None = None,
                 out_dir: Path = config.BACKUP_DIR) -> dict[str, Any]:
    path = path or latest(out_dir)
    if path is None:
        raise BackupError("no backup found")
    manifest_path = path.with_name(path.name.removesuffix(".dump.age") + ".manifest.json")
    try:
        manifest = json.loads(manifest_path.read_text())
    except (OSError, ValueError):
        raise BackupError("manifest missing or unreadable") from None
    if _sha256(path) != manifest["ciphertext_sha256"]:
        raise BackupError("ciphertext checksum mismatch")
    key = (private_key or (lambda: op_read(config.OP_REF_BACKUP_PRIVATE_KEY)))()
    started = time.monotonic()
    with ephemeral_postgres(manifest["image"]) as (name, dsn):
        subprocess.run([PODMAN, "exec", "-u", "postgres", name, "createdb", "restored"],
                       check=True, capture_output=True, timeout=60)
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, key.encode())
        finally:
            os.close(write_fd)
            key = ""
        with path.open("rb") as src:
            dec = subprocess.Popen([AGE, "-d", "-i", f"/dev/fd/{read_fd}"], stdin=src, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, pass_fds=(read_fd,))
            os.close(read_fd)
            res = subprocess.Popen([PODMAN, "exec", "-i", "-u", "postgres", name, "pg_restore", "--no-owner",
                                    "--no-acl", "--exit-on-error", "-d", "restored"],
                                   stdin=dec.stdout, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            dec.stdout.close()
            res.communicate(timeout=1800)
            dec.wait(timeout=60)
        if dec.returncode != 0:
            raise BackupError(f"decryption failed (exit {dec.returncode})")
        if res.returncode != 0:
            raise BackupError(f"pg_restore failed (exit {res.returncode})")
        with psycopg.connect(psycopg.conninfo.make_conninfo(dsn, dbname="restored")) as conn:
            restored = fingerprint(conn)
    expected = manifest["fingerprint"]
    mismatched = sorted(k for k in expected if expected[k] != restored.get(k))
    if mismatched:
        raise BackupError("restored data differs from manifest: " + ", ".join(mismatched))
    return {"file": path.name, "ok": True, "events": restored["events"][0],
            "seconds": round(time.monotonic() - started, 1)}


def prune(out_dir: Path = config.BACKUP_DIR, *, today: date | None = None) -> list[str]:
    """Conserva los últimos KEEP_DAILY días y el primer respaldo de cada uno de los últimos KEEP_MONTHLY meses."""
    today = today or datetime.now(config.TZ).date()
    files = []
    for p in out_dir.glob("diego-os-*.dump.age"):
        m = NAME_RE.match(p.name)
        if m:
            files.append((datetime.strptime(m.group(1), "%Y%m%d").date(), p))
    files.sort()
    keep: set[Path] = {p for d, p in files if d > today - timedelta(days=KEEP_DAILY)}
    months: dict[tuple[int, int], Path] = {}
    for d, p in files:
        months.setdefault((d.year, d.month), p)
    keep |= {p for _, p in sorted(months.items())[-KEEP_MONTHLY:]}
    removed = []
    for _, p in files:
        if p not in keep:
            p.unlink()
            p.with_name(p.name.removesuffix(".dump.age") + ".manifest.json").unlink(missing_ok=True)
            removed.append(p.name)
    return removed


def write_status(status: dict[str, Any], path: Path = config.BACKUP_STATUS) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as f:
        json.dump(status, f, indent=1, sort_keys=True)
    os.chmod(f.name, 0o600)
    os.replace(f.name, path)


def run_daily() -> dict[str, Any]:
    """Respaldo + prueba de restauración + retención. Para el cron."""
    status: dict[str, Any] = {"started_at": datetime.now(UTC).isoformat()}
    try:
        path = backup()
        status["backup"] = path.name
        status["restore_test"] = restore_test(path)
        status["pruned"] = prune()
        status["ok"] = True
    except Exception as exc:
        status["ok"] = False
        status["error_class"] = type(exc).__name__
        status["error"] = str(exc) if isinstance(exc, BackupError) else type(exc).__name__
        raise
    finally:
        status["finished_at"] = datetime.now(UTC).isoformat()
        write_status(status)
    return status

