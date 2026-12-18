"""Receptor de `tenaz-export/1`: lo único que puede ejecutar la llave SSH de Tenaz (comando forzado).

Protocolo (fijado en docs/diego-os/prompts/tenaz-diego-os-export.md):
- El cliente manda por stdin el `.json.gz` (máx. 50 MB) y cierra. Cualquier comando remoto se ignora.
- Éxito: una línea `OK <sha256hex> <bytes>` y código 0. Error: `ERR <codigo>` y código distinto de 0.
  Códigos: too_large, bad_gzip, bad_json, bad_schema, io.

Residencia: el archivo se guarda dentro del vault LUKS2 montado en /srv/diego-os. Si el vault no está
montado, se niega con `ERR io` para no escribir en el disco sin cifrar. Se guardan `latest.json.gz` y las
últimas copias fechadas; después corre el adaptador `tenaz` (si falla, el archivo ya quedó y la respuesta
sigue siendo OK: el siguiente envío lo reintenta). Nunca imprime contenido.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import sys
import tempfile
import zlib
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from . import config

SCHEMA = "tenaz-export/1"
LIST_KEYS = ("reviews", "intrusions", "exam_attempts", "band_history", "writing", "contract_ledger")


class IngestError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _read_limited(stream: BinaryIO, limit: int) -> bytes:
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise IngestError("too_large")
    return data


def _gunzip_limited(blob: bytes, limit: int) -> bytes:
    try:
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = decoder.decompress(blob, limit + 1)
        if len(out) > limit or decoder.unconsumed_tail:
            raise IngestError("too_large")
        out += decoder.flush()
        if not decoder.eof:
            raise IngestError("bad_gzip")
    except zlib.error as exc:
        raise IngestError("bad_gzip") from exc
    return out


def validate(document: object) -> dict:
    if not isinstance(document, dict) or document.get("schema") != SCHEMA:
        raise IngestError("bad_schema")
    if not isinstance(document.get("export_id"), str) or not isinstance(document.get("generated_at_ms"), int):
        raise IngestError("bad_schema")
    for key in LIST_KEYS:
        if key in document and not isinstance(document[key], list):
            raise IngestError("bad_schema")
    if "snapshot" in document and not isinstance(document["snapshot"], dict):
        raise IngestError("bad_schema")
    return document


def store(blob: bytes, *, inbox: Path | None = None, vault: Path | None = None) -> Path:
    inbox = inbox or config.TENAZ_INBOX
    vault = vault or config.TENAZ_VAULT_MOUNT
    if not os.path.ismount(vault) or not inbox.resolve().is_relative_to(vault.resolve()):
        raise IngestError("io")
    try:
        inbox.mkdir(parents=True, exist_ok=True, mode=0o700)
        inbox.chmod(0o700)
        digest = hashlib.sha256(blob).hexdigest()
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        with (inbox / ".lock").open("a") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            fd, tmp = tempfile.mkstemp(dir=inbox, prefix=".incoming-")
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, blob)
                os.fsync(fd)
            finally:
                os.close(fd)
            copy = inbox / f"{stamp}-{digest[:12]}.json.gz"
            os.link(tmp, copy)
            os.replace(tmp, inbox / "latest.json.gz")
            copies = sorted(p for p in inbox.glob("*.json.gz") if p.name != "latest.json.gz")
            for old in copies[:-config.TENAZ_KEEP_COPIES]:
                old.unlink(missing_ok=True)
    except OSError as exc:
        raise IngestError("io") from exc
    return inbox / "latest.json.gz"


def ingest(stream: BinaryIO, *, inbox: Path | None = None, vault: Path | None = None) -> tuple[str, int]:
    blob = _read_limited(stream, config.TENAZ_MAX_GZ_BYTES)
    raw = _gunzip_limited(blob, config.TENAZ_MAX_JSON_BYTES)
    try:
        document = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IngestError("bad_json") from exc
    validate(document)
    store(blob, inbox=inbox, vault=vault)
    return hashlib.sha256(blob).hexdigest(), len(blob)


def load_latest(inbox: Path | None = None) -> dict:
    path = (inbox or config.TENAZ_INBOX) / "latest.json.gz"
    return validate(json.loads(_gunzip_limited(path.read_bytes(), config.TENAZ_MAX_JSON_BYTES)))


def main() -> int:
    try:
        digest, size = ingest(sys.stdin.buffer)
    except IngestError as exc:
        print(f"ERR {exc.code}", flush=True)
        return 1
    except Exception:  # noqa: BLE001 - frontera de proceso: nunca filtrar detalles
        print("ERR io", flush=True)
        return 1
    print(f"OK {digest} {size}", flush=True)
    try:
        from . import db
        from .adapters.tenaz import TenazAdapter

        with db.connect("dos_writer") as conn:
            TenazAdapter().run(conn)
    except Exception as exc:  # noqa: BLE001 - el archivo ya quedó; el estado queda en sources/adapter_runs
        print(f"Diego OS run tenaz failed: {type(exc).__name__}", file=sys.stderr, flush=True)
    return 0
