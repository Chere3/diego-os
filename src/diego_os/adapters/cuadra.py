"""Adaptador cuadra → eventos `finanzas/statement_line`: renglones de estados de cuenta CONCILIADOS.

cuadra (github Chere3/cuadra) convierte los estados de cuenta (PDF/CSV/XLSX) en un libro SQLite
(`finance.sqlite`). Lo escribe SOLO cuadra, con su flujo mensual (`finance ingest` → `finance commit`). Diego OS:
- Lo abre con `mode=ro` y `PRAGMA query_only`, en una sola transacción de lectura (una foto consistente aunque
  cuadra esté escribiendo). Lee todo en cada corrida: el libro es chico. Nunca escribe en cuadra.
- Ruta: `config.CUADRA_DB` (`DIEGO_OS_CUADRA_DB`), en el vault cifrado. Sin archivo, la corrida falla.
- Solo entran renglones COMMITTEADOS de estados que:
  - están `COMMITTED`, no reemplazados (`superseded_by_statement_id` nulo) y fuera de `quarantine`;
  - tienen una conciliación y la MÁS RECIENTE es `OK` (WARNING, BLOCKED o REVIEW_REQUIRED no entran);
  - y el renglón: `dup_of` nulo, `review_status` distinto de `cuarentena`, de un import committeado y no revertido.
- Mapeo de cuentas: `config.CUADRA_ACCOUNTS` (`~/.config/diego-os/cuadra_accounts.toml`), explícito
  (`[accounts]` cuenta de cuadra = cuenta de Whisper), nunca por nombre. Debe ser un archivo normal del usuario
  con modo 600 (o más estricto) en una carpeta que solo él puede escribir; si no, la corrida se niega. Un
  renglón de una cuenta sin mapear entra sin `whisper_account_id` y nunca empata.
- Allowlist del evento: cuenta de cuadra, cuenta de Whisper, banco, monto (centavos, con signo), signo, moneda,
  fechas (operación, cargo, valor), estado de cuenta y su periodo, y si trae tipo de cambio (`fx`, solo bool).
  NUNCA: descripciones (cruda/normalizada), comercio, texto crudo, `bank_ref`, saldos, categoría ni fingerprint.
- Signo: cuadra guarda flujo de caja (negativo = salida). Una tarjeta de crédito leída con plantilla PDF nativa y
  SIN `sign_convention = inverted` queda con el signo del banco (compra positiva) aunque concilie OK (lo documenta
  cuadra): ese renglón entra como `amount_sign = bank_native` y nunca se usa para empatar.
- Borrados: un rollback de cuadra BORRA sus renglones; aquí lo que deja de aparecer se marca con `deleted_at`
  (nunca DELETE) y si vuelve se restaura. Si desaparecería más de max(50, 20 %), o todo, se niega.
- Errores: mensajes seguros (motivo y ruta, nunca valores del libro) en subclases de `CuadraError`.
"""

from __future__ import annotations

import os
import re
import sqlite3
import stat
import tomllib
from collections.abc import Iterable
from datetime import date, datetime, time
from pathlib import Path
from typing import Any

import psycopg

from .. import config
from ..charge_dates import BANK_NATIVE, CASH_FLOW
from .base import Adapter, Event, RunStats

DOMAIN = "finanzas"
TYPE = "statement_line"
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")  # solo AAAA-MM-DD (fromisoformat también acepta semanas ISO)
# = services._RX_PLANTILLA_NATIVA de cuadra: plantillas PDF (también por OCR) con el signo NATIVO del banco.
NATIVE_TEMPLATE = re.compile(r"^pdf(?:_ocr)?_template:")
CREDIT_TYPES = frozenset({"credito", "credito_personal"})
MAX_MAPPING_BYTES = 64 * 1024
MAX_DELETE_ABSOLUTE = 50  # un estado de cuenta grande
MAX_DELETE_FRACTION = 0.2
# Subconjunto del esquema de cuadra (src/finance/db.py, versión 3) que se lee. Si falta algo, no se adivina.
REQUIRED_COLUMNS: dict[str, frozenset[str]] = {
    "accounts": frozenset({"account_id", "institution_id", "type", "sign_convention"}),
    "statements": frozenset({"statement_id", "account_id", "period_start", "period_end", "extraction_method",
                             "status", "superseded_by_statement_id"}),
    "imports": frozenset({"import_id", "statement_id", "committed", "rolled_back", "dry_run"}),
    "transactions": frozenset({"transaction_id", "account_id", "statement_id", "import_id", "date_op", "date_post",
                               "date_value", "amount_minor", "currency", "review_status", "fx_json", "dup_of"}),
    "reconciliation_checks": frozenset({"statement_id", "result", "created_at"}),
    "quarantine": frozenset({"statement_id"}),
}

STATEMENTS_SQL = (
    "SELECT s.statement_id, s.account_id, s.period_start, s.period_end, s.extraction_method, "
    "a.institution_id, a.type, a.sign_convention "
    "FROM statements s JOIN accounts a ON a.account_id = s.account_id "
    "WHERE s.status = 'COMMITTED' AND s.superseded_by_statement_id IS NULL "
    "AND NOT EXISTS (SELECT 1 FROM quarantine q WHERE q.statement_id = s.statement_id)")
CHECKS_SQL = "SELECT statement_id, created_at, result FROM reconciliation_checks"
LINES_SQL = (
    "SELECT t.transaction_id, t.account_id, t.statement_id, t.date_op, t.date_post, t.date_value, "
    "t.amount_minor, t.currency, t.fx_json "
    "FROM transactions t JOIN imports i ON i.import_id = t.import_id "
    "WHERE t.dup_of IS NULL AND t.review_status <> 'cuarentena' "
    "AND i.committed = 1 AND i.rolled_back = 0 AND i.dry_run = 0 AND i.statement_id = t.statement_id "
    "ORDER BY t.transaction_id")


class CuadraError(RuntimeError):
    """Error con mensaje SEGURO (motivo y ruta, nunca valores del libro): la CLI lo puede mostrar."""


class CuadraLedgerMissing(CuadraError):
    pass


class CuadraLedgerInsecure(CuadraError):
    pass


class CuadraLedgerUnreadable(CuadraError):
    pass


class CuadraSchemaError(CuadraError):
    pass


class CuadraFormatError(CuadraError):
    pass


class CuadraMappingMissing(CuadraError):
    pass


class CuadraMappingInsecure(CuadraError):
    pass


class CuadraMappingInvalid(CuadraError):
    pass


class SuspiciousDeletion(CuadraError):
    pass


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=config.TZ)


def _owner_ok(st: os.stat_result) -> bool:
    return st.st_uid in (os.geteuid(), 0)


# --- mapeo de cuentas ---------------------------------------------------------------------------------------

def load_account_map(path: Path) -> dict[str, str]:
    """{cuenta de cuadra: cuenta de Whisper}. Se niega si el archivo no es privado (600) o no es válido."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        raise CuadraMappingMissing(f"cuadra account map not found: {path}") from None
    except OSError:
        # O_NOFOLLOW sobre un symlink da ELOOP; cualquier otro error tampoco se adivina.
        raise CuadraMappingInsecure(f"cuadra account map is a symlink or unreadable: {path}") from None
    try:
        st = os.fstat(fd)  # lo revisado es exactamente lo que se lee (sin carrera entre revisar y abrir)
        if not stat.S_ISREG(st.st_mode):
            raise CuadraMappingInsecure(f"cuadra account map is not a regular file: {path}")
        if not _owner_ok(st) or st.st_mode & 0o077:
            raise CuadraMappingInsecure(f"cuadra account map must be owned by you and mode 600: {path}")
        parent = os.stat(path.parent)
        if not _owner_ok(parent) or parent.st_mode & 0o022:
            raise CuadraMappingInsecure(f"cuadra account map folder is writable by others: {path.parent}")
        if st.st_size > MAX_MAPPING_BYTES:
            raise CuadraMappingInvalid(f"cuadra account map is too large: {path}")
        with os.fdopen(os.dup(fd), "rb") as f:
            raw = f.read(MAX_MAPPING_BYTES + 1)
    finally:
        os.close(fd)
    try:
        doc = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise CuadraMappingInvalid(f"cuadra account map is not valid TOML: {path}") from None
    if set(doc) - {"accounts"}:
        raise CuadraMappingInvalid(f"cuadra account map: only an [accounts] table is allowed: {path}")
    accounts = doc.get("accounts", {})
    if not isinstance(accounts, dict):
        raise CuadraMappingInvalid(f"cuadra account map: [accounts] must be a table: {path}")
    out: dict[str, str] = {}
    for key, value in accounts.items():
        # Ni la llave ni el valor salen en el mensaje: solo que hay una entrada inválida.
        if not (isinstance(value, str) and ID_RE.fullmatch(key) and ID_RE.fullmatch(value)):
            raise CuadraMappingInvalid(f"cuadra account map: every entry must be id = \"id\" ({path})")
        out[key] = value
    return out


# --- libro de cuadra ----------------------------------------------------------------------------------------

def _iso_date(value: Any) -> date | None:
    if not isinstance(value, str) or not DATE_RE.fullmatch(value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _check_ledger_file(path: Path) -> None:
    try:
        st = os.stat(path)
        parent = os.stat(path.parent)
    except FileNotFoundError:
        raise CuadraLedgerMissing(f"cuadra ledger not found: {path} (is the vault mounted?)") from None
    except OSError:
        raise CuadraLedgerUnreadable(f"cuadra ledger unreadable: {path}") from None
    if not stat.S_ISREG(st.st_mode):
        raise CuadraLedgerInsecure(f"cuadra ledger is not a regular file: {path}")
    # Quien pudiera reescribir el libro podría inventar renglones (y con ellos fechas de cargo).
    if not _owner_ok(st) or st.st_mode & 0o022 or not _owner_ok(parent) or parent.st_mode & 0o022:
        raise CuadraLedgerInsecure(f"cuadra ledger or its folder is writable by others: {path}")


def _check_schema(conn: sqlite3.Connection) -> None:
    for table, columns in REQUIRED_COLUMNS.items():
        present = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        missing = sorted(columns - present)
        if missing:
            raise CuadraSchemaError(f"cuadra ledger is missing {table}.{missing[0]}")


def _reconciled_ok(checks: list[tuple[Any, Any, Any]]) -> set[str]:
    """Estados cuya conciliación más reciente es OK. Un empate en la más reciente con otro resultado: no."""
    latest: dict[str, tuple[str, set[str]]] = {}
    for statement_id, created_at, result in checks:
        if not isinstance(statement_id, str) or not isinstance(created_at, str):
            continue
        current = latest.get(statement_id)
        if current is None or created_at > current[0]:
            latest[statement_id] = (created_at, {str(result)})
        elif created_at == current[0]:
            current[1].add(str(result))
    return {sid for sid, (_, results) in latest.items() if results == {"OK"}}


def connect_ledger(path: Path) -> sqlite3.Connection:
    """Conexión de SOLO lectura al libro: mode=ro (el archivo se abre O_RDONLY) y además query_only."""
    _check_ledger_file(path)
    try:
        conn = sqlite3.connect(f"{path.absolute().as_uri()}?mode=ro", uri=True, timeout=10)
    except sqlite3.Error as exc:
        raise CuadraLedgerUnreadable(f"cuadra ledger unreadable ({type(exc).__name__}): {path}") from None
    try:
        conn.execute("PRAGMA query_only = ON")
    except sqlite3.Error as exc:
        conn.close()
        raise CuadraLedgerUnreadable(f"cuadra ledger unreadable ({type(exc).__name__}): {path}") from None
    conn.row_factory = sqlite3.Row
    return conn


def read_ledger(path: Path) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """(renglones, estados elegibles) en una sola foto de lectura. Nada de esto sale tal cual en un evento."""
    conn = connect_ledger(path)
    try:
        conn.execute("BEGIN")  # una sola foto: cuadra puede estar committeando mientras tanto
        _check_schema(conn)
        ok = _reconciled_ok(conn.execute(CHECKS_SQL).fetchall())
        statements = {row["statement_id"]: dict(row) for row in conn.execute(STATEMENTS_SQL)
                      if row["statement_id"] in ok}
        lines = [dict(row) for row in conn.execute(LINES_SQL) if row["statement_id"] in statements]
        conn.rollback()
    except sqlite3.Error as exc:
        raise CuadraLedgerUnreadable(f"cuadra ledger unreadable ({type(exc).__name__}): {path}") from None
    finally:
        conn.close()
    return lines, statements


def normalize_line(row: dict[str, Any], statement: dict[str, Any], account_map: dict[str, str]) -> Event:
    for key in ("transaction_id", "statement_id", "account_id"):
        if not isinstance(row[key], str) or not ID_RE.fullmatch(row[key]):
            raise CuadraFormatError(f"cuadra ledger: unexpected {key} format")
    if row["account_id"] != statement["account_id"]:
        raise CuadraFormatError("cuadra ledger: a line's account differs from its statement's account")
    date_op = _iso_date(row["date_op"])
    if date_op is None:
        raise CuadraFormatError("cuadra ledger: date_op is not a calendar date")
    amount = row["amount_minor"]
    if not isinstance(amount, int) or isinstance(amount, bool):
        raise CuadraFormatError("cuadra ledger: amount_minor must be integer minor units")
    if not isinstance(row["currency"], str) or not CURRENCY_RE.fullmatch(row["currency"]):
        raise CuadraFormatError("cuadra ledger: currency must be ISO 4217")
    native_credit = (statement["type"] in CREDIT_TYPES and statement["sign_convention"] != "inverted"
                     and NATIVE_TEMPLATE.match(str(statement["extraction_method"] or "")) is not None)
    fx = row["fx_json"]
    data: dict[str, Any] = {
        "cuadra_account": row["account_id"],
        "whisper_account_id": account_map.get(row["account_id"]),
        "bank": statement["institution_id"] if isinstance(statement["institution_id"], str)
        and ID_RE.fullmatch(statement["institution_id"]) else None,
        "amount_minor": amount,
        "amount_sign": BANK_NATIVE if native_credit else CASH_FLOW,
        "currency": row["currency"],
        "date_op": date_op.isoformat(),
        "date_post": _iso_date(row["date_post"]),
        "date_value": _iso_date(row["date_value"]),
        "statement_id": row["statement_id"],
        "period_start": _iso_date(statement["period_start"]),
        "period_end": _iso_date(statement["period_end"]),
        "fx": isinstance(fx, str) and fx.strip() not in ("", "null", "{}"),
    }
    data = {k: (v.isoformat() if isinstance(v, date) else v) for k, v in data.items() if v is not None}
    return Event(source="cuadra", domain=DOMAIN, type=TYPE, source_id=row["transaction_id"], ts=day_start(date_op),
                 data=data, provenance={"origin": "cuadra", "table": "transactions"})


class CuadraAdapter(Adapter):
    source = "cuadra"
    version = "1.0.0"

    def __init__(self, db_path: Path | None = None, accounts_path: Path | None = None, days: int | None = None):
        # `days` se acepta (contrato de `diego-os run`) pero se ignora: siempre se lee el libro completo.
        self.db_path = Path(db_path or config.CUADRA_DB)
        self.accounts_path = Path(accounts_path or config.CUADRA_ACCOUNTS)
        self.days = days
        self._seen: set[str] = set()

    def events(self) -> Iterable[Event]:
        self._seen = set()
        account_map = load_account_map(self.accounts_path)
        lines, statements = read_ledger(self.db_path)  # se lee todo y se cierra antes de escribir en Postgres
        for row in lines:
            event = normalize_line(row, statements[row["statement_id"]], account_map)
            if event.source_id in self._seen:
                continue
            self._seen.add(event.source_id)
            yield event

    def reconcile(self, conn: psycopg.Connection, stats: RunStats) -> None:
        live = [row[0] for row in conn.execute(
            "SELECT source_id FROM events WHERE source = %s AND type = %s AND deleted_at IS NULL",
            (self.source, TYPE))]
        missing = [sid for sid in live if sid not in self._seen]
        if not missing:
            return
        if not self._seen or len(missing) > max(MAX_DELETE_ABSOLUTE, MAX_DELETE_FRACTION * len(live)):
            raise SuspiciousDeletion(f"{len(missing)} of {len(live)} statement lines vanished; refusing")
        cur = conn.execute(
            "UPDATE events SET deleted_at = now(), updated_at = now() WHERE source = %s AND type = %s "
            "AND deleted_at IS NULL AND source_id = ANY(%s)", (self.source, TYPE, missing))
        stats.deleted += cur.rowcount
