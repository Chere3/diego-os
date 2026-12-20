"""cuadra adapter → `finanzas/statement_line` events: lines from RECONCILED account statements.

cuadra (github Chere3/cuadra) turns account statements (PDF/CSV/XLSX) into a SQLite ledger
(`finance.sqlite`). ONLY cuadra writes it, through its monthly flow (`finance ingest` → `finance commit`). Diego OS:
- Opens it with `mode=ro` and `PRAGMA query_only`, in a single read transaction (a consistent snapshot even while
  cuadra is writing). Reads everything on each run: the ledger is small. Never writes to cuadra.
- Path: `config.CUADRA_DB` (`DIEGO_OS_CUADRA_DB`), in the encrypted vault. With no file, the run fails.
- Only COMMITTED lines get in, from statements that:
  - are `COMMITTED`, not superseded (`superseded_by_statement_id` null) and not in `quarantine`;
  - have a reconciliation and the MOST RECENT one is `OK` (WARNING, BLOCKED or REVIEW_REQUIRED stay out);
  - and the line: `dup_of` null, `review_status` other than `cuarentena`, from a committed, not rolled back import.
- Account mapping: `config.CUADRA_ACCOUNTS` (`~/.config/diego-os/cuadra_accounts.toml`), explicit
  (`[accounts]` cuadra account = Whisper account), never by name. It must be a regular file owned by the user
  with mode 600 (or stricter) in a folder only they can write; otherwise the run refuses. A line from an
  unmapped account gets in without `whisper_account_id` and never matches.
- Event allowlist: cuadra account, Whisper account, bank, amount (minor units, signed), sign, currency,
  dates (operation, posting, value), statement and its period, and whether it has an exchange rate (`fx`, bool only).
  NEVER: descriptions (raw/normalized), merchant, raw text, `bank_ref`, balances, category or fingerprint.
- Sign: cuadra stores cash flow (negative = outflow). A credit card read with a native PDF template and
  WITHOUT `sign_convention = inverted` keeps the bank's sign (purchase positive) even if it reconciles OK (cuadra
  documents this): that line gets in as `amount_sign = bank_native` and is never used for matching.
- Deletions: a cuadra rollback DELETES its lines; here whatever stops appearing is marked with `deleted_at`
  (never DELETE) and restored if it comes back. If more than max(50, 20 %), or everything, would vanish, it refuses.
- Errors: safe messages (reason and path, never ledger values) in subclasses of `CuadraError`.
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
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")  # only YYYY-MM-DD (fromisoformat also accepts ISO weeks)
# = cuadra's services._RX_PLANTILLA_NATIVA: PDF templates (also via OCR) with the bank's NATIVE sign.
NATIVE_TEMPLATE = re.compile(r"^pdf(?:_ocr)?_template:")
CREDIT_TYPES = frozenset({"credito", "credito_personal"})
MAX_MAPPING_BYTES = 64 * 1024
MAX_DELETE_ABSOLUTE = 50  # one large statement
MAX_DELETE_FRACTION = 0.2
# Subset of cuadra's schema (src/finance/db.py, version 3) that is read. If anything is missing, no guessing.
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
    """Error with a SAFE message (reason and path, never ledger values): the CLI can show it."""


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


# --- account mapping ----------------------------------------------------------------------------------------

def load_account_map(path: Path) -> dict[str, str]:
    """{cuadra account: Whisper account}. Refuses if the file is not private (600) or not valid."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        raise CuadraMappingMissing(f"cuadra account map not found: {path}") from None
    except OSError:
        # O_NOFOLLOW on a symlink gives ELOOP; any other error is not guessed at either.
        raise CuadraMappingInsecure(f"cuadra account map is a symlink or unreadable: {path}") from None
    try:
        st = os.fstat(fd)  # what is checked is exactly what is read (no race between check and open)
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
        # Neither the key nor the value goes in the message: only that there is an invalid entry.
        if not (isinstance(value, str) and ID_RE.fullmatch(key) and ID_RE.fullmatch(value)):
            raise CuadraMappingInvalid(f"cuadra account map: every entry must be id = \"id\" ({path})")
        out[key] = value
    return out


# --- cuadra ledger -------------------------------------------------------------------------------------------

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
    # Whoever could rewrite the ledger could invent lines (and with them, charge dates).
    if not _owner_ok(st) or st.st_mode & 0o022 or not _owner_ok(parent) or parent.st_mode & 0o022:
        raise CuadraLedgerInsecure(f"cuadra ledger or its folder is writable by others: {path}")


def _check_schema(conn: sqlite3.Connection) -> None:
    for table, columns in REQUIRED_COLUMNS.items():
        present = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        missing = sorted(columns - present)
        if missing:
            raise CuadraSchemaError(f"cuadra ledger is missing {table}.{missing[0]}")


def _reconciled_ok(checks: list[tuple[Any, Any, Any]]) -> set[str]:
    """Statements whose most recent reconciliation is OK. A tie on the most recent with another result: no."""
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
    """READ-ONLY connection to the ledger: mode=ro (the file is opened O_RDONLY) plus query_only."""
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
    """(lines, eligible statements) in a single read snapshot. None of this goes into an event as is."""
    conn = connect_ledger(path)
    try:
        conn.execute("BEGIN")  # a single snapshot: cuadra may be committing meanwhile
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
        # `days` is accepted (`diego-os run` contract) but ignored: the whole ledger is always read.
        self.db_path = Path(db_path or config.CUADRA_DB)
        self.accounts_path = Path(accounts_path or config.CUADRA_ACCOUNTS)
        self.days = days
        self._seen: set[str] = set()

    def events(self) -> Iterable[Event]:
        self._seen = set()
        account_map = load_account_map(self.accounts_path)
        lines, statements = read_ledger(self.db_path)  # read everything and close before writing to Postgres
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
