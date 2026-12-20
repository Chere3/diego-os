"""cuadra adapter: FAKE SQLite ledger with the subset of cuadra's schema (src/finance/db.py, v3).

None of the data is Diego's. The SENTINEL texts (description, merchant, raw text, reference, category) and the
SENTINEL_BALANCE balance must never appear in an event.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import date, timedelta
from pathlib import Path

import pytest

from diego_os import charge_dates, cli, config, db
from diego_os.adapters import cuadra
from diego_os.adapters.cuadra import CuadraAdapter, load_account_map
from diego_os.adapters.diego_money import DiegoMoneyAdapter
from tests.test_diego_money import FakeServer, txn

SENTINEL = "SENTINEL"
SENTINEL_BALANCE = 987654321
NOW = "2026-11-01T12:00:00+00:00"
ALLOWED_KEYS = {"cuadra_account", "whisper_account_id", "bank", "amount_minor", "amount_sign", "currency",
                "date_op", "date_post", "date_value", "statement_id", "period_start", "period_end", "fx"}

# Subset of cuadra's DDL (same column names and types).
DDL = """
CREATE TABLE institutions (institution_id TEXT PRIMARY KEY, name TEXT NOT NULL, country TEXT DEFAULT 'MX',
  created_at TEXT NOT NULL);
CREATE TABLE accounts (account_id TEXT PRIMARY KEY, institution_id TEXT NOT NULL, name TEXT NOT NULL,
  type TEXT NOT NULL, currency TEXT NOT NULL, mask TEXT, external_ref TEXT, active INTEGER NOT NULL DEFAULT 1,
  sign_convention TEXT NOT NULL DEFAULT 'normal', created_at TEXT NOT NULL);
CREATE TABLE statements (statement_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, file_sha256 TEXT NOT NULL,
  original_name TEXT NOT NULL, currency TEXT NOT NULL, period_start TEXT, period_end TEXT,
  opening_balance_minor INTEGER, closing_balance_minor INTEGER, declared_totals_json TEXT,
  extraction_method TEXT, extractor_version TEXT, ingested_at TEXT NOT NULL, status TEXT NOT NULL,
  supersedes_statement_id TEXT, superseded_by_statement_id TEXT);
CREATE TABLE imports (import_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, account_id TEXT, statement_id TEXT,
  period TEXT, started_at TEXT NOT NULL, finished_at TEXT, state TEXT NOT NULL, dry_run INTEGER NOT NULL DEFAULT 1,
  committed INTEGER NOT NULL DEFAULT 0, rolled_back INTEGER NOT NULL DEFAULT 0, summary_json TEXT);
CREATE TABLE transactions (transaction_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, statement_id TEXT NOT NULL,
  import_id TEXT NOT NULL, date_op TEXT NOT NULL, date_post TEXT, date_value TEXT, description_raw TEXT NOT NULL,
  description_norm TEXT, merchant_norm TEXT, amount_minor INTEGER NOT NULL, currency TEXT NOT NULL,
  sign INTEGER NOT NULL, type TEXT, balance_after_minor INTEGER, category TEXT, category_source TEXT,
  review_status TEXT NOT NULL DEFAULT 'ok', locator TEXT, bank_ref TEXT, fingerprint TEXT NOT NULL, fx_json TEXT,
  dup_of TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE transaction_sources (id INTEGER PRIMARY KEY AUTOINCREMENT, transaction_id TEXT NOT NULL,
  statement_id TEXT NOT NULL, locator TEXT, raw_text TEXT, page INTEGER, table_idx INTEGER, row_idx INTEGER);
CREATE TABLE reconciliation_checks (check_id TEXT PRIMARY KEY, statement_id TEXT NOT NULL, import_id TEXT,
  opening_minor INTEGER, credits_minor INTEGER, debits_minor INTEGER, computed_closing_minor INTEGER,
  declared_closing_minor INTEGER, diff_minor INTEGER, tolerance_minor INTEGER, n_transactions INTEGER,
  declared_count INTEGER, coverage_ok INTEGER, result TEXT NOT NULL, details_json TEXT, created_at TEXT NOT NULL);
CREATE TABLE quarantine (statement_id TEXT NOT NULL, account_id TEXT, month TEXT, reason TEXT,
  n_txns INTEGER NOT NULL DEFAULT 0, amount_minor INTEGER NOT NULL DEFAULT 0, run_id TEXT, created_at TEXT NOT NULL,
  PRIMARY KEY (statement_id, month));
"""


class Ledger:
    """Writes a fake ledger as cuadra's `finance commit` would leave it."""

    def __init__(self, path: Path):
        self.path = path
        self.n = 0
        with self.connect() as conn:
            conn.executescript(DDL)
            conn.execute("INSERT INTO institutions VALUES ('bbva', 'Banco ficticio', 'MX', ?)", (NOW,))
            conn.execute("INSERT INTO institutions VALUES ('nu', 'Otro banco ficticio', 'MX', ?)", (NOW,))
            for acc, inst, typ, conv in (("bbva_debito", "bbva", "debito", "normal"),
                                         ("bbva_tdc", "bbva", "credito", "inverted"),
                                         ("nu_tdc", "nu", "credito", "normal"),
                                         ("nu_debito", "nu", "debito", "normal")):
                conn.execute("INSERT INTO accounts VALUES (?, ?, ?, ?, 'MXN', '0000', NULL, 1, ?, ?)",
                             (acc, inst, f"{SENTINEL} cuenta", typ, conv, NOW))
        path.chmod(0o600)

    def connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path)

    def statement(self, sid, account="bbva_debito", period=("2026-10-01", "2026-10-31"), result="OK",
                  method="pdf_template:bbva_v2", status="COMMITTED", superseded_by=None, checks=None):
        imp = f"imp_{sid}"
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO statements (statement_id, account_id, file_sha256, original_name, currency, "
                "period_start, period_end, opening_balance_minor, closing_balance_minor, extraction_method, "
                "ingested_at, status, superseded_by_statement_id) VALUES (?, ?, ?, ?, 'MXN', ?, ?, ?, ?, ?, ?, ?, ?)",
                (sid, account, "f" * 64, f"{SENTINEL}-archivo.pdf", period[0], period[1], SENTINEL_BALANCE,
                 SENTINEL_BALANCE, method, NOW, status, superseded_by))
            conn.execute("INSERT INTO imports (import_id, run_id, account_id, statement_id, period, started_at, "
                         "state, dry_run, committed) VALUES (?, 'run_x', ?, ?, ?, ?, 'EXPORTED', 0, 1)",
                         (imp, account, sid, period[0], NOW))
            for i, (created, res) in enumerate(checks or [(NOW, result)]):
                conn.execute("INSERT INTO reconciliation_checks (check_id, statement_id, import_id, result, "
                             "details_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                             (f"chk_{sid}_{i}", sid, imp, res, json.dumps({"reason": SENTINEL}), created))
        return sid

    def line(self, sid, day="2026-10-10", amount=-12345, account="bbva_debito", post=None, value=None,
             review="ok", dup_of=None, fx=None, tid=None):
        self.n += 1
        tid = tid or f"txn_{self.n:016x}"
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO transactions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'MXN', ?, 'gasto', ?, ?, 'rule', "
                "?, 'p1:t1:r1', ?, ?, ?, ?, ?, ?)",
                (tid, account, sid, f"imp_{sid}", day, post, value, f"{SENTINEL}-DESC OXXO {self.n}",
                 f"{SENTINEL}-norm", f"{SENTINEL}-MERCHANT", amount, -1 if amount < 0 else 1, SENTINEL_BALANCE,
                 f"{SENTINEL}-CAT", review, f"{SENTINEL}-REF-998877", f"fp_{SENTINEL}", fx, dup_of, NOW, NOW))
            conn.execute("INSERT INTO transaction_sources (transaction_id, statement_id, raw_text) VALUES (?, ?, ?)",
                         (tid, sid, f"{SENTINEL}-RAW 10/OCT OXXO 123.45"))
        return tid

    def rollback(self, sid):
        """Like `finance rollback`: deletes the import's lines and reconciliation; the statement ends up ROLLED_BACK."""
        with self.connect() as conn:
            conn.execute("DELETE FROM transaction_sources WHERE statement_id = ?", (sid,))
            conn.execute("DELETE FROM transactions WHERE import_id = ?", (f"imp_{sid}",))
            conn.execute("DELETE FROM reconciliation_checks WHERE import_id = ?", (f"imp_{sid}",))
            conn.execute("UPDATE imports SET rolled_back = 1, state = 'ROLLED_BACK' WHERE import_id = ?",
                         (f"imp_{sid}",))
            conn.execute("UPDATE statements SET status = 'ROLLED_BACK' WHERE statement_id = ?", (sid,))

    def sha(self) -> str:
        return hashlib.sha256(self.path.read_bytes()).hexdigest()


@pytest.fixture()
def vault(tmp_path):
    folder = tmp_path / "vault"
    folder.mkdir(mode=0o700)
    folder.chmod(0o700)
    return folder


@pytest.fixture()
def ledger(vault):
    return Ledger(vault / "finance.sqlite")


def write_map(folder: Path, text: str = '[accounts]\nbbva_debito = "w-bbva"\nbbva_tdc = "w-bbva-tdc"\n',
              mode: int = 0o600) -> Path:
    path = folder / "cuadra_accounts.toml"
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


@pytest.fixture()
def mapping(tmp_path):
    folder = tmp_path / "config"                         # like ~/.config/diego-os: outside the vault
    folder.mkdir(mode=0o700)
    folder.chmod(0o700)
    return write_map(folder)


def adapter(ledger, mapping):
    return CuadraAdapter(db_path=ledger.path, accounts_path=mapping)


def events(ledger, mapping):
    return list(adapter(ledger, mapping).events())


def by_id(evts):
    return {e.source_id: e for e in evts}


# --- which lines get in --------------------------------------------------------------------------------------

def test_only_committed_ok_non_superseded_statements_are_emitted(ledger, mapping):
    ok = ledger.statement("stmt_ok")
    keep = [ledger.line(ok), ledger.line(ok, review="por_revisar")]   # por_revisar is only about the category
    skip = [ledger.line(ok, review="cuarentena"), ledger.line(ok, dup_of=keep[0])]
    for sid, kwargs in (("stmt_warn", {"result": "WARNING"}), ("stmt_blocked", {"result": "BLOCKED"}),
                        ("stmt_review", {"result": "REVIEW_REQUIRED"}), ("stmt_sup", {"superseded_by": "stmt_ok"}),
                        ("stmt_rb", {"status": "ROLLED_BACK"}),
                        ("stmt_newer_bad", {"checks": [("2026-11-01T10:00:00+00:00", "OK"),
                                                       ("2026-11-02T10:00:00+00:00", "BLOCKED")]}),
                        ("stmt_tie", {"checks": [(NOW, "OK"), (NOW, "WARNING")]})):
        skip.append(ledger.line(ledger.statement(sid, **kwargs)))
    newer_ok = ledger.statement("stmt_newer_ok", checks=[("2026-11-01T10:00:00+00:00", "BLOCKED"),
                                                         ("2026-11-02T10:00:00+00:00", "OK")])
    keep.append(ledger.line(newer_ok))
    quarantined = ledger.statement("stmt_q")
    skip.append(ledger.line(quarantined))
    nocheck = ledger.statement("stmt_nocheck")
    skip.append(ledger.line(nocheck))
    # An import that was not committed (or was rolled back) does not count even if its line is still there.
    rolled_imp = ledger.statement("stmt_rolled_imp")
    skip.append(ledger.line(rolled_imp))
    dry_imp = ledger.statement("stmt_dry_imp")
    skip.append(ledger.line(dry_imp))
    with ledger.connect() as conn:
        conn.execute("INSERT INTO quarantine (statement_id, account_id, month, created_at) VALUES (?, ?, ?, ?)",
                     (quarantined, "bbva_debito", "2026-10", NOW))
        conn.execute("DELETE FROM reconciliation_checks WHERE statement_id = ?", (nocheck,))
        conn.execute("UPDATE imports SET rolled_back = 1 WHERE statement_id = ?", (rolled_imp,))
        conn.execute("UPDATE imports SET dry_run = 1, committed = 0 WHERE statement_id = ?", (dry_imp,))
    assert sorted(by_id(events(ledger, mapping))) == sorted(keep)


def test_payload_is_whitelisted_and_never_carries_ledger_text(ledger, mapping):
    sid = ledger.statement("stmt_ok")
    ledger.line(sid, post="2026-10-11", value="2026-10-12", fx='{"orig_ccy": "USD"}')
    ledger.line(sid, day="2026-10-20")
    evts = events(ledger, mapping)
    blob = json.dumps([[e.data, e.provenance, e.source_id] for e in evts], ensure_ascii=False)
    assert SENTINEL not in blob and str(SENTINEL_BALANCE) not in blob
    for e in evts:
        assert set(e.data) <= ALLOWED_KEYS
        assert e.domain == "finanzas" and e.type == "statement_line" and e.source == "cuadra"
    first = evts[0].data
    assert first == {"cuadra_account": "bbva_debito", "whisper_account_id": "w-bbva", "bank": "bbva",
                     "amount_minor": -12345, "amount_sign": "cash_flow", "currency": "MXN",
                     "date_op": "2026-10-10", "date_post": "2026-10-11", "date_value": "2026-10-12",
                     "statement_id": "stmt_ok", "period_start": "2026-10-01", "period_end": "2026-10-31",
                     "fx": True}
    assert evts[1].data["fx"] is False and "date_post" not in evts[1].data   # absent ≠ invented
    assert evts[0].local_date == date(2026, 10, 10) and evts[0].ts.utcoffset() == timedelta(hours=-6)


def test_unmapped_account_has_no_whisper_id_and_never_matches(ledger, mapping):
    sid = ledger.statement("stmt_nu", account="nu_debito")
    tid = ledger.line(sid, account="nu_debito")
    e = by_id(events(ledger, mapping))[tid]
    assert "whisper_account_id" not in e.data and e.data["cuadra_account"] == "nu_debito"
    line = charge_dates.line_from_event(e.source_id, e.data)
    txns = [charge_dates.Txn("t1", date(2026, 10, 10), -12345, "MXN", acc) for acc in ("nu_debito", "w-nu", "x")]
    for t in txns:
        assert charge_dates.match([t], [line])["t1"].status == "not_covered"


def test_credit_card_sign_convention(ledger, mapping):
    inverted = ledger.line(ledger.statement("stmt_bbva_tdc", account="bbva_tdc"), account="bbva_tdc")
    native = ledger.line(ledger.statement("stmt_nu_tdc", account="nu_tdc"), account="nu_tdc", amount=12345)
    ocr = ledger.line(ledger.statement("stmt_nu_tdc_ocr", account="nu_tdc", method="pdf_ocr_template:nu"),
                      account="nu_tdc", amount=999)
    csv = ledger.line(ledger.statement("stmt_nu_tdc_csv", account="nu_tdc", method="csv"), account="nu_tdc")
    debit = ledger.line(ledger.statement("stmt_deb"))
    got = {k: e.data["amount_sign"] for k, e in by_id(events(ledger, mapping)).items()}
    assert got == {inverted: "cash_flow", native: "bank_native", ocr: "bank_native", csv: "cash_flow",
                   debit: "cash_flow"}


# --- read only and errors ------------------------------------------------------------------------------------

def test_adapter_connection_cannot_write(ledger, mapping):
    ledger.line(ledger.statement("stmt_ok"))
    before = ledger.sha()
    conn = cuadra.connect_ledger(ledger.path)
    try:
        for sql in ("INSERT INTO institutions VALUES ('x', 'x', 'MX', 'x')", "DELETE FROM transactions",
                    "UPDATE statements SET status = 'X'", "CREATE TABLE evil (x)"):
            with pytest.raises(sqlite3.OperationalError):
                conn.execute(sql)
        conn.execute("PRAGMA query_only = OFF")              # not even by removing query_only: the file is mode=ro
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("DELETE FROM transactions")
    finally:
        conn.close()
    events(ledger, mapping)
    assert ledger.sha() == before


def test_missing_ledger_fails_with_a_clear_safe_error(vault, mapping, dsns, monkeypatch, capsys):
    missing = vault / "no-such" / "finance.sqlite"
    with db.connect("dos_writer") as conn:
        with pytest.raises(cuadra.CuadraLedgerMissing):
            CuadraAdapter(db_path=missing, accounts_path=mapping).run(conn)
        status = conn.execute("SELECT status, last_error_class FROM sources WHERE source = 'cuadra'").fetchone()
        assert status == ("failed", "CuadraLedgerMissing")
    monkeypatch.setattr(config, "CUADRA_DB", missing)
    monkeypatch.setattr(config, "CUADRA_ACCOUNTS", mapping)
    assert cli.main(["run", "cuadra"]) == 1
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err.startswith("Diego OS run cuadra failed: CuadraLedgerMissing (cuadra ledger not found: ")
    assert str(missing) in out.err


def test_ledger_writable_by_others_or_not_sqlite_is_refused(ledger, mapping):
    ledger.path.chmod(0o666)
    with pytest.raises(cuadra.CuadraLedgerInsecure):
        events(ledger, mapping)
    ledger.path.chmod(0o600)
    ledger.path.parent.chmod(0o777)
    with pytest.raises(cuadra.CuadraLedgerInsecure):
        events(ledger, mapping)
    ledger.path.parent.chmod(0o700)
    junk = ledger.path.with_name("junk.sqlite")
    junk.write_bytes(b"not a database at all" * 100)
    junk.chmod(0o600)
    with pytest.raises(cuadra.CuadraLedgerUnreadable):
        list(CuadraAdapter(db_path=junk, accounts_path=mapping).events())


def test_schema_drift_is_an_error_not_a_guess(ledger, mapping):
    with ledger.connect() as conn:
        conn.execute("DROP TABLE quarantine")
    with pytest.raises(cuadra.CuadraSchemaError, match="quarantine"):
        events(ledger, mapping)


def test_bad_values_fail_without_echoing_them(ledger, mapping):
    sid = ledger.statement("stmt_ok")
    ledger.line(sid, tid=f"txn {SENTINEL}; DROP")
    with pytest.raises(cuadra.CuadraFormatError) as err:
        events(ledger, mapping)
    assert SENTINEL not in str(err.value)


def test_mapping_must_be_private_and_strict(vault, ledger):
    ledger.line(ledger.statement("stmt_ok"))
    assert load_account_map(write_map(vault)) == {"bbva_debito": "w-bbva", "bbva_tdc": "w-bbva-tdc"}
    with pytest.raises(cuadra.CuadraMappingInsecure):
        load_account_map(write_map(vault, mode=0o644))
    with pytest.raises(cuadra.CuadraMappingInsecure):
        load_account_map(write_map(vault, mode=0o620))
    real = write_map(vault)
    link = vault / "link.toml"
    link.symlink_to(real)
    with pytest.raises(cuadra.CuadraMappingInsecure):
        load_account_map(link)
    with pytest.raises(cuadra.CuadraMappingMissing):
        load_account_map(vault / "absent.toml")
    with pytest.raises(cuadra.CuadraMappingMissing):
        list(CuadraAdapter(db_path=ledger.path, accounts_path=vault / "absent.toml").events())
    for bad in ("[accounts\n", '[accounts]\nbbva_debito = 17\n', f'[accounts]\nbbva_debito = "{SENTINEL} x"\n',
                '[accounts]\nbbva_debito = "w"\n[extra]\nx = "y"\n', 'accounts = "w"\n'):
        with pytest.raises(cuadra.CuadraMappingInvalid) as err:
            load_account_map(write_map(vault, bad))
        assert SENTINEL not in str(err.value)
    vault.chmod(0o770)
    with pytest.raises(cuadra.CuadraMappingInsecure):
        load_account_map(write_map(vault))
    vault.chmod(0o700)


# --- Postgres: idempotency, rollback and brake ---------------------------------------------------------------

def live(conn):
    return conn.execute("SELECT count(*) FROM events WHERE source = 'cuadra' AND deleted_at IS NULL").fetchone()[0]


def test_run_twice_is_unchanged_and_rollback_marks_deleted_then_restores(ledger, mapping, dsns):
    a = ledger.statement("stmt_a")
    b = ledger.statement("stmt_b", period=("2026-09-01", "2026-09-30"))
    for i in range(60):
        ledger.line(a, day=f"2026-10-{1 + i % 28:02d}", amount=-100 - i)
    gone = [ledger.line(b, day="2026-09-15", amount=-200 - i) for i in range(5)]
    with db.connect("dos_writer") as conn:
        s1 = adapter(ledger, mapping).run(conn)
        s2 = adapter(ledger, mapping).run(conn)
        assert (s1.inserted, s2.inserted, s2.updated, s2.unchanged) == (65, 0, 0, 65)
        ledger.rollback(b)
        s3 = adapter(ledger, mapping).run(conn)
        assert s3.deleted == 5 and live(conn) == 60
        rows = conn.execute("SELECT count(*) FROM events WHERE source = 'cuadra' AND deleted_at IS NOT NULL "
                            "AND source_id = ANY(%s)", (gone,)).fetchone()[0]
        assert rows == 5                                     # soft delete, never DELETE
        # The same file is committed again: same ids, they are restored.
        with ledger.connect() as sq:
            sq.execute("UPDATE statements SET status = 'COMMITTED' WHERE statement_id = ?", (b,))
            sq.execute("UPDATE imports SET rolled_back = 0 WHERE statement_id = ?", (b,))
            sq.execute("INSERT INTO reconciliation_checks (check_id, statement_id, import_id, result, created_at) "
                       "VALUES ('chk_again', ?, ?, 'OK', ?)", (b, f"imp_{b}", NOW))
        for tid in gone:
            ledger.line(b, day="2026-09-15", tid=tid)
        s4 = adapter(ledger, mapping).run(conn)
        assert s4.updated == 5 and live(conn) == 65
        status = conn.execute("SELECT status, adapter_version FROM sources WHERE source = 'cuadra'").fetchone()
        assert status == ("ok", "1.0.0")


def test_mass_vanish_is_refused(ledger, mapping, dsns):
    sid = ledger.statement("stmt_a")
    small = ledger.statement("stmt_small", period=("2026-09-01", "2026-09-30"))
    for i in range(70):
        ledger.line(sid, amount=-1000 - i)
    ledger.line(small, day="2026-09-03")
    with db.connect("dos_writer") as conn:
        adapter(ledger, mapping).run(conn)
        ledger.rollback(sid)                                 # 70 of 71 would vanish: more than max(50, 20 %)
        with pytest.raises(cuadra.SuspiciousDeletion):
            adapter(ledger, mapping).run(conn)
        assert live(conn) == 71
        ledger.rollback(small)                               # empty ledger: never delete everything
        with pytest.raises(cuadra.SuspiciousDeletion):
            adapter(ledger, mapping).run(conn)
        assert live(conn) == 71
        status = conn.execute("SELECT status, last_error_class FROM sources WHERE source = 'cuadra'").fetchone()
        assert status == ("failed", "SuspiciousDeletion")


def test_end_to_end_cuadra_then_diego_money_fills_charged_at(ledger, mapping, dsns):
    sid = ledger.statement("stmt_a", period=("2026-10-01", "2026-11-15"))
    line_id = ledger.line(sid, day="2026-11-03", post="2026-11-04", amount=-53350)
    rows = [txn(1, "2026-11-01", amount=-53350, account_id="w-bbva"),           # typed 2 days earlier
            txn(2, "2026-11-05", amount=-1000, account_id="w-bbva"),            # covered, no line
            txn(3, "2026-11-05", amount=-1000, account_id="w-otra")]            # account without statements
    server = FakeServer(rows)
    with db.connect("dos_writer") as conn:
        adapter(ledger, mapping).run(conn)
        DiegoMoneyAdapter(days=30, today=date(2026, 11, 16), client=server).run(conn)
        got = {sid_: (d, day) for sid_, d, day in conn.execute(
            "SELECT source_id, data, local_date FROM events WHERE source = 'diego_money'")}
    assert got["t1"][0]["charged_at"] == "2026-11-03" and got["t1"][0]["posted_at"] == "2026-11-04"
    assert got["t1"][0]["charge_match"] == {"status": "matched", "statement_line": line_id, "rule": "v1"}
    assert got["t1"][1] == date(2026, 11, 1)                 # ts/local_date: the typed date, untouched
    assert got["t2"][0]["charge_match"]["status"] == "no_candidate" and got["t2"][0]["charged_at"] is None
    assert got["t3"][0]["charge_match"]["status"] == "not_covered"


def test_registry_and_defaults():
    from diego_os.adapters import ADAPTERS

    assert ADAPTERS["cuadra"] is CuadraAdapter and cli.DEFAULT_DAYS["cuadra"] is None
    assert str(config.CUADRA_DB).startswith(os.environ.get("DIEGO_OS_CUADRA_DB", "/srv/diego-os/"))
    assert config.CUADRA_ACCOUNTS.name == "cuadra_accounts.toml"
