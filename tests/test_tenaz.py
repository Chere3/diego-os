from __future__ import annotations

import gzip
import hashlib
import io
import json
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from diego_os import brief, config, db, tenaz_ingest
from diego_os.adapters.tenaz import TenazAdapter, normalize

SENTINELS = ("SENTINEL_ANSWER_7f3a", "SENTINEL_WRITING_91c2", "SENTINEL_CARD_44d0", "SENTINEL REASON free text")


def _ms(y: int, m: int, d: int, h: int = 15) -> int:
    return int(datetime(y, m, d, h, tzinfo=UTC).timestamp() * 1000)


def export(reviews: int = 3, truncated: bool = False) -> dict:
    return {
        "schema": "tenaz-export/1", "export_id": "6c4f1f0e-0000-4000-8000-000000000001",
        "generated_at_ms": _ms(2026, 11, 15, 18), "timezone": "America/Mexico_City",
        "app": {"bundle_id": "com.example.tenaz", "version": "1.2.0", "build": "7", "variant": "release"},
        "window": {"from_ms": _ms(2026, 11, 1), "to_ms": _ms(2026, 11, 15, 18), "truncated": truncated},
        "reviews": [
            {"id": i, "ts_ms": _ms(2026, 11, 13 + (i % 3)), "card_id": f"card-{i}", "rating": 1 if i == 0 else 3,
             "state_before": "review", "state_after": "review", "duration_ms": 30_000, "input_mode": "typed",
             "surface": "gate", "elapsed_days": 2.0, "scheduled_days": 5.0, "app_focus_ok": True,
             "answerText": SENTINELS[0], "front": SENTINELS[2]}
            for i in range(reviews)
        ],
        "intrusions": [{"id": 1, "ts_ms": _ms(2026, 11, 15), "surface": "overlay", "trigger": "timer",
                        "decision": "shown", "outcome": "completed", "duration_ms": 9000, "reason": SENTINELS[3]}],
        "exam_attempts": [{"id": "exam-1", "kind": "mock", "started_at_ms": _ms(2026, 11, 14), "finished_at_ms": _ms(2026, 11, 14, 16),
                           "status": "finished", "band": 6.5,
                           "sections": [{"section": "reading", "score": 30, "max": 40, "band": 7.0, "notes": SENTINELS[1]}]}],
        "band_history": [{"id": 1, "ts_ms": _ms(2026, 11, 14), "skill": "reading", "band": 7.0, "source": "exam"}],
        "writing": [{"id": 1, "ts_ms": _ms(2026, 11, 15), "kind": "gate", "word_count": 120, "duration_ms": 300000,
                     "grade": 6.0, "text": SENTINELS[1]}],
        "snapshot": {"cards_by_state": {"new": 10, "learning": 2, "review": 30, "relearning": 1}, "mastered_words": 42,
                     "stage": {"index": 1, "name": "Hatchling"}, "vitality": 80, "scales": 12, "recovery_mode": False,
                     "verified_band": 6.5},
        "contract_ledger": [{"id": 1, "ts_ms": _ms(2026, 11, 15), "kind": "daily", "vitality_delta": 5, "scales_delta": 1}],
    }


def blob(document: dict) -> bytes:
    return gzip.compress(json.dumps(document).encode())


def test_ingest_stores_inside_mounted_vault_and_answers_ok(tmp_path: Path) -> None:
    data = blob(export())
    digest, size = tenaz_ingest.ingest(io.BytesIO(data), inbox=tmp_path / "inbox", vault=Path("/"))
    assert (digest, size) == (hashlib.sha256(data).hexdigest(), len(data))
    latest = tmp_path / "inbox" / "latest.json.gz"
    assert latest.read_bytes() == data
    assert latest.stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "inbox").stat().st_mode & 0o777 == 0o700
    assert len(list((tmp_path / "inbox").glob("2*.json.gz"))) == 1


def test_ingest_refuses_when_vault_is_not_mounted(tmp_path: Path) -> None:
    with pytest.raises(tenaz_ingest.IngestError, match="io"):
        tenaz_ingest.ingest(io.BytesIO(blob(export())), inbox=tmp_path / "inbox", vault=tmp_path)
    assert not (tmp_path / "inbox").exists()


@pytest.mark.parametrize(("payload", "code"), [
    (b"not gzip at all", "bad_gzip"),
    (gzip.compress(b"{not json"), "bad_json"),
    (gzip.compress(json.dumps({"schema": "other/1"}).encode()), "bad_schema"),
    (gzip.compress(json.dumps({**export(), "reviews": "x"}).encode()), "bad_schema"),
])
def test_ingest_error_codes(tmp_path: Path, payload: bytes, code: str) -> None:
    with pytest.raises(tenaz_ingest.IngestError) as err:
        tenaz_ingest.ingest(io.BytesIO(payload), inbox=tmp_path / "inbox", vault=Path("/"))
    assert err.value.code == code


def test_ingest_limits_compressed_and_decompressed_size(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(config, "TENAZ_MAX_GZ_BYTES", 100)
    with pytest.raises(tenaz_ingest.IngestError, match="too_large"):
        tenaz_ingest.ingest(io.BytesIO(b"x" * 101), inbox=tmp_path / "i", vault=Path("/"))
    monkeypatch.setattr(config, "TENAZ_MAX_GZ_BYTES", 10_000)
    monkeypatch.setattr(config, "TENAZ_MAX_JSON_BYTES", 1000)
    bomb = gzip.compress(b"0" * 1_000_000)
    with pytest.raises(tenaz_ingest.IngestError, match="too_large"):
        tenaz_ingest.ingest(io.BytesIO(bomb), inbox=tmp_path / "i", vault=Path("/"))


def test_main_speaks_the_protocol(tmp_path: Path, monkeypatch, capsys) -> None:
    data = blob(export())
    monkeypatch.setattr(config, "TENAZ_INBOX", tmp_path / "inbox")
    monkeypatch.setattr(config, "TENAZ_VAULT_MOUNT", Path("/"))
    monkeypatch.setattr(TenazAdapter, "run", lambda self, conn: None)
    monkeypatch.setattr(db, "connect", lambda role: __import__("contextlib").nullcontext())
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(data)))
    assert tenaz_ingest.main() == 0
    assert capsys.readouterr().out == f"OK {hashlib.sha256(data).hexdigest()} {len(data)}\n"
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"garbage")))
    assert tenaz_ingest.main() == 1
    assert capsys.readouterr().out == "ERR bad_gzip\n"


def test_normalize_drops_every_free_text_field() -> None:
    events, _ = normalize(export())
    dumped = json.dumps([e.data for e in events]) + json.dumps([e.provenance for e in events])
    for sentinel in SENTINELS:
        assert sentinel not in dumped
    review = next(e for e in events if e.type == "tenaz_review")
    assert set(review.data) == {"card_id", "rating", "state_before", "state_after", "duration_ms", "input_mode",
                                "surface", "elapsed_days", "scheduled_days", "app_focus_ok"}
    intrusion = next(e for e in events if e.type == "tenaz_intrusion")
    assert "reason" not in intrusion.data  # texto libre: fuera
    exam = next(e for e in events if e.type == "tenaz_exam")
    assert exam.data["sections"] == [{"section": "reading", "score": 30, "max": 40, "band": 7.0}]
    snap = next(e for e in events if e.type == "tenaz_snapshot")
    assert snap.source_id == "2026-11-15" and snap.data["mastered_words"] == 42


def test_adapter_is_idempotent_and_soft_deletes(dsns, tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    tenaz_ingest.ingest(io.BytesIO(blob(export(reviews=12))), inbox=inbox, vault=Path("/"))
    with db.connect("dos_writer") as conn:
        first = TenazAdapter(inbox).run(conn)
        again = TenazAdapter(inbox).run(conn)
    assert first.inserted == 12 + 6 and again.unchanged == 18
    tenaz_ingest.ingest(io.BytesIO(blob(export(reviews=11))), inbox=inbox, vault=Path("/"))
    with db.connect("dos_writer") as conn:
        stats = TenazAdapter(inbox).run(conn)
        status = conn.execute("SELECT status FROM sources WHERE source = 'tenaz'").fetchone()[0]
        stored = conn.execute("SELECT data::text FROM events WHERE source = 'tenaz'").fetchall()
    assert stats.deleted == 1 and status == "ok"
    for sentinel in SENTINELS:
        assert all(sentinel not in row[0] for row in stored)


def test_learning_summary_in_brief_context(dsns, tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    tenaz_ingest.ingest(io.BytesIO(blob(export(reviews=6))), inbox=inbox, vault=Path("/"))
    with db.connect("dos_writer") as conn:
        TenazAdapter(inbox).run(conn)
    with db.connect("dos_reader") as conn:
        out = brief.brief_context(conn, date(2026, 11, 15))["learning_tenaz"]
    assert out["status"] == "available"
    assert out["last_7_days"]["reviews"] == 6 and out["last_7_days"]["days_studied"] == 3
    assert out["last_7_days"]["again_share_pct"] == round(100 / 6, 1)
    assert out["streak_days"] == 3
    assert out["snapshot"]["verified_band"] == 6.5
    assert out["exams_last_30_days"][0]["band"] == 6.5


def test_learning_not_connected(dsns) -> None:
    with db.connect("dos_reader") as conn:
        assert brief.learning(conn, date(2026, 11, 15)) == {"status": "not_connected"}
