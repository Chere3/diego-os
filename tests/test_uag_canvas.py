"""Pruebas del cliente Canvas solo lectura, adaptador uag_canvas, vigilante y herramienta MCP get_uag_activities."""

from __future__ import annotations

import json
import logging
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest

from diego_os import cli, db, mcp_server, queries, watchdog
from diego_os.adapters.base import canonical_json
from diego_os.adapters.uag_canvas import (
    SuspiciousDeletion,
    UagCanvasAdapter,
    sanitize_text,
)
from diego_os.canvas_client import (
    MAX_RESPONSE_BYTES,
    CanvasPolicyError,
    CanvasReadClient,
    CanvasTokenRejected,
    CanvasUnavailable,
    CanvasUnexpectedRedirect,
)

SECRET_TOKEN = "99999~SuperSecretCanvasTokenDoNotEverLeakAnywhere1234567890"
NOW = datetime(2026, 12, 17, 18, 0, tzinfo=UTC)  # 12:00 CDMX


def _fake_transport(routes: dict[str, list[tuple[int, dict[str, str], bytes]]]):
    calls: list[tuple[str, dict[str, str]]] = []

    def transport(url: str, headers: dict[str, str], timeout: float):
        calls.append((url, dict(headers)))
        queue = routes.get(url)
        if not queue:
            return 404, {}, b""
        return queue.pop(0) if len(queue) > 1 else queue[0]

    return transport, calls


def _json_resp(payload: Any, *, headers: dict[str, str] | None = None, status: int = 200):
    return status, dict(headers or {}), json.dumps(payload).encode("utf-8")


# --- Cliente CanvasReadClient -------------------------------------------------------------------------------


def test_client_rejects_disallowed_hosts_paths_and_queries_before_network():
    called = []

    def fail_transport(url, headers, timeout):
        called.append(url)
        raise AssertionError("network must not be touched")

    for bad_base in (
        "http://uagonline.instructure.com",
        "https://evil.example.com",
        "https://uagmx.instructure.com",
        "https://user:pass@uagonline.instructure.com",
        "https://uagonline.instructure.com:8443",
        "https://uagonline.instructure.com/api/v1",
    ):
        with pytest.raises(CanvasPolicyError):
            CanvasReadClient(token=SECRET_TOKEN, base_url=bad_base, transport=fail_transport, min_interval=0)

    client = CanvasReadClient(
        token=SECRET_TOKEN,
        base_url="https://uagonline.instructure.com",
        transport=fail_transport,
        min_interval=0,
    )
    for path, params in (
        ("/api/v1/users/self", ()),
        ("/api/v1/courses/123/submissions", ()),
        ("/api/v1/courses/0/assignments", ()),
        ("/api/v1/courses/abc/assignments", ()),
        ("/api/v1/courses", (("enrollment_type", "teacher"),)),
        ("/api/v1/courses", (("enrollment_state", "completed"),)),
        ("/api/v1/courses/123/assignments", (("include[]", "all_dates"),)),
        ("/api/v1/courses/123/assignments", (("search_term", "x"),)),
        ("/api/v1/courses", (("per_page", "500"),)),
        ("/api/v1/courses", (("page", "evil;drop"),)),
    ):
        with pytest.raises(CanvasPolicyError):
            client.get(path, params)
    assert called == []
    # No existen verbos de escritura en la clase.
    for verb in ("post", "put", "patch", "delete", "request"):
        assert not hasattr(client, verb)


def test_client_refuses_redirects_and_bad_link_hosts_and_never_leaks_token(caplog):
    caplog.set_level(logging.DEBUG)
    courses_url = "https://uagonline.instructure.com/api/v1/courses?enrollment_type=student&enrollment_state=active&per_page=100"

    # 302 redirect
    transport, _ = _fake_transport({courses_url: [(302, {"location": "https://evil.example.com"}, b"")]})
    client = CanvasReadClient(token=SECRET_TOKEN, transport=transport, min_interval=0)
    with pytest.raises(CanvasUnexpectedRedirect) as exc_info:
        client.list_courses()
    assert SECRET_TOKEN not in str(exc_info.value)

    # Link pointing to another host: page 2 never requested
    bad_link = '<https://evil.example.com/api/v1/courses?page=2>; rel="next"'
    transport, calls = _fake_transport({courses_url: [_json_resp([{"id": 1}], headers={"link": bad_link})]})
    client = CanvasReadClient(token=SECRET_TOKEN, transport=transport, min_interval=0)
    with pytest.raises(CanvasPolicyError) as exc_info:
        client.list_courses()
    assert len(calls) == 1
    assert SECRET_TOKEN not in str(exc_info.value)

    # 401 -> CanvasTokenRejected without token
    transport, _ = _fake_transport({courses_url: [(401, {}, b"unauthorized")]})
    client = CanvasReadClient(token=SECRET_TOKEN, transport=transport, min_interval=0)
    with pytest.raises(CanvasTokenRejected) as exc_info:
        client.list_courses()
    assert SECRET_TOKEN not in str(exc_info.value)
    assert SECRET_TOKEN not in repr(client)
    assert SECRET_TOKEN not in caplog.text


def test_client_paginates_numeric_and_bookmark_links_and_backs_off_on_403():
    page1 = "https://uag.instructure.com/api/v1/courses?enrollment_type=student&enrollment_state=active&per_page=100"
    page2 = "https://uag.instructure.com/api/v1/courses?enrollment_type=student&enrollment_state=active&per_page=100&page=bookmark:WzEwMF0"
    slept: list[float] = []

    transport, calls = _fake_transport({
        page1: [
            (403, {"x-rate-limit-remaining": "0", "retry-after": "1"}, b""),
            _json_resp([{"id": 10}], headers={"link": f'<{page2}>; rel="next"'}),
        ],
        page2: [_json_resp([{"id": 20}])],
    })
    client = CanvasReadClient(
        token=SECRET_TOKEN,
        base_url="https://uag.instructure.com",
        transport=transport,
        min_interval=0,
        sleep=slept.append,
    )
    items = client.list_courses()
    assert [c["id"] for c in items] == [10, 20]
    assert slept == [1.0]
    assert len(calls) == 3

    # Tamaño excesivo rechazado
    big_transport, _ = _fake_transport({page1: [(200, {}, b"x" * (MAX_RESPONSE_BYTES + 1))]})
    big_client = CanvasReadClient(
        token=SECRET_TOKEN, base_url="https://uag.instructure.com", transport=big_transport, min_interval=0
    )
    with pytest.raises(CanvasUnavailable):
        big_client.list_courses()


# --- Saneador de títulos ------------------------------------------------------------------------------------


def test_title_sanitizer_strips_html_urls_emails_control_chars_and_truncates():
    raw = "<b>U6A1</b> &lt;script&gt;alert(1)&lt;/script&gt; https://evil.test/x prof@uag.mx \x00\x07 " + ("A" * 150)
    cleaned = sanitize_text(raw, max_len=120)
    assert cleaned is not None
    assert len(cleaned) <= 120
    assert "<" not in cleaned and ">" not in cleaned
    assert "https://" not in cleaned and "prof@uag.mx" not in cleaned
    assert "\x00" not in cleaned and "\x07" not in cleaned
    assert cleaned.startswith("U6A1 alert(1)")


# --- Adaptador UagCanvasAdapter -----------------------------------------------------------------------------


class _FakeCanvasClient:
    host = "uagonline.instructure.com"

    def __init__(self, courses: list[dict[str, Any]], assignments: dict[int, list[dict[str, Any]]]):
        self._courses = courses
        self._assignments = assignments

    def list_courses(self) -> list[dict[str, Any]]:
        return list(self._courses)

    def list_assignments(self, course_id: int) -> list[dict[str, Any]]:
        return list(self._assignments.get(course_id, []))


def _sample_courses_and_assignments():
    courses = [
        {"id": 101, "course_code": "QUIM-101", "name": "Química General", "teachers": [{"display_name": "SENTINEL_PROF"}]},
        {"id": 202, "course_code": "CALC-202", "name": "Cálculo II"},
    ]
    assignments = {
        101: [
            # 1) Pendiente futura con campos sensibles centinela que NUNCA deben guardarse
            {
                "id": 1001,
                "name": "U2A3 <p>Ensayo de práctica</p> https://uagonline.instructure.com/x",
                "due_at": "2026-12-20T05:59:00Z",
                "unlock_at": "2026-12-10T06:00:00Z",
                "lock_at": "2026-12-21T05:59:00Z",
                "points_possible": 10,
                "submission_types": ["online_upload", "not_a_real_type"],
                "grading_type": "points",
                "is_quiz_assignment": False,
                "description": "SENTINEL_DESCRIPTION",
                "html_url": "https://uagonline.instructure.com/SENTINEL_HTML_URL",
                "rubric": [{"description": "SENTINEL_RUBRIC"}],
                "submission": {
                    "workflow_state": "unsubmitted",
                    "submitted_at": None,
                    "late": False,
                    "missing": False,
                    "excused": False,
                    "body": "SENTINEL_BODY",
                    "submission_comments": [{"comment": "SENTINEL_COMMENT", "author_name": "SENTINEL_AUTHOR"}],
                    "user": {"name": "SENTINEL_USER"},
                    "peer_reviews": ["SENTINEL_PEER"],
                },
            },
            # 2) Entregada y calificada publicada (quiz / evaluación)
            {
                "id": 1002,
                "name": "Examen Parcial 2",
                "due_at": "2026-12-15T05:59:00Z",
                "points_possible": 100,
                "submission_types": ["online_quiz"],
                "grading_type": "points",
                "is_quiz_assignment": True,
                "submission": {
                    "workflow_state": "graded",
                    "submitted_at": "2026-12-14T22:15:00Z",
                    "attempt": 3,  # saltó de 1 a 3: no se inventa el 2
                    "late": False,
                    "seconds_late": 0,
                    "submission_type": "online_quiz",
                    "missing": False,
                    "excused": False,
                    "score": 92.5,
                    "grade": "92.5",
                    "posted_at": "2026-12-15T18:00:00Z",
                    "points_deducted": 0,
                },
            },
            # 3) Calificación oculta (posted_at = None): NO debe generar uag_grade, sí contar grades_hidden
            {
                "id": 1003,
                "name": "Práctica Laboratorio 4",
                "due_at": "2026-12-16T05:59:00Z",
                "points_possible": 20,
                "submission_types": ["online_upload"],
                "grading_type": "points",
                "submission": {
                    "workflow_state": "graded",
                    "submitted_at": "2026-12-16T04:00:00Z",
                    "attempt": 1,
                    "late": False,
                    "missing": False,
                    "excused": False,
                    "score": 18,
                    "grade": "18",
                    "graded_at": "2026-12-16T15:00:00Z",
                    "posted_at": None,
                },
            },
            # 4) Exenta (excused=True): uag_grade con excused=True y SIN score
            {
                "id": 1004,
                "name": "Foro opcional",
                "due_at": "2026-12-12T05:59:00Z",
                "points_possible": 5,
                "submission_types": ["discussion_topic"],
                "grading_type": "points",
                "submission": {
                    "workflow_state": "graded",
                    "submitted_at": None,
                    "late": False,
                    "missing": False,
                    "excused": True,
                    "score": None,
                    "grade": "EX",
                    "posted_at": "2026-12-13T12:00:00Z",
                },
            },
            # 5) Sin due_at pero con calificación publicada: NO genera uag_deadline, SÍ uag_grade (unscheduled)
            {
                "id": 1005,
                "name": "Participación continua",
                "due_at": None,
                "points_possible": 10,
                "submission_types": ["on_paper"],
                "grading_type": "points",
                "submission": {
                    "workflow_state": "graded",
                    "submitted_at": None,
                    "excused": False,
                    "score": 10,
                    "grade": "10",
                    "posted_at": "2026-12-16T19:00:00Z",
                },
            },
            # 6) Borrador no publicado: ignorado por completo
            {
                "id": 1006,
                "name": "Borrador del profe",
                "published": False,
                "due_at": "2026-12-25T05:59:00Z",
            },
        ],
        202: [
            # 7) Vencida sin entregar (missing=True)
            {
                "id": 2001,
                "name": "Serie de integrales",
                "due_at": "2026-12-16T05:59:00Z",
                "points_possible": 15,
                "submission_types": ["online_upload"],
                "grading_type": "points",
                "submission": {
                    "workflow_state": "unsubmitted",
                    "submitted_at": None,
                    "late": False,
                    "missing": True,
                    "excused": False,
                    "score": None,
                    "posted_at": "2026-12-16T06:00:00Z",  # score nulo -> no genera uag_grade
                },
            },
        ],
    }
    return courses, assignments


def test_field_allowlist_absent_not_zero_idempotency_regrade_and_max_ts_cap(dsns):
    courses, assignments = _sample_courses_and_assignments()
    client = _FakeCanvasClient(courses, assignments)
    adapter = UagCanvasAdapter(client=client, token_expires=date(2026, 12, 24), now=NOW)

    with db.connect("dos_writer") as conn:
        first = adapter.run(conn)
    assert first.inserted > 0

    # 1) Allowlist estricta: ningún centinela llegó a Postgres
    with db.connect("dos_reader") as conn:
        rows = conn.execute(
            "SELECT type, source_id, ts, data FROM events WHERE source = 'uag_canvas' AND deleted_at IS NULL"
        ).fetchall()
        src_row = conn.execute(
            "SELECT status, last_event_ts FROM sources WHERE source = 'uag_canvas'"
        ).fetchone()

    blob = canonical_json([r[3] for r in rows])
    for sentinel in ("SENTINEL_DESCRIPTION", "SENTINEL_HTML_URL", "SENTINEL_RUBRIC", "SENTINEL_BODY",
                     "SENTINEL_COMMENT", "SENTINEL_AUTHOR", "SENTINEL_USER", "SENTINEL_PEER", "SENTINEL_PROF"):
        assert sentinel not in blob

    by_type: dict[str, dict[str, tuple[datetime, dict[str, Any]]]] = {}
    for etype, sid, ts, data in rows:
        by_type.setdefault(etype, {})[sid] = (ts, data)

    # 2) Ausente ≠ cero
    assert "101:1005" not in by_type["uag_deadline"]              # sin due_at -> sin deadline
    assert "101:1006" not in by_type["uag_deadline"]              # unpublished -> ignorada
    assert "101:1001:1" not in by_type["uag_submission"]          # submitted_at nulo -> sin entrega
    assert "101:1002:3" in by_type["uag_submission"]
    assert "101:1002:2" not in by_type["uag_submission"]          # no se inventa intento 2
    assert "101:1003:1" not in by_type["uag_grade"]               # posted_at nulo (oculta) -> sin grade
    assert "202:2001:1" not in by_type["uag_grade"]               # score nulo sin excused -> sin grade
    assert by_type["uag_grade"]["101:1004:1"][1]["excused"] is True
    assert "score" not in by_type["uag_grade"]["101:1004:1"][1]   # excused sin score
    assert by_type["uag_grade"]["101:1005:1"][1]["score"] == 10.0

    sync = by_type["uag_sync_day"]["2026-12-17"][1]
    assert sync["courses_seen"] == 2
    assert sync["with_due_at"] == 5
    assert sync["without_due_at"] == 1
    assert sync["grades_posted"] == 3
    assert sync["grades_hidden"] == 1
    assert sync["token_expires_in_days"] == 7

    # 5) max_ts acotado a NOW aunque 101:1001 venza en 2026-12-20
    assert src_row[0] == "ok"
    assert src_row[1] <= NOW

    # 3) Idempotencia: segunda corrida exacta -> 0 insertados y 0 actualizados
    adapter2 = UagCanvasAdapter(client=_FakeCanvasClient(courses, assignments), token_expires=date(2026, 12, 24), now=NOW)
    with db.connect("dos_writer") as conn:
        second = adapter2.run(conn)
    assert second.inserted == 0 and second.updated == 0 and second.deleted == 0

    # Recalificación agrega seq+1 y fecha límite movida actualiza ts sin duplicar
    assignments[101][1]["submission"]["score"] = 96.0
    assignments[101][1]["submission"]["grade"] = "96"
    assignments[101][0]["due_at"] = "2026-12-22T05:59:00Z"
    adapter3 = UagCanvasAdapter(client=_FakeCanvasClient(courses, assignments), token_expires=date(2026, 12, 24), now=NOW)
    with db.connect("dos_writer") as conn:
        third = adapter3.run(conn)
    assert third.inserted == 1  # uag_grade 101:1002:2
    assert third.updated == 1   # uag_deadline 101:1001 due_at movido

    with db.connect("dos_reader") as conn:
        grade_sids = sorted(r[0] for r in conn.execute(
            "SELECT source_id FROM events WHERE source = 'uag_canvas' AND type = 'uag_grade' AND deleted_at IS NULL"
        ))
        due_rows = conn.execute(
            "SELECT ts, data->>'due_at' FROM events WHERE source = 'uag_canvas' AND type = 'uag_deadline' "
            "AND source_id = '101:1001'"
        ).fetchall()
    assert "101:1002:1" in grade_sids and "101:1002:2" in grade_sids
    assert len(due_rows) == 1 and due_rows[0][1] == "2026-12-22T05:59:00Z"


def test_soft_deletions_course_completion_and_suspicious_deletion_brake(dsns):
    courses = [{"id": 101, "course_code": "QUIM-101"}, {"id": 202, "course_code": "CALC-202"}]
    assignments = {
        101: [
            {"id": i, "name": f"Actividad {i}", "due_at": f"2026-12-{10 + i:02d}T05:59:00Z", "submission": {}}
            for i in range(1, 9)
        ],
        202: [{"id": 50, "name": "Final Cálculo", "due_at": "2026-12-18T05:59:00Z", "submission": {}}],
    }
    with db.connect("dos_writer") as conn:
        UagCanvasAdapter(client=_FakeCanvasClient(courses, assignments), now=NOW).run(conn)

    # Desaparece 1 actividad en curso activo 101 (<= max(5, 20%)), y el curso 202 termina (ya no viene en activos)
    courses_after = [{"id": 101, "course_code": "QUIM-101"}]
    assignments_after = {101: assignments[101][:-1]}  # quitamos id=8
    with db.connect("dos_writer") as conn:
        stats = UagCanvasAdapter(client=_FakeCanvasClient(courses_after, assignments_after), now=NOW).run(conn)
    assert stats.deleted == 1

    with db.connect("dos_reader") as conn:
        deleted_sids = [r[0] for r in conn.execute(
            "SELECT source_id FROM events WHERE source = 'uag_canvas' AND type = 'uag_deadline' AND deleted_at IS NOT NULL"
        )]
        live_202 = [r[0] for r in conn.execute(
            "SELECT source_id FROM events WHERE source = 'uag_canvas' AND type = 'uag_deadline' "
            "AND deleted_at IS NULL AND data->>'course_id' = '202'"
        )]
    assert deleted_sids == ["101:8"]
    assert live_202 == ["202:50"]  # curso terminado intacto

    # Si desaparecen 6 de 7 (> max(5, 20%)): SuspiciousDeletion y nada se borra
    with pytest.raises(SuspiciousDeletion), db.connect("dos_writer") as conn:
        UagCanvasAdapter(client=_FakeCanvasClient(courses_after, {101: assignments_after[101][:1]}), now=NOW).run(conn)

    with db.connect("dos_reader") as conn:
        still_live = conn.execute(
            "SELECT count(*) FROM events WHERE source = 'uag_canvas' AND type = 'uag_deadline' "
            "AND deleted_at IS NULL AND data->>'course_id' = '101'"
        ).fetchone()[0]
    assert still_live == 7


# --- Watchdog: vencimiento de token -------------------------------------------------------------------------


def test_watchdog_warns_once_when_uag_token_expires_within_10_days(dsns, tmp_path):
    courses, assignments = _sample_courses_and_assignments()
    backup_status = tmp_path / "backup-status.json"
    backup_status.write_text(json.dumps({"ok": True, "finished_at": (NOW - timedelta(hours=2)).isoformat()}))
    state = tmp_path / "watchdog.json"

    # 20 días restantes -> sin aviso
    with db.connect("dos_writer") as conn:
        UagCanvasAdapter(client=_FakeCanvasClient(courses, assignments), token_expires=date(2027, 1, 6), now=NOW).run(conn)
    with db.connect("dos_reader") as conn:
        assert watchdog.check(conn, now=NOW, state=state, backup_status=backup_status) == ""

    # 8 días restantes -> avisa una sola vez
    with db.connect("dos_writer") as conn:
        UagCanvasAdapter(client=_FakeCanvasClient(courses, assignments), token_expires=date(2026, 12, 25), now=NOW).run(conn)
    with db.connect("dos_reader") as conn:
        alert = watchdog.check(conn, now=NOW, state=state, backup_status=backup_status)
        assert "vence en 8 días" in alert
        assert watchdog.check(conn, now=NOW, state=state, backup_status=backup_status) == ""

    # Renovado a 90 días -> anuncia resolución
    with db.connect("dos_writer") as conn:
        UagCanvasAdapter(client=_FakeCanvasClient(courses, assignments), token_expires=date(2027, 3, 17), now=NOW).run(conn)
    with db.connect("dos_reader") as conn:
        resolved = watchdog.check(conn, now=NOW, state=state, backup_status=backup_status)
        assert "El token de UAG Canvas" in resolved and "renovado" in resolved


# --- CLI --dry-run ------------------------------------------------------------------------------------------


def test_cli_dry_run_prints_only_counts_and_never_opens_db(monkeypatch, capsys):
    courses, assignments = _sample_courses_and_assignments()
    fake = _FakeCanvasClient(courses, assignments)

    def fake_factory(**kwargs):
        return UagCanvasAdapter(client=fake, token_expires=date(2026, 12, 25), now=NOW)

    monkeypatch.setitem(cli.ADAPTERS, "uag_canvas", fake_factory)
    monkeypatch.setattr(db, "connect", lambda role: (_ for _ in ()).throw(AssertionError("DB must not be opened")))

    assert cli.main(["run", "uag_canvas", "--dry-run"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["source"] == "uag_canvas"
    assert payload["dry_run"] is True
    assert payload["by_type"] == {"uag_deadline": 5, "uag_submission": 2, "uag_sync_day": 1}
    assert "SENTINEL" not in json.dumps(payload)


# --- Herramienta nativa MCP: get_uag_activities -------------------------------------------------------------


def test_get_uag_activities_never_run_then_filtered_views(dsns):
    tools = mcp_server.DiegoOSTools(dsns["dos_reader"])

    # Antes de correr por primera vez: never_run honesto, summary=None (nunca ceros)
    empty = tools.get_uag_activities()
    assert empty["status"] == "never_run"
    assert empty["summary"] is None
    assert empty["activities"] == []

    # Ingestamos datos sintéticos + una recalificación
    courses, assignments = _sample_courses_and_assignments()
    with db.connect("dos_writer") as conn:
        UagCanvasAdapter(client=_FakeCanvasClient(courses, assignments), token_expires=date(2026, 12, 25), now=NOW).run(conn)
    assignments[101][1]["submission"]["score"] = 96.0
    assignments[101][1]["submission"]["grade"] = "96"
    with db.connect("dos_writer") as conn:
        UagCanvasAdapter(client=_FakeCanvasClient(courses, assignments), token_expires=date(2026, 12, 25), now=NOW).run(conn)

    with db.connect("dos_reader") as conn:
        full = queries.uag_activities(conn, now=NOW)
        pending = queries.uag_activities(conn, status="pending", now=NOW)
        overdue = queries.uag_activities(conn, status="overdue", now=NOW)
        quizzes = queries.uag_activities(conn, kind="quiz", now=NOW)
        graded = queries.uag_activities(conn, status="graded", now=NOW)
        calc = queries.uag_activities(conn, course="calc", now=NOW)
        by_id = queries.uag_activities(conn, course="202", now=NOW)
        upcoming = queries.uag_activities(conn, days_ahead=5, now=NOW)

    assert full["status"] == "ok"
    assert full["summary"]["total"] == 5
    assert full["summary"]["pending"] == 1
    assert full["summary"]["overdue"] == 1
    assert full["summary"]["graded"] == 2  # 101:1002 + 101:1004 (excused)
    assert full["summary"]["quizzes"] == 1
    assert full["last_sync"]["grades_hidden"] == 1

    # Evaluación sin due_at (101:1005) aparece en unscheduled
    assert [u["assignment_id"] for u in full["unscheduled"]] == [1005]
    assert full["unscheduled"][0]["grade"]["score"] == 10.0

    # 101:1002 muestra la calificación más reciente + regrades_count=1 + intento 3
    exam = next(a for a in full["activities"] if a["assignment_id"] == 1002)
    assert exam["status"] == "graded"
    assert exam["is_quiz"] is True
    assert exam["submission"]["attempt"] == 3
    assert exam["grade"]["score"] == 96.0
    assert exam["grade"]["regrades_count"] == 1

    # Calificación oculta (101:1003): grade=None (nunca 0), status=submitted
    hidden = next(a for a in full["activities"] if a["assignment_id"] == 1003)
    assert hidden["status"] == "submitted"
    assert hidden["grade"] is None

    assert [a["assignment_id"] for a in pending["activities"]] == [1001]
    assert [a["assignment_id"] for a in overdue["activities"]] == [2001]
    assert [a["assignment_id"] for a in quizzes["activities"]] == [1002]
    assert {a["assignment_id"] for a in graded["activities"]} == {1002, 1004}
    assert [a["assignment_id"] for a in calc["activities"]] == [2001]
    assert [a["assignment_id"] for a in by_id["activities"]] == [2001]
    assert [a["assignment_id"] for a in upcoming["activities"]] == [1001]

    # Parámetros inválidos → BadQuery
    for bad in (
        {"status": "unknown"},
        {"kind": "exam"},
        {"days_ahead": 0},
        {"days_ahead": 7, "until": "2026-12-31"},
        {"since": "2026-12-20", "until": "2026-12-10"},
    ):
        with pytest.raises(queries.BadQuery):
            tools.get_uag_activities(**bad)
