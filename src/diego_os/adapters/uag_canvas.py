"""Adaptador `uag_canvas` (dominio aprendizaje): actividades, entregas y calificaciones publicadas de UAG.

Lee la API REST de Canvas LMS con `CanvasReadClient` (solo GET, allowlist cerrada de host, ruta y query).
El token personal de Canvas se lee por corrida desde 1Password (`secrets.op_read`) y vive solo en memoria;
nunca se escribe en disco, logs ni `provenance`, y jamás se carga en `diego-os-mcp` ni en `diego-os-remote`.

Eventos emitidos (`source = 'uag_canvas'`, `domain = 'aprendizaje'`):
- `uag_deadline`: `<course_id>:<assignment_id>`, `ts = due_at`. Sin `due_at` no hay evento (se cuenta).
- `uag_submission`: `<course_id>:<assignment_id>:<attempt>`, `ts = submitted_at`. Sin `submitted_at` no hay evento.
- `uag_grade` (en `reconcile`, solo append): `<course_id>:<assignment_id>:<seq>`, `ts = posted_at`. Solo si está
  publicada (`posted_at` no nulo) y tiene calificación o `excused=true`. Una calificación oculta queda ausente,
  nunca 0. Un nuevo `seq` solo se agrega si cambia `(score, grade, excused)`.
- `uag_sync_day`: `<día local>`, latido diario con conteos de la corrida y `token_expires_in_days` (para el
  vigilante).

Nunca se guardan descripciones, rúbricas, comentarios, adjuntos, cuerpo de entregas, usuarios, compañeros,
profesores, revisiones entre pares ni `html_url`.
"""

from __future__ import annotations

import html
import math
import re
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

import psycopg

from .. import config, secrets
from ..canvas_client import CanvasReadClient
from .base import Adapter, Event, RunStats, upsert_events
from .fitbit import day_start

SOURCE = "uag_canvas"
DOMAIN = "aprendizaje"

TITLE_MAX = 120
COURSE_LABEL_MAX = 40
GRADE_MAX = 16

MAX_DELETE_ABSOLUTE = 5
MAX_DELETE_FRACTION = 0.2

SUBMISSION_TYPES = frozenset({
    "online_upload", "online_text_entry", "online_url", "media_recording", "student_annotation",
    "online_quiz", "discussion_topic", "external_tool", "on_paper", "none", "not_graded",
    "attendance", "wiki_page", "basic_lti_launch",
})
GRADING_TYPES = frozenset({
    "pass_fail", "percent", "letter_grade", "gpa_scale", "points", "not_graded",
})
WORKFLOW_STATES = frozenset({
    "submitted", "unsubmitted", "graded", "pending_review",
})

_HTML_TAG = re.compile(r"<[^>]+>")
_URL_OR_EMAIL = re.compile(r"https?://\S+|www\.\S+|\S+@\S+", re.IGNORECASE)
_WHITESPACE = re.compile(r"\s+")


class SuspiciousDeletion(RuntimeError):
    """Demasiadas actividades desaparecieron en cursos activos; se aborta sin borrar."""


@dataclass(frozen=True)
class _GradeCandidate:
    course_id: int
    course_label: str
    assignment_id: int
    title: str
    ts: datetime
    score: float | None
    grade: str | None
    points_possible: float | None
    excused: bool
    points_deducted: float | None


def sanitize_text(value: Any, *, max_len: int) -> str | None:
    """Limpia texto de terceros (títulos/claves de materia): sin HTML, URLs, correos ni caracteres de control."""
    if not isinstance(value, str):
        return None
    text = value
    for _ in range(2):
        text = _HTML_TAG.sub(" ", text)
        text = html.unescape(text)
    text = _HTML_TAG.sub(" ", text)
    text = _URL_OR_EMAIL.sub(" ", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) not in ("Cc", "Cf", "Cs"))
    text = _WHITESPACE.sub(" ", text).strip()
    if not text:
        return None
    return text[:max_len].strip() or None


def _pos_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _nonneg_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _finite(value: Any, *, nonneg: bool = False) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    num = float(value)
    if not math.isfinite(num) or (nonneg and num < 0):
        return None
    return round(num, 4)


def _parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(UTC)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _submission_types(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw:
        if isinstance(item, str) and item in SUBMISSION_TYPES and item not in out:
            out.append(item)
    return out


def _optional_op(reader: Callable[[str], str], ref: str) -> str | None:
    try:
        value = reader(ref)
    except secrets.SecretUnavailable:
        return None
    return value.strip() or None if isinstance(value, str) else None


def _parse_expiry_date(raw: str | None) -> date | None:
    if not raw:
        return None
    try:
        return date.fromisoformat(raw.strip()[:10])
    except ValueError:
        return None


class UagCanvasAdapter(Adapter):
    source = SOURCE
    version = "1.0.0"

    def __init__(
        self,
        days: int | None = None,
        *,
        client: CanvasReadClient | None = None,
        base_url: str | None = None,
        token_expires: date | None = None,
        now: datetime | None = None,
        secret_reader: Callable[[str], str] | None = None,
    ) -> None:
        self.days = days  # siempre lee todos los cursos activos; se acepta por contrato de `diego-os run`
        self._client = client
        self._base_url_override = base_url
        self._token_expires = token_expires
        self._secret_reader = secret_reader or secrets.op_read
        self.now = (now or datetime.now(UTC)).astimezone(UTC)
        self.today = self.now.astimezone(config.TZ).date()
        self.counts: Counter[str] = Counter()
        self._courses_seen: set[int] = set()
        self._deadlines_seen: set[str] = set()
        self._grade_candidates: list[_GradeCandidate] = []
        self._resolved_expiry: date | None = token_expires

    def _get_client(self) -> CanvasReadClient:
        if self._client is not None:
            return self._client
        token = self._secret_reader(config.OP_REF_UAG_CANVAS_TOKEN)
        base_url = (
            self._base_url_override
            or _optional_op(self._secret_reader, config.OP_REF_UAG_CANVAS_BASE_URL)
            or config.UAG_CANVAS_DEFAULT_BASE_URL
        )
        if self._resolved_expiry is None:
            self._resolved_expiry = _parse_expiry_date(
                _optional_op(self._secret_reader, config.OP_REF_UAG_CANVAS_EXPIRES)
            )
        self._client = CanvasReadClient(token=token, base_url=base_url)
        return self._client

    def prefetch_secrets(self) -> None:
        """Precarga token y metadatos de 1Password antes de confinar el sistema de archivos con Landlock."""
        self._get_client()

    def events(self) -> Iterable[Event]:
        client = self._get_client()
        self.counts = Counter()
        self._courses_seen = set()
        self._deadlines_seen = set()
        self._grade_candidates = []

        provenance = {"origin": "canvas_api", "host": client.host}
        courses = client.list_courses()

        for course in courses:
            course_id = _pos_int(course.get("id"))
            if course_id is None:
                self.counts["malformed_skipped"] += 1
                continue
            if course_id in self._courses_seen:
                continue
            self._courses_seen.add(course_id)
            course_label = (
                sanitize_text(course.get("course_code"), max_len=COURSE_LABEL_MAX)
                or sanitize_text(course.get("name"), max_len=COURSE_LABEL_MAX)
                or f"course-{course_id}"
            )
            assignments = client.list_assignments(course_id)
            for raw in assignments:
                yield from self._process_assignment(course_id, course_label, raw, provenance)

        sync_data: dict[str, Any] = {
            "mode": "api",
            "courses_seen": len(self._courses_seen),
            "assignments_seen": self.counts["assignments_seen"],
            "with_due_at": self.counts["with_due_at"],
            "without_due_at": self.counts["without_due_at"],
            "submitted": self.counts["submitted"],
            "grades_posted": self.counts["grades_posted"],
            "grades_hidden": self.counts["grades_hidden"],
            "malformed_skipped": self.counts["malformed_skipped"],
        }
        if self._resolved_expiry is not None:
            sync_data["token_expires_in_days"] = (self._resolved_expiry - self.today).days

        sync_ts = min(day_start(self.today).astimezone(UTC), self.now)
        yield Event(SOURCE, DOMAIN, "uag_sync_day", self.today.isoformat(), sync_ts, sync_data, provenance)

    def _process_assignment(
        self,
        course_id: int,
        course_label: str,
        raw: Mapping[str, Any],
        provenance: dict[str, Any],
    ) -> Iterable[Event]:
        if raw.get("published") is False:
            return
        assignment_id = _pos_int(raw.get("id"))
        if assignment_id is None:
            self.counts["malformed_skipped"] += 1
            return

        self.counts["assignments_seen"] += 1
        title = sanitize_text(raw.get("name"), max_len=TITLE_MAX) or f"assignment-{assignment_id}"
        due_dt = _parse_iso(raw.get("due_at"))
        unlock_dt = _parse_iso(raw.get("unlock_at"))
        lock_dt = _parse_iso(raw.get("lock_at"))
        points_possible = _finite(raw.get("points_possible"), nonneg=True)
        sub_types = _submission_types(raw.get("submission_types"))
        grading_type_raw = raw.get("grading_type")
        grading_type = grading_type_raw if isinstance(grading_type_raw, str) and grading_type_raw in GRADING_TYPES else None
        is_quiz = bool(raw.get("is_quiz_assignment")) or ("online_quiz" in sub_types)

        sub = raw.get("submission") if isinstance(raw.get("submission"), Mapping) else {}
        workflow_raw = sub.get("workflow_state")
        workflow_state = workflow_raw if isinstance(workflow_raw, str) and workflow_raw in WORKFLOW_STATES else "unsubmitted"
        submitted_dt = _parse_iso(sub.get("submitted_at"))
        submitted = submitted_dt is not None
        late = bool(sub.get("late")) if isinstance(sub.get("late"), bool) else False
        missing = bool(sub.get("missing")) if isinstance(sub.get("missing"), bool) else False
        excused = bool(sub.get("excused")) if isinstance(sub.get("excused"), bool) else False

        if submitted:
            self.counts["submitted"] += 1
            attempt = _pos_int(sub.get("attempt")) or 1
            sub_data: dict[str, Any] = {
                "course_id": course_id,
                "course_label": course_label,
                "assignment_id": assignment_id,
                "title": title,
                "attempt": attempt,
                "submitted_at": _iso_utc(submitted_dt),
                "late": late,
            }
            seconds_late = _nonneg_int(sub.get("seconds_late"))
            if seconds_late is not None:
                sub_data["seconds_late"] = seconds_late
            sub_type_raw = sub.get("submission_type")
            if isinstance(sub_type_raw, str) and sub_type_raw in SUBMISSION_TYPES:
                sub_data["submission_type"] = sub_type_raw
            if due_dt is not None:
                sub_data["due_at_seen"] = _iso_utc(due_dt)
            yield Event(
                SOURCE,
                DOMAIN,
                "uag_submission",
                f"{course_id}:{assignment_id}:{attempt}",
                submitted_dt,
                sub_data,
                provenance,
            )

        self._collect_grade(course_id, course_label, assignment_id, title, points_possible, sub, workflow_state, excused)

        if due_dt is None:
            self.counts["without_due_at"] += 1
            return

        self.counts["with_due_at"] += 1
        sid = f"{course_id}:{assignment_id}"
        self._deadlines_seen.add(sid)
        deadline_data: dict[str, Any] = {
            "course_id": course_id,
            "course_label": course_label,
            "assignment_id": assignment_id,
            "title": title,
            "due_at": _iso_utc(due_dt),
            "submission_types": sub_types,
            "is_quiz": is_quiz,
            "workflow_state": workflow_state,
            "submitted": submitted,
            "late": late,
            "missing": missing,
            "excused": excused,
        }
        if unlock_dt is not None:
            deadline_data["unlock_at"] = _iso_utc(unlock_dt)
        if lock_dt is not None:
            deadline_data["lock_at"] = _iso_utc(lock_dt)
        if points_possible is not None:
            deadline_data["points_possible"] = points_possible
        if grading_type is not None:
            deadline_data["grading_type"] = grading_type

        yield Event(SOURCE, DOMAIN, "uag_deadline", sid, due_dt, deadline_data, provenance)

    def _collect_grade(
        self,
        course_id: int,
        course_label: str,
        assignment_id: int,
        title: str,
        points_possible: float | None,
        sub: Mapping[str, Any],
        workflow_state: str,
        excused: bool,
    ) -> None:
        if not sub:
            return
        if "posted_at" in sub:
            posted_dt = _parse_iso(sub.get("posted_at"))
            if posted_dt is None:
                if workflow_state == "graded" or sub.get("graded_at") is not None or sub.get("score") is not None:
                    self.counts["grades_hidden"] += 1
                return
        else:
            posted_dt = _parse_iso(sub.get("graded_at"))
            if posted_dt is None:
                return

        score = None if excused else _finite(sub.get("score"))
        if not excused and score is None:
            return

        grade_str = sanitize_text(sub.get("grade"), max_len=GRADE_MAX)
        points_deducted = _finite(sub.get("points_deducted"), nonneg=True)
        self.counts["grades_posted"] += 1
        self._grade_candidates.append(
            _GradeCandidate(
                course_id=course_id,
                course_label=course_label,
                assignment_id=assignment_id,
                title=title,
                ts=posted_dt,
                score=score,
                grade=grade_str,
                points_possible=points_possible,
                excused=excused,
                points_deducted=points_deducted,
            )
        )

    def _reconcile_grades(self, conn: psycopg.Connection, stats: RunStats) -> None:
        if not self._grade_candidates:
            return
        latest: dict[tuple[int, int], tuple[int, float | None, str | None, bool]] = {}
        rows = conn.execute(
            "SELECT source_id, data FROM events WHERE source = %s AND type = 'uag_grade' AND deleted_at IS NULL",
            (SOURCE,),
        ).fetchall()
        for source_id, data in rows:
            parts = source_id.split(":")
            if len(parts) != 3:
                continue
            try:
                key = (int(parts[0]), int(parts[1]))
                seq = int(parts[2])
            except ValueError:
                continue
            if key not in latest or seq > latest[key][0]:
                latest[key] = (
                    seq,
                    _finite(data.get("score")) if not data.get("excused") else None,
                    data.get("grade") if isinstance(data.get("grade"), str) else None,
                    bool(data.get("excused")),
                )

        new_events: list[Event] = []
        provenance = {
            "origin": "canvas_api",
            "host": self._client.host if self._client is not None else "",
            "adapter": self.source,
            "adapter_version": self.version,
            "run_id": str(getattr(self, "run_id", "")),
        }
        for cand in self._grade_candidates:
            key = (cand.course_id, cand.assignment_id)
            prev = latest.get(key)
            if prev is not None and (prev[1], prev[2], prev[3]) == (cand.score, cand.grade, cand.excused):
                continue
            next_seq = (prev[0] + 1) if prev is not None else 1
            data: dict[str, Any] = {
                "course_id": cand.course_id,
                "course_label": cand.course_label,
                "assignment_id": cand.assignment_id,
                "title": cand.title,
                "seq": next_seq,
                "excused": cand.excused,
            }
            if cand.score is not None:
                data["score"] = cand.score
            if cand.grade is not None:
                data["grade"] = cand.grade
            if cand.points_possible is not None:
                data["points_possible"] = cand.points_possible
            if cand.points_deducted is not None:
                data["points_deducted"] = cand.points_deducted
            new_events.append(
                Event(
                    SOURCE,
                    DOMAIN,
                    "uag_grade",
                    f"{cand.course_id}:{cand.assignment_id}:{next_seq}",
                    cand.ts,
                    data,
                    {"origin": "canvas_api", "host": provenance["host"]},
                )
            )
            latest[key] = (next_seq, cand.score, cand.grade, cand.excused)

        if new_events:
            upsert_events(conn, new_events, stats, {
                "adapter": self.source,
                "adapter_version": self.version,
                "run_id": str(getattr(self, "run_id", "")),
            })

    def _reconcile_deletions(self, conn: psycopg.Connection, stats: RunStats) -> None:
        if not self._courses_seen:
            return
        course_ids = [str(cid) for cid in sorted(self._courses_seen)]
        live_rows = conn.execute(
            "SELECT source_id FROM events WHERE source = %s AND type = 'uag_deadline' "
            "AND deleted_at IS NULL AND data->>'course_id' = ANY(%s)",
            (SOURCE, course_ids),
        ).fetchall()
        live_ids = [r[0] for r in live_rows]
        missing = [sid for sid in live_ids if sid not in self._deadlines_seen]
        if not missing:
            return
        if len(missing) > max(MAX_DELETE_ABSOLUTE, MAX_DELETE_FRACTION * len(live_ids)):
            raise SuspiciousDeletion(f"{len(missing)} of {len(live_ids)} UAG deadlines vanished; refusing")
        cur = conn.execute(
            "UPDATE events SET deleted_at = now(), updated_at = now() "
            "WHERE source = %s AND type = 'uag_deadline' AND deleted_at IS NULL AND source_id = ANY(%s)",
            (SOURCE, missing),
        )
        stats.deleted += cur.rowcount

    def reconcile(self, conn: psycopg.Connection, stats: RunStats) -> None:
        self._reconcile_grades(conn, stats)
        self._reconcile_deletions(conn, stats)
        # Fechas límite futuras nunca pueden adelantar last_event_ts más allá de ahora (congelarían el vigilante).
        if stats.max_ts is not None and stats.max_ts > self.now:
            stats.max_ts = self.now
