"""Adaptador `career_ops` (dominio carrera): postulaciones del tracker de career-ops.

Solo lectura: abre archivos en modo lectura; nunca escribe, bloquea ni renombra nada de career-ops (su
escritor reemplaza el tracker con tmp + rename atómico, así que una lectura ve una versión completa).

- `data/applications.md`: tabla `# | Date | Company | Role | Score | Status | PDF | Report | Notes`.
  Las columnas se ubican por encabezado (como `tracker-parse.mjs`), no por posición.
- `data/status-log.tsv` (opcional): bitácora append-only de transiciones `#, fecha, de, a, origen, nota`.
  Solo se leen las 4 primeras columnas; la nota nunca.
- `data/staged/*.json` (opcional): postulaciones preparadas. Solo se leen `reportPath`, `company`, `role`,
  `ats`, `appliedAt`, `requisitionId`/`reqId` y `eightfoldJobId`; nunca `fields`, respuestas, avisos ni CV.

Privacidad: las notas son texto libre de agentes (hablan de huecos del CV) y NUNCA entran. De ellas solo
salen hechos por regex estricta: fecha/hora de postulación, fecha de rechazo, requisición, job id y portal
(enum fijo). La celda Status tampoco sale tal cual: `status_label` solo si es exactamente un alias.

Eventos:
- `application`: uno por fila; `source_id` = `#`, `ts` = medianoche local de `Date` (día de la evaluación).
- `status_change` (en reconcile): cuando el status difiere del último registrado; la primera vez registra
  el status actual. `source_id` = `#:seq:status`; una vez escrito nunca se reescribe (ni su `ts`).
Sin borrados suaves (así lo pide la especificación). Limitación conocida: `dedup-tracker.mjs` de career-ops
sí quita filas duplicadas; sus eventos `application` se quedan con el último status visto.
"""

from __future__ import annotations

import json
import math
import os
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any

import psycopg

from .. import config
from .base import Adapter, Event, RunStats, upsert_events

SOURCE = "career_ops"
DOMAIN = "carrera"
TRACKER = Path(os.environ.get(
    "DIEGO_OS_CAREER_OPS_TRACKER", config.HOME / "proyectos" / "career-ops" / "data" / "applications.md"))
MAX_BYTES = 5 * 1024 * 1024
MAX_MALFORMED_ABSOLUTE = 5
MAX_MALFORMED_FRACTION = 0.2
COMPANY_MAX = 80
ROLE_MAX = 120

# Vocabulario de career-ops (templates/states.yml + normalize-statuses.mjs) -> id canónico.
STATUS_ALIASES = {
    "evaluated": "evaluated", "evaluada": "evaluated", "evaluado": "evaluated", "condicional": "evaluated",
    "hold": "evaluated", "evaluar": "evaluated", "verificar": "evaluated",
    "applied": "applied", "aplicado": "applied", "aplicada": "applied", "enviada": "applied",
    "sent": "applied",
    "responded": "responded", "respondido": "responded",
    "interview": "interview", "entrevista": "interview",
    "offer": "offer", "oferta": "offer",
    "rejected": "rejected", "rechazado": "rejected", "rechazada": "rejected",
    "discarded": "discarded", "descartado": "discarded", "descartada": "discarded", "cerrada": "discarded",
    "cancelada": "discarded", "duplicado": "discarded",
    "skip": "skip", "no aplicar": "skip", "no_aplicar": "skip", "monitor": "skip",
    "hired": "hired", "contratado": "hired", "contratada": "hired", "accepted": "hired", "accept": "hired",
}
# Reglas de prefijo/patrón de normalize-statuses.mjs, en su orden. Su texto nunca sale como etiqueta.
STATUS_RULES = (
    (re.compile(r"^(?:duplicado|dup\b)"), "discarded"),
    (re.compile(r"^cancelada"), "discarded"),
    (re.compile(r"^rechazad[oa]\s+\d{4}"), "rejected"),
    (re.compile(r"^aplicad[oa]\s+\d{4}"), "applied"),
    (re.compile(r"geo.?blocker"), "skip"),
    (re.compile(r"^repost"), "discarded"),
    (re.compile(r"^[-—–]$"), "discarded"),
)
# Status que nacen con la evaluación: sin transición en la bitácora, su fecha es la del tracker.
INITIAL_STATUSES = {"evaluated", "skip"}
# Status que implican haber postulado: solo con ellos (o con bitácora/JSON) cuenta un "Applied <fecha>"
# de las notas.
APPLIED_OR_LATER = {"applied", "responded", "interview", "offer", "rejected", "hired"}

HEADER_ALIASES = {
    "#": "num", "num": "num", "date": "date", "fecha": "date", "company": "company", "empresa": "company",
    "role": "role", "puesto": "role", "score": "score", "status": "status", "estado": "status", "pdf": "pdf",
    "report": "report", "notes": "notes", "notas": "notes",
}
REQUIRED_COLUMNS = ("num", "date", "company", "role", "status")

# Portales: (id, es ATS, patrón, distingue mayúsculas). Un ATS gana a una bolsa; dentro de cada clase, la
# primera mención. Las palabras comunes en inglés (Lever, Workable, Indeed...) solo cuentan con mayúscula
# en las notas.
PORTALS: tuple[tuple[str, bool, str, bool], ...] = (
    ("greenhouse", True, r"\bgreenhouse\b", False),
    ("eightfold", True, r"\beightfold\b", False),
    ("ashby", True, r"\bAshby(?:HQ)?\b", True),
    ("lever", True, r"\bLever\b|\blever\.co\b", True),
    ("workday", True, r"\bWorkday\b|\bmyworkdayjobs\b", True),
    ("smartrecruiters", True, r"\bsmart\s?recruiters\b", False),
    ("workable", True, r"\bWorkable\b|\bapply\.workable\b", True),
    ("successfactors", True, r"\bsuccess\s?factors\b", False),
    ("adp", True, r"\bADP\b", True),
    ("bamboohr", True, r"\bbamboo\s?hr\b", False),
    ("teamtailor", True, r"\bteamtailor\b", False),
    ("recruitee", True, r"\brecruitee\b", False),
    ("personio", True, r"\bpersonio\b", False),
    ("jobvite", True, r"\bjobvite\b", False),
    ("icims", True, r"\bicims\b", False),
    ("taleo", True, r"\btaleo\b", False),
    ("linkedin", False, r"\blinked\s?in\b", False),
    ("getonbrd", False, r"\bget\s?on\s?(?:board|brd)\b", False),
    ("hireline", False, r"\bhireline\b", False),
    ("wwr", False, r"\bWWR\b|\bwe\s?work\s?remotely\b", True),
    ("indeed", False, r"\bIndeed\b", True),
    ("occ", False, r"\bOCC(?:\s?Mundial)?\b", True),
    ("computrabajo", False, r"\bcomputrabajo\b", False),
    ("wellfound", False, r"\bwellfound\b|\bangel\.?list\b", False),
    ("himalayas", False, r"\bhimalayas\b", False),
    ("remoteok", False, r"\bremote\s?ok\b", False),
    ("remotive", False, r"\bremotive\b", False),
)
_NOTES_PORTALS = [(pid, ats, re.compile(p, 0 if case else re.IGNORECASE)) for pid, ats, p, case in PORTALS]
_STAGED_PORTALS = [(pid, ats, re.compile(p, re.IGNORECASE)) for pid, ats, p, _ in PORTALS]

_SPLIT = re.compile(r"(?<!\\)\|")
_SEPARATOR_CELL = re.compile(r"^:?-+:?$")
_NUM = re.compile(r"^\d{1,6}$")
_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SCORE = re.compile(r"^(\d+(?:\.\d+)?)\s*/\s*5$")
_LABEL = re.compile(r"^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ][A-Za-zÁÉÍÓÚÜÑáéíóúüñ _-]{0,31}$")
_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_REPORT = re.compile(r"^[A-Za-z0-9._-]{1,120}\.md$")
_MD_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_URL_OR_EMAIL = re.compile(r"https?://\S+|\S+@\S+")
_LINK_TARGET = re.compile(r"\]\(([^)\s]+)\)")

# Notas: solo fechas/ids adyacentes a una palabra clave. Nada de texto alrededor.
_APPLIED = re.compile(
    r"(?i:\b(?:applied|aplicad[oa]|postulad[oa])\b)(?:\s+(?i:on|el))?\s*:?\s*(\d{4}-\d{2}-\d{2})"
    r"(?:[ T]+(\d{1,2}):(\d{2})(?::\d{2}(?:\.\d+)?)?(?:\s*(CST|CDT|UTC|GMT|Z)\b)?)?")
_APPLIED_TAIL = re.compile(r"(?i:\b(?:applied|aplicad[oa]|postulad[oa])\b)(?:\s+(?i:on|el))?\s*:?\s*$")
_MONTHS = {m: i for i, m in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), start=1)}
_APPLIED_MONTH = re.compile(
    r"(?i:\bapplied(?:\s+on)?)\s+(?i:(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec))[a-z]*\.?\s+(\d{1,2}),?\s+"
    r"(\d{4})")
_ZONES = {"CST": -6, "CDT": -5, "UTC": 0, "GMT": 0, "Z": 0}
# Rechazo: "2026-12-10 Rechazo..." (la fecha no puede ser la de "Applied <fecha>") o "rejected ... <fecha>"
# con un hueco corto que no cruza paréntesis ni habla de otra fecha (postulación, publicación, cierre...).
_REJECTED_BEFORE = re.compile(r"(\d{4}-\d{2}-\d{2})\s*[:\-–—]?\s*(?i:\b(?:rechaz\w*|reject\w*))")
_REJECTED_AFTER = re.compile(
    r"(?i:\b(?:rejected|rejection|rechazad[oa]|rechazo)\b)([^;|.\n()]{0,24}?)(\d{4}-\d{2}-\d{2})")
_GAP_OTHER_DATE = re.compile(r"(?i)appl|aplic|postul|post|publi|eval|deadline|cierr|clos|open|abiert")
# Una fecha es de esta postulación si su cláusula no la niega ni remite a otra fila (`#42`).
_CLAUSE_END = re.compile(r"[;|\n]|\.\s")
_NEGATED = re.compile(r"(?i)(?:\b(?:not|never|no|nunca|sin|yet\s+to)|n't)(?:\s+\w+)?\s*$")
_OTHER_ROW = re.compile(r"#\s?\d+")
# Ids: nunca el año de una fecha ("req 2026-12-01"); una requisición solo numérica pide 5+ dígitos.
_REQ = re.compile(
    r"(?i:\breq(?:uisition)?(?:\s+id)?)\s*[:#]?\s*([A-Z]{1,4}[-_]?\d{3,10}|\d{5,10})\b(?![-/.:]\d)")
_REQ_JOB_ID = re.compile(r"(?i:\bjob\s?id)\s*[:#]?\s*(R-\d{4,8})\b")
_JOB_ID = re.compile(r"(?i:\bjob[\s_-]?id)\s*[:#]?\s*(\d{4,20})\b(?![-/.:]\d)")


class TrackerFormatError(RuntimeError):
    pass


class EmptyTracker(RuntimeError):
    pass


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=config.TZ)


def _cells(line: str) -> list[str] | None:
    """Celdas de una fila markdown; tolera `\\|` escapado. None si no es fila de tabla."""
    text = line.strip()
    if not text.startswith("|"):
        return None
    parts = _SPLIT.split(text)[1:]
    if parts and parts[-1].strip() == "":
        parts = parts[:-1]
    return [p.replace("\\|", "|").strip() for p in parts]


def _header_map(cells: list[str]) -> dict[str, int] | None:
    found: dict[str, int] = {}
    for i, cell in enumerate(cells):
        key = HEADER_ALIASES.get(cell.strip().strip("*").lower())
        if key and key not in found:
            found[key] = i
    return found if all(k in found for k in REQUIRED_COLUMNS) else None


def _iso_date(value: str) -> date | None:
    value = value.replace("*", "").strip()
    if not _ISO_DATE.match(value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _name(value: str, cap: int) -> str | None:
    """Nombre corto (empresa/puesto): sin markdown, URLs, correos ni caracteres de control; con tope."""
    text = _MD_LINK.sub(r"\1", value).replace("**", "").replace("`", "")
    text = _URL_OR_EMAIL.sub(" ", text)
    text = "".join(" " if unicodedata.category(ch).startswith("C") else ch for ch in text)
    text = " ".join(text.split())
    if text.lower() in {"", "?", "-", "—", "–", "n/a", "na", "tbd", "unknown"}:
        return None
    return text[:cap].rstrip() or None


def _score(value: str) -> float | None:
    match = _SCORE.match(value.replace("**", "").strip())
    if not match:
        return None
    number = float(match.group(1))
    return round(number, 2) if math.isfinite(number) and 0 <= number <= 5 else None


def normalize_status(label: str) -> str | None:
    text = " ".join(label.replace("**", "").split()).lower()
    if text in STATUS_ALIASES:
        return STATUS_ALIASES[text]
    for pattern, status in STATUS_RULES:
        if pattern.search(text):
            return status
    # "Applied 2026-10-06": la fecha sobra (normalize-statuses.mjs).
    stripped = re.sub(r"\s+\d{4}-\d{2}-\d{2}$", "", text)
    return STATUS_ALIASES.get(stripped)


def _label(value: str) -> str | None:
    """Etiqueta original solo si es exactamente un alias del vocabulario (enum cerrado); nunca texto libre."""
    text = " ".join(value.replace("**", "").split())
    return text if _LABEL.match(text) and text.lower() in STATUS_ALIASES else None


def _pdf(value: str) -> bool | None:
    text = value.replace("\ufe0f", "").strip().lower()
    if text in {"✅", "✔", "✓", "yes", "sí", "si", "true"}:
        return True
    if text in {"❌", "✗", "✘", "no", "false"}:
        return False
    return None


def _report(value: str) -> str | None:
    match = _LINK_TARGET.search(value)
    target = match.group(1) if match else value.strip()
    name = target.rsplit("/", 1)[-1]
    return name if _REPORT.match(name) else None


_EMPTY_CELLS = {"", "-", "—", "–"}
_SCORE_SENTINELS = _EMPTY_CELLS | {"n/a", "na", "dup", "?", "tbd"}


def _aligned(cells: list[str], header: dict[str, int]) -> bool:
    """Las columnas fijas tienen la forma esperada (o están vacías): la fila no viene corrida."""
    checks = {
        "score": lambda v: _score(v) is not None or v.replace("**", "").strip().lower() in _SCORE_SENTINELS,
        "status": lambda v: normalize_status(v) is not None or v.strip() == "",
        "pdf": lambda v: _pdf(v) is not None or v.strip() in _EMPTY_CELLS,
        "report": lambda v: _report(v) is not None or v.strip() in _EMPTY_CELLS,
    }
    return all(check(cells[header[name]]) for name, check in checks.items() if name in header)


def _local_minute(instant: datetime) -> datetime:
    return instant.astimezone(config.TZ).replace(second=0, microsecond=0)


def _own_fact(notes: str, start: int) -> bool:
    """La cláusula previa a `start` no niega el hecho ("never applied") ni remite a otra fila ("#42")."""
    clause = _CLAUSE_END.split(notes[:start])[-1]
    return not _NEGATED.search(clause) and not _OTHER_ROW.search(clause)


def applied_at(notes: str) -> tuple[datetime, bool] | None:
    """Primera fecha de postulación en las notas ("Applied 2026-12-11 09:13 CST", "Applied 2026-11-28").

    Devuelve (instante local, trae hora). Sin zona, la hora es local; CST = UTC-6 = America/Mexico_City.
    """
    for match in _APPLIED.finditer(notes):
        day = _iso_date(match.group(1))
        if day is None or not _own_fact(notes, match.start()):
            continue
        hour, minute, zone = match.group(2), match.group(3), match.group(4)
        if hour is None or not (0 <= int(hour) <= 23 and 0 <= int(minute) <= 59):
            return day_start(day), False
        tz = config.TZ if zone is None else timezone(timedelta(hours=_ZONES[zone.upper()]))
        return _local_minute(datetime.combine(day, time(int(hour), int(minute)), tzinfo=tz)), True
    for match in _APPLIED_MONTH.finditer(notes):
        if not _own_fact(notes, match.start()):
            continue
        try:
            day = date(int(match.group(3)), _MONTHS[match.group(1).lower()], int(match.group(2)))
        except ValueError:
            return None
        return day_start(day), False
    return None


def rejected_on(notes: str) -> date | None:
    """Fecha de rechazo solo si la nota la fecha claramente ("2026-12-10 Rechazo", "rejected ... <fecha>")."""
    days = [
        _iso_date(m.group(1)) for m in _REJECTED_BEFORE.finditer(notes)
        if _own_fact(notes, m.start(1)) and not _APPLIED_TAIL.search(notes[:m.start(1)])
    ] + [
        _iso_date(m.group(2)) for m in _REJECTED_AFTER.finditer(notes)
        if _own_fact(notes, m.start()) and not _GAP_OTHER_DATE.search(m.group(1))
    ]
    days = [d for d in days if d is not None]
    return max(days) if days else None


def requisition(notes: str) -> str | None:
    match = _REQ.search(notes) or _REQ_JOB_ID.search(notes)
    return match.group(1) if match else None


def job_id(notes: str) -> str | None:
    match = _JOB_ID.search(notes)
    return match.group(1) if match else None


def portal(text: str, staged: bool = False) -> str | None:
    """ATS antes que bolsa de trabajo; dentro de cada clase, la primera mención."""
    best: tuple[bool, int, str] | None = None
    for pid, is_ats, pattern in _STAGED_PORTALS if staged else _NOTES_PORTALS:
        match = pattern.search(text)
        if match is None:
            continue
        key = (not is_ats, match.start(), pid)
        if best is None or key < best:
            best = key
    return best[2] if best else None


@dataclass
class Row:
    num: int
    eval_date: date
    company: str | None
    role: str | None
    status: str | None
    data: dict[str, Any]
    applied_at: datetime | None = None
    applied_has_time: bool = False
    applied_source: str | None = None
    rejected_date: date | None = None


@dataclass
class Staged:
    """Solo los campos permitidos de un JSON de data/staged."""

    report: str | None
    company: str | None
    role: str | None
    portal: str | None
    applied_at: datetime | None
    requisition: str | None
    job_id: str | None


@dataclass
class Transition:
    day: date
    from_status: str | None
    to_status: str


@dataclass
class Parsed:
    rows: list[Row] = field(default_factory=list)
    counts: Counter = field(default_factory=Counter)


def _staged_id(value: Any) -> str | None:
    return value if isinstance(value, str) and _ID.match(value) else None


def _staged_instant(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return _local_minute(parsed) if parsed.tzinfo is not None else None


def _key(value: str | None) -> str:
    return re.sub(r"[^\w]+", " ", (value or "").casefold()).strip()


def load_staged(directory: Path, counts: Counter) -> list[Staged] | None:
    """None si no hay carpeta (no se sabe qué está preparado)."""
    if not directory.is_dir():
        return None
    items = []
    for path in sorted(directory.glob("*.json")):
        if path.name == "index.json":
            continue
        try:
            with path.open("rb") as handle:
                document = json.loads(handle.read(MAX_BYTES))
        except (OSError, ValueError):
            counts["staged_unreadable"] += 1
            continue
        if not isinstance(document, dict):
            counts["staged_unreadable"] += 1
            continue
        report_path = document.get("reportPath")
        report = _report(report_path) if isinstance(report_path, str) else None
        ats, company, role = document.get("ats"), document.get("company"), document.get("role")
        items.append(Staged(
            report=report,
            company=_name(company, COMPANY_MAX) if isinstance(company, str) else None,
            role=_name(role, ROLE_MAX) if isinstance(role, str) else None,
            portal=portal(ats[:200], staged=True) if isinstance(ats, str) else None,
            applied_at=_staged_instant(document.get("appliedAt")),
            requisition=_staged_id(document.get("requisitionId")) or _staged_id(document.get("reqId")),
            job_id=_staged_id(document.get("eightfoldJobId")),
        ))
    return items


def load_ledger(path: Path, counts: Counter) -> dict[int, list[Transition]]:
    """Bitácora de career-ops (`status-log.tsv`); opcional. La columna de nota nunca se lee."""
    if not path.is_file():
        return {}
    ledger: dict[int, list[Transition]] = {}
    with path.open("rb") as handle:
        text = handle.read(MAX_BYTES).decode("utf-8", errors="replace")
    for line in text.split("\n"):  # igual que el tracker: solo \n separa filas
        parts = line.split("\t")
        if len(parts) < 4 or not _NUM.match(parts[0].strip()):
            if line.strip():
                counts["ledger_malformed"] += 1
            continue
        day = _iso_date(parts[1])
        to_status = normalize_status(parts[3])
        if day is None or to_status is None:
            counts["ledger_malformed"] += 1
            continue
        ledger.setdefault(int(parts[0]), []).append(Transition(day, normalize_status(parts[2]), to_status))
    return ledger


def parse_tracker(text: str) -> Parsed:
    parsed = Parsed()
    header: dict[str, int] | None = None
    width = 0
    seen: set[int] = set()
    table_rows = 0
    for line in text.split("\n"):  # splitlines() también corta en \x0c o \u2028: una nota partiría la fila
        cells = _cells(line)
        if cells is None:
            continue
        if header is None:
            header = _header_map(cells)
            width = len(cells)
            continue
        if all(_SEPARATOR_CELL.match(c) for c in cells if c) or _header_map(cells):
            continue
        table_rows += 1
        if len(cells) < width:
            parsed.counts["malformed"] += 1
            continue
        if len(cells) > width:
            # Un `|` sin escapar dentro de la última columna (notas) no corre las demás. Si el `|` estaba en
            # una celda interior (empresa, puesto), las columnas fijas quedan corridas: fila mal formada.
            if header.get("notes") != width - 1:
                parsed.counts["malformed"] += 1
                continue
            cells = cells[:width - 1] + [" | ".join(cells[width - 1:])]
            if not _aligned(cells, header):
                parsed.counts["malformed"] += 1
                continue
        row = _row(cells, header)
        if row is None:
            parsed.counts["malformed"] += 1
            continue
        if row.num in seen:
            parsed.counts["duplicate"] += 1
            continue
        seen.add(row.num)
        parsed.rows.append(row)
    if header is None:
        raise TrackerFormatError("career-ops tracker header not found")
    if not parsed.rows:
        raise EmptyTracker("career-ops tracker has no rows")
    malformed = parsed.counts["malformed"]
    if malformed > max(MAX_MALFORMED_ABSOLUTE, MAX_MALFORMED_FRACTION * table_rows):
        raise TrackerFormatError(f"{malformed} of {table_rows} tracker rows malformed; refusing")
    parsed.counts["rows"] = len(parsed.rows)
    return parsed


def _row(cells: list[str], header: dict[str, int]) -> Row | None:
    def cell(name: str) -> str:
        index = header.get(name)
        return cells[index] if index is not None else ""

    num_text = cell("num").replace("*", "").strip()
    eval_date = _iso_date(cell("date"))
    if not _NUM.match(num_text) or eval_date is None:
        return None
    num = int(num_text)
    status = normalize_status(cell("status"))
    notes = cell("notes")
    row = Row(num=num, eval_date=eval_date, company=_name(cell("company"), COMPANY_MAX),
              role=_name(cell("role"), ROLE_MAX), status=status, data={})
    applied = applied_at(notes)
    if applied is not None:
        row.applied_at, row.applied_has_time = applied
        row.applied_source = "notes"
    if status == "rejected":
        row.rejected_date = rejected_on(notes)
    data: dict[str, Any] = {
        "number": num, "eval_date": eval_date.isoformat(), "company": row.company, "role": row.role,
        "score": _score(cell("score")), "status": status, "status_label": _label(cell("status")),
        "pdf": _pdf(cell("pdf")), "report": _report(cell("report")),
        "requisition": requisition(notes), "job_id": job_id(notes), "portal": portal(notes),
        "rejected_date": row.rejected_date.isoformat() if row.rejected_date else None,
    }
    row.data = {k: v for k, v in data.items() if v is not None}
    return row


def _apply_staged(rows: list[Row], staged: list[Staged] | None, counts: Counter) -> dict[int, Staged]:
    """Regla: coincide si `reportPath` del JSON = archivo de la columna Report. Sin `reportPath`, si empresa y
    puesto normalizados coinciden con exactamente una fila. Lo que no se puede decidir queda sin `staged`."""
    matched: dict[int, Staged] = {}
    if staged is None:
        return matched
    by_report: dict[str, list[Row]] = {}
    for row in rows:
        if "report" in row.data:
            by_report.setdefault(row.data["report"], []).append(row)
    uncertain_companies: set[str] = set()
    uncertain_rows: set[int] = set()
    for item in staged:
        candidates = by_report.get(item.report, []) if item.report else []
        if not candidates and item.company and item.role:
            candidates = [r for r in rows
                          if _key(r.company) == _key(item.company) and _key(r.role) == _key(item.role)]
        if len(candidates) == 1:
            matched.setdefault(candidates[0].num, item)
        elif candidates:
            uncertain_rows.update(r.num for r in candidates)
        elif item.company:
            uncertain_companies.add(_key(item.company))
        else:
            counts["staged_unmatched"] += 1
    unknown_all = counts["staged_unreadable"] > 0 or counts["staged_unmatched"] > 0
    for row in rows:
        if row.num in matched:
            row.data["staged"] = True
        elif not (unknown_all or row.num in uncertain_rows or _key(row.company) in uncertain_companies):
            row.data["staged"] = False
    return matched


class CareerOpsAdapter(Adapter):
    source = SOURCE
    version = "1.1.0"

    def __init__(self, days: int | None = None, tracker: Path | None = None, staged_dir: Path | None = None,
                 ledger: Path | None = None, today: date | None = None) -> None:
        self.tracker = Path(tracker or TRACKER)
        self.staged_dir = Path(staged_dir or self.tracker.with_name("staged"))
        self.ledger_path = Path(ledger or self.tracker.with_name("status-log.tsv"))
        self.days = days
        self.today = today or datetime.now(config.TZ).date()
        self.counts: Counter = Counter()
        self._rows: list[Row] = []
        self._ledger: dict[int, list[Transition]] = {}

    def window(self) -> tuple[datetime | None, datetime | None]:
        if self.days is None:
            return (None, None)
        start = self.today - timedelta(days=self.days - 1)
        return (day_start(start), day_start(self.today + timedelta(days=1)))

    def _read(self) -> str:
        with self.tracker.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise TrackerFormatError("career-ops tracker too large")
        return raw.decode("utf-8", errors="replace")

    def load(self) -> list[Row]:
        parsed = parse_tracker(self._read())
        self.counts = parsed.counts
        self._ledger = load_ledger(self.ledger_path, self.counts)
        staged = _apply_staged(parsed.rows, load_staged(self.staged_dir, self.counts), self.counts)
        for row in parsed.rows:
            item = staged.get(row.num)
            self._enrich(row, item)
            if row.status is None:
                self.counts["unknown_status"] += 1
        self._rows = parsed.rows
        return parsed.rows

    def _enrich(self, row: Row, item: Staged | None) -> None:
        """Notas primero; luego los campos estructurados del JSON preparado y la bitácora.

        Un "Applied <fecha>" de notas solo cuenta si algo confirma que se postuló: un status de postulado o
        posterior, una transición a Applied en la bitácora o `appliedAt` en el JSON preparado.
        """
        ledger_applied = [t for t in self._ledger.get(row.num, []) if t.to_status == "applied"]
        staged_at = item.applied_at if item else None
        if row.applied_at is not None and row.status not in APPLIED_OR_LATER and not ledger_applied \
                and staged_at is None:
            row.applied_at, row.applied_has_time, row.applied_source = None, False, None
            self.counts["applied_unconfirmed"] += 1
        if row.applied_at is None and staged_at is not None:
            row.applied_at, row.applied_has_time, row.applied_source = staged_at, True, "staged"
        if row.applied_at is None and ledger_applied:
            row.applied_at, row.applied_source = day_start(ledger_applied[-1].day), "ledger"
        if row.applied_at is not None:
            local = row.applied_at.astimezone(config.TZ)
            row.data["applied_date"] = local.date().isoformat()
            if row.applied_has_time:
                row.data["applied_time"] = local.strftime("%H:%M")
            row.data["applied_source"] = row.applied_source
        if item:
            if item.portal:
                row.data["portal"] = item.portal  # campo estructurado: gana a la mención en notas
            if item.requisition and "requisition" not in row.data:
                row.data["requisition"] = item.requisition
            if item.job_id and "job_id" not in row.data:
                row.data["job_id"] = item.job_id

    def events(self) -> Iterable[Event]:
        start = None if self.days is None else self.today - timedelta(days=self.days - 1)
        provenance = {"origin": "career-ops", "file": "data/applications.md"}
        for row in self.load():
            if start is not None and row.eval_date < start:
                self.counts["outside_window"] += 1
                continue
            yield Event(SOURCE, DOMAIN, "application", str(row.num), day_start(row.eval_date), row.data,
                        provenance)

    def _status_date(self, row: Row, previous_ts: datetime | None) -> tuple[datetime, str]:
        """Mejor fecha conocida del status: notas/JSON preparado > bitácora > tracker > día de la corrida.

        Si ya hubo un cambio anterior, una fecha de un día previo describe otra vuelta del status y no cuenta;
        una del mismo día pero sin hora (medianoche) se sube al `ts` del cambio anterior: el orden por `ts`
        nunca retrocede.
        """
        ts, date_source = self._best_date(row, previous_ts)
        if previous_ts is not None and ts < previous_ts:
            ts = previous_ts.astimezone(config.TZ)
        return ts, date_source

    def _best_date(self, row: Row, previous_ts: datetime | None) -> tuple[datetime, str]:
        status = row.status
        transitions = self._ledger.get(row.num, [])
        previous_day = previous_ts.astimezone(config.TZ).date() if previous_ts is not None else None
        candidates: list[tuple[datetime, str]] = []
        if status == "applied" and row.applied_at is not None:
            candidates.append((row.applied_at, row.applied_source or "notes"))
        if transitions and transitions[-1].to_status == status:
            candidates.append((day_start(transitions[-1].day), "ledger"))
        if status == "rejected" and row.rejected_date is not None:
            candidates.append((day_start(row.rejected_date), "notes"))
        if previous_ts is None and not transitions and status in INITIAL_STATUSES:
            candidates.append((day_start(row.eval_date), "tracker"))
        for ts, date_source in candidates:
            if previous_day is None or ts.astimezone(config.TZ).date() >= previous_day:
                return ts, date_source
        return day_start(self.today), "observed"

    def status_changes(self, latest: dict[int, tuple[int, str, datetime]]) -> list[Event]:
        """`latest`: # -> (seq, status, ts) del último status_change ya registrado."""
        events = []
        for row in self._rows:
            if row.status is None:
                continue
            seq, previous, previous_ts = latest.get(row.num, (0, None, None))
            if previous == row.status:
                continue
            first = previous is None
            ts, date_source = self._status_date(row, previous_ts)
            from_status = previous
            if first:
                transitions = self._ledger.get(row.num, [])
                if transitions and transitions[-1].to_status == row.status:
                    from_status = transitions[-1].from_status
            data = {"application": row.num, "seq": seq + 1, "from_status": from_status,
                    "to_status": row.status,
                    "date_source": date_source, "first_sighting": first, "company": row.company}
            events.append(Event(SOURCE, DOMAIN, "status_change", f"{row.num}:{seq + 1}:{row.status}", ts,
                                {k: v for k, v in data.items() if v is not None},
                                {"origin": "career-ops", "file": "data/applications.md"}))
        return events

    def reconcile(self, conn: psycopg.Connection, stats: RunStats) -> None:
        latest: dict[int, tuple[int, str, datetime]] = {}
        for source_id, ts in conn.execute(
                "SELECT source_id, ts FROM events WHERE source = %s AND type = 'status_change' "
                "AND deleted_at IS NULL", (SOURCE,)):
            num_text, seq_text, status = source_id.split(":", 2)
            num, seq = int(num_text), int(seq_text)
            if num not in latest or seq > latest[num][0]:
                latest[num] = (seq, status, ts)
        events = self.status_changes(latest)
        if not events:
            return
        extra = {"adapter": SOURCE, "adapter_version": self.version}
        run_id = getattr(self, "run_id", None)  # si base.Adapter.run llega a exponerlo, es exacto
        if run_id is None:
            # base.run registra la corrida en una transacción previa a esta: now() (inicio de esta
            # transacción) descarta corridas de career_ops que empezaron después y siguen en curso.
            run = conn.execute("SELECT run_id FROM adapter_runs WHERE source = %s AND status = 'running' "
                               "AND started_at <= now() ORDER BY started_at DESC LIMIT 1",
                               (SOURCE,)).fetchone()
            run_id = run[0] if run else None
        if run_id is not None:
            extra["run_id"] = str(run_id)
        upsert_events(conn, events, stats, extra)
