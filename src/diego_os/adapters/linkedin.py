"""Adaptador `linkedin` (dominio social): KPIs diarios que calcula el Director de LinkedIn. Solo lectura.

Lee `~/linkedin/metrics/days/<AAAA-MM-DD>/kpi.json`, que escribe `scripts/kpi_daily.py`. El Director lo regenera
tres veces por día D: al abrir D (07:30, parcial), al cerrar D (23:15, parcial) y al abrir D+1 (día completo).
Cada regeneración actualiza el mismo evento por `data_hash`; el `ts` no se mueve.

Evento `linkedin_day` (`source_id` = la fecha, `ts` = medianoche local):
- `interactions` e `impressions`: crecimiento atribuido al día interpolando entre snapshots de cada artefacto
  (anclado en 0 al publicar; plano después del último snapshot: no se inventa crecimiento). Por eso un 0 solo es
  dato si el día ya cerró y algún artefacto de <7 días tuvo snapshot en las 24 h hasta el corte; si no, se omite.
- `messages_inbound` (DMs entrantes atendidos) y `messages_inbound_people` (cuántas personas, nunca quiénes).
- Perfil, solo si la última lectura se tomó ese mismo día (`profile_measured_today`): `followers`,
  `search_appearances_card_level` y `profile_viewers_card_level`, con `profile_measured_at`. Los visitantes son el
  NIVEL de una tarjeta móvil de LinkedIn, no un conteo diario; `profile_viewers_card_change_1d/_7d` es su cambio
  (lo que kpi_daily.py llama `profile_viewers` del día y de 7 días). Una lectura de otro día no se arrastra.
- `output`: lo que se hizo ese día (comentarios, respuestas en hilo, posts, DMs, invitaciones, catch-up).
- `targets` del plan del día (solo números) y `target_ratios` cuando existen y su KPI entró.
- `coverage`: artefactos de <7 días, `unmeasured` (sin ningún snapshot) y `stale_24h` (sin snapshot en 24 h: su
  crecimiento quedó plano). Ambos son punto ciego que subcuenta, nunca cero.
- `generated_at` y `partial_day` (el archivo se generó antes de que terminara el día).

Nunca entran `unmeasured_slugs` (nombran personas y posts), `alerts`, `method` ni la etiqueta de ventana de la
tarjeta (salvo que tenga forma de ventana, p. ej. `90d`). No se leen `plan.*`, `notes.md`, `ticks.jsonl`,
`operator_reports.jsonl` ni los logs del Director: son texto libre. `metrics/daily/HISTORY.jsonl` se ignora: solo
trae ventanas móviles.

Ausente ≠ cero: `None`, NaN, ±inf o tipos raros se omiten; un archivo sin ningún valor no produce evento. Un
`kpi.json` faltante o ilegible se salta y se cuenta; si ninguno de la ventana se puede leer, falla. Sin borrados:
que desaparezca una carpeta no es un borrado en origen.
"""

from __future__ import annotations

import json
import math
import re
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import Any

from .. import config
from .base import Adapter, Event

SOURCE = "linkedin"
DOMAIN = "social"
EVENT_TYPE = "linkedin_day"
DEFAULT_DAYS = 14
DAYS_DIR = config.HOME / "linkedin" / "metrics" / "days"
KPI_FILE = "kpi.json"
MAX_FILE_BYTES = 1024 * 1024  # un kpi.json real pesa ~3 KB

_DAY_DIR = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# La etiqueta de ventana la escriben agentes: solo entra con forma de ventana (`90d`), nunca un slug cualquiera.
_WINDOW = re.compile(r"^\d{1,3}d$")
# Un archivo que parsea pero trae valores imposibles se salta (cuenta como ilegible), no tumba la corrida.
_BAD_DOC = (ValueError, TypeError, OverflowError, RecursionError)

# KPI de kpi_daily.py → nombre en Diego OS (para `targets`). `profile_viewers` es el cambio de la tarjeta.
TARGET_NAMES = {"interactions": "interactions", "impressions": "impressions", "messages": "messages_inbound",
                "profile_viewers": "profile_viewers_card_change_1d"}
OUTPUT_KEYS = ("comments_sent", "thread_replies", "posts_published", "dms_sent", "invites_sent", "catchup_actions")
COVERAGE_KEYS = ("artifacts_7d", "unmeasured", "stale_24h")
# Llaves que describen la lectura del perfil pero no son una medición: solas no justifican un evento.
_NOT_VALUES = frozenset({"profile_measured_at", "profile_measured_today", "profile_viewers_card_window"})


class LinkedinUnreadable(RuntimeError):
    """Ningún kpi.json de la ventana se pudo leer: el hueco no se calla."""


# --------------------------------------------------------------------------- valores seguros


def _num(value: Any) -> int | float | None:
    """Número finito; NaN, ±inf, bool y enteros que no caben en un float cuentan como ausentes."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        return value if math.isfinite(value) else None
    except OverflowError:
        return None


def _int(value: Any) -> int | None:
    """Entero con signo (3.0 → 3); con decimales no es un conteo y cuenta como ausente."""
    number = _num(value)
    if number is None or (isinstance(number, float) and not number.is_integer()):
        return None
    return int(number)


def _count(value: Any) -> int | None:
    number = _int(value)
    return number if number is not None and number >= 0 else None


def _window(value: Any) -> str | None:
    return value if isinstance(value, str) and _WINDOW.fullmatch(value) else None


def _instant(value: Any) -> datetime | None:
    """ISO con desfase, en hora local; sin desfase, inválido o fuera de rango cuenta como ausente."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(config.TZ) if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _clean(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None and v != {}}


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=config.TZ)


# --------------------------------------------------------------------------- normalizador


def _targets(vs_target: dict[str, Any]) -> tuple[dict[str, int | float], dict[str, int | float]]:
    """Meta numérica por KPI conocido (una meta 0 es una meta) y su razón solo si es un número."""
    targets: dict[str, int | float] = {}
    ratios: dict[str, int | float] = {}
    for kpi, name in TARGET_NAMES.items():
        entry = _dict(vs_target.get(kpi))
        target = _num(entry.get("target"))
        if target is None:
            continue
        targets[name] = target
        ratio = _num(entry.get("ratio"))
        if ratio is not None:
            ratios[name] = ratio
    return targets, ratios


def _zero_growth_is_data(partial: bool | None, coverage: dict[str, int]) -> bool:
    """¿Un 0 de `interactions`/`impressions` es una medición?

    kpi_daily.py deja plana cada serie después de su último snapshot: si ese día nadie midió, sale 0 y ese 0 es
    «sin medir». Solo es dato si el día ya cerró y algún artefacto de <7 días tuvo snapshot en las 24 h hasta el
    corte (no está en `unmeasured` ni en `stale_24h`). El Director no regenera D después de la mañana de D+1.
    """
    if partial is not False or any(key not in coverage for key in COVERAGE_KEYS):
        return False
    return coverage["artifacts_7d"] - coverage["unmeasured"] - coverage["stale_24h"] > 0


def _growth(value: Any, zero_is_data: bool) -> int | None:
    number = _count(value)
    return None if number == 0 and not zero_is_data else number


def _profile(day: date, profile: dict[str, Any], kpis: dict[str, Any]) -> dict[str, Any]:
    """Valores de la lectura de perfil, solo si se tomó ese mismo día (hora local).

    kpi_daily.py arrastra la última lectura disponible; un nivel leído otro día no es el de D (y ya está en el
    evento de su propio día), así que no se arrastra.
    """
    measured_at = _instant(profile.get("measured_at"))
    if measured_at is None:
        # Sin hora de lectura legible: solo se afirma «no se midió» si kpi_daily.py lo dice.
        return {"profile_measured_today": False if profile.get("measured_today") is False else None}
    if measured_at.date() != day:
        return {"profile_measured_today": False}
    change_1d = _int(profile.get("change_1d"))
    return {
        "followers": _count(profile.get("followers")),
        "search_appearances_card_level": _count(profile.get("search_appearances")),
        "profile_viewers_card_level": _count(profile.get("level")),
        "profile_viewers_card_window": _window(profile.get("window")),
        # kpi_daily.py copia change_1d en day.profile_viewers: es el mismo dato.
        "profile_viewers_card_change_1d": change_1d if change_1d is not None else _int(kpis.get("profile_viewers")),
        "profile_viewers_card_change_7d": _int(profile.get("change_7d")),
        "profile_measured_at": measured_at.isoformat(),
        "profile_measured_today": True,
    }


def normalize_day(day: date, doc: dict[str, Any]) -> Event | None:
    kpis, output = _dict(doc.get("day")), _dict(doc.get("output_day"))
    coverage = _clean({key: _count(_dict(doc.get("coverage")).get(key)) for key in COVERAGE_KEYS})
    generated = _instant(doc.get("generated_at"))
    partial = None if generated is None else generated < day_start(day + timedelta(days=1))
    zero_is_data = _zero_growth_is_data(partial, coverage)
    targets, ratios = _targets(_dict(doc.get("vs_target")))
    data = _clean({
        "interactions": _growth(kpis.get("interactions"), zero_is_data),
        "impressions": _growth(kpis.get("impressions"), zero_is_data),
        "messages_inbound": _count(kpis.get("messages")),
        "messages_inbound_people": _count(_dict(doc.get("messages_detail")).get("people")),
        **_profile(day, _dict(doc.get("profile")), kpis),
        "output": _clean({key: _count(output.get(key)) for key in OUTPUT_KEYS}),
        "targets": targets,
        "coverage": coverage,
    })
    # Una razón solo acompaña a un KPI que entró: la de un 0 sin medir sería otro 0 falso.
    ratios = {name: ratio for name, ratio in ratios.items() if name in data}
    if ratios:
        data["target_ratios"] = ratios
    if not set(data) - _NOT_VALUES:
        return None
    data["date"] = day.isoformat()
    if generated is not None:
        data["generated_at"] = generated.isoformat()
        data["partial_day"] = partial
    return Event(SOURCE, DOMAIN, EVENT_TYPE, day.isoformat(), day_start(day), data, {
        "origin": "linkedin-director", "file": f"metrics/days/{day.isoformat()}/{KPI_FILE}",
        "producer": "scripts/kpi_daily.py",
    })


# --------------------------------------------------------------------------- adaptador


class LinkedinAdapter(Adapter):
    """Una carpeta de día → a lo más un evento. Sin reconcile: que falte una carpeta no es un borrado."""

    source = SOURCE
    version = "1.0.0"

    def __init__(self, days: int | None = DEFAULT_DAYS, directory: Path | None = None,
                 today: date | None = None) -> None:
        self.directory = Path(directory or DAYS_DIR)
        self.days = days
        self.today = today or datetime.now(config.TZ).date()
        self.start = None if days is None else self.today - timedelta(days=days - 1)
        self.missing_days: list[str] = []
        self.malformed_days: list[str] = []

    @property
    def skipped_days(self) -> list[str]:
        return sorted(self.missing_days + self.malformed_days)

    def window(self) -> tuple[datetime | None, datetime | None]:
        if self.start is None:
            return (None, None)
        return (day_start(self.start), day_start(self.today + timedelta(days=1)))

    def _days(self) -> list[date]:
        if not self.directory.is_dir():
            raise FileNotFoundError(f"linkedin days directory not found: {self.directory.name}")
        days = []
        for entry in self.directory.iterdir():
            if not _DAY_DIR.fullmatch(entry.name) or not entry.is_dir():
                continue
            try:
                day = date.fromisoformat(entry.name)
            except ValueError:
                continue
            if day <= self.today and (self.start is None or day >= self.start):
                days.append(day)
        return sorted(days)

    @staticmethod
    def _load(path: Path) -> dict[str, Any] | None:
        """Documento o None si es ilegible. Solo lectura: no se escribe, bloquea ni renombra nada."""
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return None
            doc = json.loads(path.read_bytes())
        except (OSError, ValueError, RecursionError):  # JSONDecodeError y UnicodeDecodeError son ValueError
            return None
        return doc if isinstance(doc, dict) else None

    def _event(self, day: date, path: Path) -> tuple[bool, Event | None]:
        """(legible, evento). El hash se calcula aquí para que un valor imposible salte el día, no la corrida."""
        doc = self._load(path)
        # La carpeta manda: un kpi.json que dice ser de otro día no se atribuye a esta fecha.
        if doc is None or doc.get("date", day.isoformat()) != day.isoformat():
            return False, None
        try:
            event = normalize_day(day, doc)
            if event is not None:
                event.data_hash  # noqa: B018 - valida que el dato sea JSON canónico
        except _BAD_DOC:
            return False, None
        return True, event

    def events(self) -> list[Event]:
        self.missing_days, self.malformed_days = [], []
        days = self._days()
        events: list[Event] = []
        for day in days:
            path = self.directory / day.isoformat() / KPI_FILE
            if not path.is_file():
                self.missing_days.append(day.isoformat())
                continue
            readable, event = self._event(day, path)
            if not readable:
                self.malformed_days.append(day.isoformat())
            elif event is not None:
                events.append(event)
        if len(days) == len(self.missing_days) + len(self.malformed_days):
            raise LinkedinUnreadable(f"no readable {KPI_FILE} in window: {len(days)} day folders, "
                                     f"{len(self.missing_days)} missing, {len(self.malformed_days)} malformed")
        return events
