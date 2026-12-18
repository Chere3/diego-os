"""Adaptador `kasa_energy` (dominio hogar): el multicontacto Kasa HS300 del escritorio.

Lee (solo lectura, `mode=ro`) lo que escriben los colectores de `~/proyectos/kasa-energy`:
- `collect.py`, cada 15 min: `readings` (watts y contador acumulado `total_wh` por contacto) y `daily` (Wh del
  contador diario del propio multicontacto; cada corrida re-escribe todos los días del mes en curso con un
  `updated_at` nuevo).
- `presence.py`, cada 5 min: `presence` (desk/room/none/unknown, minutos sin actividad de la Mac, modo
  shadow|live y decisiones de apagado).

Eventos por día local (`ts` = medianoche local, `source_id` = el día):
- `energy_day`: Wh por contacto y total; `complete` (el día ya terminó) y `final` (el contador de CADA contacto
  es definitivo: se leyó después de que terminó el día, o vale 0 y ESE contacto tiene una lectura válida en el
  mismo mes después de que terminó el día; el HS300 deja de listar en get_daystat los días en cero al terminar y,
  para algunos contactos, los días viejos). `updated_at` solo si el colector no ha leído el día ya terminado; si
  no, cambiaría en cada corrida del colector sin que cambie ningún valor.
  collect.py guarda `daily` por (día, ALIAS): tras renombrar, intercambiar o reusar un alias, la fila vieja deja
  de reescribirse mientras el nuevo alias reescribe el mes. Una fila de un alias retirado o una fila distinta de
  cero cuyo `updated_at` quedó atrás de la última corrida del día por más de un ciclo del colector (salvo el
  envejecimiento FIFO normal del buffer del HS300 al cruzar medianoche) va en `stale_outlets` y el día pierde
  `total_wh` y `final`. Si dos contactos comparten el mismo alias en `readings`, ese alias va en
  `ambiguous_outlets` y también quita `total_wh` y `final`. Una fila cuyo alias no pasa `_name` cuenta en
  `invalid_outlets` (nunca su nombre) y también quita `total_wh`: nunca una suma parcial como total.
- `device_on_hours`: horas en uso de Monitor, Bocinas y Mac (una ranura de 15 min sobre el umbral = 0.25 h)
  con muestras, esperadas y cobertura: un hueco del colector no se lee como "apagado".
- `desk_presence_day`: horas por estado (una ranura de 5 min por muestra), modos vistos y muestras. Si todas
  las muestras del día son `unknown` y ninguna trae minutos de la Mac, `derivable: false` con
  `reason: mac_activity_unavailable` (Tivra no responde: la presencia no se puede saber, no es "ausente").
Y `auto_off`: una por decisión en `presence.decisions` (`ts` = la fila, `source_id` = ts|contacto|acción).

Por hora local (`desk_power_hour`, `ts` = inicio de la hora, `source_id` = ese inicio en ISO con desfase):
Wh exactos por contacto = diferencia del contador acumulado `total_wh` (resolución 1 Wh) entre dos corridas
frontera. Frontera de un instante B = la primera corrida con al menos una lectura válida en
[B, B + 450 s); un contacto cuya lectura falló en esa corrida no tiene valor en esa frontera. Nunca se
interpola: sin las dos fronteras la hora no tiene evento (hueco); si el contador baja entre ellas, el
contacto se omite y queda en `counter_reset`; si dos contactos intercambiaron alias (o un contador da un salto
físicamente imposible), quedan en `alias_swap` y se omiten (nunca basura `ok`); la hora en curso no sale hasta
que existe su frontera final.
El Echo (`ECHO_OUTLETS`) va aparte en `echo_wh` y nunca entra en `desk_total_wh`, que solo se escribe si
todos los contactos del escritorio de las dos corridas frontera tienen valor (nunca una suma parcial). Un
contacto cuyo alias no pasa `_name` no se descarta: cuenta como contacto sin valor (`invalid_outlets`).
Trae además `quarter_wh` (diferencias de 15 min con la misma regla; null = hueco), `samples` de
`expected_samples`, `max_w` medido y las corridas frontera reales (`from`, `to`).
Y `desk_power_gap` (`source_id` = from|to): los Wh exactos entre las dos fronteras buenas que rodean un
hueco del colector de más de una hora. Son exactos, pero NO se pueden repartir entre las horas del hueco.

Ausente ≠ cero: sin lecturas no hay evento y un contacto sin valor se omite; 0 Wh medido sí entra. Una
lectura sin voltaje (el emeter no respondió y el colector escribió 0 W) es ausente, no "apagado".
Sin borrados: el colector puede podar lecturas viejas y eso no es un borrado en origen.
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import unicodedata
from bisect import bisect_left, bisect_right
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any

from .. import config
from ..kasa_shared import (
    BOUNDARY_TOLERANCE,
    BOUNDARY_TOLERANCE_S,
    ECHO_OUTLETS,
    PRESENCE_UNAVAILABLE,
    QUARTERS_PER_HOUR,
)
from .base import Adapter, Event

SOURCE = "kasa_energy"
DOMAIN = "hogar"
DEFAULT_DAYS = 7
ORIGIN = "kasa-energy"
READING_MINUTES = 15
PRESENCE_MINUTES = 5
# Igual que deploy/hermes/life_brief_context.py (_energy_section): en uso = estrictamente sobre el umbral.
IN_USE_W = {"Monitor": 10.0, "Bocinas": 9.5, "Mac": 15.0}
NAME_MAX = 32
# ECHO_OUTLETS, BOUNDARY_TOLERANCE(_S), QUARTERS_PER_HOUR y PRESENCE_UNAVAILABLE: ver kasa_shared.py (módulo hoja).
HOUR = timedelta(hours=1)
QUARTER = timedelta(minutes=READING_MINUTES)
# Una fila diaria > 0 atrasada más de 1 ciclo del colector + margen (20 min) respecto a la última corrida del día
# no fue reescrita por esa corrida (intercambio/reuso de alias), salvo envejecimiento FIFO normal del HS300.
STALE_CYCLE_MARGIN = timedelta(minutes=READING_MINUTES + 5)
# Mínimo de días recientes con consumo del mismo contacto que siguieron actualizándose después de que envejeció
# un día viejo en el buffer rotativo del HS300 (en la base real un contacto expulsa al 6.º día, dejando ≥ 5).
MIN_AGING_NEWER_DAYS = 5
# Potencia máxima física de un contacto del HS300 (15 A × 120 V = 1800 W; margen a 2000 W + 5 Wh por redondeo).
MAX_OUTLET_W = 2000.0
MAX_OUTLET_WH_MARGIN = 5.0
RESOLUTION_WH = 1  # el HS300 entrega total_wh en Wh enteros
POWER_PROVENANCE = {"origin": ORIGIN, "table": "readings", "method": "total_wh counter delta",
                    "boundary_tolerance_s": BOUNDARY_TOLERANCE_S}
_NAME = re.compile(r"^[\w .()#'+-]{1,32}$")
_ENUM = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")
# Centinela interno para un alias que no pasa `_name` ('TV & Luz', emoji…): el contacto existe y consume, pero
# no se puede nombrar. Nunca tiene valor y nunca sale en un evento (un carácter de control nunca pasa `_name`).
INVALID_NAME = "\x00invalid"


def default_db() -> Path:
    return Path(os.environ.get(
        "DIEGO_OS_KASA_DB", config.HOME / ".local" / "share" / "kasa-energy" / "energy.sqlite3"))


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=config.TZ)


def slots_in_day(day: date, minutes: int) -> int:
    span = day_start(day + timedelta(days=1)).astimezone(UTC) - day_start(day).astimezone(UTC)
    return int(span.total_seconds() // (minutes * 60))


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return float(value)


def _name(value: Any) -> str | None:
    """Alias corto de un contacto (lo puso Diego en la app Kasa): sin caracteres de control, máx. 32."""
    if not isinstance(value, str):
        return None
    text = " ".join("".join(ch for ch in value if unicodedata.category(ch)[0] != "C").split())[:NAME_MAX]
    text = text.strip()
    return text if _NAME.match(text) else None


def _enum(value: Any) -> str | None:
    return value if isinstance(value, str) and _ENUM.match(value) else None


def _instant(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=config.TZ)


def _slot(instant: datetime, minutes: int) -> tuple[date, int]:
    """(día local, ranura desde la medianoche local): agrupa corridas extra o retrasadas del colector."""
    day = instant.astimezone(config.TZ).date()
    return day, int((instant - day_start(day)).total_seconds() // (minutes * 60))


def _hour_floor(instant: datetime) -> datetime:
    """Inicio de la hora local que contiene `instant`, en UTC (toda la aritmética de horas va en UTC)."""
    return instant.astimezone(config.TZ).replace(minute=0, second=0, microsecond=0).astimezone(UTC)


def _wh(value: float) -> int | float:
    """Wh de un contador: entero si lo es (el HS300 siempre); si no, con 3 decimales."""
    return int(value) if float(value).is_integer() else round(value, 3)


def _local_text(instant: datetime, timespec: str) -> str:
    return instant.astimezone(config.TZ).isoformat(timespec=timespec)


@dataclass(frozen=True)
class _Sample:
    instant: datetime  # UTC
    total: float
    watts: float | None


class _Counters:
    """Lecturas válidas del contador acumulado (`total_wh`) por contacto, agrupadas por corrida del colector.

    Válida = voltaje > 0 y total_wh finito y no negativo (collect.py escribe 0 V y total_wh NULL cuando el emeter
    no respondió). Una corrida = un instante (collect.py escribe el mismo ts para todos los contactos).
    Un alias inválido entra como `INVALID_NAME` sin valor: así ningún total lo omite en silencio."""

    def __init__(self, rows: list[tuple]) -> None:
        raw: dict[datetime, dict[str, list[tuple[float, float | None] | None]]] = {}
        self.invalid: dict[datetime, set[str]] = {}  # alias inválidos distintos por corrida (solo para contarlos)
        for ts_text, outlet, power_w, voltage_v, total_wh in rows:
            instant, name = _instant(ts_text), _name(outlet)
            if instant is None:
                continue
            if name is None:
                moment = instant.astimezone(UTC)
                raw.setdefault(moment, {}).setdefault(INVALID_NAME, []).append(None)
                self.invalid.setdefault(moment, set()).add(repr(outlet))
                continue
            volts, total = _number(voltage_v), _number(total_wh)
            valid = volts is not None and volts > 0 and total is not None and total >= 0
            entry = (total, _number(power_w)) if valid and total is not None else None
            raw.setdefault(instant.astimezone(UTC), {}).setdefault(name, []).append(entry)
        self.runs: dict[datetime, dict[str, _Sample | None]] = {}
        self.series: dict[str, list[_Sample]] = {}
        for instant in sorted(raw):
            run: dict[str, _Sample | None] = {}
            for name, values in sorted(raw[instant].items()):
                # Más de una fila con el mismo alias en una corrida = dos contactos comparten nombre: ambiguo.
                if len(values) != 1 or values[0] is None:
                    run[name] = None
                    continue
                total, watts = values[0]
                sample = _Sample(instant, total, watts)
                run[name] = sample
                self.series.setdefault(name, []).append(sample)
            self.runs[instant] = run
        self.valid_runs = [i for i, run in self.runs.items() if any(s is not None for s in run.values())]
        self._instants = {name: [s.instant for s in samples] for name, samples in self.series.items()}
        self._swaps: dict[str, list[tuple[datetime, datetime]]] = {}
        # 1) Intercambio de alias entre dos contactos en corridas consecutivas: uno cae al contador del otro y el
        # otro sube al contador del primero (nunca confundir con un reinicio de todo el multicontacto a 0).
        for r1, r2 in pairwise(self.valid_runs):
            dt_h = (r2 - r1).total_seconds() / 3600
            if dt_h <= 0:
                continue
            max_wh = MAX_OUTLET_W * dt_h + MAX_OUTLET_WH_MARGIN
            m1, m2 = self.runs[r1], self.runs[r2]
            common = [n for n in m1 if n in m2 and m1[n] is not None and m2[n] is not None]
            for x in common:
                s1x, s2x = m1[x], m2[x]
                assert s1x is not None and s2x is not None
                if s2x.total >= s1x.total:
                    continue
                for y in common:
                    if y == x:
                        continue
                    s1y, s2y = m1[y], m2[y]
                    assert s1y is not None and s2y is not None
                    if s2y.total < s1y.total:
                        continue
                    if (0 <= s2y.total - s1x.total <= max_wh
                            and 0 <= s2x.total - s1y.total <= max_wh
                            and (s1y.total > 0 or s2x.total > 0 or s2y.total - s1y.total > max_wh)):
                        self._swaps.setdefault(x, []).append((r1, r2))
                        self._swaps.setdefault(y, []).append((r1, r2))
        # 2) Salto físicamente imposible de un contacto (> 2000 W sostenidos): intercambio con pareja ausente/fallida.
        for name, samples in self.series.items():
            for s1, s2 in pairwise(samples):
                dt_h = (s2.instant - s1.instant).total_seconds() / 3600
                if dt_h > 0 and s2.total - s1.total > MAX_OUTLET_W * dt_h + MAX_OUTLET_WH_MARGIN:
                    self._swaps.setdefault(name, []).append((s1.instant, s2.instant))

    def swapped_in(self, first: datetime, last: datetime) -> set[str]:
        """Contactos cuyo mapeo alias→contacto cambió (o saltó de forma imposible) en un tramo que toca [first, last]."""
        return {name for name, spans in self._swaps.items() if any(a < last and b > first for a, b in spans)}

    def boundary(self, moment: datetime) -> datetime | None:
        """La primera corrida con al menos una lectura válida en [moment, moment + tolerancia)."""
        i = bisect_left(self.valid_runs, moment)
        if i < len(self.valid_runs) and self.valid_runs[i] < moment + BOUNDARY_TOLERANCE:
            return self.valid_runs[i]
        return None

    def runs_between(self, start: datetime, end: datetime) -> list[datetime]:
        """Corridas válidas en [start, end)."""
        return self.valid_runs[bisect_left(self.valid_runs, start):bisect_left(self.valid_runs, end)]

    def samples(self, name: str, start: datetime, end: datetime) -> list[_Sample]:
        """Lecturas válidas de un contacto en [start, end] (las dos orillas incluidas)."""
        instants = self._instants.get(name, [])
        return self.series.get(name, [])[bisect_left(instants, start):bisect_right(instants, end)]

    def delta(self, name: str, first: datetime, last: datetime) -> tuple[float | None, bool]:
        """(Wh, reinicio) de un contacto entre dos corridas frontera. Sin lectura válida en alguna de las dos o con
        intercambio de alias en el tramo: (None, False). Si el contador baja entre ellas: (None, True). Nunca interpola."""
        if name in self.swapped_in(first, last):
            return None, False
        if self.runs[first].get(name) is None or self.runs[last].get(name) is None:
            return None, False
        samples = self.samples(name, first, last)
        if any(later.total < earlier.total for earlier, later in pairwise(samples)):
            return None, True
        return samples[-1].total - samples[0].total, False

    def span(self, first: datetime, last: datetime) -> dict[str, Any] | None:
        """Wh exactos entre dos corridas frontera: escritorio por contacto, Echo aparte. None si nadie tiene valor."""
        names = set(self.runs[first]) | set(self.runs[last])
        swapped = self.swapped_in(first, last) & names
        desk: dict[str, float] = {}
        echo: dict[str, float] = {}
        resets = []
        for name in sorted(names):
            if name in swapped:
                continue
            value, reset = self.delta(name, first, last)
            if reset:
                resets.append(name)
            if value is not None:
                (echo if name in ECHO_OUTLETS else desk)[name] = value
        data: dict[str, Any] = {}
        if desk:
            data["desk_wh"] = {name: _wh(value) for name, value in desk.items()}
            # Total solo si TODOS los contactos del escritorio vistos en las corridas frontera (válidos o con
            # lectura fallida/intercambio) tienen valor: una suma parcial nunca se presenta como total.
            if {name for name in names if name not in ECHO_OUTLETS} <= set(desk):
                data["desk_total_wh"] = _wh(sum(desk.values()))
        if echo and names & set(ECHO_OUTLETS) <= set(echo):
            data["echo_wh"] = _wh(sum(echo.values()))
        if not data and not swapped:
            return None
        data["from"] = _local_text(first, "seconds")
        data["to"] = _local_text(last, "seconds")
        if resets:
            data["counter_reset"] = resets
        if swapped:
            data["alias_swap"] = sorted(swapped)
        if INVALID_NAME in names:  # sin desk_total_wh (arriba): un contacto sin nombre válido no tiene valor
            data["invalid_outlets"] = max(len(self.invalid.get(first, ())), len(self.invalid.get(last, ())))
        data["resolution_wh"] = RESOLUTION_WH
        return data


def retired_aliases(written: Iterable[tuple[Any, Any]], current: set[Any]) -> dict[Any, datetime]:
    """Alias crudo → su última escritura en `daily`, para los alias que ya no existen en el multicontacto.

    collect.py guarda `daily` por (día, ALIAS) y reescribe con el alias actual todos los días que el HS300 todavía
    lista: tras renombrar un contacto, el alias viejo deja de escribirse. `current` = los alias de la última corrida
    de `readings`; sin readings, los que escribió la última corrida de `daily` (fail closed: nunca "todos")."""
    last: dict[Any, datetime] = {}
    for outlet, updated_at in written:
        stamp = _instant(updated_at)
        if stamp is not None and (outlet not in last or stamp > last[outlet]):
            last[outlet] = stamp
    if not current and last:
        newest = max(last.values())
        current = {outlet for outlet, stamp in last.items() if stamp == newest}
    return {outlet: stamp for outlet, stamp in last.items() if outlet not in current}


def _outlet_daily_history(rows: Iterable[tuple]) -> dict[Any, list[tuple[date, float, datetime]]]:
    """Alias crudo → lista de (día, energy_wh, updated_at) válidas para distinguir envejecimiento FIFO de un swap."""
    history: dict[Any, list[tuple[date, float, datetime]]] = {}
    for day_text, outlet, energy_wh, updated_at in rows:
        try:
            day = date.fromisoformat(day_text)
        except (TypeError, ValueError):
            continue
        val, stamp = _number(energy_wh), _instant(updated_at)
        if val is not None and val >= 0 and stamp is not None:
            history.setdefault(outlet, []).append((day, val, stamp))
    return history


def _is_aged_out(day: date, raw: Any, stamp: datetime, retired: dict[Any, datetime],
                 history: dict[Any, list[tuple[date, float, datetime]]]) -> bool:
    """True solo si (day, raw) dejó de reescribirse por envejecimiento FIFO legítimo del buffer rotativo del HS300.

    En la base real un contacto expulsa su día más viejo al cruzar la medianoche cuando tiene ≥ 5 días más recientes
    con consumo que siguen actualizándose; nunca expulsa a mitad del día ni en medio del rango."""
    if raw in retired:
        return False
    stamp_day = stamp.astimezone(config.TZ).date()
    if stamp_day <= day:
        return False
    rows = history.get(raw, [])
    # El buffer del HS300 solo rota al cambiar de día, nunca a mitad de stamp_day.
    if any(st.astimezone(config.TZ).date() == stamp_day and st > stamp + STALE_CYCLE_MARGIN for _, _, st in rows):
        return False
    same_month_nz = [(d, st) for d, val, st in rows if val > 0 and (d.year, d.month) == (day.year, day.month)]
    # FIFO estricto: ningún día más viejo siguió actualizándose después de `stamp`.
    if any(d < day and st > stamp + STALE_CYCLE_MARGIN for d, st in same_month_nz):
        return False
    # Todos los días posteriores con consumo hasta stamp_day siguieron actualizándose, y hay al menos MIN_AGING_NEWER_DAYS.
    newer = [(d, st) for d, st in same_month_nz if day < d <= stamp_day]
    return len(newer) >= MIN_AGING_NEWER_DAYS and all(st > stamp + STALE_CYCLE_MARGIN for _, st in newer)


def _readings_daily_signals(
    readings: Iterable[tuple], extra_dups: Iterable[tuple[Any, Any]] = (),
) -> tuple[dict[tuple[Any, int, int], date], dict[tuple[Any, int, int], date], dict[tuple[str, int, int], date]]:
    """Extrae de `readings`:
    - valid_max_day[(raw_outlet, año, mes)] = último día local con lectura válida (no ambigua) de ese contacto;
    - dup_raw_max_day[(raw_outlet, año, mes)] = último día local en que hubo ≥ 2 filas con ese alias crudo en una corrida;
    - dup_name_max_day[(name, año, mes)] = igual por alias normalizado (_name), por si colisionan por espacios."""
    per_run_raw: dict[tuple[datetime, Any], int] = {}
    per_run_name: dict[tuple[datetime, str], int] = {}
    parsed: list[tuple[datetime, date, Any, str | None, float | None, float | None]] = []
    for ts_text, outlet, _power_w, voltage_v, total_wh in readings:
        instant = _instant(ts_text)
        if instant is None:
            continue
        utc = instant.astimezone(UTC)
        local_day = instant.astimezone(config.TZ).date()
        name = _name(outlet)
        per_run_raw[(utc, outlet)] = per_run_raw.get((utc, outlet), 0) + 1
        if name is not None:
            per_run_name[(utc, name)] = per_run_name.get((utc, name), 0) + 1
        parsed.append((utc, local_day, outlet, name, _number(voltage_v), _number(total_wh)))

    dup_raw: dict[tuple[Any, int, int], date] = {}
    dup_name: dict[tuple[str, int, int], date] = {}
    for (utc, outlet), count in per_run_raw.items():
        if count > 1:
            d = utc.astimezone(config.TZ).date()
            key = (outlet, d.year, d.month)
            if key not in dup_raw or d > dup_raw[key]:
                dup_raw[key] = d
    for (utc, name), count in per_run_name.items():
        if count > 1:
            d = utc.astimezone(config.TZ).date()
            key = (name, d.year, d.month)
            if key not in dup_name or d > dup_name[key]:
                dup_name[key] = d
    for ts_text, outlet in extra_dups:
        instant = _instant(ts_text)
        if instant is None:
            continue
        d = instant.astimezone(config.TZ).date()
        key = (outlet, d.year, d.month)
        if key not in dup_raw or d > dup_raw[key]:
            dup_raw[key] = d
        if (name := _name(outlet)) is not None:
            nkey = (name, d.year, d.month)
            if nkey not in dup_name or d > dup_name[nkey]:
                dup_name[nkey] = d

    valid_max: dict[tuple[Any, int, int], date] = {}
    for utc, local_day, outlet, name, volts, total in parsed:
        if per_run_raw.get((utc, outlet), 0) != 1:
            continue
        if name is not None and per_run_name.get((utc, name), 0) != 1:
            continue
        if volts is None or volts <= 0 or total is None or total < 0:
            continue
        key = (outlet, local_day.year, local_day.month)
        if key not in valid_max or local_day > valid_max[key]:
            valid_max[key] = local_day
    return valid_max, dup_raw, dup_name


class KasaEnergyAdapter(Adapter):
    source = SOURCE
    version = "1.1.0"

    def __init__(self, db_path: Path | None = None, days: int | None = DEFAULT_DAYS,
                 today: date | None = None) -> None:
        self.db_path = Path(db_path or default_db())
        self.days = days
        self.today = today or datetime.now(config.TZ).date()
        self.start = None if days is None else self.today - timedelta(days=days - 1)

    def window(self) -> tuple[datetime | None, datetime | None]:
        if self.start is None:
            return (None, None)
        return (day_start(self.start), day_start(self.today + timedelta(days=1)))

    def _in_window(self, day: date) -> bool:
        return day <= self.today and (self.start is None or day >= self.start)

    def _lower_bound(self) -> str:
        # Cota floja en texto (ts ISO con desfase); el filtro exacto es por día local, ya parseado.
        return "" if self.start is None else (self.start - timedelta(days=1)).isoformat()

    def _read(self) -> tuple[list[tuple], list[tuple], list[tuple], list[tuple], list[tuple] | None, set[str],
                             dict[Any, datetime]]:
        if not self.db_path.is_file():
            raise FileNotFoundError("kasa-energy db not found")
        uri = f"{self.db_path.absolute().as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=10)) as conn:
            bound = self._lower_bound()
            daily = conn.execute("SELECT day, outlet, energy_wh, updated_at FROM daily WHERE day >= ?",
                                 (bound,)).fetchall()
            all_daily = conn.execute("SELECT day, outlet, energy_wh, updated_at FROM daily").fetchall()
            written = [(outlet, updated_at) for _, outlet, _, updated_at in all_daily]
            known = {name for outlet, _ in written if (name := _name(outlet))}
            # Los contactos que existen HOY: collect.py escribe una fila de readings por contacto en cada corrida
            # (aunque falle su emeter), con su alias actual.
            current = {outlet for (outlet,) in conn.execute(
                "SELECT outlet FROM readings WHERE ts = (SELECT max(ts) FROM readings)")}
            readings = conn.execute("SELECT ts, outlet, power_w, voltage_v, total_wh FROM readings WHERE ts >= ?",
                                    (bound,)).fetchall()
            # Colisiones de alias en cualquier corrida histórica de readings (dos contactos con el mismo nombre).
            dup_runs = conn.execute(
                "SELECT ts, outlet FROM readings GROUP BY ts, outlet HAVING count(*) > 1").fetchall()
            has_presence = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'presence'").fetchone()
            presence = None
            if has_presence:
                presence = conn.execute(
                    "SELECT ts, presence, mode, decisions, mac_idle_min FROM presence WHERE ts >= ?",
                    (bound,)).fetchall()
        return daily, all_daily, readings, dup_runs, presence, known, retired_aliases(written, current)

    def events(self) -> Iterable[Event]:
        daily, all_daily, readings, dup_runs, presence, known, retired = self._read()
        valid_max, dup_raw, dup_name = _readings_daily_signals(readings, dup_runs)
        events = (self.energy_events(daily, retired, all_daily=all_daily, valid_max=valid_max,
                                     dup_raw=dup_raw, dup_name=dup_name)
                  + self.on_hours_events(readings) + self.power_events(readings))
        if presence is not None:
            events += self.presence_events(presence) + self.auto_off_events(presence, known)
        return events

    def energy_events(
        self, rows: list[tuple], retired: dict[Any, datetime] | None = None,
        all_daily: list[tuple] | None = None,
        valid_max: dict[tuple[Any, int, int], date] | None = None,
        dup_raw: dict[tuple[Any, int, int], date] | None = None,
        dup_name: dict[tuple[str, int, int], date] | None = None,
    ) -> list[Event]:
        """`energy_day` por día. `retired`: alias crudo → su última escritura en `daily`, para los alias que ya no
        existen en el multicontacto (ver retired_aliases)."""
        retired = retired or {}
        history = _outlet_daily_history(all_daily if all_daily is not None else rows)
        valid_max = valid_max or {}
        dup_raw = dup_raw or {}
        dup_name = dup_name or {}
        days: dict[date, list[tuple[Any, str | None, float | None, datetime | None]]] = {}
        for day_text, outlet, energy_wh, updated_at in rows:
            try:
                day = date.fromisoformat(day_text)
            except (TypeError, ValueError):
                continue
            if not self._in_window(day):
                continue
            days.setdefault(day, []).append((outlet, _name(outlet), _number(energy_wh), _instant(updated_at)))
        events = []
        for day, items in sorted(days.items()):
            stamps = [stamp for *_, stamp in items if stamp is not None]
            updated = max(stamps) if stamps else None  # la última corrida del colector que tocó este día
            read_after_day = updated is not None and updated.astimezone(config.TZ).date() > day
            wh: dict[str, float] = {}
            stale: set[str] = set()
            ambiguous: set[str] = set()
            invalid = 0
            final = updated is not None
            ym = (day.year, day.month)
            for raw, name, value, stamp in items:
                if value is None or value < 0:  # sin valor: se omite (ausente ≠ cero)
                    continue
                # Dos contactos con el mismo alias colisionan en PK(day, alias): último escritor gana, no es total.
                raw_dup = dup_raw.get((raw, *ym))
                name_dup = dup_name.get((name, *ym)) if name is not None else None
                if (raw_dup is not None and raw_dup >= day) or (name_dup is not None and name_dup >= day):
                    if name is None:
                        invalid += 1
                    else:
                        ambiguous.add(name)
                    continue
                # Alias retirado (renombrado) o fila > 0 atrasada más de 1 ciclo respecto a la última corrida del día
                # (intercambio o reuso de alias), salvo envejecimiento FIFO normal del HS300. Nunca entra al total.
                retired_at = retired.get(raw)
                is_retired_stale = retired_at is not None and updated is not None and updated > retired_at
                is_lagging_stale = (
                    value > 0 and stamp is not None and updated is not None
                    and (updated - stamp) > STALE_CYCLE_MARGIN
                    and not _is_aged_out(day, raw, stamp, retired, history)
                )
                if is_retired_stale or is_lagging_stale:
                    if name is None:
                        invalid += 1
                    else:
                        stale.add(name)
                    continue
                # Definitiva por contacto: leída después de que terminó el día, o 0 Wh con una lectura válida de ESE
                # mismo contacto en el mismo mes después de que terminó el día (si falló su emeter o cruzó fin de
                # mes antes de recuperarse, el 0 no se puede confirmar).
                outlet_after_day = stamp is not None and stamp.astimezone(config.TZ).date() > day
                zero_verified = (
                    value == 0 and stamp is not None
                    and (mv := valid_max.get((raw, *ym))) is not None and mv > day
                )
                if not (outlet_after_day or zero_verified):
                    final = False
                if name is None:
                    invalid += 1
                    continue
                wh[name] = round(wh.get(name, 0.0) + value, 1)
            if not wh and not stale and not ambiguous and not invalid:
                continue
            data: dict[str, Any] = {"outlets_wh": dict(sorted(wh.items())), "complete": day < self.today}
            if not stale and not ambiguous and not invalid:  # nunca una suma parcial ni duplicada como total
                data["total_wh"] = round(sum(wh.values()), 1)
            if stale:
                data["stale_outlets"] = sorted(stale)
            if ambiguous:
                data["ambiguous_outlets"] = sorted(ambiguous)
            if invalid:
                data["invalid_outlets"] = invalid
            if updated is not None:
                data["final"] = final and not stale and not ambiguous
                if not read_after_day:
                    data["updated_at"] = updated.astimezone(config.TZ).isoformat(timespec="seconds")
            events.append(Event(SOURCE, DOMAIN, "energy_day", day.isoformat(), day_start(day), data, {
                "origin": ORIGIN, "table": "daily",
                "row_updated_at": updated.isoformat(timespec="seconds") if updated else None,
            }))
        return events

    def on_hours_events(self, rows: list[tuple]) -> list[Event]:
        # Agrupar por (corrida, alias) para detectar alias duplicados en una misma corrida (ambiguo: ausente).
        per_run: dict[tuple[datetime, str], list[tuple[float | None, float | None]]] = {}
        run_days: dict[datetime, tuple[date, int]] = {}
        for ts_text, outlet, power_w, voltage_v, _ in rows:
            instant = _instant(ts_text)
            if instant is None:
                continue
            day, slot = _slot(instant, READING_MINUTES)
            if not self._in_window(day):
                continue
            utc = instant.astimezone(UTC)
            run_days[utc] = (day, slot)
            name = _name(outlet)
            if name is None:
                continue
            per_run.setdefault((utc, name), []).append((_number(power_w), _number(voltage_v)))
        days: dict[date, dict[str, Any]] = {}
        for (utc, name), entries in per_run.items():
            if len(entries) != 1:  # dos contactos comparten alias en la misma corrida: ambiguo
                continue
            watts, volts = entries[0]
            # collect.py escribe 0 W y 0 V cuando el emeter no respondió (`or 0`); un contacto apagado sigue
            # midiendo ~127 V. Sin voltaje no hay lectura: no cuenta como 0 W ni como muestra.
            if watts is None or volts is None or volts <= 0:
                continue
            day, slot = run_days[utc]
            entry = days.setdefault(day, {"slots": set(), "seen": {}, "in_use": {}})
            entry["slots"].add(slot)
            threshold = IN_USE_W.get(name)
            if threshold is None:
                continue
            entry["seen"].setdefault(name, set()).add(slot)
            if watts > threshold:
                entry["in_use"].setdefault(name, set()).add(slot)
        events = []
        for day, entry in sorted(days.items()):
            if not entry["seen"]:
                continue
            hours = {name: len(entry["in_use"].get(name, ())) * READING_MINUTES / 60
                     for name in sorted(entry["seen"])}
            expected = slots_in_day(day, READING_MINUTES)
            data = {"hours_in_use": hours, "samples": len(entry["slots"]), "expected_samples": expected,
                    "coverage": round(len(entry["slots"]) / expected, 3), "complete": day < self.today}
            events.append(Event(SOURCE, DOMAIN, "device_on_hours", day.isoformat(), day_start(day), data, {
                "origin": ORIGIN, "table": "readings", "slot_minutes": READING_MINUTES, "thresholds_w": IN_USE_W,
            }))
        return events

    def power_events(self, rows: list[tuple]) -> list[Event]:
        """`desk_power_hour` por cada hora con sus dos fronteras y `desk_power_gap` por cada hueco de más de una
        hora entre dos fronteras buenas. Entre los dos tipos cubren sin encimarse todo el tramo medido."""
        counters = _Counters(rows)
        if not counters.valid_runs:
            return []
        good: list[tuple[datetime, datetime]] = []  # (frontera, corrida frontera), ambas en UTC
        moment, last = _hour_floor(counters.valid_runs[0]), counters.valid_runs[-1]
        while moment <= last:
            if (run := counters.boundary(moment)) is not None:
                good.append((moment, run))
            moment += HOUR
        events = []
        for (start, first), (end, final) in pairwise(good):
            if not self._in_window(start.astimezone(config.TZ).date()):
                continue
            if end - start == HOUR:
                event = self._hour_event(counters, start, first, final)
            else:
                event = self._gap_event(counters, start, end, first, final)
            if event is not None:
                events.append(event)
        return events

    def _hour_event(self, counters: _Counters, start: datetime, first: datetime, final: datetime) -> Event | None:
        data = counters.span(first, final)
        if data is None:
            return None
        end = start + HOUR
        runs = counters.runs_between(start, end)
        data["samples"] = len({(run - start) // QUARTER for run in runs})
        data["expected_samples"] = QUARTERS_PER_HOUR
        swapped = set(data.get("alias_swap", ()))
        peaks: dict[str, float] = {}
        for name in counters.series:
            if name in swapped:
                continue
            watts = [s.watts for s in counters.samples(name, start, end) if s.instant < end and s.watts is not None]
            if watts:
                peaks[name] = round(max(watts), 1)
        desk_peaks = {name: w for name, w in sorted(peaks.items()) if name not in ECHO_OUTLETS}
        echo_peaks = [w for name, w in peaks.items() if name in ECHO_OUTLETS]
        if desk_peaks:
            data["max_w"] = desk_peaks
        if echo_peaks:
            data["echo_max_w"] = max(echo_peaks)
        # Cuartos de hora con la misma regla de frontera (las orillas son las mismas corridas de la hora).
        edges = [counters.boundary(start + QUARTER * i) for i in range(QUARTERS_PER_HOUR + 1)]

        def quarters(name: str) -> list[int | float | None]:
            out: list[int | float | None] = []
            for a, b in pairwise(edges):
                value = None if a is None or b is None else counters.delta(name, a, b)[0]
                out.append(None if value is None else _wh(value))
            return out

        if "desk_wh" in data:
            data["quarter_wh"] = {name: quarters(name) for name in data["desk_wh"]}
        if "echo_wh" in data:
            echo = [quarters(name) for name in ECHO_OUTLETS if name in counters.runs[first]]
            data["echo_quarter_wh"] = [None if any(q[i] is None for q in echo) else _wh(sum(q[i] for q in echo))
                                       for i in range(QUARTERS_PER_HOUR)]
        local = start.astimezone(config.TZ)
        return Event(SOURCE, DOMAIN, "desk_power_hour", local.isoformat(timespec="minutes"), local, data,
                     dict(POWER_PROVENANCE))

    def _gap_event(self, counters: _Counters, start: datetime, end: datetime, first: datetime,
                   final: datetime) -> Event | None:
        data = counters.span(first, final)
        if data is None:
            return None
        data.update({"start": _local_text(start, "minutes"), "end": _local_text(end, "minutes"),
                     "hours": int((end - start) // HOUR), "attributable_to_hours": False})
        return Event(SOURCE, DOMAIN, "desk_power_gap", f"{data['from']}|{data['to']}", start.astimezone(config.TZ),
                     data, dict(POWER_PROVENANCE))

    def _presence_rows(self, rows: list[tuple]) -> list[tuple[datetime, Any, Any, Any, Any]]:
        parsed = [(instant, state, mode, decisions, idle) for ts_text, state, mode, decisions, idle in rows
                  if (instant := _instant(ts_text)) is not None]
        return sorted(parsed, key=lambda row: row[0])

    def presence_events(self, rows: list[tuple]) -> list[Event]:
        days: dict[date, dict[str, Any]] = {}
        for instant, state, mode, _, idle in self._presence_rows(rows):
            day, slot = _slot(instant, PRESENCE_MINUTES)
            state = _enum(state)
            if state is None or not self._in_window(day):
                continue
            entry = days.setdefault(day, {"slots": {}, "modes": set(), "states": set(), "mac_activity": False})
            entry["slots"][slot] = state  # filas ordenadas: si una ranura se repite, gana la última
            entry["states"].add(state)
            if _number(idle) is not None:
                entry["mac_activity"] = True
            if mode := _enum(mode):
                entry["modes"].add(mode)
        events = []
        for day, entry in sorted(days.items()):
            counts: dict[str, int] = {}
            for state in entry["slots"].values():
                counts[state] = counts.get(state, 0) + 1
            data: dict[str, Any] = {
                "hours_by_state": {s: round(n * PRESENCE_MINUTES / 60, 2) for s, n in sorted(counts.items())},
                "samples": len(entry["slots"]), "complete": day < self.today,
            }
            if entry["modes"]:
                data["modes"] = sorted(entry["modes"])
            # Todo `unknown` y ni un minuto de la Mac: presence.py no pudo leer a Tivra. No se sabe; no es "ausente".
            if entry["states"] == {"unknown"} and not entry["mac_activity"]:
                data["derivable"] = False
                data["reason"] = PRESENCE_UNAVAILABLE
            events.append(Event(SOURCE, DOMAIN, "desk_presence_day", day.isoformat(), day_start(day), data, {
                "origin": ORIGIN, "table": "presence", "slot_minutes": PRESENCE_MINUTES,
            }))
        return events

    def auto_off_events(self, rows: list[tuple], known: set[str]) -> list[Event]:
        events: dict[str, Event] = {}
        for instant, _, mode, decisions_text, _ in self._presence_rows(rows):
            if not self._in_window(instant.astimezone(config.TZ).date()):
                continue
            try:
                decisions = json.loads(decisions_text) if isinstance(decisions_text, str) else None
            except ValueError:
                continue
            if not isinstance(decisions, list):
                continue
            local, mode = instant.astimezone(config.TZ), _enum(mode)
            for item in decisions:
                if not isinstance(item, list) or len(item) != 2:
                    continue
                outlet, action = _name(item[0]), _enum(item[1])
                # Solo contactos que existen en el multicontacto: un texto libre nunca pasa como "contacto".
                if outlet is None or outlet not in known or action is None:
                    continue
                base, _, error = action.partition(":")
                data = {"outlet": outlet, "action": base}
                # presence.py escribe `turn_off_failed:None` si el relé no confirmó sin excepción: sin clase.
                if error and error != "None":
                    data["error"] = error
                if mode:
                    data["mode"] = mode
                source_id = f"{local.isoformat(timespec='seconds')}|{outlet}|{action}"
                events.setdefault(source_id, Event(SOURCE, DOMAIN, "auto_off", source_id, local, data, {
                    "origin": ORIGIN, "table": "presence",
                }))
        return list(events.values())
