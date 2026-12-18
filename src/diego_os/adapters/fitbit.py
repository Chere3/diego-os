"""Adaptador Fitbit / Google Health.

Lee (solo lectura, `mode=ro`) lo que escribe el colector existente `~/proyectos/google-health-kpis`.
No llama a la API de Google.

- `health.sqlite3` → `daily_kpis`: un evento por (tipo, día), solo si tiene al menos un valor (ausente ≠ cero).
- `raw.sqlite3` → `raw_days` (G6): una sesión = un evento.
  - `sleep_session`: con `wake_date`, el día local en que despiertas, según el desfase que trae el propio dato.
  - `workout`: un evento por sesión de ejercicio, con su tipo.
  - Sin coordenadas, notas ni eventos de pausa.
  - Las sesiones que desaparecen de un día crudo releído (Fitbit re-segmenta siestas) se marcan con `deleted_at`.
"""

from __future__ import annotations

import gzip
import json
import math
import sqlite3
from collections.abc import Iterable
from datetime import UTC, date, datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any

import psycopg

from .. import config
from .base import Adapter, Event, RunStats

DOMAIN = "salud"

# tipo de evento -> {campo en Diego OS: campo en daily_kpis}
DAILY_TYPES: dict[str, dict[str, str]] = {
    "steps_day": {"steps": "steps", "distance_km": "distance_km"},
    "activity_day": {
        "active_minutes": "active_minutes",
        "light_minutes": "active_minutes_light",
        "moderate_minutes": "active_minutes_moderate",
        "vigorous_minutes": "active_minutes_vigorous",
        "active_zone_minutes": "active_zone_minutes",
        "azm_fat_burn_minutes": "active_zone_fat_burn_minutes",
        "azm_cardio_minutes": "active_zone_cardio_minutes",
        "azm_peak_minutes": "active_zone_peak_minutes",
        "sedentary_minutes": "sedentary_minutes",
        "active_energy_kcal": "active_energy_kcal",
        "total_calories_kcal": "total_calories_kcal",
    },
    "sleep_day": {
        "asleep_minutes": "sleep_minutes",
        "awake_minutes": "sleep_awake_minutes",
        "period_minutes": "sleep_period_minutes",
        "deep_minutes": "sleep_deep_minutes",
        "light_minutes": "sleep_light_minutes",
        "rem_minutes": "sleep_rem_minutes",
    },
    "resting_hr": {"bpm": "resting_heart_rate_bpm"},
    "hrv": {"rmssd_ms": "hrv_rmssd_ms", "deep_sleep_rmssd_ms": "deep_sleep_hrv_rmssd_ms"},
    "heart_rate_day": {
        "avg_bpm": "heart_rate_avg_bpm", "min_bpm": "heart_rate_min_bpm", "max_bpm": "heart_rate_max_bpm",
    },
    "workout_day": {
        "count": "exercise_count",
        "minutes": "exercise_minutes",
        "calories_kcal": "exercise_calories_kcal",
        "distance_km": "exercise_distance_km",
        "active_zone_minutes": "exercise_active_zone_minutes",
        "types": "exercise_types",
    },
    "vitals_day": {
        "spo2_avg_pct": "spo2_average_pct",
        "spo2_low_pct": "spo2_lower_bound_pct",
        "spo2_high_pct": "spo2_upper_bound_pct",
        "respiratory_rate_bpm": "respiratory_rate_bpm",
        "skin_temp_nightly_c": "skin_temperature_nightly_c",
        "skin_temp_baseline_c": "skin_temperature_baseline_c",
        "skin_temp_delta_c": "skin_temperature_delta_c",
    },
    "body_day": {"weight_kg": "weight_kg"},
}


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=config.TZ)


def _absent(value: Any) -> bool:
    """None, [] y NaN/inf (la fuente escribe NaN cuando no hay línea base) cuentan como "sin dato", nunca como 0."""
    if value is None or value == []:
        return True
    return isinstance(value, float) and not math.isfinite(value)


def normalize_day(day: str, payload: dict[str, Any], row_updated_at: str | None) -> list[Event]:
    parsed_day = date.fromisoformat(day)
    ts = day_start(parsed_day)
    provenance = {
        "origin": "google-health-kpis",
        "table": "daily_kpis",
        "schema_version": payload.get("schema_version"),
        "row_updated_at": row_updated_at,
    }
    events = []
    for event_type, mapping in DAILY_TYPES.items():
        data = {}
        for target, field in mapping.items():
            value = payload.get(field)
            if _absent(value):
                continue
            data[target] = value
        if not data:
            continue
        events.append(Event(
            source="fitbit", domain=DOMAIN, type=event_type, source_id=day,
            ts=ts, data=data, provenance=provenance,
        ))
    return events


SESSION_TYPES = {"sleep": "sleep_session", "exercise": "workout"}
MAX_SESSION_DELETE_ABSOLUTE = 5
MAX_SESSION_DELETE_FRACTION = 0.5


class SuspiciousDeletion(RuntimeError):
    pass


def _int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) else None
    text = str(value).strip()
    return int(text) if text.lstrip("-").isdigit() else None


def _seconds(value: Any) -> int | None:
    """Duraciones de la API: "1703s" (a veces "1703.5s")."""
    if not isinstance(value, str) or not value.endswith("s"):
        return None
    try:
        number = float(value[:-1])
    except ValueError:
        return None
    return round(number) if math.isfinite(number) else None


def _instant(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)  # Python ≥3.11 acepta "Z"
    if parsed.tzinfo is None:
        raise ValueError("timestamp without offset")
    return parsed


def _local(instant: datetime, offset: Any) -> datetime:
    seconds = _seconds(offset)
    zone = config.TZ if seconds is None else timezone(timedelta(seconds=seconds))
    return instant.astimezone(zone)


def _point_id(point: dict[str, Any]) -> str:
    name = str(point.get("name") or "")
    point_id = name.rsplit("/", 1)[-1]
    if not point_id or "/dataPoints/" not in name:
        raise ValueError("data point without a stable name")
    return point_id


def _clean(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None and v != {} and v != []}


def _device(point: dict[str, Any]) -> str | None:
    return ((point.get("dataSource") or {}).get("device") or {}).get("displayName")


def normalize_sleep(point: dict[str, Any], raw_day: str) -> Event:
    sleep = point["sleep"]
    interval = sleep["interval"]
    start, end = _instant(interval["startTime"]), _instant(interval["endTime"])
    start_local = _local(start, interval.get("startUtcOffset"))
    end_local = _local(end, interval.get("endUtcOffset"))
    summary = sleep.get("summary") or {}
    metadata = sleep.get("metadata") or {}
    stages = {str(s.get("type")).lower(): _int(s.get("minutes"))
              for s in summary.get("stagesSummary") or [] if s.get("type")}
    data = _clean({
        "start": start.astimezone(UTC).isoformat(), "end": end.astimezone(UTC).isoformat(),
        "start_local": start_local.isoformat(), "end_local": end_local.isoformat(),
        "wake_date": end_local.date().isoformat(),
        # JSON de proto3 omite los booleanos en false: sin "nap" es sueño principal (verificado: 27 siestas
        # traen nap=true y las 91 noches no traen el campo).
        "nap": metadata.get("nap") is True,
        "sleep_type": sleep.get("type"), "stages_status": metadata.get("stagesStatus"),
        "minutes_asleep": _int(summary.get("minutesAsleep")),
        "minutes_awake": _int(summary.get("minutesAwake")),
        "minutes_in_period": _int(summary.get("minutesInSleepPeriod")),
        "minutes_to_fall_asleep": _int(summary.get("minutesToFallAsleep")),
        "minutes_after_wake": _int(summary.get("minutesAfterWakeUp")),
        "stages_minutes": _clean(stages), "device": _device(point),
    })
    return Event(source="fitbit", domain=DOMAIN, type="sleep_session", source_id=_point_id(point), ts=start,
                 data=data, provenance={"origin": "google-health-kpis", "table": "raw_days",
                                        "data_type": "sleep", "raw_day": raw_day})


def normalize_workout(point: dict[str, Any], raw_day: str) -> Event:
    exercise = point["exercise"]
    interval = exercise["interval"]
    start, end = _instant(interval["startTime"]), _instant(interval["endTime"])
    metrics = exercise.get("metricsSummary") or {}
    zones = metrics.get("heartRateZoneDurations") or {}
    distance_mm, elevation_mm = _int(metrics.get("distanceMillimeters")), _int(metrics.get("elevationGainMillimeters"))
    has_gps = (exercise.get("exerciseMetadata") or {}).get("hasGps")
    data = _clean({
        "exercise_type": exercise.get("exerciseType"), "display_name": exercise.get("displayName"),
        "start": start.astimezone(UTC).isoformat(), "end": end.astimezone(UTC).isoformat(),
        "start_local": _local(start, interval.get("startUtcOffset")).isoformat(),
        "duration_seconds": round((end - start).total_seconds()),
        "active_seconds": _seconds(exercise.get("activeDuration")),
        "calories_kcal": _int(metrics.get("caloriesKcal")),
        "avg_hr_bpm": _int(metrics.get("averageHeartRateBeatsPerMinute")),
        "active_zone_minutes": _int(metrics.get("activeZoneMinutes")),
        "hr_zone_seconds": _clean({k.removesuffix("Time"): _seconds(v) for k, v in zones.items()}),
        "distance_m": None if distance_mm is None else round(distance_mm / 1000, 1),
        "elevation_gain_m": None if elevation_mm is None else round(elevation_mm / 1000, 1),
        "steps": _int(metrics.get("steps")), "swim_lengths": _int(metrics.get("totalSwimLengths")),
        "has_gps": has_gps if isinstance(has_gps, bool) else None, "device": _device(point),
    })
    return Event(source="fitbit", domain=DOMAIN, type="workout", source_id=_point_id(point), ts=start,
                 data=data, provenance={"origin": "google-health-kpis", "table": "raw_days",
                                        "data_type": "exercise", "raw_day": raw_day})


NORMALIZERS = {"sleep": normalize_sleep, "exercise": normalize_workout}


class FitbitAdapter(Adapter):
    source = "fitbit"
    version = "0.2.0"

    def __init__(self, db_path: Path | None = None, days: int | None = 7, today: date | None = None,
                 raw_db_path: Path | None = None):
        self.db_path = Path(db_path or config.HEALTH_DB)
        # El almacén crudo vive junto a health.sqlite3; si falta, el adaptador falla (no se calla un hueco).
        self.raw_db_path = Path(raw_db_path or self.db_path.with_name(config.HEALTH_RAW_DB_NAME))
        self.days = days
        self.today = today or datetime.now(config.TZ).date()
        self._seen_sessions: dict[str, set[str]] = {}
        self._raw_days_read: dict[str, list[str]] = {}

    def window(self) -> tuple[datetime | None, datetime | None]:
        if self.days is None:
            return (None, None)
        start = self.today - timedelta(days=self.days - 1)
        return (day_start(start), day_start(self.today + timedelta(days=1)))

    def _rows(self) -> list[tuple[str, str, str | None]]:
        uri = f"file:{self.db_path}?mode=ro"
        with sqlite3.connect(uri, uri=True, timeout=10) as conn:
            if self.days is None:
                return conn.execute("SELECT day, payload, updated_at FROM daily_kpis ORDER BY day").fetchall()
            start = (self.today - timedelta(days=self.days - 1)).isoformat()
            return conn.execute(
                "SELECT day, payload, updated_at FROM daily_kpis WHERE day >= ? ORDER BY day", (start,)
            ).fetchall()

    def _raw_rows(self) -> list[tuple[str, str, bytes]]:
        if not self.raw_db_path.is_file():
            raise FileNotFoundError("google-health raw store not found")
        uri = f"file:{self.raw_db_path}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=10)
        try:
            query = ("SELECT data_type, day, payload_gz FROM raw_days WHERE data_type IN ('sleep', 'exercise')")
            if self.days is None:
                return conn.execute(query + " ORDER BY day").fetchall()
            start = (self.today - timedelta(days=self.days - 1)).isoformat()
            return conn.execute(query + " AND day >= ? ORDER BY day", (start,)).fetchall()
        finally:
            conn.close()

    def session_events(self) -> Iterable[Event]:
        self._seen_sessions = {t: set() for t in SESSION_TYPES.values()}
        self._raw_days_read = {t: [] for t in SESSION_TYPES.values()}
        for data_type, day, payload_gz in self._raw_rows():
            event_type = SESSION_TYPES[data_type]
            self._raw_days_read[event_type].append(day)
            for point in json.loads(gzip.decompress(payload_gz)):
                event = NORMALIZERS[data_type](point, day)
                if event.source_id in self._seen_sessions[event_type]:
                    continue
                self._seen_sessions[event_type].add(event.source_id)
                yield event

    def events(self) -> Iterable[Event]:
        for day, payload, updated_at in self._rows():
            yield from normalize_day(day, json.loads(payload), updated_at)
        yield from self.session_events()

    def reconcile(self, conn: psycopg.Connection, stats: RunStats) -> None:
        for event_type, days in self._raw_days_read.items():
            if not days:
                continue
            live = [row[0] for row in conn.execute(
                "SELECT source_id FROM events WHERE source = 'fitbit' AND type = %s AND deleted_at IS NULL "
                "AND provenance->>'raw_day' = ANY(%s)", (event_type, days))]
            missing = [sid for sid in live if sid not in self._seen_sessions[event_type]]
            if not missing:
                continue
            if len(missing) > max(MAX_SESSION_DELETE_ABSOLUTE, MAX_SESSION_DELETE_FRACTION * len(live)):
                raise SuspiciousDeletion(f"{len(missing)} of {len(live)} {event_type} vanished; refusing")
            cur = conn.execute(
                "UPDATE events SET deleted_at = now(), updated_at = now() WHERE source = 'fitbit' "
                "AND type = %s AND deleted_at IS NULL AND source_id = ANY(%s)", (event_type, missing))
            stats.deleted += cur.rowcount
