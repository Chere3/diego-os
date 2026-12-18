#!/usr/bin/env python3
"""Collect source-grounded context for Diego's morning Alexa executive brief.

Source: ~/proyectos/diego-os/deploy/hermes/alexa_morning_context.py (copied to ~/.hermes/scripts/).
Since 2026-11-26 it carries the full life context (exact finances, apps, sleep timing, routine)
from life_brief_context.py instead of the aggregate-only finance KPIs.
"""

from __future__ import annotations

import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo

from proton_mail_brief_context import collect_mail_context
from google_calendar_brief_context import collect_calendar_context
from life_brief_context import collect_life_context

TZ = ZoneInfo("America/Mexico_City")

def _brief_skipped_today() -> bool:
    """Diego asked to skip the spoken morning brief on specific days (smart-wake days-off.json)."""
    try:
        data = json.loads((Path.home() / ".hermes/state/smart-wake/days-off.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return datetime.now(TZ).date().isoformat() in data.get("skip_morning_brief", [])


if _brief_skipped_today():
    print(json.dumps({"wakeAgent": False}))
    raise SystemExit(0)
NOW = datetime.now(TZ)
REPORT_DATE = (NOW.date() - timedelta(days=1)).isoformat()
HOME = Path.home()
PRODUCT_STATE = HOME / ".hermes" / "state" / "inflatableworld"
HEALTH_PROJECT = HOME / "proyectos" / "google-health-kpis"


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {}


def history_for_date(path: Path, day: str) -> list[dict]:
    events: list[dict] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (FileNotFoundError, OSError):
        return events
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if str(event.get("detected_at", "")).startswith(day):
            events.append(event)
    return events


def linkedin_source_context(day: str) -> str:
    """Read durable LinkedIn project sources, never a Claude session or cron output."""
    try:
        from linkedin_daily_context import collect_context

        return collect_context(day)
    except Exception as exc:
        return f"[LinkedIn durable source unavailable: {type(exc).__name__}]"


def health_context(day: str) -> dict:
    try:
        sys.path.insert(0, str(HEALTH_PROJECT))
        from brief_context import collect_health_context

        return collect_health_context(day)
    except Exception as exc:
        return {"status": "unavailable", "reason": type(exc).__name__}


def fetch_weather() -> dict:
    params = {
        "latitude": "20.6767",
        "longitude": "-103.3475",
        "current": "temperature_2m,apparent_temperature,weather_code,wind_speed_10m",
        "daily": "temperature_2m_max,temperature_2m_min,precipitation_probability_max,weather_code,sunrise,sunset",
        "timezone": "America/Mexico_City",
        "forecast_days": "1",
    }
    url = "https://api.open-meteo.com/v1/forecast?" + urlencode(params)
    with urlopen(Request(url, headers={"User-Agent": "Hermes-Alexa-Brief/1.0"}), timeout=30) as response:
        payload = json.loads(response.read())
    current = payload.get("current", {})
    daily = payload.get("daily", {})
    first = lambda key: (daily.get(key) or [None])[0]
    return {
        "location": "Zapopan, Jalisco",
        "observed_at": current.get("time"),
        "temperature_c": current.get("temperature_2m"),
        "feels_like_c": current.get("apparent_temperature"),
        "weather_code": current.get("weather_code"),
        "wind_kmh": current.get("wind_speed_10m"),
        "max_c": first("temperature_2m_max"),
        "min_c": first("temperature_2m_min"),
        "rain_probability_pct": first("precipitation_probability_max"),
        "daily_weather_code": first("weather_code"),
        "sunrise": first("sunrise"),
        "sunset": first("sunset"),
        "source": "Open-Meteo",
    }


def fetch_hacker_news(limit: int = 30) -> dict:
    """Fetch the current HN front-page candidates from the official API."""
    api = "https://hacker-news.firebaseio.com/v0"

    def fetch_json(url: str):
        with urlopen(Request(url, headers={"User-Agent": "Hermes-Alexa-Brief/1.0"}), timeout=20) as response:
            return json.loads(response.read())

    ids = fetch_json(f"{api}/topstories.json")
    if not isinstance(ids, list) or len(ids) < limit:
        raise ValueError("incomplete HN topstories response")
    selected_ids = ids[:limit]
    items: list[dict] = []
    with ThreadPoolExecutor(max_workers=10) as pool:
        futures = {pool.submit(fetch_json, f"{api}/item/{item_id}.json"): item_id for item_id in selected_ids}
        for future in as_completed(futures):
            item = future.result()
            if not isinstance(item, dict) or item.get("type") != "story" or not item.get("title"):
                continue
            item_id = item.get("id")
            items.append({
                "id": item_id,
                "title": item.get("title"),
                "url": item.get("url") or f"https://news.ycombinator.com/item?id={item_id}",
                "discussion_url": f"https://news.ycombinator.com/item?id={item_id}",
                "score": item.get("score"),
                "comments": item.get("descendants", 0),
                "published_unix": item.get("time"),
            })
    order = {item_id: index for index, item_id in enumerate(selected_ids)}
    items.sort(key=lambda item: order.get(item["id"], limit))
    if len(items) < 20:
        raise ValueError("too few valid HN stories")
    return {
        "status": "available",
        "checked_at": NOW.isoformat(timespec="seconds"),
        "source": "Hacker News official API",
        "front_page_url": "https://news.ycombinator.com/",
        "candidates": items,
    }


def product_context() -> dict:
    snapshot = read_json(PRODUCT_STATE / "catalog.json")
    baseline = snapshot.get("products", {}) if isinstance(snapshot.get("products"), dict) else {}
    fetch_error = None
    try:
        from inflatableworld_watch import fetch_catalog

        products = fetch_catalog()
    except Exception as exc:
        products = baseline
        fetch_error = type(exc).__name__
    available = sum(item.get("status") == "in_stock" for item in products.values())
    unavailable = sum(item.get("status") == "out_of_stock" for item in products.values())
    events = history_for_date(PRODUCT_STATE / "history.jsonl", REPORT_DATE)
    reports = "\n".join(str(event.get("report", "")) for event in events)
    added = set(products) - set(baseline)
    removed = set(baseline) - set(products)
    availability_changed = {
        product_id
        for product_id in set(baseline) & set(products)
        if baseline[product_id].get("status") != products[product_id].get("status")
    }
    other_changed = {
        product_id
        for product_id in set(baseline) & set(products)
        if any(baseline[product_id].get(field) != products[product_id].get(field) for field in ("name", "price", "currency"))
    }

    def section_count(heading: str) -> int:
        if heading not in reports:
            return 0
        section = reports.split(heading, 1)[1].split("\n\n", 1)[0]
        return len(re.findall(r"(?m)^- ", section))

    return {
        "live_checked_at": NOW.isoformat(timespec="seconds") if fetch_error is None else None,
        "baseline_checked_at": snapshot.get("checked_at"),
        "live_fetch_error": fetch_error,
        "total": len(products),
        "available": available,
        "unavailable": unavailable,
        "events_count": len(events),
        "changes_on_report_date": {
            "added_count": section_count("*Productos nuevos*"),
            "removed_count": section_count("*Productos retirados del catálogo*"),
            "availability_change_count": section_count("*Cambios de disponibilidad*"),
            "other_change_count": section_count("*Otros cambios*"),
        },
        "changes_since_last_monitor": {
            "added_count": len(added),
            "removed_count": len(removed),
            "availability_change_count": len(availability_changed),
            "other_change_count": len(other_changed),
        },
    }


try:
    weather = fetch_weather()
except Exception as exc:
    weather = {"location": "Zapopan, Jalisco", "error": f"weather unavailable: {type(exc).__name__}"}

try:
    hacker_news = fetch_hacker_news()
except Exception as exc:
    hacker_news = {"status": "unavailable", "reason": type(exc).__name__}

context = {
    "generated_at": NOW.isoformat(timespec="seconds"),
    "timezone": "America/Mexico_City",
    "operations_report_date": REPORT_DATE,
    "weather_now_and_today": weather,
    "hacker_news_front_page": hacker_news,
    "calendar_today": collect_calendar_context(NOW.date()),
    "linkedin_previous_day_source_context": linkedin_source_context(REPORT_DATE),
    "health_previous_day": health_context(REPORT_DATE),
    "life_previous_day": collect_life_context(REPORT_DATE, "morning"),
    "email_topics_previous_day": collect_mail_context(REPORT_DATE),
    "product_catalog": product_context(),
    "speech_constraints": {
        "opening_exact": "Buenos días, Diego.",
        "target_device_exact": "DIEGO ALEXA",
        "language": "es-MX",
        "target_duration_seconds": "150-180",
        "maximum_characters": 2800,
        "delivery": "two consecutive Alexa messages of at most 1400 characters each, split at a sentence boundary",
        "catalog_naming_rule": "Never say the internal catalog, company, website, or project name; report only product counts and change types.",
    },
}
print("ALEXA MORNING EXECUTIVE BRIEF SOURCE CONTEXT")
print(json.dumps(context, ensure_ascii=False, indent=2))
