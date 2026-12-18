#!/usr/bin/env python3
"""Collect date-scoped evidence for Diego's 21:10 Alexa executive recap.

Source: ~/proyectos/diego-os/deploy/hermes/alexa_evening_context.py (copied to ~/.hermes/scripts/).
Since 2026-11-26 it carries the full life context (exact finances, apps, sleep timing, routine)
from life_brief_context.py instead of the aggregate finance KPIs and the short Tivra summary.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, time, timedelta, timezone
from pathlib import Path
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo

from proton_mail_brief_context import collect_mail_context
from google_calendar_brief_context import collect_calendar_context
from life_brief_context import collect_life_context

TZ = ZoneInfo("America/Mexico_City")
HOME = Path.home()
HERMES_DB = HOME / ".hermes" / "state.db"
HERMES_HOME = HOME / ".hermes"
PRODUCT_STATE = HERMES_HOME / "state" / "inflatableworld"
MAX_HERMES_CHARS = 26000
HEALTH_PROJECT = HOME / "proyectos" / "google-health-kpis"


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def jsonl_for_day(path: Path, day: str, field: str = "detected_at") -> list[dict]:
    rows: list[dict] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return rows
    for line in lines:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict) and str(item.get(field, "")).startswith(day):
            rows.append(item)
    return rows


def clean_message(text: str, limit: int = 1200) -> str:
    text = re.sub(r"\[PRIOR CONTEXT.*?END OF CONTEXT SUMMARY.*?---", "", text, flags=re.S)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    return text if len(text) <= limit else text[:limit].rstrip() + "…"


def hermes_day_context(day: str) -> str:
    if not HERMES_DB.exists():
        return "[Hermes session database unavailable]"
    local_date = datetime.strptime(day, "%Y-%m-%d").date()
    start = datetime.combine(local_date, time.min, TZ).astimezone(timezone.utc).timestamp()
    end = datetime.combine(local_date, time.max, TZ).astimezone(timezone.utc).timestamp()
    connection = sqlite3.connect(f"file:{HERMES_DB}?mode=ro", uri=True)
    try:
        rows = connection.execute(
            """
            SELECT m.session_id, s.source, COALESCE(s.title, ''), m.role, m.content, m.timestamp
            FROM messages m
            JOIN sessions s ON s.id = m.session_id
            WHERE m.timestamp BETWEEN ? AND ?
              AND m.role IN ('user', 'assistant')
              AND m.content IS NOT NULL
              AND trim(m.content) != ''
              AND s.parent_session_id IS NULL
            ORDER BY m.timestamp, m.id
            """,
            (start, end),
        ).fetchall()
    finally:
        connection.close()
    if not rows:
        return "[No Hermes messages found for date]"

    session_numbers: dict[str, int] = {}
    output: list[str] = []
    total = 0
    truncated = False
    for session_id, source, title, role, content, stamp in rows:
        if session_id not in session_numbers:
            session_numbers[session_id] = len(session_numbers) + 1
            heading = f"\n--- Hermes session {session_numbers[session_id]} · {source} · {title or 'sin título'} ---"
            output.append(heading)
            total += len(heading)
        text = clean_message(str(content))
        if not text:
            continue
        local = datetime.fromtimestamp(float(stamp), timezone.utc).astimezone(TZ)
        label = "Diego" if role == "user" else "Hermes"
        line = f"[{local.strftime('%H:%M')} {label}] {text}"
        if total + len(line) + 1 > MAX_HERMES_CHARS:
            truncated = True
            break
        output.append(line)
        total += len(line) + 1
    if truncated:
        output.append("[Hermes excerpts bounded by context limit]")
    return "\n".join(output)


def linkedin_context(day: str) -> str:
    try:
        from linkedin_daily_context import collect_context
        return collect_context(day)
    except Exception as exc:
        return f"[LinkedIn sources unavailable: {type(exc).__name__}]"


def health_context(day: str) -> dict:
    try:
        sys.path.insert(0, str(HEALTH_PROJECT))
        from brief_context import collect_health_context

        return collect_health_context(day)
    except Exception as exc:
        return {"status": "unavailable", "reason": type(exc).__name__}


def product_context(day: str) -> dict:
    snapshot = read_json(PRODUCT_STATE / "catalog.json")
    products = snapshot.get("products", {}) if isinstance(snapshot.get("products"), dict) else {}
    return {
        "baseline_checked_at": snapshot.get("checked_at"),
        "total": len(products),
        "available": sum(x.get("status") == "in_stock" for x in products.values()),
        "unavailable": sum(x.get("status") == "out_of_stock" for x in products.values()),
        "events_today": jsonl_for_day(PRODUCT_STATE / "history.jsonl", day),
    }


def fetch_hacker_news(limit: int = 30) -> dict:
    """Fetch current HN front-page candidates from the official API."""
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
        "checked_at": datetime.now(TZ).isoformat(timespec="seconds"),
        "source": "Hacker News official API",
        "front_page_url": "https://news.ycombinator.com/",
        "candidates": items,
    }


def collect(day: str) -> str:
    now = datetime.now(TZ)
    try:
        hacker_news = fetch_hacker_news()
    except Exception as exc:
        hacker_news = {"status": "unavailable", "reason": type(exc).__name__}
    context = {
        "generated_at": now.isoformat(timespec="seconds"),
        "report_date": day,
        "timezone": "America/Mexico_City",
        "coverage_cutoff": now.isoformat(timespec="minutes"),
        "calendar_tomorrow": collect_calendar_context(now.date() + timedelta(days=1)),
        "google_health_fitbit": health_context(day),
        "life_today": collect_life_context(day, "evening"),
        "email_topics_today": collect_mail_context(day),
        "hacker_news_front_page": hacker_news,
        "product_monitor": product_context(day),
        "speech_contract": {
            "target_exact": "DIEGO ALEXA",
            "language": "es-MX",
            "length_characters": "1800-2800 (two consecutive Alexa messages of at most 1400 each, split at a sentence)",
            "style": "fresh executive narrative; no fixed template",
            "must_include": "the most important items of this date, weighted by real impact (LinkedIn only if material)",
            "disclosure": "exact money figures, account and card names, merchants, apps, domains and times are allowed (Diego asked for them)",
            "privacy": "never speak secrets, credentials, OTPs, internal paths, session IDs, product-site name, or implementation identifiers",
        },
    }
    return "\n".join([
        "ALEXA EVENING EXECUTIVE RECAP SOURCE CONTEXT",
        json.dumps(context, ensure_ascii=False, indent=2),
        "\n=== ALL ROOT HERMES CONVERSATIONS FOR DATE (SUPPLEMENTARY) ===",
        hermes_day_context(day),
        "\n=== LINKEDIN DURABLE RECORDS + ALL DATE-MATCHED CLAUDE TRANSCRIPTS ===",
        linkedin_context(day),
    ])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--date")
    args = parser.parse_args()
    day = args.date or datetime.now(TZ).date().isoformat()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
        parser.error("--date must use YYYY-MM-DD")
    print(collect(day))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
