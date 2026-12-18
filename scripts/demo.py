#!/usr/bin/env python3
"""Run the Diego OS dashboard against a throwaway Postgres full of SYNTHETIC data.

    python scripts/demo.py            # serves http://127.0.0.1:18794/os/ until Ctrl-C

What it does:
1. Starts `postgres:16` with podman (or docker) on a random loopback port, data on tmpfs.
2. Creates the three roles (dos_owner / dos_writer / dos_reader) and runs the real migrations.
3. Seeds ~10 weeks of invented health, sleep, workout and finance events (seeded RNG: same data every run).
4. Serves the real read-only API + UI with a random bearer token, which it prints once.

Nothing here touches 1Password, real adapters or real data. Stopping the script removes the container.
"""

from __future__ import annotations

import argparse
import os
import random
import secrets
import shutil
import socket
import subprocess
import sys
import time
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

import psycopg
from psycopg import sql

IMAGE = "docker.io/library/postgres:16"
DAYS = 75

CATEGORIES = [  # (name, category_type, typical amount in MXN, weekly frequency)
    ("Supermercado", "expense", 850, 2.0),
    ("Restaurantes", "expense", 320, 2.5),
    ("Transporte", "expense", 120, 4.0),
    ("Suscripciones", "expense", 199, 0.5),
    ("Salud", "expense", 450, 0.3),
    ("Educación", "expense", 1200, 0.15),
    ("Hogar", "expense", 600, 0.4),
]


def _engine() -> str:
    for name in ("podman", "docker"):
        if shutil.which(name):
            return name
    sys.exit("demo needs podman or docker")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_postgres(engine: str) -> tuple[str, str]:
    port, password = _free_port(), secrets.token_hex(16)
    name = f"diego-os-demo-{secrets.token_hex(4)}"
    subprocess.run([engine, "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:5432",
                    "-e", f"POSTGRES_PASSWORD={password}", "--tmpfs", "/var/lib/postgresql/data", IMAGE],
                   check=True, capture_output=True)
    dsn = f"postgresql://postgres:{password}@127.0.0.1:{port}/postgres"
    deadline = time.time() + 60
    while True:
        try:
            with psycopg.connect(dsn, connect_timeout=2) as conn:
                conn.execute("SELECT 1")
            return name, dsn
        except psycopg.OperationalError:
            if time.time() > deadline:
                raise
            time.sleep(0.5)


def create_database(admin_dsn: str) -> dict[str, str]:
    from diego_os import db

    base = psycopg.conninfo.conninfo_to_dict(admin_dsn)
    passwords = {role: secrets.token_hex(12) for role in db.ROLES}
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        for role in db.ROLES:
            conn.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(passwords[role])))
        conn.execute("CREATE DATABASE diego_os OWNER dos_owner")
    admin_db = psycopg.conninfo.make_conninfo(**{**base, "dbname": "diego_os"})
    with psycopg.connect(admin_db, autocommit=True) as conn:
        conn.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        conn.execute("GRANT USAGE ON SCHEMA public TO dos_writer, dos_reader")
        conn.execute("GRANT ALL ON SCHEMA public TO dos_owner")
    dsns = {role: psycopg.conninfo.make_conninfo(**{**base, "dbname": "diego_os", "user": role,
                                                   "password": passwords[role]}) for role in db.ROLES}
    for role, value in dsns.items():
        os.environ[f"DIEGO_OS_DSN_{role.upper()}"] = value
    with psycopg.connect(dsns["dos_owner"]) as conn:
        db.migrate(conn)
    return dsns


def synthetic_events(today: date) -> list:
    from diego_os import config
    from diego_os.adapters.base import Event
    from diego_os.adapters.fitbit import day_start

    rng = random.Random(20261217)
    tz = config.TZ
    events: list[Event] = []
    for i in range(DAYS, 0, -1):
        d = today - timedelta(days=i)
        weekend = d.weekday() >= 5
        if rng.random() < 0.05:          # a few days with no sync at all: absent, never zero
            continue
        steps = int(rng.gauss(6500 if weekend else 9200, 1800))
        events.append(Event("fitbit", "salud", "steps_day", d.isoformat(), day_start(d), {"steps": max(steps, 800)}))
        events.append(Event("fitbit", "salud", "activity_day", d.isoformat(), day_start(d),
                            {"active_zone_minutes": max(0, int(rng.gauss(32, 14)))}))
        events.append(Event("fitbit", "salud", "resting_hr", d.isoformat(), day_start(d),
                            {"bpm": int(rng.gauss(61, 1.6))}))
        bed = datetime.combine(d - timedelta(days=1), datetime.min.time(), tzinfo=tz) + timedelta(
            hours=23, minutes=int(rng.gauss(20 if not weekend else 55, 25)))
        asleep = int(rng.gauss(405 if not weekend else 440, 35))
        wake = bed + timedelta(minutes=asleep + int(rng.gauss(28, 8)))
        events.append(Event("fitbit", "salud", "sleep_session", f"sleep-{d}", bed.astimezone(UTC), {
            "wake_date": d.isoformat(), "nap": False, "minutes_asleep": asleep,
            "start_local": bed.isoformat(timespec="seconds"), "end_local": wake.isoformat(timespec="seconds")}))
        if d.weekday() in (0, 2, 4) and rng.random() < 0.85:
            start = datetime.combine(d, datetime.min.time(), tzinfo=tz) + timedelta(hours=7, minutes=10)
            events.append(Event("fitbit", "salud", "workout", f"wk-{d}", start.astimezone(UTC), {
                "exercise_type": "WEIGHTLIFTING", "display_name": "Pesas",
                "duration_seconds": int(rng.gauss(3300, 400)), "avg_hr_bpm": int(rng.gauss(118, 6))}))
        elif d.weekday() == 5 and rng.random() < 0.7:
            start = datetime.combine(d, datetime.min.time(), tzinfo=tz) + timedelta(hours=8)
            events.append(Event("fitbit", "salud", "workout", f"run-{d}", start.astimezone(UTC), {
                "exercise_type": "RUNNING", "display_name": "Carrera",
                "duration_seconds": int(rng.gauss(2100, 300)), "avg_hr_bpm": int(rng.gauss(152, 5))}))

    # finance: ~6 months, signed cents, Diego Money category types (transfers do not count as spending)
    n = 0
    for i in range(185, 0, -1):
        d = today - timedelta(days=i)
        ts = datetime.combine(d, datetime.min.time(), tzinfo=tz) + timedelta(hours=13)
        if d.day == 15 or d.day == 30:
            n += 1
            events.append(Event("diego_money", "finanzas", "transaction", f"txn-{n}", ts.astimezone(UTC), {
                "amount_minor": 1_850_000, "currency": "MXN", "category": "Nómina", "category_type": "income",
                "description": "Nómina (sintética)"}))
        if d.day == 16:
            n += 1
            events.append(Event("diego_money", "finanzas", "transaction", f"txn-{n}", ts.astimezone(UTC), {
                "amount_minor": -500_000, "currency": "MXN", "category": "Inversión", "category_type": "investment",
                "description": "Aportación mensual (sintética)"}))
        for name, kind, amount, weekly in CATEGORIES:
            if rng.random() < weekly / 7:
                n += 1
                value = max(30, rng.gauss(amount, amount * 0.35))
                events.append(Event("diego_money", "finanzas", "transaction", f"txn-{n}", ts.astimezone(UTC), {
                    "amount_minor": -int(value * 100), "currency": "MXN", "category": name, "category_type": kind,
                    "description": f"{name} (sintético)"}))
    return events


def seed(today: date) -> int:
    from diego_os import card, db
    from diego_os.adapters.base import RunStats, upsert_events

    events = synthetic_events(today)
    with db.connect("dos_writer") as conn, conn.transaction():
        upsert_events(conn, events, RunStats(), {"adapter": "demo"})
        conn.execute("UPDATE sources SET status = 'ok', last_attempt_at = now(), "
                     "last_success_at = now() - interval '2 hours', last_event_ts = now() - interval '1 day' "
                     "WHERE source IN ('fitbit', 'diego_money')")
    with db.connect("dos_writer") as conn:
        card.save(conn, card.build(conn, card.Month.previous(today)))
    return len(events)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=18794)
    parser.add_argument("--token", help="bearer token to use (default: random, printed once)")
    args = parser.parse_args()

    import uvicorn

    from diego_os import api, config, db

    engine = _engine()
    print(f"starting {IMAGE} with {engine} …", flush=True)
    name, admin = start_postgres(engine)
    try:
        create_database(admin)
        today = datetime.now(config.TZ).date()
        print(f"seeded {seed(today)} synthetic events", flush=True)
        token = args.token or secrets.token_urlsafe(32)
        app = api.create_app(token=token, reader_conninfo=db.conninfo("dos_reader"))
        print(f"\n  dashboard: http://127.0.0.1:{args.port}/os/\n  token:     {token}\n\nCtrl-C to stop.",
              flush=True)
        uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning", access_log=False)
    finally:
        subprocess.run([engine, "stop", "-t", "2", name], capture_output=True, check=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
