#!/usr/bin/env python3
"""Run the Diego OS dashboard against a throwaway Postgres full of SYNTHETIC data.

    python scripts/demo.py            # serves http://127.0.0.1:18994/os/ until Ctrl-C

What it does:
1. Starts `postgres:16` with podman (or docker) on a random loopback port, data on tmpfs.
2. Creates the three roles (dos_owner / dos_writer / dos_reader) and runs the real migrations.
3. Seeds ~10 weeks of invented events for every view: health, sleep, workouts, finance, debt, budgets, brushing,
   desk energy, Tenaz, UAG, routine, Career Ops, LinkedIn and the WhatsApp bot (seeded RNG: same data every run).
4. Serves the real read-only API + UI with a random bearer token, which it prints once.

Live reads (/api/live/*) normally go through the gateway to Kasa, Smart Life, Alexa, Oral-B, Diego Money and
Hermes. Here a small in-process fake answers them with invented payloads of the same shape. Presence reads a
fake presence.json; Places gets an empty store, so it shows its unlock screen.

Nothing here touches 1Password, real adapters, the real gateway or real data. Stopping the script removes the
container and the temporary folder.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import defaultdict
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

import psycopg
from psycopg import sql

IMAGE = "docker.io/library/postgres:16"
DAYS = 75
SEED = 20261217

# (name, typical amount in MXN, weekly frequency, invented merchants, account)
CATEGORIES = [
    ("Groceries", 850, 2.0, ["Green Basket Market", "Corner Grocer", "FreshCo"], "Everyday debit"),
    ("Restaurants", 320, 2.5, ["Taqueria Sol", "Noodle Bar 22", "The Daily Grind"], "Blue card"),
    ("Transport", 120, 4.0, ["Metro card top-up", "RideNow trip", "Fuel station 14"], "Everyday debit"),
    ("Subscriptions", 199, 0.5, ["StreamBox", "CloudDrive 2 TB", "Music Plus"], "Blue card"),
    ("Health", 450, 0.3, ["Pharmacy Plus", "Dental check-up"], "Travel card"),
    ("Education", 1200, 0.15, ["Online course", "Textbooks"], "Travel card"),
    ("Home", 600, 0.4, ["Hardware store", "Electricity bill", "Internet bill"], "Everyday debit"),
]
# Kasa HS300 outlet names as the UI knows them (web/src/views/Home.tsx); "Alexa" is the Echo, kept apart.
OUTLETS = ("Mac", "Monitor", "Bocinas", "Celular", "Plug 6", "Alexa")
IN_USE_W = {"Monitor": 10.0, "Bocinas": 9.5, "Mac": 15.0}
CARDS = (  # account_id, name, limit (MXN), closing day
    ("acc-blue", "Blue card", 45_000, 24),
    ("acc-travel", "Travel card", 30_000, 10),
)
COMPANIES = ["Northwind Labs", "Bluefin Analytics", "Harbor Health", "Lumen Robotics", "Quarry Data", "Pinecone Studio",
             "Atlas Freight", "Copperleaf Bank", "Driftwood Games", "Meadow Energy", "Orbit Payments", "Sable Security",
             "Tidewater Media", "Juniper Cloud", "Kestrel Mobility", "Larkspur AI"]
COURSES = ["Software Engineering II", "Databases", "Linear Algebra", "Technical Writing"]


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


def month_key(d: date, back: int = 0) -> str:
    index = d.year * 12 + d.month - 1 - back
    return f"{index // 12:04d}-{index % 12 + 1:02d}"


class Demo:
    """Every invented number, built once: the Postgres events and what the fake gateway answers."""

    def __init__(self, now: datetime):
        from diego_os import config

        self.tz = config.TZ
        self.now = now.astimezone(self.tz)
        self.today = self.now.date()
        self.rng = random.Random(SEED)
        self.events: list = []
        self.transactions: list[tuple[date, str, str, int]] = []   # (day, category, kind, signed cents)
        self.desk_today: dict[str, float] = defaultdict(float)
        self.on_today: dict[str, float] = defaultdict(float)

    # ---- helpers ----
    def at(self, d: date, hour: int, minute: int = 0) -> datetime:
        return datetime(d.year, d.month, d.day, tzinfo=self.tz) + timedelta(hours=hour, minutes=minute)

    def add(self, source: str, domain: str, etype: str, source_id: str, ts: datetime, data: dict[str, Any]) -> None:
        from diego_os.adapters.base import Event

        self.events.append(Event(source, domain, etype, source_id, ts.astimezone(UTC), data))

    def days(self, n: int = DAYS, include_today: bool = True) -> list[date]:
        start = 0 if include_today else 1
        return [self.today - timedelta(days=i) for i in range(n, start - 1, -1)]

    # ---- Postgres events ----
    def build(self) -> list:
        for part in (self.health, self.finance, self.balances, self.brushing, self.desk, self.tenaz, self.uag,
                     self.routine, self.career, self.social):
            part()
        return self.events

    def health(self) -> None:
        from diego_os.adapters.fitbit import day_start

        rng = self.rng
        for d in self.days():
            weekend = d.weekday() >= 5
            if d != self.today and rng.random() < 0.05:   # a few days with no sync at all: absent, never zero
                continue
            share = min(1.0, (self.now.hour + self.now.minute / 60) / 21) if d == self.today else 1.0
            steps = int(max(800, rng.gauss(6500 if weekend else 9200, 1800)) * share)
            self.add("fitbit", "salud", "steps_day", d.isoformat(), day_start(d), {"steps": steps})
            self.add("fitbit", "salud", "activity_day", d.isoformat(), day_start(d),
                     {"active_zone_minutes": max(0, int(rng.gauss(32, 14) * share))})
            self.add("fitbit", "salud", "resting_hr", d.isoformat(), day_start(d), {"bpm": int(rng.gauss(61, 1.6))})
            bed = self.at(d - timedelta(days=1), 23, int(rng.gauss(20 if not weekend else 55, 25)))
            asleep = int(rng.gauss(405 if not weekend else 440, 35))
            wake = bed + timedelta(minutes=asleep + int(rng.gauss(28, 8)))
            self.add("fitbit", "salud", "sleep_session", f"sleep-{d}", bed, {
                "wake_date": d.isoformat(), "nap": False, "minutes_asleep": asleep,
                "start_local": bed.isoformat(timespec="seconds"), "end_local": wake.isoformat(timespec="seconds")})
            if d == self.today:
                continue
            if d.weekday() in (0, 2, 4) and rng.random() < 0.85:
                self.add("fitbit", "salud", "workout", f"wk-{d}", self.at(d, 7, 10), {
                    "exercise_type": "WEIGHTLIFTING", "display_name": "Weights",
                    "duration_seconds": int(rng.gauss(3300, 400)), "avg_hr_bpm": int(rng.gauss(118, 6))})
            elif d.weekday() == 5 and rng.random() < 0.7:
                self.add("fitbit", "salud", "workout", f"run-{d}", self.at(d, 8), {
                    "exercise_type": "RUNNING", "display_name": "Run",
                    "duration_seconds": int(rng.gauss(2100, 300)), "avg_hr_bpm": int(rng.gauss(152, 5))})
            elif d.weekday() == 6 and rng.random() < 0.5:
                self.add("fitbit", "salud", "workout", f"walk-{d}", self.at(d, 18), {
                    "exercise_type": "WALKING", "display_name": "Walk",
                    "duration_seconds": int(rng.gauss(2700, 400)), "avg_hr_bpm": int(rng.gauss(98, 5))})

    def _txn(self, n: int, ts: datetime, amount: int, category: str, kind: str, description: str,
             account: str) -> None:
        self.add("diego_money", "finanzas", "transaction", f"txn-{n}", ts, {
            "amount_minor": amount, "currency": "MXN", "category": category, "category_type": kind,
            "description": description, "account": account})
        self.transactions.append((ts.astimezone(self.tz).date(), category, kind, amount))

    def finance(self) -> None:
        """~6 months of transactions, signed cents, Diego Money category types (transfers are not spending)."""
        rng, n = self.rng, 0
        for i in range(185, 0, -1):   # the last import was yesterday
            d = self.today - timedelta(days=i)
            if d.day in (15, 30) or (d.month == 2 and d.day == 28):
                n += 1
                self._txn(n, self.at(d, 9), 1_850_000, "Payroll", "income", "Payroll · Acme Studio", "Everyday debit")
            if d.day == 22 and rng.random() < 0.7:
                n += 1
                self._txn(n, self.at(d, 12), int(rng.uniform(2_500, 9_000)) * 100, "Freelance", "income",
                          "Side project · Bluefin Analytics", "Everyday debit")
            if d.day == 16:
                n += 1
                self._txn(n, self.at(d, 10), -500_000, "Investments", "investment",
                          "Monthly contribution · index fund", "Everyday debit")
            if d.day == 5:
                for _account_id, name, _limit, _closing in CARDS:
                    n += 1
                    self._txn(n, self.at(d, 11), -int(rng.uniform(6_000, 11_000)) * 100, "Card payment", "transfer",
                              f"Payment to {name}", "Everyday debit")
            if d.day == 1:
                n += 1
                self._txn(n, self.at(d, 8), -620_000, "Rent", "expense", "Rent · Elm Street flat", "Everyday debit")
            for name, amount, weekly, merchants, account in CATEGORIES:
                if rng.random() < weekly / 7:
                    n += 1
                    value = max(30, rng.gauss(amount, amount * 0.35))
                    self._txn(n, self.at(d, rng.randint(8, 21), rng.randint(0, 59)), -int(value * 100), name,
                              "expense", rng.choice(merchants), account)

    def balances(self) -> None:
        """Daily Diego Money snapshot: card balances, card statements, a loan, coverage and budgets."""
        rng = self.rng
        loan = 18_400_000
        cards = {aid: rng.uniform(9_000, 14_000) for aid, *_ in CARDS}
        for d in self.days(90):
            ts = self.at(d, 7, 5)
            if d.day == 1:
                loan -= 290_000
            for aid, name, limit, closing in CARDS:
                cards[aid] = cards[aid] * 0.35 if d.day == 5 else cards[aid] + max(0, rng.gauss(260, 180))
                debt = int(cards[aid] * 100)
                self.add("diego_money_balances", "finanzas", "balance_snapshot", f"{aid}-{d}", ts, {
                    "account_id": aid, "account": name, "type": "credit_card", "currency": "MXN",
                    "balance_minor": -debt})
                used = int(debt * rng.uniform(1.01, 1.06))
                closing_day = d.replace(day=closing)
                next_closing = closing_day if closing_day > d else (closing_day + timedelta(days=31)).replace(day=closing)
                self.add("diego_money_balances", "finanzas", "card_statement", f"st-{aid}-{d}", ts, {
                    "account_id": aid, "account": name, "currency": "MXN", "limit_minor": limit * 100,
                    "used_minor": used, "available_minor": limit * 100 - used,
                    "statement_amount_minor": int(debt * 0.8), "pending_to_pay_minor": int(debt * 0.55),
                    "payment_due_date": (next_closing - timedelta(days=11)).isoformat(),
                    "next_closing_date": next_closing.isoformat()})
            self.add("diego_money_balances", "finanzas", "loan_balance", f"acc-car-{d}", ts, {
                "account_id": "acc-car", "account": "Car loan", "currency": "MXN", "balance_minor": loan})
            self.add("diego_money_balances", "finanzas", "balance_coverage", f"cov-{d}", ts, {"without_balance": []})
            if (self.today - d).days < 7:
                spent = {b: 0 for b in ("Groceries", "Eating out", "Transport", "Fun", "Everything else")}
                for day, category, kind, amount in self.transactions:
                    if kind == "expense" and day.month == d.month and day.year == d.year and day <= d:
                        key = {"Groceries": "Groceries", "Restaurants": "Eating out", "Transport": "Transport",
                               "Subscriptions": "Fun"}.get(category, "Everything else")
                        spent[key] -= amount
                for budget, allocated in (("Groceries", 4_200), ("Eating out", 2_200), ("Transport", 1_800),
                                          ("Fun", 900), ("Everything else", 9_000)):
                    self.add("diego_money_balances", "finanzas", "budget_status", f"b-{budget}-{d}", ts, {
                        "budget": budget, "allocated_minor": allocated * 100, "spent_minor": spent[budget],
                        "remaining_minor": allocated * 100 - spent[budget], "is_catch_all": budget == "Everything else",
                        "period_end": (d.replace(day=28) + timedelta(days=4)).replace(day=1).isoformat()})

    def brushing(self) -> None:
        rng = self.rng
        for d in self.days(90):
            if d == self.today:
                if self.now.hour < 8:
                    continue
                sessions = [(7, rng.randint(15, 40))]
            elif rng.random() < 0.04:
                continue
            else:
                sessions = [(7, rng.randint(10, 45)), (22, rng.randint(5, 50))]
                if rng.random() < 0.15:
                    sessions.insert(1, (14, rng.randint(0, 50)))
            secs = [int(rng.gauss(128, 14)) for _ in sessions]
            self.add("oralb", "salud", "brushing_day", d.isoformat(), self.at(d, 12), {
                "sessions": len(sessions), "guided_sessions": sum(rng.random() < 0.6 for _ in sessions),
                "avg_seconds": round(sum(secs) / len(secs)),
                "first_start_local": f"{sessions[0][0]:02d}:{sessions[0][1]:02d}",
                "last_start_local": f"{sessions[-1][0]:02d}:{sessions[-1][1]:02d}"})

    def desk_plan(self, d: date) -> set[int]:
        """Hours at the desk that day: a different start, lunch and finish every day (same RNG seed per day)."""
        rng = random.Random(f"{SEED}-{d}")
        if d.weekday() >= 5:
            start = rng.randint(10, 13)
            hours = set(range(start, start + rng.randint(1, 4)))
            if rng.random() < 0.7:
                hours |= set(range(rng.randint(19, 21), 24))
            return hours
        start, lunch, end = rng.randint(8, 10), rng.randint(13, 15), rng.randint(18, 20)
        hours = set(range(start, end + 1)) - {lunch}
        if rng.random() < 0.6:
            hours |= set(range(rng.randint(21, 22), 24))
        return hours

    def desk_hour(self, d: date, h: int, busy: bool | None = None) -> dict[str, float]:
        """Wh per outlet in one hour: work at the desk, evenings, the phone charging overnight."""
        rng = self.rng
        busy = h in self.desk_plan(d) if busy is None else busy
        return {
            "Mac": round(rng.uniform(26, 60) if busy else rng.uniform(1.2, 2.0), 1),
            "Monitor": round(rng.uniform(21, 28) if busy and rng.random() < 0.85 else 0.4, 1),
            "Bocinas": round(rng.uniform(9.6, 12) if busy and rng.random() < 0.55 else 0.8, 1),
            "Celular": round(rng.uniform(4, 8) if h in (1, 2, 3) else 0.2, 1),
            "Plug 6": round(rng.uniform(7, 10) if 19 <= h <= 23 else 0.6, 1),
            "Alexa": round(rng.gauss(2.4, 0.15), 1),
        }

    def desk(self) -> None:
        from diego_os.adapters.fitbit import day_start

        for d in self.days(40):
            totals: dict[str, float] = defaultdict(float)
            on: dict[str, float] = defaultdict(float)
            last_hour = self.now.hour - 1 if d == self.today else 23
            for h in range(last_hour + 1):
                wh = self.desk_hour(d, h)
                for k, v in wh.items():
                    totals[k] += v
                for k, w in IN_USE_W.items():
                    if wh[k] > w:
                        on[k] += 1.0
                if (self.today - d).days <= 9:
                    desk = {k: v for k, v in wh.items() if k != "Alexa"}
                    self.add("kasa_energy", "hogar", "desk_power_hour", f"{d}T{h:02d}", self.at(d, h), {
                        "desk_wh": desk, "desk_total_wh": round(sum(desk.values()), 1), "echo_wh": wh["Alexa"],
                        "samples": 60})
            final = d != self.today
            self.add("kasa_energy", "hogar", "energy_day", d.isoformat(), day_start(d), {
                "outlets_wh": {k: round(v) for k, v in totals.items()}, "complete": final, "final": final})
            if final:
                self.add("kasa_energy", "hogar", "device_on_hours", d.isoformat(), day_start(d), {
                    "hours_in_use": {k: on.get(k, 0.0) for k in IN_USE_W}, "samples": 96, "expected_samples": 96})
            else:
                self.desk_today.update(totals)
                self.on_today.update(on)

    def tenaz(self) -> None:
        rng = self.rng
        mastered, n = 1420, 0
        for d in self.days():
            if d != self.today and rng.random() < 0.04:
                continue
            reviews = max(5, int(rng.gauss(42, 14))) if d != self.today else 18
            for i in range(reviews):
                n += 1
                start = self.at(d, 7, 30) if i < reviews // 2 or d == self.today else self.at(d, 21, 10)
                rating = rng.choices((1, 2, 3, 4), weights=(10, 15, 60, 15))[0]
                self.add("tenaz", "aprendizaje", "tenaz_review", f"rv-{n}", start + timedelta(seconds=20 * i), {
                    "rating": rating, "duration_ms": int(max(2500, rng.gauss(9000, 3000)))})
            mastered += rng.randint(0, 6)
            self.add("tenaz", "aprendizaje", "tenaz_snapshot", d.isoformat(), self.at(d, 23, 50), {
                "mastered_words": mastered, "vitality": round(min(95, max(40, rng.gauss(72, 6)))), "scales": 12,
                "stage": {"name": "Intermediate", "index": 3}, "verified_band": 4, "recovery_mode": False,
                "cards_by_state": {"new": 310 - mastered // 20, "learning": 38, "review": mastered, "relearning": 21}})

    def uag(self) -> None:
        rng = self.rng
        kinds = [("Lab {n}", False, 10), ("Quiz {n}", True, 20), ("Problem set {n}", False, 15), ("Essay draft {n}", False, 25)]
        aid = 0
        for cid, course in enumerate(COURSES, start=101):
            title, quiz, points = kinds[cid % len(kinds)]
            for n, offset in enumerate(range(-63, 22, 9), start=1):
                aid += 1
                due = self.at(self.today + timedelta(days=offset + cid % 4), 23, 59)
                key = {"course_id": cid, "assignment_id": aid}
                self.add("uag_canvas", "aprendizaje", "uag_deadline", f"dl-{aid}", due, {
                    **key, "course_label": course, "title": title.format(n=n), "due_at": due.astimezone(UTC).isoformat(),
                    "is_quiz": quiz, "points_possible": points, "workflow_state": "unsubmitted"})
                if due < self.now:
                    sub = due - timedelta(hours=rng.randint(2, 40))
                    self.add("uag_canvas", "aprendizaje", "uag_submission", f"sb-{aid}", sub, {
                        **key, "attempt": 1, "submitted_at": sub.astimezone(UTC).isoformat(), "late": False})
                    if due < self.now - timedelta(days=5):
                        self.add("uag_canvas", "aprendizaje", "uag_grade", f"gr-{aid}", due + timedelta(days=4), {
                            **key, "seq": 1, "score": round(points * min(1.0, rng.gauss(0.88, 0.08)), 1),
                            "points_possible": points})
        self.add("uag_canvas", "aprendizaje", "uag_sync_day", self.today.isoformat(), self.now - timedelta(hours=1), {
            "courses_seen": len(COURSES), "assignments_seen": aid, "grades_hidden": 0, "token_expires_in_days": 41})

    def routine(self) -> None:
        rng = self.rng
        for d in self.days():
            off = d.weekday() >= 5
            wake_at = self.at(d, 8, 30) if off else self.at(d, 6, 30)
            data: dict[str, Any] = {"date": d.isoformat(), "day_off": off, "wake_at": wake_at.isoformat()}
            if not off:
                minutes = round(max(1.0, rng.gauss(6, 3)), 1)
                data.update(confirmed_at=(wake_at + timedelta(minutes=minutes)).isoformat(timespec="seconds"),
                            minutes_to_confirm=minutes, confirmation_method="bathroom_qr", attempts=rng.randint(1, 3))
            self.add("smart_wake", "rutina", "wake", d.isoformat(), wake_at, data)
            evening = d - timedelta(days=1)
            late = evening.weekday() in (4, 5)
            bedtime = self.at(evening, 23, 59 if late else 15)
            self.add("bedroom_ops", "rutina", "bedroom_night", evening.isoformat(), bedtime, {
                "evening": evening.isoformat(), "wake_date": d.isoformat(), "bedtime": bedtime.isoformat(),
                "routine_start": (bedtime - timedelta(minutes=30)).isoformat(),
                "ac": {"ok": True, "power": "on", "mode": "cool", "setpoint": 23}, "humidifier": {"ok": True}})
            if d.weekday() < 4 and d <= self.today - timedelta(days=0 if self.now.hour >= 9 else 1):
                first = self.at(d, 7, rng.randint(40, 55))
                self.add("hidro", "rutina", "hidro_morning", d.isoformat(), first, {
                    "date": d.isoformat(), "office": True, "pump_on_requests": 2, "pump_on_ok": 2,
                    "first_on_at": first.isoformat(), "last_on_at": (first + timedelta(minutes=25)).isoformat(),
                    "pump_on_errors": [], "pump_off_result": "off_confirmed"})

    def career(self) -> None:
        rng = self.rng
        roles = ["Backend Engineer", "Data Engineer", "Platform Engineer", "Software Engineer", "ML Engineer"]
        statuses = ["evaluated"] * 14 + ["applied"] * 12 + ["responded"] * 4 + ["interview"] * 3 + ["offer"] * 1 \
            + ["rejected"] * 6 + ["discarded"] * 4 + ["skip"] * 4
        for number, status in enumerate(statuses, start=1):
            evaluated = self.today - timedelta(days=rng.randint(2, 110))
            company = COMPANIES[(number * 7) % len(COMPANIES)]
            data = {"number": number, "company": company, "role": rng.choice(roles), "status": status,
                    "score": round(min(5.0, max(1.0, rng.gauss(3.6, 0.6))), 1), "eval_date": evaluated.isoformat()}
            if status not in ("evaluated", "discarded", "skip"):
                data["applied_date"] = (evaluated + timedelta(days=1)).isoformat()
            self.add("career_ops", "carrera", "application", f"app-{number}", self.at(evaluated, 10), data)
            path = {"applied": ["evaluated", "applied"], "responded": ["evaluated", "applied", "responded"],
                    "interview": ["evaluated", "applied", "responded", "interview"],
                    "offer": ["evaluated", "applied", "responded", "interview", "offer"],
                    "rejected": ["evaluated", "applied", "rejected"], "discarded": ["evaluated", "discarded"]}.get(status)
            for step, (a, b) in enumerate(zip(path or [], (path or [])[1:], strict=False), start=1):
                when = min(self.today, evaluated + timedelta(days=4 * step))
                self.add("career_ops", "carrera", "status_change", f"chg-{number}-{step}", self.at(when, 12), {
                    "number": number, "company": company, "from_status": a, "to_status": b})

    def social(self) -> None:
        rng = self.rng
        followers = 1180
        for d in self.days(90):
            partial = d == self.today
            followers += rng.randint(0, 4)
            impressions = int(max(300, rng.gauss(1700 if d.weekday() < 5 else 900, 450)) * (0.4 if partial else 1))
            self.add("linkedin", "social", "linkedin_day", d.isoformat(), self.at(d, 23, 30), {
                "date": d.isoformat(), "partial_day": partial, "impressions": impressions,
                "interactions": int(impressions * rng.uniform(0.02, 0.05)), "followers": followers,
                "messages_inbound": rng.randint(0, 4), "targets": {"impressions": 1500},
                "output": {"comments_sent": rng.randint(2, 8), "thread_replies": rng.randint(0, 5),
                           "posts_published": int(rng.random() < 0.3), "dms_sent": rng.randint(0, 3),
                           "invites_sent": rng.randint(0, 5), "catchup_actions": rng.randint(0, 2)}})
            created = rng.randint(4, 14)
            approved = rng.randint(1, created)
            edited = rng.randint(0, created - approved)
            rejected = rng.randint(0, created - approved - edited)
            self.add("whatsapp_bot", "social", "whatsapp_bot_day", d.isoformat(), self.at(d, 23, 40), {
                "complete": not partial, "sent_auto": rng.randint(2, 9), "sent_approved": approved + edited,
                "sent_on_request": rng.randint(0, 3), "conversations": rng.randint(5, 16), "drafts_created": created,
                "drafts_approved": approved, "drafts_edited": edited, "drafts_rejected": rejected,
                "drafts_superseded": created - approved - edited - rejected, "skips": rng.randint(1, 6),
                "decisions": {"reply": rng.randint(6, 14), "hold": rng.randint(1, 4), "ignore": rng.randint(2, 7),
                              "error": int(rng.random() < 0.1)}})


# ---- live reads: a fake gateway with the same interface LiveHub uses ----------------------------------------------

class FakeGateway:
    """Stands in for gateway.Gateway: owns every tool, an always-sealed audit log, invented payloads."""

    def __init__(self, demo: Demo):
        self.demo = demo
        self.audit = SimpleNamespace(sealed=True)

    def owns(self, _tool: str) -> bool:
        return True

    async def ensure_discovered(self) -> None:
        return None

    def close(self) -> None:
        return None

    async def call_tool(self, tool: str, arguments: dict[str, Any], client: str = "") -> Any:
        payload = getattr(self, "_" + tool.replace(".", "__"))(arguments)
        return SimpleNamespace(structured_content=payload, content=[], is_error=False)

    # kasa
    def _kasa__realtime(self, _a: dict[str, Any]) -> dict[str, Any]:
        wh = self.demo.desk_hour(self.demo.today, self.demo.now.hour, busy=True)   # always at the desk
        return {"outlets": [{"outlet": k, "on": True, "power_w": round(v * self.demo.rng.uniform(0.9, 1.1), 1)}
                            for k, v in wh.items()]}

    def _kasa__day(self, a: dict[str, Any]) -> dict[str, Any]:
        return {"day": a["day"], "energy_wh": {k: round(v) for k, v in self.demo.desk_today.items()},
                "on_hours": dict(self.demo.on_today)}

    # smart life (the presence flag is never in the snapshot)
    def _smartlife__device_states(self, _a: dict[str, Any]) -> dict[str, Any]:
        return {"age_seconds": 140, "devices": [
            {"name": "Living room lamp", "category": "dj", "online": True, "status": {"switch": True}},
            {"name": "Hallway light", "category": "dj", "online": True, "status": {"switch": False}},
            {"name": "Bedroom AC", "category": "kt", "online": True,
             "status": {"switch": False, "temp_current": 24.5, "temp_set": 23, "mode": "cold"}},
            {"name": "Office AC", "category": "kt", "online": True,
             "status": {"switch": True, "temp_current": 25.5, "temp_set": 24, "mode": "cold"}},
            {"name": "Kitchen strip", "category": "pc", "online": True,
             "status": {"switch_1": True, "switch_2": False, "switch_3": True}},
            {"name": "Coffee maker", "category": "cz", "online": True, "status": {"switch": False, "cur_power": 0}},
            {"name": "Washer plug", "category": "cz", "online": True, "status": {"switch": True, "cur_power": 410}},
            {"name": "Front door camera", "category": "sp", "online": True, "status": None},
            {"name": "Garage gate", "category": "ckmkzq", "online": True, "status": None},
            {"name": "TV remote", "category": "wnykq", "online": True, "status": None},
        ]}

    def _smartlife__day(self, a: dict[str, Any]) -> dict[str, Any]:
        today = a["day"] == self.demo.today.isoformat()
        f = (self.demo.now.hour + self.demo.now.minute / 60) / 24 if today else 1.0
        return {"day": a["day"], "observed_hours": round(24 * f, 1), "devices": [
            {"name": "Living room lamp", "on_hours": {"switch": round(6.5 * f, 1)}},
            {"name": "Office AC", "on_hours": {"switch": round(7.2 * f, 1)}},
            {"name": "Bedroom AC", "on_hours": {"switch": round(8.0 * f, 1)}},
            {"name": "Kitchen strip", "on_hours": {"switch_1": round(23.5 * f, 1), "switch_3": round(4.0 * f, 1)}},
            {"name": "Washer plug", "on_hours": {"switch": round(1.5 * f, 1)}},
            {"name": "Hallway light", "on_hours": {"switch": round(3.1 * f, 1)}},
            {"name": "Coffee maker", "on_hours": {"switch": round(0.6 * f, 1)}},
        ]}

    # alexa
    def _alexa__get_bedroom_state(self, _a: dict[str, Any]) -> dict[str, Any]:
        return {"temperature": {"status": "ok", "celsius": 22.6}, "illuminance": {"status": "ok", "lux": 38},
                "motion": {"status": "ok", "detected": False},
                "light": {"power": {"status": "ok", "on": True}, "brightness": {"status": "ok", "percent": 40}}}

    def _alexa__get_all_sensor_data(self, a: dict[str, Any]) -> dict[str, Any]:
        return {"bedroom": self._alexa__get_bedroom_state(a)}

    # oral-b
    def _oralb__oralb_status(self, _a: dict[str, Any]) -> dict[str, Any]:
        d = self.demo
        return {"status": "ok", "session_count": 612, "latest_session_at": d.at(d.today, 7, 21).isoformat(),
                "last_sync": {"status": "ok", "completed_at": (d.now - timedelta(minutes=48)).isoformat()}}

    def _oralb__oralb_sessions(self, a: dict[str, Any]) -> dict[str, Any]:
        d, out = self.demo, []
        for back in range(5):
            day = d.today - timedelta(days=back)
            for hour, minute, mode, secs in ((22, 14, "DAILY_CLEAN", 131), (7, 21, "WHITENING", 124)):
                start = d.at(day, hour, minute)
                if start < d.now:
                    out.append({"start_at": start.isoformat(), "duration_seconds": secs - back, "mode": mode})
        return {"sessions": out[: a.get("limit", 25)]}

    # diego money (amounts in cents)
    def _month_totals(self, key: str) -> dict[str, int]:
        t = {"income": 0, "expense": 0, "investments": 0}
        for day, _cat, kind, amount in self.demo.transactions:
            if day.strftime("%Y-%m") == key:
                if kind == "income":
                    t["income"] += amount
                elif kind == "expense":
                    t["expense"] -= amount
                elif kind == "investment":
                    t["investments"] -= amount
        return t

    def _money__get_cashflow(self, _a: dict[str, Any]) -> dict[str, Any]:
        def summary(key: str, saved: int | None = None) -> dict[str, Any]:
            t = self._month_totals(key)
            net = t["income"] - t["expense"]
            savings = saved if saved is not None else max(0, net - t["investments"])
            rate = round(100 * savings / t["income"], 1) if t["income"] else None
            return {"income": t["income"], "expense": t["expense"], "net": net, "investments": t["investments"],
                    "savings": savings, "savings_rate": rate}
        # This month's savings = what the savings card shows (money.get_monthly_savings).
        saved = self._money__get_monthly_savings({})["saved"]
        return {"summary": {"current": summary(month_key(self.demo.today), saved),
                            "previous": summary(month_key(self.demo.today, 1))}}

    def _money__spending_by_category(self, _a: dict[str, Any]) -> dict[str, Any]:
        key, by = month_key(self.demo.today), defaultdict(int)
        for day, cat, kind, amount in self.demo.transactions:
            if kind == "expense" and day.strftime("%Y-%m") == key:
                by[cat] -= amount
        return {"categories": [{"category": {"name": c}, "amount": v} for c, v in by.items()]}

    def _money__get_net_worth(self, _a: dict[str, Any]) -> dict[str, Any]:
        accounts = {"acc-debit": "checking", "acc-savings": "savings", "acc-retire": "retirement",
                    "acc-blue": "credit_card", "acc-travel": "credit_card", "acc-car": "loan"}
        rows = []
        for back in range(11, -1, -1):
            k = 11 - back
            rows.append({"month": month_key(self.demo.today, back), "acc-debit": 2_400_000 + 90_000 * (k % 3),
                         "acc-savings": 6_000_000 + 520_000 * k, "acc-retire": 21_000_000 + 380_000 * k,
                         "acc-blue": -1_100_000 - 60_000 * (k % 4), "acc-travel": -700_000 - 45_000 * (k % 3),
                         "acc-car": -(21_600_000 - 290_000 * k)})
        net = [sum(v for kk, v in r.items() if kk != "month") for r in rows]
        return {"evolution": {"accounts": {k: {"type": t, "archived_at": None} for k, t in accounts.items()},
                              "data": rows},
                "current": {"current": net[-1], "previous": net[-2]}}

    def _money__get_credit_card_usage(self, _a: dict[str, Any]) -> dict[str, Any]:
        d, out = self.demo, []
        for i, (_aid, name, limit, closing) in enumerate(CARDS):
            start = d.today.replace(day=closing) + timedelta(days=1)
            if start > d.today:
                start = (start.replace(day=1) - timedelta(days=1)).replace(day=closing) + timedelta(days=1)
            used, daily, day = 0, [], start
            rng = random.Random(SEED + i)
            while day <= d.today:
                used += int(max(0, rng.gauss(420, 300)) * 100)
                daily.append({"date": day.isoformat(), "used": used})
                day += timedelta(days=1)
            out.append({"name": name, "limit": limit * 100, "used": used, "available": limit * 100 - used,
                        "period_from": start.isoformat(), "period_to": (start + timedelta(days=30)).isoformat(),
                        "daily": daily})
        return {"credit_cards": out}

    def _money__get_monthly_savings(self, _a: dict[str, Any]) -> dict[str, Any]:
        d = self.demo
        next_month = (d.today.replace(day=28) + timedelta(days=4)).replace(day=1)
        return {"saved": 640_000, "target": 1_000_000, "days_left": (next_month - d.today).days,
                "goals": [{"name": "Emergency fund"}, {"name": "Trip in spring"}]}

    # hermes (its wire format: Spanish field names, never shown as such)
    def _hermes__estado_hermes(self, _a: dict[str, Any]) -> dict[str, Any]:
        today = self.demo.today.isoformat()
        return {"health": {"api_server_8642": {"http": 200}, "webhook_8644": {"http": 200}},
                "recibos_alexa": {"manana": {"status": "accepted", "date": today}},
                "diego_money": {"datos": {"status": "ok", "age_days": 1}}, "incidentes_abiertos": []}

    def _hermes__listar_jobs(self, _a: dict[str, Any]) -> dict[str, Any]:
        d = self.demo
        today, yesterday = d.today, d.today - timedelta(days=1)
        monday = today - timedelta(days=today.weekday())
        weekday = today - timedelta(days=max(0, today.weekday() - 4)) if today.weekday() >= 5 else today
        half_hour = d.now.replace(minute=0 if d.now.minute < 30 else 30, second=0, microsecond=0)

        def at(day: date, hour: int, minute: int) -> str:
            return f"{day.isoformat()} {hour:02d}:{minute:02d}"
        rows = [("morning-brief", "sí", "0 7 * * *", at(today, 7, 0)),
                ("evening-brief", "sí", "30 21 * * *", at(yesterday, 21, 30)),
                ("money-digest", "sí", "0 9 * * 1", at(monday, 9, 0)),
                ("inbox-triage", "sí", "*/30 * * * *", half_hour.strftime("%Y-%m-%d %H:%M")),
                ("career-ops-scan", "sí", "0 10 * * 1-5", at(weekday, 10, 0)),
                ("linkedin-plan", "sí", "30 7 * * *", at(today, 7, 30)),
                ("linkedin-retro", "sí", "15 23 * * *", at(yesterday, 23, 15)),
                ("backup-check", "sí", "0 4 * * *", at(today, 4, 0)),
                ("old-weekly-report", "no", "0 18 * * 5", at(today - timedelta(days=80), 18, 0))]
        lines = ["nombre | activo | horario | ultima_corrida | estado | siguiente | error"]
        lines += [f"{n} | {a} | {s} | {last} | ok | - | -" for n, a, s, last in rows]
        return {"result": "\n".join(lines)}

    def _gateway_status(self, _a: dict[str, Any]) -> dict[str, Any]:
        tools = {"money": 11, "oralb": 4, "proton": 3, "hermes": 5, "alexa": 5, "teams": 9}
        return {"now": self.demo.now.isoformat(timespec="seconds"),
                "remotes": [{"namespace": ns, "enabled": True, "reachable": True,
                             "verified_tools": [f"tool_{i}" for i in range(n)]} for ns, n in tools.items()],
                "local": {"kasa": {"enabled": True, "tools": ["kasa.realtime", "kasa.day"]},
                          "smartlife": {"enabled": True, "tools": ["smartlife.device_states", "smartlife.day"]}},
                "audit": {"sealed": True}}


# ---- presence: a fake presence.json, kept fresh -------------------------------------------------------------------

def keep_presence(folder: Path, since: datetime, stop: threading.Event) -> None:
    from diego_os import config

    while True:
        doc = {"v": 1, "state": "casa", "known": "casa", "since": since.isoformat(timespec="minutes"),
               "sampled_at": datetime.now(config.TZ).isoformat(timespec="seconds"), "changed": False}
        tmp = folder / ".presence.json.tmp"
        tmp.write_text(json.dumps(doc))
        tmp.replace(folder / "presence.json")
        if stop.wait(120):
            return


def seed(demo: Demo) -> int:
    from diego_os import card, db
    from diego_os.adapters.base import RunStats, upsert_events

    events = demo.build()
    with db.connect("dos_writer") as conn, conn.transaction():
        upsert_events(conn, events, RunStats(), {"adapter": "demo"})
        # Every source enabled and fresh; Diego Money's last import was yesterday.
        conn.execute("UPDATE sources SET enabled = true, status = 'ok', last_attempt_at = now() - interval '6 minutes', "
                     "last_success_at = now() - interval '6 minutes', last_event_ts = now() - interval '1 hour'")
        conn.execute("UPDATE sources SET last_event_ts = now() - interval '1 day' WHERE source = 'diego_money'")
    with db.connect("dos_writer") as conn:
        card.save(conn, card.build(conn, card.Month.previous(demo.today)))
    return len(events)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=18994)
    parser.add_argument("--token", help="bearer token to use, 32+ characters (default: random, printed once)")
    args = parser.parse_args()

    import uvicorn

    from diego_os import api, config, db, location
    from diego_os.api_live import LiveHub

    engine = _engine()
    print(f"starting {IMAGE} with {engine} …", flush=True)
    name, admin = start_postgres(engine)
    stop = threading.Event()
    tmp = Path(tempfile.mkdtemp(prefix="diego-os-demo-"))
    try:
        create_database(admin)
        demo = Demo(datetime.now(config.TZ))
        print(f"seeded {seed(demo)} synthetic events", flush=True)
        presence_dir, places = tmp / "presence", location.Store(tmp / "places")
        presence_dir.mkdir(mode=0o700)
        (tmp / "places").mkdir(mode=0o700)
        places.prepare()
        since = demo.at(demo.today, 17, 40) if demo.now.hour >= 18 else demo.at(demo.today - timedelta(days=1), 19, 5)
        threading.Thread(target=keep_presence, args=(presence_dir, since, stop), daemon=True).start()
        token = args.token or secrets.token_urlsafe(32)
        app = api.create_app(token=token, reader_conninfo=db.conninfo("dos_reader"), live=LiveHub(FakeGateway(demo)),
                             location_store=places, tiles_dir=tmp / "tiles", presence_dir=presence_dir)
        print(f"\n  dashboard: http://127.0.0.1:{args.port}/os/\n  token:     {token}\n\nCtrl-C to stop.",
              flush=True)
        uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning", access_log=False)
    finally:
        stop.set()
        shutil.rmtree(tmp, ignore_errors=True)
        subprocess.run([engine, "stop", "-t", "2", name], capture_output=True, check=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
