"""`whatsapp_bot` adapter (social domain): the bot that answers WhatsApp for Diego, only COUNTS per day.

Reads (read only) `~/.t3/projects/whatsapp-manager/data/ledger.jsonl`: append-only log written by the
daemon (`bridge/src/store.js`, `ledger()`), one JSON line per action:
`{"at": toISOString() (UTC, Z), "event": ..., ...}`.

Privacy (that is the point): from each line only `at`, `event` (against engine.js's closed list of names),
the `decision` value (brain enum), the length of `messages` and the `key` value are used; the key lives only in
memory to count distinct chats and is never written. Messages, drafts, reasons (`why`), notes, corrections,
categories, gates, names, phone numbers, chat keys, groups and sticker ids never come out, not even as a
per-person count.

Event `whatsapp_bot_day`, one per local day with at least one readable line (`source_id` = the day,
`ts` = local midnight):
- `lines` and `events` (count per name in the list; a name outside it is only counted, in `events_other`).
- `sent_auto`: turns the bot sent on its own (`auto_sent`, `initiative_sent`, `goodnight_sent`,
  `goodmorning_sent`) and `sent_auto_messages` (text messages in those turns, no stickers; omitted if a line
  lacks the list). A turn aborted halfway (`auto_aborted`) does not count even if something went out.
- `sent_approved`: drafts Diego approved (`draft_approved`) or corrected (`draft_edited`) that went out.
- `sent_on_request`: `send_once` (`wam send`: Diego's text, no brain); does not count as automatic.
- `drafts_*` (created, approved, edited, rejected, superseded because Diego answered himself) and `skips`
  (did not answer because Diego was typing in that chat).
- `decisions`: by value (`reply`/`hold`/`ignore`/`error`; any other value → `other`), only from `decision`
  lines (incoming messages). Initiative and greetings live in `events`.
- `conversations`: distinct chats the bot handled (CONVERSATION_EVENTS: decide, draft, send, wait,
  initiative, greeting). Transcriptions and seen media do not count (they run in any chat, including what
  Diego sends), nor memory or `send_once`. Omitted if one of those lines lacks a text key.
- `unreadable_lines`: unreadable lines that may belong to that day (see below); if present, the totals are a
  minimum.
- `complete`: the day is over. Today keeps growing: it is updated by data_hash.
The totals are measured zeros: the ledger records everything the bot did (it does not say if it was down).

Unreadable: broken JSON, non-object, no text `event` or no `at` with a zone are skipped and counted
(`skipped_lines`). The ledger is in order, so each one is charged to the `unreadable_lines` of the day of the
previous readable line and of the next one. A tail without a newline is an append in progress: it is ignored
and read on the next run. Fails (`LedgerUnreadable`) if there are lines and none can be read, or if the last
TAIL_UNREADABLE complete lines are unreadable (the format changed). Empty file = no events (the watchdog
alerts if they stop arriving). If the file is missing, it fails. No deletions: rotating or pruning the ledger is
not a deletion at the source.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import Any

from .. import config
from .base import Adapter, Event

SOURCE = "whatsapp_bot"
DOMAIN = "social"
TYPE = "whatsapp_bot_day"
DEFAULT_DAYS = 30
ORIGIN = "whatsapp-manager"
MAX_LINE_BYTES = 1024 * 1024  # a real line is < 2 KB
# A crash mid-write leaves ONE broken line; several in a row at the end of the file = the format changed.
TAIL_UNREADABLE = 3
# Closed list: every name bridge/src/engine.js passes to store.ledger() (`${mode}_*` with
# mode = goodnight|goodmorning). A name outside the list is only counted: it never comes out as is.
EVENT_NAMES = frozenset({
    "decision", "shadow", "stale_decision", "skip", "deferred_asleep", "woke_up", "reply_now",
    "auto_sent", "auto_aborted",
    "draft", "draft_approved", "draft_edited", "draft_rejected", "draft_superseded", "draft_send_failed",
    "initiative", "initiative_sent",
    "goodnight", "goodnight_sent", "goodnight_skipped", "goodmorning", "goodmorning_sent", "goodmorning_skipped",
    "send_once", "story_added", "sticker_added", "memory_updated", "memory_dreamt",
    "audio_transcribed", "audio_transcribe_failed", "media_seen", "media_see_failed",
})
# Lines from a chat the bot handled. All have `key` except `goodmorning_skipped` outside hours.
CONVERSATION_EVENTS = frozenset({
    "decision", "shadow", "stale_decision", "skip", "deferred_asleep", "reply_now", "auto_sent", "auto_aborted",
    "draft", "draft_approved", "draft_edited", "draft_rejected", "draft_superseded", "draft_send_failed",
    "initiative", "initiative_sent", "goodnight", "goodnight_sent", "goodnight_skipped",
    "goodmorning", "goodmorning_sent", "goodmorning_skipped",
})
KEYLESS_OK = frozenset({"goodmorning_skipped"})
# scripts/brain.py: SCHEMA.decision (reply|hold|ignore) plus `error` when the brain fails.
DECISIONS = ("reply", "hold", "ignore", "error")
AUTO_SENT = ("auto_sent", "initiative_sent", "goodnight_sent", "goodmorning_sent")
APPROVED_SENT = ("draft_approved", "draft_edited")
DERIVED = {
    "sent_on_request": ("send_once",),
    "drafts_created": ("draft",),
    "drafts_approved": ("draft_approved",),
    "drafts_edited": ("draft_edited",),
    "drafts_rejected": ("draft_rejected",),
    "drafts_superseded": ("draft_superseded",),
    "skips": ("skip",),
}


class LedgerUnreadable(RuntimeError):
    """No line can be read, or the last ones cannot (the format changed): the gap is not hidden."""


def default_ledger() -> Path:
    return Path(os.environ.get(
        "DIEGO_OS_WHATSAPP_BOT_LEDGER",
        config.HOME / ".t3" / "projects" / "whatsapp-manager" / "data" / "ledger.jsonl"))


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=config.TZ)


def _instant(value: Any) -> datetime | None:
    """`at` from store.js. No zone, invalid or out of range (year 1/9999) counts as unreadable."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(config.TZ) if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def parse_line(raw: bytes) -> tuple[date, dict[str, Any]] | None:
    """(local day, line) or None if unreadable."""
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError):  # JSONDecodeError and UnicodeDecodeError are ValueError
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("event"), str):
        return None
    instant = _instant(doc.get("at"))
    return (instant.date(), doc) if instant else None


@dataclass
class _Day:
    lines: int = 0
    events: Counter[str] = field(default_factory=Counter)
    other: int = 0
    unreadable: int = 0
    decisions: Counter[str] = field(default_factory=Counter)
    auto_messages: int = 0
    auto_messages_known: bool = True
    keys: set[str] = field(default_factory=set)  # in memory only, for counting; they never go out
    keys_known: bool = True

    def add(self, doc: dict[str, Any]) -> None:
        name = doc["event"]
        self.lines += 1
        if name in EVENT_NAMES:
            self.events[name] += 1
        else:
            self.other += 1
        if name in CONVERSATION_EVENTS:
            key = doc.get("key")
            if isinstance(key, str) and key:
                self.keys.add(key)
            elif name not in KEYLESS_OK:
                self.keys_known = False
        if name == "decision" and "decision" in doc:
            value = doc["decision"]
            self.decisions[value if isinstance(value, str) and value in DECISIONS else "other"] += 1
        if name in AUTO_SENT:
            messages = doc.get("messages")
            if isinstance(messages, list):
                self.auto_messages += len(messages)
            else:
                self.auto_messages_known = False


class WhatsAppBotAdapter(Adapter):
    source = SOURCE
    version = "1.0.0"

    def __init__(self, days: int | None = DEFAULT_DAYS, ledger_path: Path | None = None,
                 today: date | None = None) -> None:
        if days is not None and days < 1:
            raise ValueError("days must be >= 1 (None = whole ledger)")
        self.path = Path(ledger_path or default_ledger())
        self.days = days
        self.today = today or datetime.now(config.TZ).date()
        self.start = None if days is None else self.today - timedelta(days=days - 1)
        self.skipped_lines = 0
        self.partial_tail = False

    def window(self) -> tuple[datetime | None, datetime | None]:
        if self.start is None:
            return (None, None)
        return (day_start(self.start), day_start(self.today + timedelta(days=1)))

    def _in_window(self, day: date) -> bool:
        return day <= self.today and (self.start is None or day >= self.start)

    def _lines(self) -> Iterator[bytes | None]:
        """Complete lines (None = longer than MAX_LINE_BYTES). Splits only on `\\n`: messages may contain
        U+2028 and store.js does not split there either. Opens read only; does not lock or touch the file."""
        with self.path.open("rb") as f:
            while raw := f.readline(MAX_LINE_BYTES + 1):
                if raw.endswith(b"\n"):
                    yield raw
                    continue
                if len(raw) <= MAX_LINE_BYTES:  # EOF without `\n`: the daemon is writing this line
                    self.partial_tail = True
                    return
                while (rest := f.readline(MAX_LINE_BYTES + 1)) and not rest.endswith(b"\n"):
                    pass
                if not rest:
                    self.partial_tail = True
                    return
                yield None

    def events(self) -> Iterable[Event]:
        if not self.path.is_file():
            raise FileNotFoundError("whatsapp-manager ledger not found")
        self.skipped_lines, self.partial_tail = 0, False
        days: dict[date, _Day] = {}
        complete = pending = 0  # pending: unreadable lines since the last readable one
        last: date | None = None  # day of the last readable line, inside or outside the window
        for raw in self._lines():
            if raw is not None and not raw.strip():
                continue
            complete += 1
            parsed = parse_line(raw) if raw is not None else None
            if parsed is None:
                self.skipped_lines += 1
                pending += 1
                continue
            day, doc = parsed
            if self._in_window(day):
                days.setdefault(day, _Day()).add(doc)
            _blame(days, {last, day}, pending)  # the ledger is in order: they belong to one of their neighbors
            pending, last = 0, day
        if complete and last is None:
            raise LedgerUnreadable(f"{complete} of {complete} ledger lines unreadable")
        if pending >= TAIL_UNREADABLE:
            raise LedgerUnreadable(f"last {pending} complete ledger lines unreadable")
        _blame(days, {last}, pending)
        return [self._event(day, acc) for day, acc in sorted(days.items())]

    def _event(self, day: date, acc: _Day) -> Event:
        def count(*names: str) -> int:
            return sum(acc.events[n] for n in names)

        data: dict[str, Any] = {"lines": acc.lines}
        if acc.events:
            data["events"] = dict(sorted(acc.events.items()))
        if acc.other:
            data["events_other"] = acc.other
        if acc.unreadable:
            data["unreadable_lines"] = acc.unreadable
        data["sent_auto"] = count(*AUTO_SENT)
        if acc.auto_messages_known:
            data["sent_auto_messages"] = acc.auto_messages
        data["sent_approved"] = count(*APPROVED_SENT)
        data.update({key: count(*names) for key, names in DERIVED.items()})
        if acc.decisions:
            data["decisions"] = dict(sorted(acc.decisions.items()))
        if acc.keys_known:
            data["conversations"] = len(acc.keys)
        data["complete"] = day < self.today
        return Event(SOURCE, DOMAIN, TYPE, day.isoformat(), day_start(day), data,
                     {"origin": ORIGIN, "ledger": "data/ledger.jsonl"})


def _blame(days: dict[date, _Day], candidates: set[date | None], n: int) -> None:
    """Charges n unreadable lines to the candidate days that are emitted (the others have no event)."""
    for day in candidates:
        if n and day is not None and day in days:
            days[day].unreadable += n
