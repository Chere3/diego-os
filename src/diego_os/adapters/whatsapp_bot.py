"""Adaptador `whatsapp_bot` (dominio social): el bot que contesta WhatsApp por Diego, solo CONTEOS por día.

Lee (solo lectura) `~/.t3/projects/whatsapp-manager/data/ledger.jsonl`: bitácora append-only que escribe el
daemon (`bridge/src/store.js`, `ledger()`), una línea JSON por acción:
`{"at": toISOString() (UTC, Z), "event": ..., ...}`.

Privacidad (es el punto): de cada línea solo se usan `at`, `event` (contra la lista cerrada de nombres de
engine.js), el valor de `decision` (enum del brain), el largo de `messages` y el valor de `key`, que vive solo en
memoria para contar chats distintos y nunca se escribe. Nunca salen mensajes, borradores, razones (`why`),
notas, correcciones, categorías, gates, nombres, teléfonos, llaves de chat, grupos ni ids de stickers, ni como
conteo por persona.

Evento `whatsapp_bot_day`, uno por día local con al menos una línea legible (`source_id` = el día,
`ts` = medianoche local):
- `lines` y `events` (conteo por nombre de la lista; un nombre fuera de ella solo se cuenta, en `events_other`).
- `sent_auto`: turnos que el bot mandó solo (`auto_sent`, `initiative_sent`, `goodnight_sent`,
  `goodmorning_sent`) y `sent_auto_messages` (mensajes de texto de esos turnos, sin stickers; se omite si una
  línea no trae la lista). Un turno abortado a medias (`auto_aborted`) no cuenta aunque algo haya salido.
- `sent_approved`: borradores que Diego aprobó (`draft_approved`) o corrigió (`draft_edited`) y salieron.
- `sent_on_request`: `send_once` (`wam send`: texto de Diego, sin brain); no cuenta como automático.
- `drafts_*` (creados, aprobados, editados, rechazados, reemplazados porque Diego contestó él mismo) y `skips`
  (no contestó porque Diego estaba escribiendo en ese chat).
- `decisions`: por valor (`reply`/`hold`/`ignore`/`error`; otro valor → `other`), solo de las líneas
  `decision` (mensajes entrantes). Iniciativa y saludos viven en `events`.
- `conversations`: chats distintos que el bot atendió (CONVERSATION_EVENTS: decidir, borrador, envío, espera,
  iniciativa, saludo). No cuentan transcripciones ni media vista (corren en cualquier chat, también en lo que
  manda Diego), memoria ni `send_once`. Se omite si una de esas líneas no trae llave de texto.
- `unreadable_lines`: líneas ilegibles que pueden ser de ese día (ver abajo); si aparece, los totales son un
  mínimo.
- `complete`: el día ya terminó. Hoy sigue creciendo: se actualiza por data_hash.
Los totales son ceros medidos: el ledger registra todo lo que hizo el bot (no dice si estuvo caído).

Ilegibles: JSON roto, no-objeto, sin `event` de texto o sin `at` con zona se saltan y se cuentan
(`skipped_lines`). El ledger va en orden, así que cada una se carga a `unreadable_lines` del día de la línea
legible anterior y del de la siguiente. Una cola sin salto de línea es un append en curso: se ignora y se lee en
la siguiente corrida. Falla (`LedgerUnreadable`) si hay líneas y ninguna se puede leer, o si las últimas
TAIL_UNREADABLE completas son ilegibles (cambió el formato). Archivo vacío = sin eventos (el watchdog avisa si
dejan de llegar). Si el archivo falta, falla. Sin borrados: rotar o podar el ledger no es un borrado en origen.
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
MAX_LINE_BYTES = 1024 * 1024  # una línea real pesa < 2 KB
# Un crash a media escritura deja UNA línea rota; varias seguidas al final del archivo = cambió el formato.
TAIL_UNREADABLE = 3
# Lista cerrada: todo nombre que bridge/src/engine.js le pasa a store.ledger() (`${mode}_*` con
# mode = goodnight|goodmorning). Un nombre fuera de la lista solo se cuenta: nunca sale tal cual.
EVENT_NAMES = frozenset({
    "decision", "shadow", "stale_decision", "skip", "deferred_asleep", "woke_up", "reply_now",
    "auto_sent", "auto_aborted",
    "draft", "draft_approved", "draft_edited", "draft_rejected", "draft_superseded", "draft_send_failed",
    "initiative", "initiative_sent",
    "goodnight", "goodnight_sent", "goodnight_skipped", "goodmorning", "goodmorning_sent", "goodmorning_skipped",
    "send_once", "story_added", "sticker_added", "memory_updated", "memory_dreamt",
    "audio_transcribed", "audio_transcribe_failed", "media_seen", "media_see_failed",
})
# Líneas de un chat que el bot atendió. Todas traen `key` salvo `goodmorning_skipped` fuera de horario.
CONVERSATION_EVENTS = frozenset({
    "decision", "shadow", "stale_decision", "skip", "deferred_asleep", "reply_now", "auto_sent", "auto_aborted",
    "draft", "draft_approved", "draft_edited", "draft_rejected", "draft_superseded", "draft_send_failed",
    "initiative", "initiative_sent", "goodnight", "goodnight_sent", "goodnight_skipped",
    "goodmorning", "goodmorning_sent", "goodmorning_skipped",
})
KEYLESS_OK = frozenset({"goodmorning_skipped"})
# scripts/brain.py: SCHEMA.decision (reply|hold|ignore) más `error` cuando el brain falla.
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
    """Ninguna línea se puede leer, o las últimas no (cambió el formato): no se calla el hueco."""


def default_ledger() -> Path:
    return Path(os.environ.get(
        "DIEGO_OS_WHATSAPP_BOT_LEDGER",
        config.HOME / ".t3" / "projects" / "whatsapp-manager" / "data" / "ledger.jsonl"))


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=config.TZ)


def _instant(value: Any) -> datetime | None:
    """`at` de store.js. Sin zona, inválido o fuera de rango (año 1/9999) cuenta como ilegible."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(config.TZ) if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def parse_line(raw: bytes) -> tuple[date, dict[str, Any]] | None:
    """(día local, línea) o None si es ilegible."""
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError):  # JSONDecodeError y UnicodeDecodeError son ValueError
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
    keys: set[str] = field(default_factory=set)  # solo en memoria para contar; nunca salen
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
        """Líneas completas (None = más larga que MAX_LINE_BYTES). Corta solo en `\\n`: los mensajes pueden
        traer U+2028 y store.js tampoco corta ahí. Abre en solo lectura; no bloquea ni toca el archivo."""
        with self.path.open("rb") as f:
            while raw := f.readline(MAX_LINE_BYTES + 1):
                if raw.endswith(b"\n"):
                    yield raw
                    continue
                if len(raw) <= MAX_LINE_BYTES:  # EOF sin `\n`: el daemon está escribiendo esta línea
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
        complete = pending = 0  # pending: ilegibles desde la última línea legible
        last: date | None = None  # día de la última línea legible, dentro o fuera de la ventana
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
            _blame(days, {last, day}, pending)  # el ledger va en orden: son de alguna de sus vecinas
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
    """Carga n líneas ilegibles a los días candidatos que se emiten (los demás no tienen evento)."""
    for day in candidates:
        if n and day is not None and day in days:
            days[day].unreadable += n
