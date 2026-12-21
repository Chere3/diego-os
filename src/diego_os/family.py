"""Family view of the dashboard: the same API with another token, and the censoring applied on the SERVER.

Diego shares the dashboard with his family (2026-12-18). They see everything, except the spending in one Diego Money
category and its budget: those fold into "Personal". The amounts still count in the totals (Diego chose "fold into
Personal", not delete); the name, merchant, tags and ids of those transactions do not go out.

WHAT is censored is not in the code (this repo has a public mirror): it lives in ~/.config/diego-os/family.toml,
private to Diego. Without that file, or if it is invalid, there is no family access (fails closed):

    [censor]
    ids = ["<category id>", "<budget id>"]       # Diego Money: the most reliable (survives renames)
    phrases = ["<category name>", "<budget word>"]  # whole words, in any text

Why on the server: what the page hides still travels in the response. api.py runs EVERY JSON response for the
"family" role through Rules.censor (events, totals by category, budgets and what arrives live from money), and
withholds whatever cannot be read as JSON.

An object that carries something censored (a transaction, a budget) keeps only a CLOSED list of fields (amounts,
dates, currency, account, type); its name/category/description say "Personal" and everything else is removed. An
allowlist, not a denylist: a new adapter field (creditor_name…) does not slip through.
"""

from __future__ import annotations

import json
import re
import tomllib
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PERSONAL = "Personal"
# Never for the family, whoever asks and whatever the route: Tivra's attention history (domain `atencion`, source
# `tivra`) is the most sensitive data Diego OS holds. Everything else the family sees; this is a closed denylist of
# two words, applied to every JSON response (an event row, a domain map, a sources row).
HIDDEN_DOMAINS = frozenset({"atencion", "desarrollo"})
HIDDEN_SOURCES = frozenset({"tivra", "agents"})
HIDDEN_WORDS = HIDDEN_DOMAINS | HIDDEN_SOURCES
# In a censored object, these fields say "Personal" (if present)…
NAME_KEYS = frozenset({"category", "budget", "name", "description", "merchant", "title", "label"})
# …these stay (amounts, dates, currency, account, type; also every `*_minor`), and the rest is removed.
KEEP_KEYS = frozenset({
    "amount", "currency", "account", "category_type", "type", "expense_type", "cashflow_direction", "origin",
    "ts", "date", "local_date", "month", "posted_at", "charged_at", "start_date", "end_date", "period_start",
    "period_end", "period_type", "allocated", "spent", "margin", "remaining", "total", "count", "share", "percent",
    "is_catch_all", "rollover_type"})
# An object that CONTAINS a censored one (an event whose `data` is the transaction) loses its references: the
# source_id of a budget event is the budget id. Its own `id` (Diego OS sha256) stays.
PARENT_DROP = frozenset({"source_id", "data_hash"})
_INVISIBLE = {"Cf", "Cc"}


def normalize(text: str) -> str:
    """For comparing: NFKC, case-folded, no invisible characters, "&" = "and", anything else that is not a letter or
    digit is a space. "Ropa & Calzado-Deportivo" and "ropa and calzado deportivo" end up equal."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) not in _INVISIBLE).casefold().replace("&", " and ")
    return " ".join(re.sub(r"[^\w]+|_", " ", text).split())


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _word(value: Any) -> str | None:
    return value.strip().casefold() if isinstance(value, str) else None


def hidden(value: Any) -> bool:
    """An event, a source row or a bare word that belongs to the hidden Tivra data."""
    if isinstance(value, str):
        return _word(value) in HIDDEN_WORDS
    return isinstance(value, dict) and (_word(value.get("domain")) in HIDDEN_DOMAINS
                                        or _word(value.get("source")) in HIDDEN_SOURCES)


def _id_key(key: str) -> bool:
    return key.endswith(("_id", "_ids"))


@dataclass(frozen=True)
class Rules:
    ids: frozenset[str]
    phrases: tuple[str, ...]   # already normalized

    def __post_init__(self) -> None:
        if not self.ids and not self.phrases:
            raise ValueError("family rules: nothing to censor")
        if any(not p for p in self.phrases) or any(not i for i in self.ids):
            raise ValueError("family rules: empty id or phrase")

    @classmethod
    def build(cls, ids: list[str], phrases: list[str]) -> Rules:
        return cls(frozenset(i.strip().casefold() for i in ids), tuple(normalize(p) for p in phrases))

    def censored(self, value: Any) -> bool:
        if not isinstance(value, str):
            return False
        if value.strip().casefold() in self.ids:
            return True
        text = f" {normalize(value)} "
        return any(f" {phrase} " in text for phrase in self.phrases)

    def _hit(self, obj: dict[str, Any]) -> bool:
        """The object carries a censored value (or its `category`/`budget` is an object that does)."""
        if any(self.censored(v) for v in obj.values()):
            return True
        return any(isinstance(obj.get(k), dict) and self._hit(obj[k]) for k in ("category", "budget"))

    def _scrub(self, obj: dict[str, Any]) -> dict[str, Any]:
        """What remains of a censored object: a closed list of fields, names as "Personal"."""
        out: dict[str, Any] = {}
        for key, item in obj.items():
            if key in NAME_KEYS:
                out[key] = {"name": PERSONAL} if isinstance(item, dict) else PERSONAL
            elif (key in KEEP_KEYS or key.endswith("_minor")) and not isinstance(item, (dict, list)) \
                    and not self.censored(item):
                out[key] = item
        return out

    def censor(self, value: Any) -> Any:
        """Censored copy of a JSON value (dict, list, str, number…). Never modifies the original."""
        if isinstance(value, str):
            return PERSONAL if self.censored(value) else value
        if isinstance(value, list):
            return [self.censor(v) for v in value if not hidden(v)]
        if not isinstance(value, dict):
            return value
        if hidden(value):
            return {}
        value = {k: v for k, v in value.items() if _word(k) not in HIDDEN_WORDS}
        if self._hit(value):
            return self._scrub(value)
        parent_hit = any(isinstance(v, dict) and self._hit(v) for v in value.values())
        out: dict[str, Any] = {}
        renamed = False
        for key, item in value.items():
            if parent_hit and (key in PARENT_DROP or _id_key(key)):
                continue
            if self.censored(key):
                renamed = True
                new = self._scrub(item) if isinstance(item, dict) else self.censor(item)
                out[PERSONAL] = _merge(out[PERSONAL], new) if PERSONAL in out else new
            elif key == PERSONAL and PERSONAL in out:
                out[PERSONAL] = _merge(out[PERSONAL], self.censor(item))
            else:
                out[key] = self.censor(item)
        # A {category: amount} map sorted from largest to smallest stays sorted after folding.
        if renamed and out and all(_number(v) for v in out.values()):
            out = dict(sorted(out.items(), key=lambda kv: -kv[1]))
        return out

    def censor_json_bytes(self, body: bytes) -> bytes:
        """A JSON response body, censored. ValueError if it is not JSON (the caller withholds the response)."""
        return json.dumps(self.censor(json.loads(body)), ensure_ascii=False, separators=(",", ":")).encode()


def _merge(a: Any, b: Any) -> Any:
    """Two values that land on the same "Personal" key: numbers are added; objects, field by field."""
    if _number(a) and _number(b):
        return a + b
    if isinstance(a, dict) and isinstance(b, dict):
        out = dict(a)
        for k, v in b.items():
            out[k] = _merge(out[k], v) if k in out else v
        return out
    return a


def load_rules(path: Path) -> Rules:
    """Reads family.toml. ValueError (without the content) if it is missing, malformed or has nothing to censor."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"family rules unreadable ({type(exc).__name__})") from None
    section = data.get("censor")
    if not isinstance(section, dict) or set(section) - {"ids", "phrases"} or set(data) - {"censor"}:
        raise ValueError("family rules: expected only [censor] ids/phrases")
    ids, phrases = section.get("ids", []), section.get("phrases", [])
    if not (isinstance(ids, list) and isinstance(phrases, list)
            and all(isinstance(x, str) for x in ids + phrases)):
        raise ValueError("family rules: ids and phrases must be lists of strings")
    return Rules.build(ids, phrases)
