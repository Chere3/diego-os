"""drop_keys: keys that a remote's result never delivers to a client (e.g. Tivra's `captured_title`).

This is defense in depth: the real guarantee is the service's own filter. If that filter has a bug, the
gateway removes the keys before the result reaches Hermes or claude.ai. Rules (with drop_keys
configured; without it, the result passes as always):

- Normalized comparison: NFKC, casefold and only [a-z0-9]. `captured_title`, `Captured_Title`, `capturedTitle`,
  `captured-title` and `ＣＡＰＴＵＲＥＤ_TITLE` are the same key.
- A key is dropped if its normalized form CONTAINS a forbidden key: also `captured_titles`,
  `raw_captured_url` or `captured_title_hash` (fails closed). `captured_app` and `captured_domain` stay.
- The key is removed with its whole value, at any depth, in `structuredContent` and in every text block
  that is JSON. A text that changed goes out as the already-checked object, serialized again; one that did not change goes out
  byte for byte (only if it was read without repeated keys: see below, so what goes out is exactly what was checked).
- A string inside the JSON that is also JSON (object or array) is checked the same way (double-encoded JSON).
- Fails closed (`Withheld`: the whole result is withheld) when it cannot be removed with certainty:
  · a JSON object with a REPEATED key (in the text or in a string with JSON inside): json.loads keeps the
    last one and the client could keep another (the one carrying the forbidden key);
  · a string inside the JSON (that is not JSON) that MENTIONS a forbidden key, normalized and as a substring, the
    same rule as keys and text: a column header (`columns` + `rows`, also `captured_titles`),
    a key/value list, a "key=value" or a prefixed JSON inside an error message;
  · a text that is not JSON (or a JSON-shaped string that cannot be read) that mentions a forbidden
    key, normalized and as a substring (truncated JSON, NDJSON, key=value…);
  · a block that is not text (image, audio, resource, link): it cannot be checked;
  · more than MAX_DEPTH levels of nesting.
- Only the text goes out of each block (no `_meta` or `annotations`, which could carry anything).
- A text that is not JSON and mentions no key goes out as is. The other strings (those that do not mention a
  forbidden key) are data: they are not touched. Careful when choosing drop_keys: a free-text value that, without spaces or
  punctuation, contains one of them (e.g. "Device type" with `deviceType`) withholds the whole result.
- `value_rules` (optional, per server; Tivra): rules on the VALUES, at any depth and in JSON inside
  strings. Any violation withholds the whole result (Withheld):
  · `host_keys`: the value of those keys (compared like drop_keys, normalized) is null or a valid host
    (lowercase, no scheme, port, path or spaces): `"https://bank.example/account"` is withheld;
  · `forbid`: substrings that no string may contain (e.g. "://": a URL where there should only be hosts and
    names), also in text that is not JSON;
  · `max_length`: no longer string (screen text stuffed into a short field).
- `remote_keys` (optional, per tool, ONLY for the claude.ai remote; `KeyAllowlist`): the keys a result may carry, at
  any depth, in `structuredContent`, in every JSON text block and in JSON inside strings. A key outside the list, a
  text that is not JSON, or a tool without an entry withholds the whole result (Withheld). The names under a `columns` key (a table sent as
  columns + rows) count as keys. Compared like
  drop_keys (NFKC, casefold, only [a-z0-9]: `c-a-t` is `cat`), but the whole key must match (not "contains"): `captured_title` is not allowed just because `captured` is.
- Known limit: it does not cover homoglyphs (a Cyrillic "с" instead of "c"). This catches a scope bug in the service,
  not a hostile server; against that there is the tool allowlist and its own filter.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any

MAX_DEPTH = 64
_NOT_ALNUM = re.compile(r"[^a-z0-9]")
_HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
_NOT_JSON = object()


class _DuplicateKey(Exception):
    """A JSON object with a repeated key (not a ValueError: it is not confused with "not JSON")."""


class Withheld(Exception):
    """The result cannot be delivered without risking that a forbidden key gets out. No data in the message."""


def normalize_key(name: str) -> str:
    return _NOT_ALNUM.sub("", unicodedata.normalize("NFKC", name).casefold())


def _dumps(value: Any) -> str:
    """Readable JSON (accents as is); with ASCII escapes if it has lone surrogates that UTF-8 cannot carry."""
    text = json.dumps(value, ensure_ascii=False)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(value)
    return text


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _DuplicateKey
        out[key] = value
    return out


def _loads(text: str) -> Any:
    """The JSON value, or _NOT_JSON if it is not JSON. A JSON with a repeated key in any object → Withheld (what
    is checked and what the client would read could be different objects)."""
    try:
        return json.loads(text, object_pairs_hook=_unique_pairs)
    except _DuplicateKey:
        raise Withheld("duplicate key in a JSON object") from None
    except (ValueError, RecursionError):
        return _NOT_JSON


class KeyDropper:
    def __init__(self, keys: Iterable[str], *, host_keys: Iterable[str] = (), forbid: Iterable[str] = (),
                 max_length: int | None = None):
        self.keys = frozenset(normalize_key(k) for k in keys)
        self.host_keys = frozenset(normalize_key(k) for k in host_keys)
        self.forbid = tuple(forbid)
        self.max_length = max_length

    def __bool__(self) -> bool:
        return bool(self.keys or self.host_keys or self.forbid or self.max_length)

    def _mentions(self, text: str) -> bool:
        if not self.keys:
            return False
        flat = normalize_key(text)
        return any(key in flat for key in self.keys)

    def _check_value(self, text: str) -> None:
        """value_rules on a string that is not JSON: forbid and max_length. No data in the message."""
        if self.max_length is not None and len(text) > self.max_length:
            raise Withheld("a value is longer than max_length")
        if any(bad in text for bad in self.forbid):
            raise Withheld("a value contains a forbidden substring")

    def _check_host(self, key: str, value: Any) -> None:
        if (self.host_keys and normalize_key(key) in self.host_keys and value is not None
                and (not isinstance(value, str) or not _HOST.match(value))):
            raise Withheld("a host key is not a bare host")

    def drops(self, key: str) -> bool:
        """Whether a JSON object key is dropped (it contains, normalized, a forbidden key)."""
        return self._mentions(key)

    def _strip(self, value: Any, depth: int) -> tuple[Any, bool]:
        """(value without the keys, whether it changed). What did not change is returned identical (same object)."""
        if depth > MAX_DEPTH:
            raise Withheld("too deep")
        if isinstance(value, dict):
            out: dict[Any, Any] = {}
            changed = False
            for key, item in value.items():
                if self.drops(str(key)):
                    changed = True
                    continue
                self._check_host(str(key), item)
                out[key], item_changed = self._strip(item, depth + 1)
                changed = changed or item_changed
            return (out, True) if changed else (value, False)
        if isinstance(value, list):
            items = [self._strip(item, depth + 1) for item in value]
            if any(changed for _, changed in items):
                return [item for item, _ in items], True
            return value, False
        if isinstance(value, str):
            return self._string(value, depth)
        return value, False

    def _string(self, text: str, depth: int) -> tuple[str, bool]:
        """A string inside the JSON: if it is JSON (object or array), it is checked the same way; if not, the same rule as
        text and keys: if it mentions a forbidden key (normalized, as a substring), nothing goes out."""
        if text.lstrip().startswith(("{", "[")):
            parsed = _loads(text)
            if parsed is not _NOT_JSON and isinstance(parsed, (dict, list)):
                stripped, changed = self._strip(parsed, depth + 1)
                return (_dumps(stripped), True) if changed else (text, False)
        if self._mentions(text):
            raise Withheld("a value mentions a dropped key")
        self._check_value(text)
        return text, False

    def text(self, text: str) -> str:
        """A text block: JSON → without the keys; other text → as is, unless it mentions one."""
        parsed = _loads(text)
        if parsed is not _NOT_JSON:
            stripped, changed = self._strip(parsed, 0)
            if changed:
                return _dumps(stripped)
            if isinstance(parsed, (dict, list)):
                return text
        if self._mentions(text):
            raise Withheld("text mentions a dropped key")
        if any(bad in text for bad in self.forbid):
            raise Withheld("text contains a forbidden substring")
        return text

    def result(self, raw: Mapping[str, Any]) -> dict[str, Any]:
        """A remote's raw MCP result, ready to deliver (content, isError, structuredContent)."""
        content = raw.get("content")
        blocks: list[dict[str, Any]] = []
        for block in content if isinstance(content, list) else []:
            if not isinstance(block, Mapping) or block.get("type") != "text" or not isinstance(block.get("text"), str):
                raise Withheld("non-text content")
            blocks.append({"type": "text", "text": self.text(block["text"])})
        out: dict[str, Any] = {"content": blocks, "isError": raw.get("isError") is True}
        structured = raw.get("structuredContent")
        if isinstance(structured, dict):
            out["structuredContent"] = self._strip(structured, 0)[0]
        return out


class KeyAllowlist:
    """Per-tool allowlist of JSON keys (config `remote_keys`). Only applied on the claude.ai remote.

    Unlike KeyDropper it never rewrites anything: a result either carries only allowed keys or is withheld. This is
    the allowlist half of the review of 2026-12-19 (a new key Tivra adds tomorrow does not reach claude.ai by itself)."""

    def __init__(self, by_tool: Mapping[str, Iterable[str]]):
        self.by_tool = {tool: frozenset(normalize_key(k) for k in keys) for tool, keys in by_tool.items()}

    def __bool__(self) -> bool:
        return bool(self.by_tool)

    def _walk(self, value: Any, allowed: frozenset[str], depth: int) -> None:
        if depth > MAX_DEPTH:
            raise Withheld("too deep")
        if isinstance(value, dict):
            for key, item in value.items():
                if normalize_key(str(key)) not in allowed:
                    raise Withheld("a key is not in the allowlist")
                # A table sent as {"columns": [names], "rows": [[…]]} (tivra_minutes): its column names are keys too.
                if normalize_key(str(key)) == "columns" and (
                        not isinstance(item, list)
                        or not all(isinstance(c, str) and normalize_key(c) in allowed for c in item)):
                    raise Withheld("a column is not in the allowlist")
                self._walk(item, allowed, depth + 1)
        elif isinstance(value, list):
            for item in value:
                self._walk(item, allowed, depth + 1)
        elif isinstance(value, str) and value.lstrip().startswith(("{", "[")):
            parsed = _loads(value)
            if parsed is not _NOT_JSON and isinstance(parsed, (dict, list)):
                self._walk(parsed, allowed, depth + 1)

    def check(self, tool: str, result: Mapping[str, Any]) -> None:
        """result: the already-cleaned MCP result (KeyDropper.result). Raises Withheld; returns None if it passes."""
        allowed = self.by_tool.get(tool)
        if allowed is None:
            raise Withheld("tool has no allowlist")
        content = result.get("content")
        for block in content if isinstance(content, list) else []:
            text = block.get("text") if isinstance(block, Mapping) else None
            # Only {"type": "text", "text": …}: a resource, an image or a block carrying `_meta`/annotations could
            # hide anything outside the keys this walk reads.
            if (not isinstance(text, str) or block.get("type") != "text" or set(block) - {"type", "text"}):
                raise Withheld("non-text content")
            parsed = _loads(text)
            if parsed is _NOT_JSON or not isinstance(parsed, (dict, list)):
                raise Withheld("a text block is not a JSON object")
            self._walk(parsed, allowed, 0)
        structured = result.get("structuredContent")
        if isinstance(structured, dict):
            self._walk(structured, allowed, 0)
