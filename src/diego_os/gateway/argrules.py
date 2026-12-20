"""argument_rules: limits on a remote tool's arguments, checked in the gateway BEFORE forwarding.

Why: the arguments are chosen by an untrusted reader (claude.ai, Hermes, or a model that an email gave
instructions to). A backend can turn an out-of-range argument into something another layer treats as an attack: with
proton, read_message(uid=4294967296) or search_messages(since="0999-01-01") made proton-mcp's LEGITIMATE code
send "UID FETCH 4294967296" or "SINCE 01-Jan-999", which the IMAP proxy denies and counts as a compromised
child (the gateway kills it). With these rules the call ends earlier, in the gateway, with
{"error":"bad_arguments"} and without touching the remote.

Config (per server; CLOSED registry of types; any other name invalidates the file):
    argument_rules.read_message = { folder = "imap_text", uid = "uint32_pos" }
    argument_rules.search_messages = { since = "iso_date_4y?", from = "imap_text?" }

- The tool has to be in the same server's `tools`. Only the named arguments are checked; the rest
  are validated by the service's own schema (as always).
- An ABSENT argument is not checked (the service decides whether it is required). An explicit `null` only passes if the
  rule ends in "?" (optional argument).
- None of this changes policy.py (what is published): it only narrows what is forwarded from what is already published.

Types:
  uint32_pos   JSON integer (not boolean) 1..4294967295, or its canonical decimal text ("12"; no leading zeros).
  iso_date_4y  text "YYYY-MM-DD" with a real date and year 1000..9999 (what IMAP writes as d-Mon-yyyy).
  imap_text    text of up to 200 printable ASCII characters, without quotes or backslash (fits in a quoted IMAP
               string without escapes).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from datetime import date
from typing import Any

UINT32 = 4294967295
MAX_IMAP_TEXT = 200
OPTIONAL = "?"
_DATE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})")
_DIGITS = re.compile(r"[1-9][0-9]{0,9}")
_IMAP_TEXT = re.compile(r'[\x20-\x21\x23-\x5b\x5d-\x7e]*')


def _uint32_pos(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return 1 <= value <= UINT32
    return isinstance(value, str) and _DIGITS.fullmatch(value) is not None and int(value) <= UINT32


def _iso_date_4y(value: Any) -> bool:
    if not isinstance(value, str) or (match := _DATE.fullmatch(value)) is None:
        return False
    year, month, day = (int(part) for part in match.groups())
    if year < 1000:
        return False
    try:
        date(year, month, day)
    except ValueError:
        return False
    return True


def _imap_text(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= MAX_IMAP_TEXT and _IMAP_TEXT.fullmatch(value) is not None


# Closed registry: name → (check, fixed description for the error message; never the received value).
RULES: dict[str, tuple[Callable[[Any], bool], str]] = {
    "uint32_pos": (_uint32_pos, "an integer from 1 to 4294967295"),
    "iso_date_4y": (_iso_date_4y, "a date YYYY-MM-DD with a year from 1000 to 9999"),
    "imap_text": (_imap_text, f"up to {MAX_IMAP_TEXT} printable ASCII characters, without quotes or backslashes"),
}


def valid_rule(name: object) -> bool:
    return isinstance(name, str) and name.removesuffix(OPTIONAL) in RULES


def check(rules: Mapping[str, str], arguments: Mapping[str, Any]) -> tuple[str, str] | None:
    """(argument, description) of the first argument that fails its rule, or None if all pass. Never
    returns or logs the received value."""
    for name, rule in rules.items():
        if name not in arguments:
            continue
        value = arguments[name]
        optional = rule.endswith(OPTIONAL)
        test, description = RULES[rule.removesuffix(OPTIONAL)]
        if value is None and optional:
            continue
        if not test(value):
            return name, description + (" (or null)" if optional else "")
    return None
