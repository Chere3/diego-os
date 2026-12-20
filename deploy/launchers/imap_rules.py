"""READ-ONLY IMAP command rules (check_command), shared by both sides of proton's IMAP channel.

Standard library only and WITHOUT importing diego_os: loaded by path by
- the gateway's proxy (src/diego_os/gateway/imap_proxy.py, via diego_os.landlock.imap_rules_impl()): it is ITS
  boundary; any line that is not ALLOW/LOCAL here is refused there and, outside the test session, counts as an
  anomaly (compromised child);
- the child (deploy/launchers/imap_channel.py, install()): BEFORE sending each line, imaplib checks it with this same
  function and, if it would not pass, raises IMAP4.error without sending anything. So an out-of-range argument a
  reader picked (uid > 2^32-1, a 3-digit year…) fails in the child and never reaches the proxy as an "anomaly": the
  proxy's rule (every refusal = compromised child) stays intact. A compromised child can skip this check: the proxy
  cannot.

A single implementation so both sides agree (tests/test_imap_proxy.py checks it over a corpus).
The proxy's two independent guards (_forward_verb and the test judge) do NOT live here, on purpose.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import NamedTuple

CRLF = b"\r\n"
MAX_CLIENT_LINE = 8 * 1024             # a line from the child, with CRLF
MAX_FETCH_SET = 1000                   # elements of the UID set in UID FETCH
MAX_HEADER_FIELDS = 64

ALLOW, LOCAL, REFUSE, FATAL = "allow", "local", "refuse", "fatal"

# Fixed verb vocabulary for replies, counters and audit (never text from the child).
KNOWN_VERBS = frozenset({
    "APPEND", "AUTHENTICATE", "CAPABILITY", "CHECK", "CLOSE", "COMPRESS", "CONVERT", "COPY", "CREATE", "DELETE",
    "DELETEACL", "ENABLE", "ESEARCH", "EXAMINE", "EXPUNGE", "FETCH", "GENURLAUTH", "GETACL", "GETANNOTATION",
    "GETMETADATA", "GETQUOTA", "GETQUOTAROOT", "ID", "IDLE", "LIST", "LISTRIGHTS", "LOGIN", "LOGOUT", "LSUB",
    "MOVE", "MYRIGHTS", "NAMESPACE", "NOOP", "NOTIFY", "PARTIAL", "PROXYAUTH", "RENAME", "REPLACE", "RESETKEY",
    "SEARCH", "SELECT", "SETACL", "SETANNOTATION", "SETMETADATA", "SETQUOTA", "SORT", "STARTTLS", "STATUS",
    "STORE", "SUBSCRIBE", "THREAD", "UID", "UNAUTHENTICATE", "UNSELECT", "UNSUBSCRIBE", "URLFETCH", "XLIST"})
UID_SUBVERBS = frozenset({"COPY", "EXPUNGE", "FETCH", "MOVE", "REPLACE", "SEARCH", "SORT", "STORE", "THREAD"})

_TAG = re.compile(rb"[A-Za-z0-9]{1,32}")
_NOT_PRINTABLE = re.compile(rb"[^\x20-\x7e]")
_DATE = re.compile(rb"(?:[1-9]|0[1-9]|[12][0-9]|3[01])-(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)-[0-9]{4}",
                   re.IGNORECASE)
_SPECIALS = frozenset(b'(){ %*"\\]')
_ATOM = frozenset(c for c in range(0x21, 0x7F) if c not in _SPECIALS)
_ASTRING = _ATOM | {ord("]")}
_LIST_CHARS = _ASTRING | {ord("%"), ord("*")}
_WORD = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-")
_FIELD = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-")
_SEQ = frozenset(b"0123456789,:*")
_DIGITS = frozenset(b"0123456789")
_FETCH_ATTS = frozenset({b"UID", b"RFC822.SIZE", b"FLAGS", b"INTERNALDATE"})
_STATUS_ATTS = frozenset({b"MESSAGES", b"UNSEEN"})
_SEARCH_STRING_KEYS = frozenset({b"FROM", b"SUBJECT"})
_SEARCH_DATE_KEYS = frozenset({b"SINCE", b"BEFORE"})
_UINT32 = 4294967295


class Verdict(NamedTuple):
    action: str          # ALLOW (forward) | LOCAL (CAPABILITY, the proxy answers) | REFUSE | FATAL
    verb: str            # from the fixed vocabulary: KNOWN_VERBS, "UID <sub>", "UNKNOWN", "UID UNKNOWN" or "MALFORMED"
    tag: bytes | None    # None if the line does not even carry a valid tag


@dataclass
class SessionState:
    probe: bool = False
    login_sent: bool = False


def _lexically_sound(body: bytes) -> bool:
    """Exactly one SP between tokens (outside quotes), quotes closed with only \\\\ and \\" as escapes and no
    '{' outside quotes (literal {n}, {n+}, ~{n} or anything like it)."""
    if body[:1] == b" " or body[-1:] == b" ":
        return False
    i, n, prev_sp = 0, len(body), False
    while i < n:
        c = body[i]
        if c == 0x22:                                   # '"'
            i += 1
            while True:
                if i >= n:
                    return False
                c = body[i]
                if c == 0x5C:                           # '\'
                    if i + 1 >= n or body[i + 1] not in (0x5C, 0x22):
                        return False
                    i += 2
                    continue
                i += 1
                if c == 0x22:
                    break
            prev_sp = False
            continue
        if c == 0x7B:                                   # '{'
            return False
        if c == 0x20:
            if prev_sp:
                return False
            prev_sp = True
        else:
            prev_sp = False
        i += 1
    return True


def _verb_name(rest: bytes) -> str:
    parts = rest.split(b" ", 2)
    verb = parts[0].upper().decode("ascii", "replace")
    if verb != "UID":
        return verb if verb in KNOWN_VERBS else "UNKNOWN"
    sub = parts[1].upper().decode("ascii", "replace") if len(parts) > 1 else ""
    return f"UID {sub}" if sub in UID_SUBVERBS else "UID UNKNOWN"


class _Cursor:
    """IMAP argument reader without literals (the lines already passed _lexically_sound)."""

    def __init__(self, data: bytes):
        self.data, self.i = data, 0

    def eof(self) -> bool:
        return self.i >= len(self.data)

    def take(self, literal: bytes) -> bool:
        if self.data.startswith(literal, self.i):
            self.i += len(literal)
            return True
        return False

    def run(self, chars: frozenset[int]) -> bytes:
        start = self.i
        while self.i < len(self.data) and self.data[self.i] in chars:
            self.i += 1
        return self.data[start:self.i]

    def quoted(self) -> bool:
        if not self.take(b'"'):
            return False
        while self.i < len(self.data):
            c = self.data[self.i]
            if c == 0x5C:
                self.i += 2
                continue
            self.i += 1
            if c == 0x22:
                return True
        return False

    def astring(self, chars: frozenset[int] = _ASTRING) -> bool:
        if self.data[self.i:self.i + 1] == b'"':
            return self.quoted()
        return bool(self.run(chars))

    def number(self, *, nonzero: bool) -> bool:
        digits = self.run(_DIGITS)
        if not digits or len(digits) > 10 or (nonzero and digits[:1] == b"0") or int(digits) > _UINT32:
            return False
        return not nonzero or int(digits) > 0


def _seq_set(value: bytes) -> bool:
    elements = value.split(b",")
    if not value or len(elements) > MAX_FETCH_SET:
        return False
    for element in elements:
        ends = element.split(b":")
        if len(ends) > 2:
            return False
        for end in ends:
            if end == b"*":
                continue
            cur = _Cursor(end)
            if not cur.number(nonzero=True) or not cur.eof():
                return False
    return True


def _section(cur: _Cursor) -> bool:
    """Inside BODY.PEEK[…]: empty, HEADER, TEXT, HEADER.FIELDS[.NOT] (fields), or part n(.n)* with one of those
    suffixes or MIME. Ends by consuming ']'."""
    if cur.take(b"]"):
        return True
    has_part = False
    while cur.data[cur.i:cur.i + 1].isdigit():
        if not cur.number(nonzero=True):
            return False
        has_part = True
        if cur.take(b"]"):
            return True
        if not cur.take(b"."):
            return False
    text = cur.run(_WORD).upper()
    if text in (b"HEADER.FIELDS", b"HEADER.FIELDS.NOT"):
        if not (cur.take(b" (")):
            return False
        for count in range(1, MAX_HEADER_FIELDS + 2):
            if count > MAX_HEADER_FIELDS or not cur.run(_FIELD):
                return False
            if cur.take(b")"):
                break
            if not cur.take(b" "):
                return False
    elif not (text in (b"HEADER", b"TEXT") or (text == b"MIME" and has_part)):
        return False
    return cur.take(b"]")


def _fetch_items(cur: _Cursor) -> bool:
    """'(' item *(SP item) ')' and end of line, item by item: a BODY.PEEK[]BODY[] without a space does not pass."""
    if not cur.take(b"("):
        return False
    while True:
        word = cur.run(_WORD).upper()
        if word == b"BODY.PEEK":
            if not (cur.take(b"[") and _section(cur)):
                return False
            if cur.take(b"<") and not (cur.number(nonzero=False) and cur.take(b".")
                                        and cur.number(nonzero=True) and cur.take(b">")):
                return False
        elif word not in _FETCH_ATTS:
            return False
        if cur.take(b")"):
            return cur.eof()
        if not cur.take(b" "):
            return False


def _uid_search(cur: _Cursor) -> bool:
    while True:
        key = cur.run(_WORD).upper()
        if key in _SEARCH_STRING_KEYS:
            if not (cur.take(b" ") and cur.quoted()):
                return False
        elif key in _SEARCH_DATE_KEYS:
            if not (cur.take(b" ") and _DATE.fullmatch(cur.run(_ATOM))):
                return False
        elif key != b"ALL":
            return False
        if cur.eof():
            return True
        if not cur.take(b" "):
            return False


def _allowed_args(verb: str, args: bytes) -> bool:
    cur = _Cursor(args)
    if verb == "LOGIN":
        ok = cur.astring() and cur.take(b" ") and cur.astring()
    elif verb == "LIST":
        ok = cur.take(b'"" ') and cur.astring(_LIST_CHARS)
    elif verb == "STATUS":
        ok = cur.astring() and cur.take(b" (")
        while ok:
            ok = cur.run(_WORD).upper() in _STATUS_ATTS
            if ok and cur.take(b")"):
                break
            ok = ok and cur.take(b" ")
    elif verb == "EXAMINE":
        ok = cur.astring()
    elif verb == "UID SEARCH":
        ok = _uid_search(cur)
    elif verb == "UID FETCH":
        ok = _seq_set(cur.run(_SEQ)) and cur.take(b" ") and _fetch_items(cur)
    else:
        return False
    return bool(ok) and cur.eof()


def check_command(line: bytes, session: SessionState) -> Verdict:
    """One line from the child (with CRLF) → Verdict. Pure: does not change session. Deny by default.

    FATAL (BAD and the session closes): over 8 KiB, no final CRLF, empty, any byte outside printable
    ASCII (NUL, CR, LF, TAB, 8 bits), a tag that is not [A-Za-z0-9]{1,32} (e.g. '*' or '+'), no command, two
    SP in a row or SP at the edge (outside quotes), unclosed quotes or an escape other than \\\\ and \\", and any
    '{' outside quotes (literals {n}, {n+}, ~{n}).

    Allowed, case-insensitive and with exact arity (everything else → REFUSE):
      CAPABILITY                      LOCAL: the proxy answers "* CAPABILITY IMAP4rev1"
      NOOP | LOGOUT                   no arguments
      LOGIN <astring> <astring>       only once per session, never in the test session
      LIST "" <pattern>               atom pattern with % * or quoted
      STATUS <mailbox> (<MESSAGES/UNSEEN>…)
      EXAMINE <mailbox>               no parameters
      UID SEARCH <keys>               FROM/SUBJECT "text", SINCE/BEFORE d-Mon-yyyy, ALL; no CHARSET or RETURN
      UID FETCH <set> (<items>)       set [0-9,:*] of up to 1000 elements (each number 1..2^32-1); items UID,
                                      RFC822.SIZE, FLAGS, INTERNALDATE and BODY.PEEK[<section>]<n.m>; no modifiers
    In the test session only NOOP and LOGOUT are forwarded (and CAPABILITY locally); everything else is refused.
    """
    if not isinstance(line, bytes | bytearray) or len(line) > MAX_CLIENT_LINE or not line.endswith(CRLF):
        return Verdict(FATAL, "MALFORMED", None)
    body = bytes(line[:-2])
    if not body or _NOT_PRINTABLE.search(body):
        return Verdict(FATAL, "MALFORMED", None)
    tag, sp, rest = body.partition(b" ")
    if not _TAG.fullmatch(tag):
        return Verdict(FATAL, "MALFORMED", None)
    if not sp or not rest:
        return Verdict(FATAL, "MALFORMED", tag)
    verb = _verb_name(rest)
    if not _lexically_sound(body):
        return Verdict(FATAL, verb, tag)
    args = rest.partition(b" ")[2]
    if verb.startswith("UID "):
        args = args.partition(b" ")[2]
    if verb == "CAPABILITY":
        return Verdict(LOCAL if not args else REFUSE, verb, tag)
    if verb in ("NOOP", "LOGOUT"):
        return Verdict(ALLOW if not args else REFUSE, verb, tag)
    if session.probe or (verb == "LOGIN" and session.login_sent):
        return Verdict(REFUSE, verb, tag)
    return Verdict(ALLOW if args and _allowed_args(verb, args) else REFUSE, verb, tag)
