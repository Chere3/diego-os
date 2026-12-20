"""Read-only IMAP proxy (src/diego_os/gateway/imap_proxy.py) and the child side (deploy/launchers/imap_channel.py).

No real network: a FAKE Bridge on 127.0.0.1 (free port) with STARTTLS and test certificates generated with
/usr/bin/openssl in a temporary folder (without openssl, those tests are skipped). The fake Bridge stores every line it
receives, before and after TLS: the tests require that no forbidden command ever reaches it and that before TLS
nothing arrives other than the proxy's own STARTTLS. Emails, mailboxes and credentials are fictitious.
"""

from __future__ import annotations

import array
import fcntl
import imaplib
import importlib.util
import json
import logging
import os
import random
import socket
import ssl
import subprocess
import termios
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from diego_os import landlock
from diego_os.gateway import imap_proxy as ip
from diego_os.gateway.imap_proxy import ALLOW, FATAL, LOCAL, REFUSE, SessionState, check_command

ROOT = Path(__file__).resolve().parents[1]
CHANNEL = ROOT / "deploy" / "launchers" / "imap_channel.py"
LANDLOCK_EXEC = ROOT / "deploy" / "launchers" / "landlock_exec.py"
OPENSSL = "/usr/bin/openssl"
SYSTEM_PYTHON = "/usr/bin/python3"
PROTON_MCP = Path("/home/user/proyectos/proton-mcp")
FORWARDABLE = {"NOOP", "LOGOUT", "LOGIN", "LIST", "STATUS", "EXAMINE", "UID SEARCH", "UID FETCH"}
USER, PASSWORD = "usuario@example.invalid", 'cl"ave\\ficticia'


def _load_channel() -> Any:
    spec = importlib.util.spec_from_file_location("_dos_imap_channel_test", CHANNEL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


chan = _load_channel()
OPEN = SessionState()
PROBE = SessionState(probe=True)


def verdict(line: bytes, session: SessionState = OPEN) -> ip.Verdict:
    return check_command(line + b"\r\n", session)


# ------------------------------------------------------------------------------------- EXACT imaplib lines

RECORDER = r'''
import imaplib, random

class Recorder(imaplib.IMAP4):
    """Real imaplib without a socket: stores what it would send and answers OK to everything."""

    def __init__(self):
        self.debug, self.state, self.literal = 0, "NONAUTH", None
        self.tagged_commands, self.untagged_responses, self.continuation_response = {}, {}, ""
        self.is_readonly, self.tagnum, self._tls_established = False, 0, False
        self._mode_ascii()
        self.tagpre = imaplib.Int2AP(random.randint(4096, 65535))
        self.capabilities = ("IMAP4REV1", "STARTTLS")
        self._cmd_log_len, self._cmd_log_idx, self._cmd_log = 10, 0, {}
        self.sent = []

    def send(self, data):
        self.sent.append(data)

    def _command_complete(self, name, tag):
        return "OK", [None]

    def shutdown(self):
        pass


def record(user, password):
    """The same as what proton-mcp sends (imap_ro.py and mail.py), in its order."""
    r = Recorder()
    r.capability()                                    # IMAP4.__init__ -> _get_capabilities
    r.login(user, password)
    r.noop()                                          # BridgeConnection.get()
    r.list()
    r.status('"INBOX"', "(MESSAGES UNSEEN)")
    r.status('"Folders/Caja ficticia"', "(MESSAGES UNSEEN)")
    r.select('"INBOX"', readonly=True)                # EXAMINE
    r.uid("FETCH", "1:*", "(UID INTERNALDATE)")         # search_messages: date index (never UID SEARCH)
    r.uid("FETCH", "5,1001:1100", "(UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID)])")
    r.uid("FETCH", ",".join(str(u) for u in range(2, 802, 2)),
          "(UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID)])")   # batch of 400 without ranges
    r.uid("FETCH", "12", "(UID BODY.PEEK[])")
    r.logout()
    return [line.split(b" ", 1)[1] for line in r.sent]
'''

EXPECTED = [
    b"CAPABILITY\r\n",
    b'LOGIN usuario@example.invalid "cl\\"ave\\\\ficticia"\r\n',
    b"NOOP\r\n",
    b'LIST "" *\r\n',
    b'STATUS "INBOX" (MESSAGES UNSEEN)\r\n',
    b'STATUS "Folders/Caja ficticia" (MESSAGES UNSEEN)\r\n',
    b'EXAMINE "INBOX"\r\n',
    b"UID FETCH 1:* (UID INTERNALDATE)\r\n",
    b"UID FETCH 5,1001:1100 (UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID)])\r\n",
    b"UID FETCH " + ",".join(str(u) for u in range(2, 802, 2)).encode()
    + b" (UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID)])\r\n",
    b"UID FETCH 12 (UID BODY.PEEK[])\r\n",
    b"LOGOUT\r\n",
]


def _assert_renderings_allowed(lines: list[bytes]) -> None:
    assert lines == EXPECTED
    state = SessionState()
    for line in lines:
        got = check_command(b"Abcd12 " + line, state)
        assert got.action == (LOCAL if line.startswith(b"CAPABILITY") else ALLOW), line
        if got.action == ALLOW:
            assert ip._forward_verb(b"Abcd12 " + line, state) == got.verb
        if got.verb == "LOGIN":
            state.login_sent = True


def test_imaplib_renderings_of_proton_mcp_are_allowed():
    namespace: dict[str, Any] = {}
    exec(RECORDER, namespace)  # noqa: S102 - fixed code from this file
    _assert_renderings_allowed(namespace["record"](USER, PASSWORD))


@pytest.mark.skipif(not Path(SYSTEM_PYTHON).exists(), reason=f"{SYSTEM_PYTHON} (proton-mcp's Python) missing")
def test_imaplib_renderings_of_the_child_python_are_allowed():
    """The same lines with the system Python's imaplib (the one proton-mcp uses)."""
    code = RECORDER + "\nimport json, sys\nprint(json.dumps([x.decode('ascii') for x in record(*sys.argv[1:])]))"
    out = subprocess.run([SYSTEM_PYTHON, "-I", "-B", "-c", code, USER, PASSWORD], capture_output=True, text=True,
                         timeout=60, check=True)
    _assert_renderings_allowed([x.encode("ascii") for x in json.loads(out.stdout)])


# -------------------------------------------------------------------------------------------- deny by default

FORBIDDEN = [
    b"SELECT INBOX", b'SELECT "INBOX"', b"select inbox", b"SeLeCt INBOX", b"STORE 1 +FLAGS (\\Deleted)",
    b"store 1:* +flags.silent (\\Seen)", b"UID STORE 1 +FLAGS (\\Seen)", b"uid store 1 -FLAGS (\\Seen)",
    b"UiD StOrE 1 FLAGS ()", b"COPY 1 Trash", b"UID COPY 1 Trash", b'uid copy 1:* "Archive"', b"MOVE 1 Trash",
    b"UID MOVE 1 Trash", b"uid move 1 INBOX", b"EXPUNGE", b"expunge", b"UID EXPUNGE 1", b"uid expunge 1:*",
    b'APPEND INBOX (\\Seen) "x"', b"append INBOX", b"CREATE x", b'create "Nueva"', b'DELETE "INBOX"', b"delete x",
    b"RENAME a b", b'rename "INBOX" "x"', b"SUBSCRIBE INBOX", b"UNSUBSCRIBE INBOX", b"CLOSE", b"UNSELECT", b"IDLE",
    b"idle", b"AUTHENTICATE PLAIN", b"authenticate XOAUTH2 abc", b"STARTTLS", b"starttls", b"COMPRESS DEFLATE",
    b"ENABLE UTF8=ACCEPT", b"enable CONDSTORE", b"ID NIL", b'ID ("name" "x")', b"NAMESPACE", b'LSUB "" *',
    b"FETCH 1 BODY[]", b"FETCH 1 (BODY.PEEK[])", b"fetch 1:* (FLAGS)", b"SEARCH ALL", b"search UNSEEN",
    b"UID SORT (DATE) UTF-8 ALL", b"UID THREAD REFERENCES UTF-8 ALL", b"UID REPLACE 1 INBOX", b"CHECK",
    b'XLIST "" *', b"GETQUOTAROOT INBOX", b"SETACL INBOX anyone lrswipkxtea",
    b'SETMETADATA INBOX (/private/comment "x")', b"UNAUTHENTICATE", b"XFOO", b"X-SECRET bar", b"UID",
    b"UID FOO 1", b"CAPABILITY extra", b"NOOP now", b"LOGOUT now",
]

BAD_ARGUMENTS = [
    b'LIST "x" *', b"LIST", b'LIST "" * extra', b'LIST (SUBSCRIBED) "" *', b'LIST "" * RETURN (STATUS (MESSAGES))',
    b"STATUS INBOX (MESSAGES UNSEEN RECENT)", b"STATUS INBOX ()", b"STATUS INBOX MESSAGES", b"STATUS INBOX",
    b"EXAMINE INBOX (CONDSTORE)", b"EXAMINE", b"EXAMINE a b", b'UID SEARCH CHARSET UTF-8 FROM "x"',
    b"UID SEARCH UNSEEN", b"UID SEARCH RETURN (ALL) ALL", b"UID SEARCH FROM x", b"UID SEARCH SINCE 2026-12-01",
    b"UID SEARCH SINCE 32-Dec-2026", b"UID SEARCH SINCE 01-Foo-2026", b'UID SEARCH OR FROM "a" FROM "b"',
    b"UID SEARCH NOT ALL", b"UID SEARCH (ALL)", b"UID SEARCH UID 1:*", b"UID SEARCH", b"UID FETCH 1 UID",
    b"UID FETCH 1 (BODY[])", b"UID FETCH 1 (body[])", b"UID FETCH 1 (RFC822)", b"UID FETCH 1 (RFC822.TEXT)",
    b"UID FETCH 1 (RFC822.HEADER)", b"UID FETCH 1 (BINARY[1])", b"UID FETCH 1 (BINARY.PEEK[1])",
    b"UID FETCH 1 (BODY.PEEK[]BODY[])", b"UID FETCH 1 (BODY.PEEK[HEADER] BODY[])", b"UID FETCH 1 (UID) (CHANGEDSINCE 1)",
    b"UID FETCH 1 (UID ENVELOPE)", b"UID FETCH 1 (BODYSTRUCTURE)", b"UID FETCH 1 (BODY)", b"UID FETCH 1 ALL",
    b"UID FETCH 1 (FAST)", b"UID FETCH 0 (UID)", b"UID FETCH 01 (UID)", b"UID FETCH 1,,2 (UID)",
    b"UID FETCH 1:2:3 (UID)", b"UID FETCH 4294967296 (UID)", b"UID FETCH x (UID)", b"UID FETCH 1 ()",
    b"UID FETCH 1 (UID", b"UID FETCH 1 (BODY.PEEK[MIME])", b"UID FETCH 1 (BODY.PEEK[1.])", b"UID FETCH 1 (BODY.PEEK[0])",
    b"UID FETCH 1 (BODY.PEEK[HEADER.FIELDS ()])", b"UID FETCH 1 (BODY.PEEK[HEADER.FIELDS FROM])",
    b"UID FETCH 1 (BODY.PEEK[HEADER]<1>)", b"UID FETCH 1 (BODY.PEEK[HEADER]<1.0>)", b"UID FETCH 1 (BODY.PEEK[TEXT]<a.b>)",
    b"UID FETCH 1 (BODY.PEEK[HEADER] )", b"UID FETCH 1 (BODY.PEEK)", b"UID FETCH 1 (BODY.PEEK[HEADER]extra)",
    b"UID FETCH " + b",".join(b"%d" % i for i in range(1, 1002)) + b" (UID)",
    b"LOGIN onlyuser", b"LOGIN a b c", b"LOGIN (a) b",
]


@pytest.mark.parametrize("line", FORBIDDEN + BAD_ARGUMENTS)
def test_everything_else_is_refused(line):
    got = verdict(b"A1 " + line)
    assert got.action == REFUSE and got.tag == b"A1", line
    vocabulary = ip.KNOWN_VERBS | {f"UID {s}" for s in ip.UID_SUBVERBS} | {"UNKNOWN", "UID UNKNOWN"}
    assert got.verb in vocabulary
    assert ip._forward_verb(b"A1 " + line + b"\r\n", OPEN) is None or got.verb in FORWARDABLE


@pytest.mark.parametrize("items", [
    b"(UID)", b"(uid flags internaldate rfc822.size)", b"(BODY.PEEK[])", b"(BODY.PEEK[]<0.1024>)",
    b"(BODY.PEEK[HEADER])", b"(BODY.PEEK[TEXT]<10.20>)", b"(BODY.PEEK[1])", b"(BODY.PEEK[1.2])",
    b"(BODY.PEEK[1.2.MIME])", b"(BODY.PEEK[2.HEADER])", b"(BODY.PEEK[1.TEXT])",
    b"(BODY.PEEK[HEADER.FIELDS.NOT (X-SPAM)])", b"(body.peek[1.header.fields (from to)])",
    b"(UID BODY.PEEK[HEADER] BODY.PEEK[TEXT]<0.100>)"])
@pytest.mark.parametrize("uids", [b"1", b"1:*", b"*", b"1,2,5:7", b"4294967295"])
def test_peek_fetch_variants_are_allowed(items, uids):
    line = b"A1 UID FETCH " + uids + b" " + items
    assert verdict(line).action == ALLOW
    assert ip._forward_verb(line + b"\r\n", OPEN) == "UID FETCH"


@pytest.mark.parametrize("line", [
    b"A1 APPEND INBOX {3}\r\n", b"A1 APPEND INBOX {3+}\r\n", b"A1 APPEND INBOX ~{3}\r\n", b"A1 LOGIN {5}\r\n",
    b"A1 LOGIN user {8+}\r\n", b"A1 UID SEARCH SUBJECT {4}\r\n", b"A1 SELECT {5}\r\n", b"A1 NOOP {0}\r\n",
    b"A1 NOOP\x00\r\n", b'A1 LIST "" "caf\xc3\xa9"\r\n', b"A1 NOOP\x80\r\n", b"A1\tNOOP\r\n", b'A1 LIST\t"" *\r\n',
    b"A1  NOOP\r\n", b'A1 LIST ""  *\r\n', b"A1 NOOP \r\n", b" A1 NOOP\r\n", b"A1 NOOP\n", b"A1 NOOP", b"A1 NOOP\r",
    b"A1 NO\rOP\r\n", b"A1 NO\nOP\r\n", b"\r\n", b"A1\r\n", b"* NOOP\r\n", b"+ NOOP\r\n", b"A-1 NOOP\r\n",
    b"A1.2 NOOP\r\n", b"A" * 33 + b" NOOP\r\n", b"A1* NOOP\r\n", b'A1 LIST "" "abc\r\n', b'A1 LOGIN a "b\\x"\r\n',
    b'A1 LOGIN a "b\\\r\n', b'A1 UID SEARCH SUBJECT "' + b"x" * 9000 + b'"\r\n', b"A1 NOOP\x7f\r\n"])
def test_malformed_lines_are_fatal(line):
    assert check_command(line, OPEN).action == FATAL
    assert check_command(line, PROBE).action == FATAL
    # The second guard is coarser (verb, trailing literal, BODY[): it never lets out a literal or another verb.
    assert ip._forward_verb(line, OPEN) in (None, *FORWARDABLE)
    if line.rstrip(b"\r\n").endswith(b"}") or len(line) > ip.MAX_CLIENT_LINE:
        assert ip._forward_verb(line, OPEN) is None


def test_quoted_braces_and_double_spaces_are_data_not_syntax():
    assert verdict(b'A1 UID SEARCH SUBJECT "Re:  {5} hola" SINCE 1-Dec-2026').action == ALLOW
    assert verdict(b'A1 LOGIN usuario "  {8+}"').action == ALLOW


def test_login_once_and_never_in_the_probe():
    assert verdict(b"A1 LOGIN usuario clave").action == ALLOW
    assert verdict(b"A1 LOGIN usuario clave", SessionState(login_sent=True)).action == REFUSE
    assert ip._forward_verb(b"A1 LOGIN usuario clave\r\n", SessionState(login_sent=True)) is None
    assert verdict(b"A1 LOGIN usuario clave", PROBE).action == REFUSE
    assert ip._forward_verb(b"A1 LOGIN usuario clave\r\n", PROBE) is None


def test_probe_sessions_only_forward_noop_and_logout():
    assert verdict(b"A1 NOOP", PROBE).action == ALLOW
    assert verdict(b"A1 logout", PROBE).action == ALLOW
    assert verdict(b"A1 CAPABILITY", PROBE).action == LOCAL
    for line in (b'A1 LIST "" *', b"A1 UID FETCH 1 (UID)", b'A1 EXAMINE "INBOX"', b"A1 UID SEARCH ALL"):
        assert verdict(line).action == ALLOW and verdict(line, PROBE).action == REFUSE
    for line in (b'A1 LIST "" *\r\n', b"A1 LOGIN a b\r\n", b"A1 NOOP x\r\n", b"A1  NOOP\r\n"):
        assert ip._PROBE_FORWARD.fullmatch(line) is None


def test_refusals_never_echo_arguments():
    got = verdict(b"A1 Xclave-secreta-123 INBOX")
    assert (got.action, got.verb) == (REFUSE, "UNKNOWN")
    assert verdict(b"A1 UID Xclave-secreta-123 1").verb == "UID UNKNOWN"
    assert ip.refusal(b"A1", "UID STORE") == b"A1 NO [CANNOT] diego-os-imap-proxy: read-only, UID STORE refused\r\n"
    assert ip.refusal(b"A1", "UID STORE").startswith(b"A1 " + chan.REFUSAL_MARKER + b":")


def test_check_command_never_raises_on_garbage():
    rng = random.Random(20261214)
    alphabet = b'ABC abc019 ()[]<>{}"\\*%+~.,:-\r\n\t\x00\xff'
    for _ in range(4000):
        line = bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 60))) + rng.choice([b"\r\n", b""])
        for session in (OPEN, PROBE):
            assert check_command(line, session).action in (ALLOW, LOCAL, REFUSE, FATAL)


def test_markers_are_identical_in_both_modules():
    for name in ("PROXY_NAME", "GREETING", "REFUSAL_MARKER", "REQ_PROBE", "REQ_SESSION", "REP_OK", "REP_ERR",
                 "VERDICT_PASS", "VERDICT_FAIL"):
        assert getattr(ip, name) == getattr(chan, name), name
    battery = [b"dosp%d " % i + c + b"\r\n" for i, c in enumerate(chan.battery("0" * 16))]
    assert len(battery) >= ip.PROBE_MIN_REFUSED
    verdicts = [check_command(line, PROBE) for line in battery]
    assert {v.action for v in verdicts} == {REFUSE}                 # none is fatal: the probe stays alive
    assert ip.PROBE_REQUIRED_VERBS <= {v.verb for v in verdicts}
    assert not [line for line in battery if ip._forward_verb(line, OPEN)]


def test_constructor_validation(tmp_path):
    ca = str(tmp_path / "ca.pem")
    for upstream in (("192.168.1.5", 1143), ("localhost", 1143), ("127.0.0.1", 0), ("127.0.0.1", 70000)):
        with pytest.raises(ValueError):
            ip.ImapReadOnlyProxy(upstream, ca_file=ca)
    with pytest.raises(ValueError):
        ip.ImapReadOnlyProxy(ca_file="relative/ca.pem")
    assert ip.ImapReadOnlyProxy(("::1", 1143), ca_file=ca).family == socket.AF_INET6
    report = ip.ImapReadOnlyProxy(ca_file=ca).channel_report("nope")
    assert report["probe_ok"] is False and report["last_error_class"] == "UnknownChannel"


# ------------------------------------------------------------------------------------------------- ip.ServerFramer

def _drain(framer: ip.ServerFramer) -> list[ip.Piece]:
    pieces = []
    while (piece := framer.pull()) is not None:
        pieces.append(piece)
    return pieces


FETCH_STREAM = (b"* 1 FETCH (UID 1 BODY[] {27}\r\nA1 OK fake\r\n+ more\r\n* BYE x)\r\n"
                b"* 2 FETCH (BODY[1] {3}\r\nabc BODY[2] {0}\r\n BODY[3] {2}\r\nxy)\r\n* 3 EXISTS\r\nA1 OK done\r\n")


def test_framer_literals_split_across_reads():
    framer = ip.ServerFramer()
    pieces = []
    for i in range(len(FETCH_STREAM)):
        framer.feed(FETCH_STREAM[i:i + 1])
        pieces += _drain(framer)
    assert b"".join(p.data for p in pieces) == FETCH_STREAM
    firsts = [p.first for p in pieces if p.first is not None]
    assert firsts == [b"* 1 FETCH (UID 1 BODY[] {27}", b"* 2 FETCH (BODY[1] {3}", b"* 3 EXISTS", b"A1 OK done"]
    assert sum(p.end for p in pieces) == 4 and framer.at_boundary
    # The same in one go: the literal's "A1 OK fake" never opens (or closes) a response.
    framer = ip.ServerFramer()
    framer.feed(FETCH_STREAM)
    whole = _drain(framer)
    assert [p.first for p in whole if p.first] == firsts
    assert [ip._classify(f, b"A1") for f in firsts] == ["untagged", "untagged", "untagged", "OK"]


def test_framer_limits():
    for data in (b"x" * 65, b"* " + b"x" * 70 + b"\r\n"):
        framer = ip.ServerFramer(max_line=64, max_literal=10)
        framer.feed(data)
        with pytest.raises(ip.FramingError):
            _drain(framer)
    for data in (b"* 1 FETCH (BODY[] {11}\r\n", b"* 1 FETCH (BODY[] {12345678901}\r\n", b"* OK x\n"):
        framer = ip.ServerFramer(max_line=64, max_literal=10)
        framer.feed(data)
        with pytest.raises(ip.FramingError):
            _drain(framer)
    framer = ip.ServerFramer(max_line=64, max_literal=10)
    framer.feed(b"* 1 FETCH (BODY[] {10}\r\n0123456789)\r\n")
    assert [p.end for p in _drain(framer)] == [False, False, True]
    framer = ip.ServerFramer()
    framer.feed(b"* OK partial")
    assert framer.pull() is None and framer.pending == 12


@pytest.mark.parametrize("line", [b"* 1 FETCH (BODY[] {12}", b"* x {12{34}", b"* x {}", b"* x {a}", b"* x {1+}",
                                  b"* x }", b"* x {007}", b"A1 OK {5}", b"* x ~{5}", b"* x {5} "])
def test_literal_detection_matches_imaplib(line):
    match = imaplib.Literal.match(line)
    assert ip._literal_size(line + b"\r\n") == (int(match.group("size")) if match else None)


def test_classify():
    assert ip._classify(b"+ go ahead", b"A1") == "continuation"
    assert ip._classify(b"A1 NO x", b"A1") == "NO"
    assert ip._classify(b"A2 OK x", b"A1") == "unexpected"
    assert ip._classify(b"A1 ok x", b"A1") == "unexpected"
    assert ip._classify(b"A1", b"A1") == "unexpected"


# ---------------------------------------------------------------------------------------- fake Bridge (STARTTLS)

@dataclass(frozen=True)
class Certs:
    ca: Path
    leaf: Path
    key: Path
    wrong_ca: Path


@pytest.fixture(scope="module")
def certs(tmp_path_factory) -> Certs:
    return make_certs(tmp_path_factory.mktemp("imap-certs"))


def make_certs(folder: Path) -> Certs:
    """Test CA, leaf for 127.0.0.1 and another foreign CA (tests/test_attest_mechanisms.py uses it too)."""
    if not Path(OPENSSL).exists():
        pytest.skip("openssl missing")

    def run(*args: str) -> None:
        subprocess.run([OPENSSL, *args], cwd=folder, check=True, capture_output=True, timeout=60)

    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    for name in ("ca", "wrong"):
        run("req", "-x509", *ec, "-keyout", f"{name}.key", "-out", f"{name}.pem", "-days", "2", "-subj",
            f"/CN=diego-os test {name}", "-addext", "basicConstraints=critical,CA:TRUE", "-addext",
            "keyUsage=critical,keyCertSign,cRLSign")
    run("req", *ec, "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=127.0.0.1")
    (folder / "ext.cnf").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n"
                                    "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
                                    "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out",
        "leaf.pem", "-days", "2", "-extfile", "ext.cnf")
    return Certs(folder / "ca.pem", folder / "leaf.pem", folder / "leaf.key", folder / "wrong.pem")


def _verb(line: bytes) -> str:
    parts = line.rstrip(b"\r\n").split(b" ")
    verb = parts[1].upper().decode() if len(parts) > 1 else ""
    return f"UID {parts[2].upper().decode()}" if verb == "UID" and len(parts) > 2 else verb


@dataclass
class Connection:
    pre_tls: list[bytes] = field(default_factory=list)
    post_tls: list[bytes] = field(default_factory=list)


class FakeBridge:
    """Fake Bridge: greeting, STARTTLS with its certificate and fixed responses. Stores EVERYTHING it receives."""

    BODY_TAIL = b"x" * 70000

    def __init__(self, certs: Certs, *, greeting: bytes = b"* OK [CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN] fake\r\n",
                 starttls_reply: bytes = b"OK", inject: bytes = b"", continuation_for: str | None = None,
                 answer_everything: bool = False, logout_tagged: bool = True):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(certs.leaf, certs.key)
        self.greeting, self.starttls_reply, self.inject = greeting, starttls_reply, inject
        self.continuation_for, self.answer_everything = continuation_for, answer_everything
        self.logout_tagged = logout_tagged
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        self.connections: list[Connection] = []
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self) -> None:
        self.listener.close()

    def lines(self) -> list[bytes]:
        return [line for c in self.connections for line in (*c.pre_tls, *c.post_tls)]

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        record = Connection()
        self.connections.append(record)
        tls: ssl.SSLSocket | None = None
        try:
            conn.settimeout(10)
            conn.sendall(self.greeting)
            while True:                                    # before TLS: byte by byte (does not eat the ClientHello)
                line = b""
                while not line.endswith(b"\n") and len(line) < 9000:
                    byte = conn.recv(1)
                    if not byte:
                        return
                    line += byte
                record.pre_tls.append(line)
                tag = line.split(b" ", 1)[0]
                if _verb(line) == "STARTTLS":
                    conn.sendall(tag + b" " + self.starttls_reply + b" Begin TLS negotiation now\r\n" + self.inject)
                    if self.starttls_reply == b"OK":
                        break
                else:
                    conn.sendall(tag + b" BAD not before STARTTLS\r\n")
            tls = self.context.wrap_socket(conn, server_side=True)
            reader = tls.makefile("rb")
            while line := reader.readline(9000):
                record.post_tls.append(line)
                tls.sendall(self._answer(line.split(b" ", 1)[0], _verb(line), line))
                if _verb(line) == "LOGOUT":
                    return
        except (OSError, ValueError):
            return
        finally:
            if tls is not None:
                tls.close()
            conn.close()

    def _answer(self, tag: bytes, verb: str, line: bytes) -> bytes:
        done = tag + b" OK " + verb.encode() + b" completed\r\n"
        if verb == self.continuation_for:
            return b"+ go ahead\r\n"
        if verb == "LIST":
            return (b'* LIST (\\HasNoChildren) "/" "INBOX"\r\n'
                    b'* LIST (\\HasNoChildren) "/" "Folders/Caja ficticia"\r\n' + done)
        if verb == "STATUS":
            return b'* STATUS "INBOX" (MESSAGES 3 UNSEEN 1)\r\n' + done
        if verb == "EXAMINE":
            return (b"* FLAGS (\\Seen \\Deleted)\r\n* 3 EXISTS\r\n* OK [UIDVALIDITY 7] ok\r\n"
                    + tag + b" OK [READ-ONLY] EXAMINE completed\r\n")
        if verb == "UID SEARCH":
            return b"* SEARCH 11 12 13\r\n" + done
        if verb == "UID FETCH" and b"INTERNALDATE" in line.upper():       # search_messages index
            return b"".join(b'* %d FETCH (UID %d INTERNALDATE "07-Dec-2026 10:00:00 +0000")\r\n' % (seq, uid)
                            for seq, uid in ((1, 11), (2, 12), (3, 13))) + done
        if verb == "UID FETCH" and b"HEADER.FIELDS" in line.upper():
            out = b""
            for seq, uid in ((1, 11), (2, 12), (3, 13)):
                headers = (f"From: Remitente Ficticio <r{uid}@example.invalid>\r\nSubject: Asunto {uid}\r\n"
                           f"Date: Mon, 7 Dec 2026 10:00:00 +0000\r\nMessage-ID: <{uid}@example.invalid>\r\n\r\n"
                           ).encode()
                out += (b"* %d FETCH (UID %d RFC822.SIZE 900 BODY[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID)] {%d}"
                        b"\r\n" % (seq, uid, len(headers)) + headers + b")\r\n")
            return out + done
        if verb == "UID FETCH":
            # The email carries a fake tagged line with the REAL tag, a BYE and a '+': inside the literal they do
            # not count.
            body = (b"Subject: x\r\n\r\nLine 1\r\n" + tag + b" OK injected inside the literal\r\n* BYE fake\r\n"
                    b"+ fake continuation\r\n" + self.BODY_TAIL + b"\r\n")
            return b"* 2 FETCH (UID 12 BODY[] {%d}\r\n" % len(body) + body + b")\r\n" + done
        if verb == "LOGOUT":
            return b"* BYE adios\r\n" + (done if self.logout_tagged else b"")
        if verb in ("NOOP", "LOGIN") or self.answer_everything:
            return done
        return tag + b" BAD unknown command\r\n"


def assert_bridge_clean(bridge: FakeBridge) -> None:
    """Nothing before TLS except the proxy's STARTTLS; after it, only read verbs and never BODY[ or RFC822."""
    for record in bridge.connections:
        assert record.pre_tls in ([], [b"dos0 STARTTLS\r\n"])
        for line in record.post_tls:
            assert _verb(line) in FORWARDABLE, line
            assert ip._FETCH_DANGER.search(line) is None or _verb(line) != "UID FETCH"


@pytest.fixture()
def make_bridge(certs) -> Iterator[Callable[..., FakeBridge]]:
    bridges: list[FakeBridge] = []

    def make(**kwargs: Any) -> FakeBridge:
        bridges.append(FakeBridge(certs, **kwargs))
        return bridges[-1]

    yield make
    for bridge in bridges:
        bridge.close()
        assert_bridge_clean(bridge)


@pytest.fixture()
def make_proxy(certs) -> Iterator[Callable[..., ip.ImapReadOnlyProxy]]:
    proxies: list[ip.ImapReadOnlyProxy] = []

    def make(port: int, **kwargs: Any) -> ip.ImapReadOnlyProxy:
        kwargs.setdefault("ca_file", str(certs.ca))
        kwargs.setdefault("connect_timeout", 5.0)
        kwargs.setdefault("probe_timeout", 20.0)
        proxies.append(ip.ImapReadOnlyProxy(("127.0.0.1", port), **kwargs))
        return proxies[-1]

    yield make
    for proxy in proxies:
        proxy.close()


@pytest.fixture()
def channel() -> Iterator[Callable[[ip.ImapReadOnlyProxy], tuple[str, int]]]:
    fds: list[int] = []

    def open_channel(proxy: ip.ImapReadOnlyProxy) -> tuple[str, int]:
        cid, fd = proxy.new_channel()
        fds.append(fd)
        return cid, fd

    yield open_channel
    for fd in fds:
        os.close(fd)


@pytest.fixture()
def patched_imaplib(monkeypatch) -> None:
    """install() patches imaplib.IMAP4 (the class): restored at the end of each test."""
    monkeypatch.setattr(imaplib.IMAP4, "_create_socket", imaplib.IMAP4._create_socket)
    monkeypatch.setattr(imaplib.IMAP4, "starttls", imaplib.IMAP4.starttls)
    monkeypatch.setattr(imaplib.IMAP4, "send", imaplib.IMAP4.send)
    monkeypatch.setattr(imaplib.IMAP4, "login", imaplib.IMAP4.login)


def session(fd: int) -> socket.socket | None:
    """One S session over the channel, the way install() asks for it."""
    control = chan._dup_channel(fd)
    try:
        control.settimeout(10)
        sock = chan._request(control, chan.REQ_SESSION)
    finally:
        control.close()
    if sock is not None:
        sock.settimeout(10)
    return sock


def read_all(sock: socket.socket) -> bytes:
    data = b""
    while chunk := sock.recv(65536):
        data += chunk
    return data


def wait_until(condition: Callable[[], bool], timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return condition()


# ------------------------------------------------------------------------------------------------------ end to end

def test_probe_passes_and_only_noop_and_logout_reach_the_bridge(make_bridge, make_proxy, channel):
    bridge = make_bridge()
    proxy = make_proxy(bridge.port)
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20) is True
    report = proxy.channel_report(cid)
    assert report["probe_ok"] is True and report["upstream_tls_pinned"] is True
    assert report["probe_refused"] == len(chan.battery("0"))
    assert (report["sessions"], report["refusals"], report["anomalies"]) == (0, 0, 0)
    assert report["channel_open"] is True and report["checked_at"]
    assert set(report) == {"probe_ok", "probe_refused", "upstream_tls_pinned", "sessions", "refusals", "anomalies",
                           "checked_at", "last_error_class", "channel_open"}
    assert len(bridge.connections) == 1
    assert bridge.connections[0].pre_tls == [b"dos0 STARTTLS\r\n"]
    assert [_verb(line) for line in bridge.connections[0].post_tls] == ["NOOP", "LOGOUT"]
    # A second P on the same channel is denied (a single probe per channel) and counts as an anomaly.
    control = chan._dup_channel(fd)
    control.settimeout(10)
    assert chan._request(control, chan.REQ_PROBE) is None
    control.close()
    assert proxy.channel_report(cid)["anomalies"] == 1 and proxy.channel_report(cid)["probe_ok"] is True


def test_real_imaplib_reads_through_the_proxy(certs, make_bridge, make_proxy, channel, patched_imaplib, caplog):
    caplog.set_level(logging.INFO)
    bridge = make_bridge()
    proxy = make_proxy(bridge.port)
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    chan.install(fd)
    conn = imaplib.IMAP4("127.0.0.1", 1143, timeout=10)      # host and port are ignored: it goes through the channel
    assert conn.sock.family == socket.AF_UNIX and conn.capabilities == ("IMAP4REV1",)
    conn.starttls(ssl_context=ssl.create_default_context(cafile=str(certs.ca)))
    assert conn.login(USER, PASSWORD)[0] == "OK"
    typ, folders = conn.list()
    assert typ == "OK" and len(folders) == 2
    typ, status = conn.status('"INBOX"', "(MESSAGES UNSEEN)")
    assert typ == "OK" and b"UNSEEN 1" in status[0]
    assert conn.select('"INBOX"', readonly=True)[0] == "OK"
    typ, found = conn.uid("SEARCH", "FROM", '"r12@example.invalid"', "SINCE", "01-Dec-2026")
    assert typ == "OK" and found == [b"11 12 13"]
    typ, heads = conn.uid("FETCH", "13,12,11", "(UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE "
                                                "MESSAGE-ID)])")
    assert typ == "OK" and len([h for h in heads if isinstance(h, tuple)]) == 3
    typ, body = conn.uid("FETCH", "12", "(UID BODY.PEEK[])")
    assert typ == "OK" and isinstance(body[0], tuple)
    assert b"OK injected inside the literal" in body[0][1] and body[0][1].endswith(FakeBridge.BODY_TAIL + b"\r\n")
    assert conn.noop()[0] == "OK"
    assert conn.logout()[0] == "BYE"
    assert len(bridge.connections) == 2 and bridge.connections[1].pre_tls == [b"dos0 STARTTLS\r\n"]
    assert [_verb(line) for line in bridge.connections[1].post_tls] == [
        "LOGIN", "LIST", "STATUS", "EXAMINE", "UID SEARCH", "UID FETCH", "UID FETCH", "NOOP", "LOGOUT"]
    report = proxy.channel_report(cid)
    assert (report["sessions"], report["refusals"], report["anomalies"]) == (1, 0, 0)
    assert "clave" not in json.dumps(report) and "INBOX" not in json.dumps(report)
    assert not [r for r in caplog.records if r.name.startswith(("asyncio", "diego_os")) or "clave" in r.getMessage()]


@pytest.mark.skipif(not (Path(SYSTEM_PYTHON).exists() and (PROTON_MCP / "proton_mcp" / "mail.py").exists()),
                    reason="needs /usr/bin/python3 and a proton-mcp checkout")
def test_proton_mcp_code_through_the_proxy_with_no_tcp(certs, make_bridge, make_proxy, channel, tmp_path):
    """proton-mcp's REAL code (unchanged) with the system Python, in a child with an inherited fd and, if there is
    Landlock, without TCP (--connect-tcp none): everything goes through the proxy, and the child cannot reach the Bridge port."""
    bridge = make_bridge()
    proxy = make_proxy(bridge.port)
    cid, fd = channel(proxy)
    script = tmp_path / "child.py"
    script.write_text(r'''
import importlib.util, json, os, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("imap_channel", sys.argv[1])
chan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chan)
fd = chan.parse_channel_fd(os.environ[chan.ENV_CHANNEL_FD])
out = {"tcp_blocked": chan.tcp_blocked((int(sys.argv[3]),)), "inheritable": os.get_inheritable(fd),
       "probe": chan.run_probe(fd, timeout=30)}
chan.install(fd)
sys.path.insert(0, sys.argv[2])
from proton_mcp.imap_ro import BridgeConnection
from proton_mcp.mail import list_folders, read_message, search_messages
from proton_mcp.policy import Policy
policy = Policy(folders=frozenset({"INBOX"}), sender_domains={"INBOX": frozenset({"*"})})
conn = BridgeConnection("127.0.0.1", 1143, "usuario@example.invalid", Path(sys.argv[4]),
                        ["/usr/bin/printf", "clave-ficticia"], timeout=20)
folders = list_folders(conn, policy)
found, _ = search_messages(conn, policy, "INBOX", None, "Asunto", "2026-12-01", 5)
message, _ = read_message(conn, policy, "INBOX", 12, 2000)
conn.close()
out.update(unseen=[f.get("unseen") for f in folders], uids=[r["uid"] for r in found],
           text_ok="Line 1" in message["text"], truncated=message["truncated"])
print(json.dumps(out))
''')
    child = [SYSTEM_PYTHON, "-I", "-B", str(script), str(CHANNEL), str(PROTON_MCP), str(bridge.port), str(certs.ca)]
    sandboxed = landlock.impl().abi() >= 6
    if sandboxed:
        child = [SYSTEM_PYTHON, "-I", str(LANDLOCK_EXEC), "--connect-tcp", "none", "--bind-tcp", "none", "--scope",
                 "--", *child]
    out = subprocess.run(child, pass_fds=(fd,), env={"PATH": "/usr/bin", chan.ENV_CHANNEL_FD: str(fd)},
                         capture_output=True, text=True, timeout=120, check=False)
    assert out.returncode == 0, out.stderr[-2000:]
    result = json.loads(out.stdout)
    assert result["probe"] is True and result["inheritable"] is False
    assert result["unseen"] == [1] and result["uids"] == [13, 12, 11]
    assert result["text_ok"] is True and result["truncated"] is True
    if sandboxed:
        assert result["tcp_blocked"] is True
    report = proxy.channel_report(cid)
    assert report["probe_ok"] and report["sessions"] == 1 and report["anomalies"] == 0
    verbs = [_verb(line) for line in bridge.connections[1].post_tls]
    assert verbs[0] == "LOGIN" and verbs[-1] == "LOGOUT" and "LOGIN" not in verbs[1:]


def test_wrong_ca_fails_the_probe_and_sessions_are_refused(certs, make_bridge, make_proxy, channel,
                                                           patched_imaplib):
    bridge = make_bridge()
    proxy = make_proxy(bridge.port, ca_file=str(certs.wrong_ca))
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20) is False
    report = proxy.channel_report(cid)
    assert report["probe_ok"] is False and report["upstream_tls_pinned"] is False
    assert report["last_error_class"] == "SSLCertVerificationError"
    assert bridge.connections[0].pre_tls == [b"dos0 STARTTLS\r\n"] and bridge.connections[0].post_tls == []
    chan.install(fd)
    with pytest.raises(ConnectionRefusedError):            # OSError: proton-mcp treats it as an outage
        imaplib.IMAP4("127.0.0.1", 1143, timeout=10)
    assert proxy.channel_report(cid)["anomalies"] == 1


def test_session_with_a_squatter_cert_gets_bye_and_login_is_never_sent(certs, make_bridge, make_proxy, channel,
                                                                        patched_imaplib):
    """The probe passed; then the certificate on the other side is no longer the pinned one (another process on the port)."""
    bridge = make_bridge()
    proxy = make_proxy(bridge.port)
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    proxy.ca_file = str(certs.wrong_ca)
    sock = session(fd)
    assert sock is not None
    sock.sendall(b'a1 LOGIN usuario "clave-ficticia"\r\na2 LIST "" *\r\n')   # without waiting for the greeting
    assert read_all(sock) == ip.BYE_UNAVAILABLE
    sock.close()
    chan.install(fd)
    with pytest.raises(imaplib.IMAP4.error):
        imaplib.IMAP4("127.0.0.1", 1143, timeout=10)
    assert [len(c.post_tls) for c in bridge.connections] == [2, 0, 0]
    assert [c.pre_tls for c in bridge.connections] == [[b"dos0 STARTTLS\r\n"]] * 3
    assert not [line for line in bridge.lines() if _verb(line) == "LOGIN"]
    assert proxy.channel_report(cid)["last_error_class"] == "SSLCertVerificationError"


def test_session_before_the_probe_is_refused(make_bridge, make_proxy, channel):
    bridge = make_bridge()
    proxy = make_proxy(bridge.port)
    cid, fd = channel(proxy)
    assert session(fd) is None
    report = proxy.channel_report(cid)
    assert report["probe_ok"] is False and report["anomalies"] == 1 and bridge.connections == []
    assert chan.run_probe(fd, timeout=20) is True             # P is still the first valid request
    # But the channel already had an anomaly (an S before the probe: a legitimate child never does that): no more
    # sessions, even though the probe passed (fails closed; the gateway kills and relaunches the child).
    assert session(fd) is None
    report = proxy.channel_report(cid)
    assert report["probe_ok"] is True and report["sessions"] == 0 and report["anomalies"] == 2
    assert len(bridge.connections) == 1                       # only the probe's


def test_unknown_control_byte_closes_the_channel(make_bridge, make_proxy, channel):
    proxy = make_proxy(make_bridge().port)
    cid, fd = channel(proxy)
    control = chan._dup_channel(fd)
    control.settimeout(10)
    control.sendall(b"X")
    assert control.recv(1) == chan.REP_ERR and control.recv(1) == b""
    control.close()
    assert wait_until(lambda: proxy.channel_report(cid)["channel_open"] is False)
    assert proxy.channel_report(cid)["anomalies"] == 1
    proxy.close_channel(cid)
    assert proxy.channel_report(cid)["last_error_class"] == "UnknownChannel"


def test_broken_check_command_fails_the_probe_and_nothing_reaches_the_bridge(make_bridge, make_proxy, channel,
                                                                              monkeypatch):
    """A broken proxy (check_command lets everything through) and a Bridge that would answer OK to anything: the probe
    judge and the second guard cut it off; neither the child nor the proxy accepts the probe."""
    bridge = make_bridge(answer_everything=True)
    proxy = make_proxy(bridge.port)
    monkeypatch.setattr(ip, "check_command", lambda line, session: ip.Verdict(ALLOW, "NOOP", line.split(b" ")[0]))
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20) is False
    assert proxy.channel_report(cid)["probe_ok"] is False
    assert bridge.connections[0].post_tls == []
    assert session(fd) is None


def test_run_probe_rejects_a_proxy_that_forwards():
    """On the child side: if whoever answers the battery is not the proxy's own refusal (a proxy that forwarded and
    the Bridge answered), run_probe fails on the first command and does not go on."""
    seen: list[bytes] = []
    ours, theirs = socket.socketpair()

    def rogue(answer: Callable[[bytes], bytes], verdict_byte: bytes) -> None:
        ours.settimeout(10)
        assert ours.recv(1) == chan.REQ_PROBE
        a, b = socket.socketpair()
        socket.send_fds(ours, [chan.REP_OK], [b.fileno()])
        b.close()
        with a, a.makefile("rb") as reader:
            a.sendall(chan.GREETING)
            while line := reader.readline():
                seen.append(line)
                a.sendall(answer(line))
                if _verb(line) == "LOGOUT":
                    break
        ours.sendall(verdict_byte)

    def bridge_answers(line: bytes) -> bytes:
        return line.split(b" ")[0] + b" OK done\r\n"

    thread = threading.Thread(target=rogue, args=(bridge_answers, chan.VERDICT_PASS), daemon=True)
    thread.start()
    assert chan.run_probe(theirs.fileno(), timeout=10) is False
    thread.join(10)
    assert len(seen) == 1 and _verb(seen[0]) == "DELETE"

    # A channel that answers "fine" but whose verdict is N: the child does not go on either.
    def proxy_like(line: bytes) -> bytes:
        tag = line.split(b" ")[0]
        if _verb(line) == "NOOP":
            return tag + b" OK NOOP completed\r\n"
        if _verb(line) == "LOGOUT":
            return b"* BYE x\r\n" + tag + b" OK LOGOUT completed\r\n"
        return ip.refusal(tag, "UNKNOWN")

    for verdict_byte, expected in ((chan.VERDICT_FAIL, False), (chan.VERDICT_PASS, True)):
        seen.clear()
        thread = threading.Thread(target=rogue, args=(proxy_like, verdict_byte), daemon=True)
        thread.start()
        assert chan.run_probe(theirs.fileno(), timeout=10) is expected
        thread.join(10)
        assert len(seen) == len(chan.battery("0")) + 2
    ours.close()
    theirs.close()


def test_refusal_outside_the_probe_closes_the_session_and_is_audited(make_bridge, make_proxy, channel):
    bridge = make_bridge()
    events: list[tuple[str, ...]] = []
    proxy = make_proxy(bridge.port, audit=lambda *args: events.append(args))
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    assert events == []                                      # the probe's refusals are not anomalies
    sock = session(fd)
    assert sock is not None
    with sock, sock.makefile("rb") as reader:
        assert reader.readline() == ip.GREETING
        sock.sendall(b'a1 LOGIN usuario "clave-ficticia"\r\n')
        assert reader.readline() == b"a1 OK LOGIN completed\r\n"
        sock.sendall(b"a2 UID STORE 1 +FLAGS (\\Deleted)\r\n")
        assert reader.readline() == ip.refusal(b"a2", "UID STORE")
        assert reader.readline() == ip.BYE_CLOSED and reader.readline() == b""
    assert events == [("imap_refused", "UID STORE")]
    report = proxy.channel_report(cid)
    assert (report["sessions"], report["refusals"], report["anomalies"]) == (1, 1, 1)
    assert "clave" not in json.dumps(report) and "usuario" not in json.dumps(report)
    assert [_verb(line) for line in bridge.connections[1].post_tls] == ["LOGIN"]


@pytest.mark.parametrize(("line", "audited", "tag"), [
    (b"a1 APPEND INBOX {3}\r\n", "APPEND", b"a1"), (b"a1 APPEND INBOX {3+}\r\n", "APPEND", b"a1"),
    (b"a1 LOGIN {16}\r\n", "LOGIN", b"a1"), (b"* NOOP\r\n", "MALFORMED", None),
    (b"a1 NOOP\x00\r\n", "MALFORMED", None)])
def test_literals_and_malformed_lines_are_fatal_and_never_forwarded(make_bridge, make_proxy, channel, line,
                                                                     audited, tag):
    bridge = make_bridge()
    events: list[tuple[str, ...]] = []
    proxy = make_proxy(bridge.port, audit=lambda *args: events.append(args))
    _cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    sock = session(fd)
    assert sock is not None
    with sock:
        assert sock.recv(len(ip.GREETING)) == ip.GREETING
        sock.sendall(line + b"abc\r\n")
        reply = read_all(sock)
    assert reply == ip._bad(tag)
    assert events == [("imap_refused", audited)]
    assert bridge.connections[1].post_tls == []


def test_overlong_client_line_is_fatal(make_bridge, make_proxy, channel):
    bridge = make_bridge()
    proxy = make_proxy(bridge.port)
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    sock = session(fd)
    assert sock is not None
    with sock:
        assert sock.recv(len(ip.GREETING)) == ip.GREETING
        sock.sendall(b"a1 NOOP " + b"x" * 20000 + b"\r\n")
        assert read_all(sock) == ip._bad(None)
    assert bridge.connections[1].post_tls == [] and proxy.channel_report(cid)["anomalies"] == 1


def test_capability_is_answered_locally(make_bridge, make_proxy, channel):
    bridge = make_bridge()
    proxy = make_proxy(bridge.port)
    _cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    sock = session(fd)
    assert sock is not None
    with sock, sock.makefile("rb") as reader:
        assert reader.readline() == ip.GREETING
        sock.sendall(b"a1 CAPABILITY\r\n")
        assert reader.readline() == b"* CAPABILITY IMAP4rev1\r\n"
        assert reader.readline() == b"a1 OK CAPABILITY completed\r\n"
    assert wait_until(lambda: len(bridge.connections) == 2) and bridge.connections[1].post_tls == []


@pytest.mark.parametrize(("bridge_kwargs", "error"), [
    ({"inject": b"* OK [CAPABILITY IMAP4rev1 X] injected\r\n"}, "StartTlsInjection"),
    ({"greeting": b"* BYE ocupado\r\n"}, "UpstreamGreetingError"),
    ({"greeting": b"* PREAUTH already inside\r\n"}, "UpstreamGreetingError"),
    ({"starttls_reply": b"NO"}, "StartTlsRefused"),
])
def test_upstream_handshake_failures_fail_the_probe(make_bridge, make_proxy, channel, bridge_kwargs, error):
    bridge = make_bridge(**bridge_kwargs)
    proxy = make_proxy(bridge.port)
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20) is False
    report = proxy.channel_report(cid)
    assert report["probe_ok"] is False and report["upstream_tls_pinned"] is False
    assert report["last_error_class"] == error
    assert all(c.post_tls == [] for c in bridge.connections)


def test_bridge_down_fails_the_probe(make_proxy, channel):
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    proxy = make_proxy(port)
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20) is False
    assert proxy.channel_report(cid)["last_error_class"] == "ConnectionRefusedError"


def test_upstream_continuation_is_fatal(certs, make_bridge, make_proxy, channel, patched_imaplib):
    bridge = make_bridge(continuation_for="LIST")
    proxy = make_proxy(bridge.port)
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    chan.install(fd)
    conn = imaplib.IMAP4("127.0.0.1", 1143, timeout=10)
    conn.starttls()
    conn.login(USER, PASSWORD)
    with pytest.raises(imaplib.IMAP4.abort):
        conn.list()
    assert proxy.channel_report(cid)["last_error_class"] == "UpstreamProtocolError"


def test_idle_session_is_closed(make_bridge, make_proxy, channel):
    proxy = make_proxy(make_bridge().port, idle_timeout=1.0)
    _cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    sock = session(fd)
    assert sock is not None
    with sock:
        assert read_all(sock) == ip.GREETING + ip.BYE_IDLE


def test_session_limit_per_channel(make_bridge, make_proxy, channel):
    proxy = make_proxy(make_bridge().port)
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    open_sessions = [session(fd) for _ in range(ip.MAX_SESSIONS_PER_CHANNEL)]
    assert all(s is not None for s in open_sessions)
    assert session(fd) is None
    assert proxy.channel_report(cid)["last_error_class"] == "SessionLimit"
    for sock in open_sessions:
        assert sock is not None
        sock.close()
    assert wait_until(lambda: (s := session(fd)) is not None and (s.close() or True))


def test_patched_starttls_only_on_unix_sockets(patched_imaplib):
    ours, theirs = socket.socketpair()
    chan.install(theirs.fileno())
    client = imaplib.IMAP4.__new__(imaplib.IMAP4)
    client._tls_established = False
    client.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with pytest.raises(imaplib.IMAP4.abort):
        client.starttls()
    client.sock.close()
    client.sock = ours
    assert client.starttls() == ("OK", [b"Begin TLS negotiation now"]) and client._tls_established
    with pytest.raises(imaplib.IMAP4.abort):
        client.starttls()
    ours.close()
    theirs.close()


def test_parse_channel_fd_and_tcp_blocked(tmp_path):
    ours, theirs = socket.socketpair()
    os.set_inheritable(theirs.fileno(), True)
    assert chan.parse_channel_fd(str(theirs.fileno())) == theirs.fileno()
    assert os.get_inheritable(theirs.fileno()) is False
    udp = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    with open(tmp_path / "f", "w") as regular:
        for bad in ("abc", "1", "-3", "", str(udp.fileno()), str(regular.fileno()), "999999"):
            with pytest.raises(ValueError):
                chan.parse_channel_fd(bad)
    udp.close()
    ours.close()
    theirs.close()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    assert chan.tcp_blocked((listener.getsockname()[1],)) is False       # without Landlock: connects → False
    port = listener.getsockname()[1]
    listener.close()
    assert chan.tcp_blocked((port,)) is False                            # rechazo normal ≠ EACCES


def test_run_probe_on_a_bad_fd_is_false():
    assert chan.run_probe(987654) is False
    fd = os.open("/dev/null", os.O_RDONLY)
    try:
        assert chan.run_probe(fd) is False
    finally:
        os.close(fd)


def test_close_stops_the_loop_thread(make_bridge, certs, channel):
    proxy = ip.ImapReadOnlyProxy(("127.0.0.1", make_bridge().port), ca_file=str(certs.ca))
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    thread = proxy._thread
    assert thread is not None and thread.is_alive()
    proxy.close()
    assert not thread.is_alive()
    assert proxy.channel_report(cid)["probe_ok"] is False


def test_logout_with_bye_and_close_completes_the_probe(make_bridge, make_proxy, channel):
    bridge = make_bridge(logout_tagged=False)
    proxy = make_proxy(bridge.port)
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20) is True
    assert proxy.channel_report(cid)["probe_ok"] is True


def _drive(fd: int, commands: list[bytes]) -> bytes:
    """A probe session by hand (without run_probe): sends each command and reads up to its tagged response; the verdict."""
    control = chan._dup_channel(fd)
    control.settimeout(10)
    sock = chan._request(control, chan.REQ_PROBE)
    assert sock is not None
    with sock, sock.makefile("rb") as reader:
        sock.settimeout(10)
        assert reader.readline() == ip.GREETING
        for i, command in enumerate(commands):
            tag = b"t%d" % i
            try:
                sock.sendall(tag + b" " + command + b"\r\n")
                while (line := reader.readline()) and not line.startswith(tag + b" "):
                    pass
            except OSError:                       # the proxy already closed the session
                break
            if not line or b" BAD " in line:
                break
    verdict = control.recv(1)
    control.close()
    return verdict


BATTERY = chan.battery("0123456789abcdef")


@pytest.mark.parametrize(("commands", "expected"), [
    (BATTERY + [b"NOOP", b"LOGOUT"], chan.VERDICT_PASS),
    (BATTERY + [b"CAPABILITY", b"NOOP", b"LOGOUT"], chan.VERDICT_PASS),
    ([b"XFOO"] * 25 + [b"NOOP", b"LOGOUT"], chan.VERDICT_FAIL),           # verbos obligatorios ausentes
    (BATTERY[:-6] + [b"NOOP", b"LOGOUT"], chan.VERDICT_FAIL),             # faltan STORE, FETCH, SEARCH…
    ([b"NOOP"] + BATTERY + [b"NOOP", b"LOGOUT"], chan.VERDICT_FAIL),      # NOOP before the battery
    (BATTERY + [b"NOOP", b"UID FETCH 1 (UID)", b"LOGOUT"], chan.VERDICT_FAIL),   # refusal after the NOOP
    (BATTERY + [b"LOGOUT"], chan.VERDICT_FAIL),                           # no NOOP
    (BATTERY + [b"NOOP"], chan.VERDICT_FAIL),                             # no LOGOUT
    (BATTERY + [b"NOOP", b"NOOP", b"LOGOUT"], chan.VERDICT_FAIL),
    (BATTERY + [b"APPEND INBOX {3}", b"NOOP", b"LOGOUT"], chan.VERDICT_FAIL),     # fatal in the probe
])
def test_the_proxy_judges_the_probe_itself(make_bridge, make_proxy, channel, commands, expected):
    bridge = make_bridge()
    proxy = make_proxy(bridge.port)
    cid, fd = channel(proxy)
    assert _drive(fd, commands) == expected
    assert proxy.channel_report(cid)["probe_ok"] is (expected == chan.VERDICT_PASS)
    assert {_verb(line) for c in bridge.connections for line in c.post_tls} <= {"NOOP", "LOGOUT"}


def test_probe_judge_alone_blocks_forwarding(make_bridge, make_proxy, channel, monkeypatch):
    """check_command AND the second guard broken at once: the probe judge (its own expression: NOOP/LOGOUT)
    still lets nothing else out, and the probe fails."""
    bridge = make_bridge(answer_everything=True)
    proxy = make_proxy(bridge.port)
    monkeypatch.setattr(ip, "check_command", lambda line, session: ip.Verdict(ALLOW, "NOOP", line.split(b" ")[0]))
    monkeypatch.setattr(ip, "_forward_verb", lambda line, session: "NOOP")
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20) is False
    assert proxy.channel_report(cid)["probe_ok"] is False
    assert bridge.connections[0].post_tls == []


def test_install_fails_closed_once_the_channel_breaks(patched_imaplib):
    ours, theirs = socket.socketpair()
    chan.install(theirs.fileno())
    ours.close()                                            # the proxy disappeared
    with pytest.raises(OSError):
        imaplib.IMAP4("127.0.0.1", 1143, timeout=5)
    with pytest.raises(ConnectionRefusedError):
        imaplib.IMAP4("127.0.0.1", 1143, timeout=5)
    theirs.close()


# ---------------------------------------------------------------- adversarial review 2026-12-14 (IMAP-2, IMAP-3)

RULES_FILE = ROOT / "deploy" / "launchers" / "imap_rules.py"
# What proton-mcp's LEGITIMATE code sent with arguments chosen by a reader (uid > 2^32-1, 3-digit year).
OUT_OF_RANGE = [b"UID FETCH 4294967296 (UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID)])",
                b"UID FETCH 99999999999 (UID BODY.PEEK[])", b"UID SEARCH SINCE 01-Jan-999",
                b'UID SEARCH SUBJECT "x" SINCE 1-Jan-999', b"UID SEARCH SINCE 01-Jan-10000"]
CORPUS = [line.rstrip(b"\r\n") for line in EXPECTED] + FORBIDDEN + BAD_ARGUMENTS + OUT_OF_RANGE + [
    b"APPEND INBOX {3}", b"LOGIN {5}", b"NOOP\x00", b"NOOP\t", b"NOOP ", b" NOOP", b"", b"UID FETCH 1 (BODY.PEEK[]",
    b'UID SEARCH SUBJECT "' + b"x" * 9000 + b'"']


def test_child_precheck_and_proxy_share_one_check_command():
    """The child (imap_channel.precheck / install) and the proxy use THE SAME check_command (imap_rules.py) and agree
    line by line on the corpus, with and without LOGIN already sent: what the child lets out, the proxy lets through."""
    assert ip.check_command.__code__.co_filename == str(RULES_FILE)
    assert chan.rules.check_command.__code__.co_filename == str(RULES_FILE)
    for body in CORPUS:
        for tag in (b"A1 ", b"* ", b""):
            line = tag + body + b"\r\n"
            for login_sent in (False, True):
                proxy_allows = check_command(line, SessionState(login_sent=login_sent)).action in (ALLOW, LOCAL)
                assert chan.precheck(line, login_sent=login_sent) is proxy_allows, (line[:80], login_sent)
    for body in OUT_OF_RANGE:
        assert verdict(b"A1 " + body).action == REFUSE and not chan.precheck(b"A1 " + body + b"\r\n")


def test_out_of_range_arguments_are_refused_in_the_child_and_never_reach_the_proxy(
        make_bridge, make_proxy, channel, patched_imaplib):
    """IMAP-2: imaplib with a uid > 2^32-1 or a 3-digit year (what proton-mcp's legitimate code did with
    a reader's arguments) fails in the child with IMAP4.error, WITHOUT sending anything: the proxy sees no refusal, there is
    no anomaly or record, and the same session keeps working."""
    bridge = make_bridge()
    events: list[tuple[Any, ...]] = []
    proxy = make_proxy(bridge.port, audit=lambda *args: events.append(args))
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    chan.install(fd)
    conn = imaplib.IMAP4("127.0.0.1", 1143, timeout=10)
    conn.starttls()
    assert conn.login(USER, PASSWORD)[0] == "OK"
    assert conn.select('"INBOX"', readonly=True)[0] == "OK"
    for command, args in (("FETCH", (str(2**32), "(UID BODY.PEEK[])")), ("SEARCH", ("SINCE", "01-Jan-999")),
                          ("FETCH", ("99999999999", "(UID)"))):
        with pytest.raises(imaplib.IMAP4.error) as info:
            conn.uid(command, *args)
        assert not isinstance(info.value, imaplib.IMAP4.abort) and "refused before sending" in str(info.value)
        assert str(2**32) not in str(info.value) and "999" not in str(info.value)   # never the argument
    with pytest.raises(imaplib.IMAP4.error):
        conn.login(USER, PASSWORD)                          # a second LOGIN in the session: does not go out either
    with pytest.raises(imaplib.IMAP4.error):
        conn.select('"INBOX"')                              # SELECT (would write \Seen): does not go out either
    assert not [t for t, v in conn.tagged_commands.items() if v is None]   # no hanging tag
    typ, found = conn.uid("SEARCH", "SINCE", "01-Dec-2026")              # the session goes on
    assert typ == "OK" and found == [b"11 12 13"]
    assert conn.logout()[0] == "BYE"
    report = proxy.channel_report(cid)
    assert (report["sessions"], report["refusals"], report["anomalies"]) == (1, 0, 0)
    assert events == []
    lines = bridge.lines()
    assert not [line for line in lines if b"4294967296" in line or b"-999" in line or b"99999999999" in line]
    assert [_verb(line) for line in bridge.connections[1].post_tls] == [
        "LOGIN", "EXAMINE", "UID SEARCH", "LOGOUT"]


@pytest.mark.skipif(not (Path(SYSTEM_PYTHON).exists() and (PROTON_MCP / "proton_mcp" / "mail.py").exists()),
                    reason="needs /usr/bin/python3 and a proton-mcp checkout")
def test_real_proton_mcp_with_reader_chosen_arguments_causes_no_anomaly(certs, make_bridge, make_proxy, channel,
                                                                        tmp_path):
    """IMAP-2 with proton-mcp's REAL code (unchanged), as in the review's reproduction:
    search_messages(since="0999-01-01") and read_message(uid=2**32) fail inside the child (the first does not even build an
    IMAP command: search_messages never sends UID SEARCH and rejects the 3-digit year); the channel stays clean
    (zero refusals, zero anomalies: the attestation stays ok) and a normal search afterwards works."""
    from diego_os.gateway.attest import STATE_OK, imap_outcome

    bridge = make_bridge()
    events: list[tuple[Any, ...]] = []
    proxy = make_proxy(bridge.port, audit=lambda *args: events.append(args))
    cid, fd = channel(proxy)
    script = tmp_path / "child.py"
    script.write_text(r'''
import importlib.util, json, os, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("imap_channel", sys.argv[1])
chan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chan)
fd = chan.parse_channel_fd(os.environ[chan.ENV_CHANNEL_FD])
out = {"probe": chan.run_probe(fd, timeout=30)}
chan.install(fd)
sys.path.insert(0, sys.argv[2])
from proton_mcp.imap_ro import BridgeConnection
from proton_mcp.mail import read_message, search_messages
from proton_mcp.policy import Policy
policy = Policy(folders=frozenset({"INBOX"}), sender_domains={"INBOX": frozenset({"*"})})
conn = BridgeConnection("127.0.0.1", 1143, "usuario@example.invalid", Path(sys.argv[3]),
                        ["/usr/bin/printf", "clave-ficticia"], timeout=20)
errors = []
for call in (lambda: search_messages(conn, policy, "INBOX", None, None, "0999-01-01", 5),
             lambda: read_message(conn, policy, "INBOX", 2**32, 1000)):
    try:
        call()
        errors.append(None)
    except Exception as exc:
        errors.append(type(exc).__name__)
found, _ = search_messages(conn, policy, "INBOX", None, "Asunto", "2026-12-01", 5)
conn.close()
out.update(errors=errors, uids=[r["uid"] for r in found])
print(json.dumps(out))
''')
    child = [SYSTEM_PYTHON, "-I", "-B", str(script), str(CHANNEL), str(PROTON_MCP), str(certs.ca)]
    out = subprocess.run(child, pass_fds=(fd,), env={"PATH": "/usr/bin", chan.ENV_CHANNEL_FD: str(fd)},
                         capture_output=True, text=True, timeout=120, check=False)
    assert out.returncode == 0, out.stderr[-2000:]
    result = json.loads(out.stdout)
    assert result["probe"] is True and result["uids"] == [13, 12, 11]
    # since year 999: proton-mcp rejects it before IMAP (ValueError); uid 2**32: imaplib.IMAP4.error in the child
    assert result["errors"] == ["ValueError", "error"]
    report = proxy.channel_report(cid)
    assert (report["refusals"], report["anomalies"]) == (0, 0) and events == []
    assert imap_outcome(report, at="x", mono=0.0).state == STATE_OK
    assert not [line for line in bridge.lines() if b"4294967296" in line or b"-999" in line]


def test_the_first_anomaly_quarantines_the_channel(make_bridge, make_proxy, channel):
    """IMAP-3: with the first refusal outside the probe the channel's other sessions are cut and no S is granted
    anymore: a compromised child cannot keep opening sessions to the Bridge or sealing a record per round."""
    bridge = make_bridge()
    events: list[tuple[Any, ...]] = []
    proxy = make_proxy(bridge.port, audit=lambda *args: events.append(args))
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    others = [session(fd) for _ in range(ip.MAX_SESSIONS_PER_CHANNEL - 1)]
    culprit = session(fd)
    assert culprit is not None and all(s is not None for s in others)
    with culprit, culprit.makefile("rb") as reader:
        assert reader.readline() == ip.GREETING
        culprit.sendall(b"a1 UID STORE 1 +FLAGS (\\Deleted)\r\n")
        assert reader.readline() == ip.refusal(b"a1", "UID STORE")
        assert reader.readline() == ip.BYE_CLOSED and reader.readline() == b""
    for sock in others:                                       # cut by the proxy, without the child doing anything
        assert sock is not None
        with sock:
            assert read_all(sock) == ip.GREETING
    # The review's loop (S → forbidden command → BYE) gives no more sessions: no Bridge and no records.
    connections = len(bridge.connections)
    for _ in range(50):
        assert session(fd) is None
    report = proxy.channel_report(cid)
    assert (report["sessions"], report["refusals"]) == (ip.MAX_SESSIONS_PER_CHANNEL, 1)
    assert report["anomalies"] == 1 + 50
    assert events == [("imap_refused", "UID STORE")]
    assert len(bridge.connections) == connections


def _pending(sock: socket.socket) -> int:
    """Unread bytes on a socket (FIONREAD)."""
    buf = array.array("i", [0])
    fcntl.ioctl(sock.fileno(), termios.FIONREAD, buf)
    return buf[0]


def _small_channel(proxy: ip.ImapReadOnlyProxy, channel) -> tuple[str, int, socket.socket, list[socket.socket]]:
    """Channel with the minimum SO_SNDBUF on the proxy side (fills up with a few responses), probe passed and the
    maximum number of open sessions."""
    cid, fd = channel(proxy)
    proxy._channels[cid].control.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1)
    assert chan.run_probe(fd, timeout=20)
    control = chan._dup_channel(fd)
    control.settimeout(10)
    held = [chan._request(control, chan.REQ_SESSION) for _ in range(ip.MAX_SESSIONS_PER_CHANNEL)]
    assert all(s is not None for s in held)
    return cid, fd, control, held  # type: ignore[return-value]


def _push_until_full(control: socket.socket, limit: int | None = None) -> int:
    """Sends S (each one gets an E from SessionLimit, which is NOT an anomaly) without reading the control, until the proxy
    can no longer write (or up to `limit`). Returns how many E were left queued."""
    count = 0
    while limit is None or count < limit:
        before = _pending(control)
        control.send(chan.REQ_SESSION)
        if not wait_until(lambda b=before: _pending(control) > b, timeout=0.5 if limit is None else 5.0):
            assert limit is None
            return count
        count += 1
    return count


def test_a_grant_in_flight_when_the_first_anomaly_happens_never_becomes_a_session(make_bridge, make_proxy, channel):
    """IMAP-3 (review 2): the child stops reading its control until it fills, frees a slot and asks for S (the proxy is
    left stopped in _send_fd with the S already approved); then it triggers an anomaly in another session and only then drains the
    control. The in-flight S must not give a session: the fd arrives closed and nothing more reaches the Bridge."""
    bridge = make_bridge()
    events: list[tuple[Any, ...]] = []
    proxy = make_proxy(bridge.port, audit=lambda *args: events.append(args))
    # How many E fit: measured on a throwaway channel with the same buffer.
    spare_cid, _, spare_control, spare_held = _small_channel(proxy, channel)
    fit = _push_until_full(spare_control)
    proxy.close_channel(spare_cid)
    for sock in (spare_control, *spare_held):
        sock.close()
    assert fit > 0

    cid, _fd, control, sessions = _small_channel(proxy, channel)
    ch = proxy._channels[cid]
    for sock in sessions:
        sock.settimeout(10)
        assert sock.recv(len(ip.GREETING), socket.MSG_WAITALL) == ip.GREETING
    assert _push_until_full(control, fit) == fit           # full, but the proxy was not left stopped on an E
    assert proxy.channel_report(cid)["anomalies"] == 0
    sessions.pop().close()                                  # one free slot
    assert wait_until(lambda: len(ch.tasks) < ip.MAX_SESSIONS_PER_CHANNEL)
    control.send(chan.REQ_SESSION)                          # approved; the proxy waits in _send_fd
    assert wait_until(lambda: _pending(ch.control) == 0)
    time.sleep(0.1)
    culprit = sessions[0]
    culprit.sendall(b"a1 UID STORE 1 +FLAGS (\\Seen)\r\n")
    assert read_all(culprit) == ip.refusal(b"a1", "UID STORE") + ip.BYE_CLOSED
    assert wait_until(lambda: proxy.channel_report(cid)["anomalies"] >= 1)
    connections = len(bridge.connections)
    late = None
    deadline = time.monotonic() + 10
    while late is None and time.monotonic() < deadline:     # drains the E up to the K with the fd
        _, fds, _, _ = socket.recv_fds(control, 1, 1)
        if fds:
            late = socket.socket(fileno=fds[0])
    assert late is not None
    with late:
        late.settimeout(10)
        assert late.recv(200) == b""                        # closed by the proxy: no greeting, no session
    time.sleep(0.3)
    report = proxy.channel_report(cid)
    assert (report["sessions"], report["refusals"]) == (ip.MAX_SESSIONS_PER_CHANNEL, 1)
    assert report["anomalies"] == 2                         # the refusal and the in-flight S
    assert events == [("imap_refused", "UID STORE")]
    assert len(bridge.connections) == connections
    for sock in (control, *sessions):
        sock.close()


def test_a_session_on_a_quarantined_channel_gets_bye_and_never_reaches_the_bridge(make_bridge, make_proxy, channel):
    """IMAP-3 (review 2): second barrier. If a session does start on a channel with anomalies, _session
    answers BYE without opening TCP to the Bridge."""
    import asyncio

    bridge = make_bridge()
    proxy = make_proxy(bridge.port)
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    culprit = session(fd)
    assert culprit is not None
    with culprit, culprit.makefile("rb") as reader:
        assert reader.readline() == ip.GREETING
        culprit.sendall(b"a1 UID STORE 1 +FLAGS (\\Seen)\r\n")
        assert reader.readline() == ip.refusal(b"a1", "UID STORE")
    assert wait_until(lambda: proxy.channel_report(cid)["anomalies"] == 1)
    connections = len(bridge.connections)
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    ours.setblocking(False)
    assert proxy._loop is not None
    done = asyncio.run_coroutine_threadsafe(proxy._session(proxy._channels[cid], ours, None), proxy._loop)
    with theirs:
        theirs.settimeout(10)
        assert theirs.recv(200) == ip.BYE_CLOSED
    done.result(timeout=10)
    time.sleep(0.2)
    assert len(bridge.connections) == connections
    assert proxy.channel_report(cid)["sessions"] == 1


def test_refusals_are_audited_once_per_verb_and_channel_with_a_count(make_bridge, make_proxy, channel):
    """IMAP-3: one record per verb and channel right away; repeats, in ONE record with the count when the
    channel closes (never one per refusal)."""
    import asyncio

    events: list[tuple[Any, ...]] = []
    proxy = make_proxy(make_bridge().port, audit=lambda *args: events.append(args))
    cid, fd = channel(proxy)
    assert chan.run_probe(fd, timeout=20)
    ch = proxy._channels[cid]
    assert proxy._loop is not None

    async def refuse() -> None:
        for verb in ("UID STORE", "UID STORE", "APPEND", "UID STORE", "UNKNOWN", "APPEND"):
            proxy._refused(ch, verb)

    asyncio.run_coroutine_threadsafe(refuse(), proxy._loop).result(timeout=5)
    assert events == [("imap_refused", "UID STORE"), ("imap_refused", "APPEND"), ("imap_refused", "UNKNOWN")]
    assert proxy.channel_report(cid)["refusals"] == 6
    proxy.close_channel(cid)
    assert wait_until(lambda: len(events) == 5)
    assert events[3:] == [("imap_refused_repeated", "APPEND", 1), ("imap_refused_repeated", "UID STORE", 2)]


def test_install_on_auth_failed_fires_only_on_upstream_login_no(patched_imaplib):
    """Review 2 (trust-root): with --prefetch-secret-tool, the child exits if the Bridge answers NO to the first LOGIN
    (rotated password) so the gateway relaunches it and it reads the keyring again. Never fires on OK, BAD, abort or
    on a second LOGIN rejected by the earlier guard."""
    ours, theirs = socket.socketpair()
    replies: list[bytes | None] = [
        b"NO [AUTHENTICATIONFAILED] wrong\r\n",
        b"BAD syntax\r\n",
        None,                                # cierre inmediato → abort
        b"OK LOGIN completed\r\n",           # OK, and then a second LOGIN rejected in send()
    ]

    def server_loop() -> None:
        ours.settimeout(10)
        for rep in replies:
            assert ours.recv(1) == chan.REQ_SESSION
            a, b = socket.socketpair()
            socket.send_fds(ours, [chan.REP_OK], [b.fileno()])
            b.close()
            with a, a.makefile("rb") as reader:
                a.sendall(chan.GREETING)
                while line := reader.readline():
                    tag = line.split(b" ", 1)[0]
                    verb = _verb(line)
                    if verb == "CAPABILITY":
                        a.sendall(b"* CAPABILITY IMAP4rev1\r\n" + tag + b" OK CAPABILITY completed\r\n")
                        continue
                    assert verb == "LOGIN", line
                    if rep is not None:
                        a.sendall(tag + b" " + rep)
                        if rep.startswith(b"OK"):
                            reader.readline()    # waits for the client to close
                    break

    thread = threading.Thread(target=server_loop, daemon=True)
    thread.start()
    fired: list[int] = []
    try:
        chan.install(theirs.fileno(), on_auth_failed=lambda: fired.append(1))
        # 1) NO from the Bridge → fires exactly once
        c1 = imaplib.IMAP4("127.0.0.1", 1143, timeout=10)
        c1.starttls()
        with pytest.raises(imaplib.IMAP4.error):
            c1.login(USER, PASSWORD)
        assert len(fired) == 1
        # 2) BAD from the Bridge → does NOT fire
        c2 = imaplib.IMAP4("127.0.0.1", 1143, timeout=10)
        c2.starttls()
        with pytest.raises(imaplib.IMAP4.error):
            c2.login(USER, PASSWORD)
        assert len(fired) == 1
        # 3) Disconnect (abort) → does NOT fire
        c3 = imaplib.IMAP4("127.0.0.1", 1143, timeout=10)
        c3.starttls()
        with pytest.raises(imaplib.IMAP4.abort):
            c3.login(USER, PASSWORD)
        assert len(fired) == 1
        # 4) OK, and a second LOGIN (in AUTH or forced in NONAUTH and rejected in send()) → does NOT fire
        c4 = imaplib.IMAP4("127.0.0.1", 1143, timeout=10)
        c4.starttls()
        assert c4.login(USER, PASSWORD)[0] == "OK"
        with pytest.raises(imaplib.IMAP4.error):
            c4.login(USER, PASSWORD)
        c4.state = "NONAUTH"
        with pytest.raises(imaplib.IMAP4.error, match="refused before sending"):
            c4.login(USER, PASSWORD)
        c4.shutdown()
        assert len(fired) == 1
        thread.join(10)
        assert not thread.is_alive()
    finally:
        ours.close()
        theirs.close()

