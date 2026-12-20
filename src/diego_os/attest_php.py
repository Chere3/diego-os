"""Whisper Money's write gate checked in the code that is RUNNING (used by attest_money.py, token_scope layer).

A mini PHP parser (executes nothing): it strips comments, blanks out string contents and reads the ONLY class or
trait of each PSR-4 file (app/ → App\\): attributes, parent, traits, methods and properties. Classes are loaded on
demand from the /app/app tar that `podman exec … tar` produced (never extracted to disk), and source_sha256 covers
only the files that were checked.

It is a tripwire for upstream changes (it updates itself every week), not a defense against a malicious upstream:
whatever is not understood fails closed and the real boundary is the database layer (MySQL privileges). It fails
closed, among other things, on: interpolations that are not simple ("{$a["{"]}" would desync the strings and could
hide a method), backticks, #[IsReadOnly] with arguments other than a literal `true`, and a /mcp route that is not a
statement of its own ending right after its ->middleware([...]).
Second review: wherever PHP splits differently from this parser, it fails closed. A file that does not start with
"<?php"; a lone CR (PHP ends a // at "\r" and closes a heredoc after "\r"); "?>" or "<?" anywhere (PHP drops to
HTML at "?>", even inside a //; no checked file has them today, not even in a string); non-ASCII or control bytes in
the code (in PHP they are part of an identifier: "Trait→"). Keywords are read case-insensitively ("Function respond"
is a method) and a heredoc label followed by a non-ASCII byte does not close it.
routes/ai.php may only carry class `use` statements, Mcp::oauthRoutes() and Mcp::web(…)->middleware([…]) (nothing
else).
"""

from __future__ import annotations

import hashlib
import io
import re
import tarfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

ROUTES_FILE = "routes/ai.php"
WRITE_TOOL = "App\\Mcp\\Tools\\WriteTool"
MCP_TOOL = "App\\Mcp\\Tools\\McpTool"
SERVER = "App\\Mcp\\Servers\\WhisperMoneyServer"
IS_READ_ONLY = "Laravel\\Mcp\\Server\\Tools\\Annotations\\IsReadOnly"
FRAMEWORK_TOOL = "Laravel\\Mcp\\Server\\Tool"
FRAMEWORK_SERVER = "Laravel\\Mcp\\Server"
AUTH_FACADE = "Illuminate\\Support\\Facades\\Auth"
MCP_RESPONSE = "Laravel\\Mcp\\Response"
MCP_FACADE = "Laravel\\Mcp\\Facades\\Mcp"
SERVER_PROPERTIES = frozenset({"tools", "resources", "prompts"})
GATED = frozenset({"handle", "respond"})
MAX_TAR_BYTES = 64 * 1024 * 1024
MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024
MAX_TAR_MEMBERS = 20000


class CheckFailed(ValueError):
    """A check did not pass; the message is the detail (safe: class names, digests, ports, privileges)."""


class PhpError(ValueError):
    """The file is not understood: fails closed."""


_HEREDOC = re.compile(r"<<<[ \t]*([\"']?)([A-Za-z_][A-Za-z0-9_]*)\1\r?\n")
# In PHP a label continues with [A-Za-z0-9_] or any byte >= 0x80: "EOTé" does not close the heredoc <<<EOT.
_LABEL_CHAR = "[A-Za-z0-9_\x80-\U0010ffff]"
# Inside an interpolation {$…} / ${…} only simple strings are accepted, with nothing that could desync the
# parse (quotes, braces, backslashes, backticks, newlines).
_INTERP_LITERAL = re.compile(r"'[^'\"\\{}`\n]*'")
_INTERP_BANNED = ("\"", "`", "{", "\\", "#", "//", "/*", "<<<", "?>")
_NOT_NEWLINE = re.compile(r"[^\n]")
_OPEN_TAG = re.compile(r"<\?php(?:[ \t\n]|\r\n|\Z)")
_LONE_CR = re.compile(r"\r(?!\n)")
_CODE_CHARS = re.compile(r"[^\t\n\r\x20-\x7e]")  # outside strings and comments: printable ASCII only
# PHP keywords are case-insensitive ("Function", "USE", "Extends"): re.IGNORECASE on the patterns that look for them.
_CLASS_DECL = re.compile(r"(?<![\w$\\>:])((?:(?:abstract|final|readonly)\s+)*)(class|trait|interface|enum)\s+"
                         r"([A-Za-z_]\w*)\b([^{};]*)\{", re.IGNORECASE)
_EXTENDS = re.compile(r"\s*(?:extends\s+(\\?[A-Za-z_][\w\\]*))?\s*(?:implements\s+[\w\\\s,]+)?\s*", re.IGNORECASE)
# Before the class, only these statements (see _parse_head).
_HEAD_DECLARE = re.compile(r"declare\s*\(\s*strict_types\s*=\s*[01]\s*\)\s*;", re.IGNORECASE)
_HEAD_NAMESPACE = re.compile(r"namespace\s+([A-Za-z_][\w\\]*)\s*;", re.IGNORECASE)
_HEAD_USE = re.compile(r"use\s+[^;{]+(?:\{[^}]*\})?\s*;", re.IGNORECASE)
_USE_TOP = re.compile(r"(?m)^[ \t]*use\s+([^;{]+(?:\{[^}]*\})?)\s*;", re.IGNORECASE)
_USE_ITEM = re.compile(r"\\?([A-Za-z_][\w\\]*)(?:\s+as\s+([A-Za-z_]\w*))?", re.IGNORECASE)
_FUNC = re.compile(r"\bfunction\s+&?\s*([A-Za-z_]\w*)\s*\(", re.IGNORECASE)
_PROP = re.compile(r"\b(?:public|protected|private|var)\s+(?:(?:static|readonly)\s+)*(?:\??[\w\\|]+\s+)?\$(\w+)",
                   re.IGNORECASE)
_TRAIT_USE = re.compile(r"\buse\s+([\w\\\s,]+?)\s*[;{]", re.IGNORECASE)
_CLASS_REF = re.compile(r"(\\?[A-Za-z_][\w\\]*)::class")
_PSR4_NAME = re.compile(r"App(?:\\[A-Za-z_][A-Za-z0-9_]*)+")
_WRITE_GATE = re.compile(r"if\s*\(\s*Auth::getDefaultDriver\(\)\s*!==\s*'api'\s*&&\s*!\s*\$user->tokenCan\(\s*"
                         r"'mcp:write'\s*\)\s*\)\s*\{\s*return\s+Response::error\(")
_WRITE_CALL = re.compile(r"\$this->write\s*\(", re.IGNORECASE)  # method names are case-insensitive too: $this->WRITE( calls write()
_RESPOND_CALL = re.compile(r"\$this->respond\s*\(")
_SNAKE_NAME = re.compile(r"return\s+Str::snake\(\s*class_basename\(\s*\$this\s*\)\s*\)\s*;")
# routes/ai.php: the ONLY statements accepted (on the comment-free view). Strings without escapes or "$".
_ROUTE_STR = r"'[^'\\]*'|\"[^\"\\$]*\""
_ROUTE_NAME = r"\\?[A-Za-z_][\w\\]*"
_ROUTE_USE = re.compile(rf"use\s+{_ROUTE_NAME}(?:\s+as\s+[A-Za-z_]\w*)?"
                        rf"(?:\s*,\s*{_ROUTE_NAME}(?:\s+as\s+[A-Za-z_]\w*)?)*\s*;")
_ROUTE_OAUTH = re.compile(r"Mcp::oauthRoutes\(\s*\)\s*;")
# The only non-string item in a middleware list (upstream, /mcp/oauth route): CheckToken::using(Enum::Case->value).
_ROUTE_USING = rf"(?P<cls>{_ROUTE_NAME})::using\(\s*(?P<enum>{_ROUTE_NAME})::(?P<case>[A-Za-z_]\w*)\s*->\s*value\s*\)"
_ROUTE_MW_ITEM = re.compile(rf"(?P<str>{_ROUTE_STR})|{_ROUTE_USING}")
_ROUTE_MW = re.sub(r"\(\?P<\w+>", "(?:", _ROUTE_MW_ITEM.pattern)  # the same pattern without named groups
_ROUTE_WEB = re.compile(rf"Mcp::web\(\s*(?P<path>{_ROUTE_STR})\s*,\s*(?P<server>{_ROUTE_NAME})::class\s*\)"
                        rf"\s*->\s*middleware\(\s*\[(?P<mw>(?:\s*(?:{_ROUTE_MW})\s*,)*\s*(?:{_ROUTE_MW})?\s*)\]\s*\)\s*;")
PASSPORT_CHECK_TOKEN = "Laravel\\Passport\\Http\\Middleware\\CheckToken"


def _skip_interpolation(src: str, i: int) -> int:
    """i: right after "{$" or "${" inside an interpolated string. Returns the index after the "}" that closes it.
    PHP reads what is inside as code (it may carry other strings, with their own quotes and braces); here only the
    simple forms are accepted ($a->b, $a['k'], $a[0]) and anything else is PhpError: if the parser ended the string
    somewhere other than PHP does, it could take code for a string (or the reverse) and hide a method."""
    n = len(src)
    while i < n:
        if src[i] == "}":
            return i + 1
        if src[i] == "'":
            m = _INTERP_LITERAL.match(src, i)
            if m is None:
                raise PhpError("complex string interpolation")
            i = m.end()
            continue
        if src.startswith(_INTERP_BANNED, i):
            raise PhpError("complex string interpolation")
        i += 1
    raise PhpError("unterminated string interpolation")


def _interpolated(src: str, i: int, stop: Callable[[int], int | None]) -> tuple[int, int]:
    """Walks an interpolated string (double quotes or heredoc) from i. stop(j) gives the end of the closer if the
    string ends at j (None otherwise). Returns (start of the closer, end of the closer)."""
    n = len(src)
    while i < n:
        end = stop(i)
        if end is not None:
            return i, end
        if src[i] == "\\":
            i += 2
        elif src.startswith(("{$", "${"), i):
            i = _skip_interpolation(src, i + 2)
        else:
            i += 1
    raise PhpError("unterminated string")


def php_views(src: str) -> tuple[str, str]:
    """(full, blank), both the same length as src. full: comments → spaces. blank: also, string contents (quotes,
    heredoc/nowdoc) → spaces. Newlines are kept. Non-simple interpolations and backticks (shell execution) are
    PhpError: fails closed. Also (see the module docstring): not starting with "<?php", a lone CR, "?>" or "<?"
    anywhere, and non-ASCII or control bytes in the code."""
    if not _OPEN_TAG.match(src):
        raise PhpError("file does not start with <?php")
    if _LONE_CR.search(src):
        raise PhpError("lone carriage return")
    if "?>" in src or src.find("<?", 2) >= 0:
        raise PhpError("PHP open/close tag after the opening <?php")
    spans: list[tuple[int, int, bool]] = []  # (start, end, is_comment)
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i) or (c == "#" and not src.startswith("#[", i)):
            j = src.find("\n", i)
            j = n if j < 0 else j
            spans.append((i, j, True))
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            if j < 0:
                raise PhpError("unterminated comment")
            spans.append((i, j + 2, True))
            i = j + 2
        elif c == "'":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            if j >= n:
                raise PhpError("unterminated string")
            spans.append((i + 1, j, False))
            i = j + 1
        elif c == '"':
            j, _ = _interpolated(src, i + 1, lambda k: k + 1 if src[k] == '"' else None)
            spans.append((i + 1, j, False))
            i = j + 1
        elif c == "`":
            raise PhpError("backtick (shell) string")
        elif src.startswith("<<<", i):
            m = _HEREDOC.match(src, i)
            if m is None:
                raise PhpError("bad heredoc")
            closing = re.compile(r"[ \t]*" + re.escape(m.group(2)) + f"(?!{_LABEL_CHAR})")
            if m.group(1) == "'":  # nowdoc: no interpolation or escapes
                end = re.compile(r"(?m)^" + closing.pattern).search(src, m.end())
                if end is None:
                    raise PhpError("unterminated heredoc")
                body_end, i = end.start(), end.end()
            else:  # heredoc: the label closes only at the start of a line that is not inside an interpolation
                def at_line_start(k: int, body: int = m.end(), closing: re.Pattern[str] = closing) -> int | None:
                    if k != body and src[k - 1] != "\n":
                        return None
                    found = closing.match(src, k)
                    return found.end() if found else None
                body_end, i = _interpolated(src, m.end(), at_line_start)
            spans.append((m.end(), body_end, False))
        else:
            i += 1
    full, blank, last = [], [], 0
    for start, end, comment in spans:
        full.append(src[last:start])
        blank.append(src[last:start])
        wiped = _NOT_NEWLINE.sub(" ", src[start:end])
        full.append(wiped if comment else src[start:end])
        blank.append(wiped)
        last = end
    full.append(src[last:])
    blank.append(src[last:])
    blank_text = "".join(blank)
    if _CODE_CHARS.search(blank_text):
        raise PhpError("non-ASCII or control character in code")
    return "".join(full), blank_text


def _match_close(text: str, open_pos: int, pair: str = "{}") -> int:
    depth = 0
    for m in re.finditer("[" + re.escape(pair) + "]", text[open_pos:]):
        depth += 1 if m.group() == pair[0] else -1
        if depth == 0:
            return open_pos + m.start()
    raise PhpError("unbalanced " + pair)


def _depth(text: str, pos: int) -> int:
    head = text[:pos]
    return head.count("{") - head.count("}")


def _flatten(body: str) -> str:
    """A class body with the contents of each nested {…} block blanked out (its braces are kept)."""
    out: list[str] = []
    depth, last = 0, 0
    for m in re.finditer(r"[{}]", body):
        k = m.start()
        if m.group() == "{":
            if depth == 0:
                out.append(body[last:k + 1])
                last = k + 1
            depth += 1
        else:
            depth -= 1
            if depth < 0:
                raise PhpError("unbalanced {}")
            if depth == 0:
                out.append(_NOT_NEWLINE.sub(" ", body[last:k]) + "}")
                last = k + 1
    if depth:
        raise PhpError("unbalanced {}")
    out.append(body[last:])
    return "".join(out)


def _split_top(text: str) -> list[str]:
    """Splits on commas that are not inside (), [] or {}."""
    items, depth, last = [], 0, 0
    for k, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            items.append(text[last:k])
            last = k + 1
    items.append(text[last:])
    return [i.strip() for i in items if i.strip()]


def _imports(text: str) -> dict[str, str]:
    """lowercase alias → full name (PHP class names are case-insensitive)."""
    imports: dict[str, str] = {}
    for m in _USE_TOP.finditer(text):
        body = " ".join(m.group(1).split())
        if body.lower().startswith(("function ", "const ")):
            continue
        if "{" in body:
            prefix, _, rest = body.partition("{")
            prefix = prefix.strip().rstrip("\\")
            items = [prefix + "\\" + item.strip() for item in rest.rstrip("} ").split(",") if item.strip()]
        else:
            items = [item.strip() for item in body.split(",")]
        for item in items:
            um = _USE_ITEM.fullmatch(item)
            if um is None:
                raise PhpError("bad use statement")
            fq = um.group(1)
            imports[(um.group(2) or fq.rsplit("\\", 1)[-1]).lower()] = fq
    return imports


def _resolve(name: str, namespace: str, imports: Mapping[str, str]) -> str:
    if name.startswith("\\"):
        return name[1:]
    head, sep, tail = name.partition("\\")
    if head.lower() in imports:
        return imports[head.lower()] + (sep + tail if sep else "")
    return f"{namespace}\\{name}" if namespace else name


@dataclass(frozen=True)
class PhpClass:
    fqcn: str
    kind: str  # class, trait, interface, enum
    parent: str | None
    attributes: frozenset[str]
    traits: tuple[str, ...]
    methods: Mapping[str, str]  # lowercase name → body (no comments, with strings)
    properties: frozenset[str]
    imports: Mapping[str, str]
    flat_body: str  # class body, comments and strings blanked, nested blocks blanked
    # attribute → arguments of each occurrence ("" without parentheses; strings blanked). See is_read_only().
    attribute_args: Mapping[str, tuple[str, ...]] = field(default_factory=dict)


def is_read_only(cls: PhpClass) -> bool:
    """#[IsReadOnly] counts only once and with no arguments or a literal `true`: IsReadOnly(bool $value = true), so
    #[IsReadOnly(false)] (or a constant, or value: false) publishes readOnlyHint=false."""
    args = cls.attribute_args.get(IS_READ_ONLY, ())
    return len(args) == 1 and args[0] in ("", "()", "(true)")


def _attribute_args(rest: str) -> str:
    """What follows an attribute name, normalized: "" or "(…)" without spaces and in lowercase."""
    rest = "".join(rest.split()).lower()
    if rest and not (rest.startswith("(") and rest.endswith(")")):
        raise PhpError("bad attribute")
    return rest


def _parse_head(head: str) -> tuple[str, dict[str, str]]:
    """(namespace, imports) of what comes before the class, statement by statement: only declare(strict_types=…), ONE
    namespace, `use` (anywhere on the line) and #[…] attributes. Any other statement would run when the class loads
    or would declare another one (e.g. inside an if, with a return before the one being checked): PhpError."""
    opening = _OPEN_TAG.match(head)
    pos, namespaces, imports = (opening.end() if opening else 0), [], {}
    while True:
        while pos < len(head) and head[pos] in " \t\r\n":
            pos += 1
        if pos >= len(head):
            break
        if head.startswith("#[", pos):
            pos = _match_close(head, pos + 1, "[]") + 1
            continue
        m = _HEAD_DECLARE.match(head, pos) or _HEAD_NAMESPACE.match(head, pos) or _HEAD_USE.match(head, pos)
        if m is None:
            raise PhpError("code before the class")
        if m.re is _HEAD_NAMESPACE:
            namespaces.append(m.group(1))
        elif m.re is _HEAD_USE:
            imports.update(_imports(m.group()))
        pos = m.end()
    if len(namespaces) != 1:
        raise PhpError("expected one namespace")
    return namespaces[0], imports


def parse_php_class(src: str) -> PhpClass:
    """The ONLY class/trait declaration of a PSR-4 file. Anything odd: PhpError (fails closed)."""
    full, blank = php_views(src)
    decls = [m for m in _CLASS_DECL.finditer(blank)
             if m.group(3).lower() not in ("extends", "implements") and _depth(blank, m.start()) == 0]
    if len(decls) != 1:
        raise PhpError(f"expected one top-level class, found {len(decls)}")
    decl = decls[0]
    head = blank[:decl.start()]
    namespace, imports = _parse_head(head)
    ext = _EXTENDS.fullmatch(decl.group(4))
    if ext is None:
        raise PhpError("unsupported class header")
    parent = _resolve(ext.group(1), namespace, imports) if ext.group(1) else None
    # Attributes: the #[…] groups attached to the declaration (only whitespace between them).
    groups = [(m.start(), _match_close(blank, m.start() + 1, "[]"))
              for m in re.finditer(r"#\[", head) if _depth(head, m.start()) == 0]
    attribute_args: dict[str, tuple[str, ...]] = {}
    cursor = decl.start()
    for start, end in reversed(groups):
        if blank[end + 1:cursor].strip():
            break
        for item in _split_top(blank[start + 2:end]):
            am = re.match(r"\\?[A-Za-z_][\w\\]*", item)
            if am is None:
                raise PhpError("bad attribute")
            name = _resolve(am.group(), namespace, imports)
            attribute_args[name] = attribute_args.get(name, ()) + (_attribute_args(item[am.end():]),)
        cursor = start
    open_pos = decl.end() - 1
    close = _match_close(blank, open_pos)
    if blank[close + 1:].strip():
        raise PhpError("code after the class")
    body_blank, body_full = blank[open_pos + 1:close], full[open_pos + 1:close]
    flat = _flatten(body_blank)
    methods: dict[str, str] = {}
    for m in _FUNC.finditer(flat):
        name = m.group(1).lower()
        if name in methods:
            raise PhpError("duplicated method")
        after = _match_close(flat, m.end() - 1, "()") + 1
        brace, semi = flat.find("{", after), flat.find(";", after)
        if semi != -1 and (brace == -1 or semi < brace):
            methods[name] = ""  # abstract
            continue
        if brace == -1:
            raise PhpError("method without body")
        methods[name] = body_full[brace + 1:flat.find("}", brace)]
    traits: list[str] = []
    for m in _TRAIT_USE.finditer(flat):
        # `use T { foo as respond; }` creates methods under another name: not followed, fails closed.
        if m.group().endswith("{"):
            raise PhpError("trait adaptation block")
        traits += [_resolve(t.strip(), namespace, imports) for t in m.group(1).split(",") if t.strip()]
    return PhpClass(
        fqcn=f"{namespace}\\{decl.group(3)}", kind=decl.group(2).lower(), parent=parent, attributes=frozenset(attribute_args),
        traits=tuple(traits), methods=methods, properties=frozenset(_PROP.findall(flat)), imports=imports,
        flat_body=flat, attribute_args=attribute_args)


@dataclass(frozen=True)
class McpRoute:
    path: str
    server: str  # resolved with the file's `use` statements
    middleware: tuple[str, ...]  # only the literal strings, in order
    calls: tuple[str, ...] = ()  # the accepted CheckToken::using(…) calls (resolved); none is accepted on /mcp


def _route_middleware(mw: str, imports: Mapping[str, str], line: int) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(strings, calls) of a list already validated by _ROUTE_WEB. A call only if it is Passport's CheckToken
    (vendor) with the value of an App\\Enums enum: it changes no route."""
    strings: list[str] = []
    calls: list[str] = []
    for item in _ROUTE_MW_ITEM.finditer(mw):
        if item.group("str"):
            strings.append(item.group("str")[1:-1])
            continue
        cls, enum = _resolve(item.group("cls"), "", imports), _resolve(item.group("enum"), "", imports)
        if cls != PASSPORT_CHECK_TOKEN or not enum.startswith("App\\Enums\\") or not _PSR4_NAME.fullmatch(enum):
            raise CheckFailed(f"{ROUTES_FILE}:{line} has a middleware call other than CheckToken::using(<App enum>)")
        calls.append(f"{short(cls)}::using({enum}::{item.group('case')}->value)")
    return tuple(strings), tuple(calls)


def parse_routes(src: str) -> list[McpRoute]:
    """routes/ai.php, statement by statement. Only class `use` statements are accepted (all before the first call,
    no repeated aliases), Mcp::oauthRoutes(); and Mcp::web('<path>', <Class>::class)->middleware([…]); with strings
    (or CheckToken::using(<enum>::<case>->value)), with Mcp = the laravel/mcp facade. Anything else (Route::…,
    foreach over getRoutes(), a variable, ->withoutMiddleware(…), declare, namespace…) is CheckFailed: it could
    change the /mcp route after registering it."""
    full, _ = php_views(src)
    opening = _OPEN_TAG.match(full)
    pos = opening.end() if opening else 0
    imports: dict[str, str] = {}
    routes: list[McpRoute] = []
    calls = 0
    while True:
        while pos < len(full) and full[pos] in " \t\r\n":  # PHP whitespace (comments are already spaces)
            pos += 1
        if pos >= len(full):
            break
        line = full.count("\n", 0, pos) + 1
        m = _ROUTE_USE.match(full, pos)
        if m is not None:
            if calls:  # a `use` only applies to what comes after it
                raise CheckFailed(f"{ROUTES_FILE}:{line} has a use statement after an Mcp:: call")
            for item in m.group()[3:].rstrip("; \t\r\n").split(","):
                um = _USE_ITEM.fullmatch(item.strip())
                if um is None:
                    raise CheckFailed(f"{ROUTES_FILE}:{line} has a bad use statement")
                alias = (um.group(2) or um.group(1).rsplit("\\", 1)[-1]).lower()
                if alias in imports:  # PHP does not allow repeating an alias; here, fails closed
                    raise CheckFailed(f"{ROUTES_FILE}:{line} repeats a use alias")
                imports[alias] = um.group(1)
        else:
            m = _ROUTE_OAUTH.match(full, pos) or _ROUTE_WEB.match(full, pos)
            if m is None:
                raise CheckFailed(f"{ROUTES_FILE}:{line} has a statement other than use, "
                                  "Mcp::web(…)->middleware([…]) or Mcp::oauthRoutes()")
            calls += 1
            if m.re is _ROUTE_WEB:
                strings, using = _route_middleware(m.group("mw"), imports, line)
                routes.append(McpRoute(path=m.group("path")[1:-1], server=_resolve(m.group("server"), "", imports),
                                       middleware=strings, calls=using))
        pos = m.end()
    if imports.get("mcp") != MCP_FACADE:
        raise CheckFailed(f"{ROUTES_FILE}: Mcp is not {MCP_FACADE}")
    return routes


def psr4_path(fqcn: str) -> str | None:
    """App\\Mcp\\Tools\\X → app/Mcp/Tools/X.php (None outside App\\)."""
    if not _PSR4_NAME.fullmatch(fqcn):
        return None
    return "app/" + fqcn[len("App\\"):].replace("\\", "/") + ".php"


def snake(class_name: str) -> str:
    """Laravel's Str::snake (what McpTool::name uses): "GetNetWorth" → "get_net_worth"."""
    base = class_name.rsplit("\\", 1)[-1]
    return base if base.islower() else re.sub(r"(.)(?=[A-Z])", r"\1_", base).lower()


def short(fqcn: str) -> str:
    return fqcn.rsplit("\\", 1)[-1]


def read_sources(tar_bytes: bytes) -> dict[str, bytes]:
    """.php files from the tar (in memory). Only regular members, no absolute paths or "..", with size caps;
    a link or any other member type fails closed."""
    if len(tar_bytes) > MAX_TAR_BYTES:
        raise CheckFailed("source archive too large")
    files: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tar:
            for count, member in enumerate(tar):
                if count >= MAX_TAR_MEMBERS:
                    raise CheckFailed("source archive has too many members")
                name = member.name.removeprefix("./")
                if not name or name.startswith("/") or ".." in name.split("/"):
                    raise CheckFailed("source archive has an unsafe path")
                if member.isdir():
                    continue
                if not member.isreg():
                    raise CheckFailed("source archive has a non-regular member (link?)")
                if member.size > MAX_SOURCE_FILE_BYTES:
                    raise CheckFailed("source file too large")
                if not name.endswith(".php"):
                    continue
                handle = tar.extractfile(member)
                if handle is None:
                    raise CheckFailed("unreadable source member")
                files[name] = handle.read()
    except (tarfile.TarError, EOFError):
        raise CheckFailed("source archive is not a readable tar") from None
    return files


def sources_sha256(files: Mapping[str, bytes]) -> str:
    """sha256 of the "sha256  path" listing (sha256sum format, sorted by path)."""
    listing = "".join(f"{hashlib.sha256(files[p]).hexdigest()}  {p}\n" for p in sorted(files))
    return hashlib.sha256(listing.encode()).hexdigest()


def code_gate(files: Mapping[str, bytes], allowlist: Iterable[str]) -> tuple[list[tuple[str, bool, str]],
                                                                              dict[str, bytes]]:
    """Static checks (name, ok, detail) over the container's sources, and the files that were checked.
    Pure. allowlist: the money tools the gateway publishes."""
    cache: dict[str, PhpClass | str] = {}
    consulted: dict[str, bytes] = {}

    def get(fqcn: str) -> PhpClass:
        if fqcn not in cache:
            path = psr4_path(fqcn)
            if path is None or path not in files:
                raise CheckFailed(f"{short(fqcn)} not found in the image")
            consulted[path] = files[path]
            try:
                parsed = parse_php_class(files[path].decode("utf-8", "strict"))
                cache[fqcn] = parsed if parsed.fqcn == fqcn else f"{path} declares another class"
            except PhpError as exc:
                cache[fqcn] = f"cannot parse {path} ({exc})"
            except UnicodeDecodeError:
                cache[fqcn] = f"cannot parse {path} (not UTF-8)"
        found = cache[fqcn]
        if isinstance(found, str):
            raise CheckFailed(found)
        return found

    def chain(fqcn: str) -> list[PhpClass]:
        """The class and its parents up to the MCP framework base class."""
        seen: list[PhpClass] = []
        current: str | None = fqcn
        while current is not None:
            if current in (FRAMEWORK_TOOL, FRAMEWORK_SERVER):
                return seen
            if any(c.fqcn == current for c in seen) or len(seen) > 20:
                raise CheckFailed("inheritance cycle")
            if psr4_path(current) is None:
                raise CheckFailed(f"{short(fqcn)} inherits from an unverifiable class")
            cls = get(current)
            seen.append(cls)
            current = cls.parent
        raise CheckFailed(f"{short(fqcn)} does not derive from the MCP framework")

    def is_write(fqcn: str) -> bool:
        return WRITE_TOOL in [c.fqcn for c in chain(fqcn)]

    def trait_methods(fqcns: Iterable[str], depth: int = 0) -> set[str]:
        if depth > 10:
            raise CheckFailed("trait nesting too deep")
        names: set[str] = set()
        for fq in fqcns:
            if psr4_path(fq) is None:
                raise CheckFailed(f"trait {short(fq)} is outside App\\ (unverifiable)")
            trait = get(fq)
            if trait.kind != "trait":
                raise CheckFailed(f"{short(fq)} is not a trait")
            names |= set(trait.methods) | trait_methods(trait.traits, depth + 1)
        return names

    results: list[tuple[str, bool, str]] = []
    registered: list[str] = []

    def record(name: str, fn: Callable[[], str]) -> None:
        try:
            results.append((name, True, fn()))
        except CheckFailed as exc:
            results.append((name, False, str(exc)))
        except PhpError as exc:
            results.append((name, False, f"cannot parse ({exc})"))
        except Exception as exc:  # noqa: BLE001 - fails closed
            results.append((name, False, f"error ({type(exc).__name__})"))

    def route() -> str:
        raw = files.get(ROUTES_FILE)
        if raw is None:
            raise CheckFailed(f"{ROUTES_FILE} not found in the image")
        consulted[ROUTES_FILE] = raw
        found = [r for r in parse_routes(raw.decode("utf-8", "strict")) if r.path.strip("/") == "mcp"]
        if len(found) != 1:
            raise CheckFailed(f"expected one Mcp::web('/mcp') route, found {len(found)}")
        if found[0].server != SERVER:
            raise CheckFailed("/mcp is not served by WhisperMoneyServer")
        if found[0].calls:
            raise CheckFailed("/mcp middleware list is not only literal strings")
        if [n for n in found[0].middleware if n.startswith("auth")] != ["auth:sanctum"]:
            raise CheckFailed("/mcp is not authenticated with exactly auth:sanctum")
        return "/mcp -> WhisperMoneyServer (auth:sanctum)"

    def write_gate() -> str:
        tool = get(WRITE_TOOL)
        if tool.parent != MCP_TOOL or tool.kind != "class":
            raise CheckFailed("WriteTool does not extend McpTool")
        if tool.imports.get("auth") != AUTH_FACADE or tool.imports.get("response") != MCP_RESPONSE:
            raise CheckFailed("WriteTool imports changed (Auth/Response)")
        body = tool.methods.get("respond", "").lstrip()
        if not body:
            raise CheckFailed("WriteTool::respond not found")
        gate = _WRITE_GATE.match(body)
        if gate is None:
            raise CheckFailed("WriteTool::respond does not start with the tokenCan('mcp:write') refusal")
        calls = [m.start() for m in _WRITE_CALL.finditer(body)]
        if not calls or calls[0] < gate.end():
            raise CheckFailed("WriteTool::respond calls write() before the refusal")
        if sum(len(_WRITE_CALL.findall(src)) for src in tool.methods.values()) != 1:
            raise CheckFailed("WriteTool calls write() outside respond()")
        if GATED & trait_methods(tool.traits):
            raise CheckFailed("a WriteTool trait defines handle()/respond()")
        if not _RESPOND_CALL.search(get(MCP_TOOL).methods.get("handle", "")):
            raise CheckFailed("McpTool::handle no longer calls respond()")
        return "WriteTool::respond refuses without tokenCan('mcp:write') before write()"

    def server_registry() -> str:
        server = get(SERVER)
        if server.parent != FRAMEWORK_SERVER:
            raise CheckFailed("WhisperMoneyServer does not extend Laravel\\Mcp\\Server")
        if server.methods or server.traits:
            raise CheckFailed("WhisperMoneyServer declares methods or traits (possible dynamic registration)")
        extra = server.properties - SERVER_PROPERTIES
        if extra:
            raise CheckFailed(f"WhisperMoneyServer declares unexpected properties {sorted(extra)}")
        m = re.search(r"\$tools\s*=\s*\[", server.flat_body)
        if m is None:
            raise CheckFailed("WhisperMoneyServer has no literal $tools array")
        content = server.flat_body[m.end():_match_close(server.flat_body, m.end() - 1, "[]")]
        namespace = server.fqcn.rpartition("\\")[0]
        for item in _split_top(content):
            cm = _CLASS_REF.fullmatch(item)
            if cm is None:
                raise CheckFailed("$tools has an entry that is not a Class::class literal")
            registered.append(_resolve(cm.group(1), namespace, server.imports))
        if not registered or len(set(registered)) != len(registered):
            raise CheckFailed("$tools is empty or has duplicates")
        return f"{len(registered)} tools registered literally"

    def tool_classes() -> str:
        if not registered:
            raise CheckFailed("no registry to check")
        bad, writes = [], 0
        for fq in registered:
            try:
                write = is_write(fq)
                read_only = is_read_only(get(fq))
            except CheckFailed as exc:
                bad.append(f"{short(fq)} ({exc})")
                continue
            writes += write
            if not (write or read_only):
                bad.append(f"{short(fq)} is neither WriteTool nor #[IsReadOnly]")
        if bad:
            raise CheckFailed("; ".join(bad[:5]))
        return f"{writes} WriteTool + {len(registered) - writes} #[IsReadOnly]"

    def write_bypass() -> str:
        if not registered:
            raise CheckFailed("no registry to check")
        bad = []
        for fq in registered:
            classes_up = chain(fq)
            names = [c.fqcn for c in classes_up]
            if WRITE_TOOL not in names:
                continue
            for cls in classes_up[:names.index(WRITE_TOOL)]:
                overrides = (GATED & set(cls.methods)) | (GATED & trait_methods(cls.traits))
                if overrides:
                    bad.append(f"{short(cls.fqcn)} overrides {sorted(overrides)}")
        if bad:
            raise CheckFailed("; ".join(sorted(set(bad))[:5]))
        return "no write tool overrides respond()/handle()"

    def naming() -> str:
        if not registered:
            raise CheckFailed("no registry to check")
        if not _SNAKE_NAME.search(get(MCP_TOOL).methods.get("name", "")):
            raise CheckFailed("McpTool::name() no longer returns Str::snake(class_basename($this))")
        bad = set()
        for fq in registered:
            for cls in chain(fq):
                if cls.fqcn != MCP_TOOL and ("name" in cls.methods or "name" in trait_methods(cls.traits)):
                    bad.add(short(cls.fqcn))
        if bad:
            raise CheckFailed(f"tools override name(): {sorted(bad)[:5]}")
        names = [snake(fq) for fq in registered]
        if len(set(names)) != len(names):
            raise CheckFailed("two registered tools share a name")
        return "tool names are snake_case class names"

    def allowlist_read_only() -> str:
        if not registered:
            raise CheckFailed("no registry to check")
        wanted = list(allowlist)
        if not wanted:
            raise CheckFailed("gateway allowlist is empty")
        by_name: dict[str, list[str]] = {}
        for fq in registered:
            by_name.setdefault(snake(fq), []).append(fq)
        bad = []
        for tool in wanted:
            matches = by_name.get(tool, [])
            if len(matches) != 1:
                bad.append(f"{tool} not registered" if not matches else f"{tool} ambiguous")
            elif is_write(matches[0]):
                bad.append(f"{tool} extends WriteTool")
            elif not is_read_only(cls := get(matches[0])):
                bad.append(f"{tool} has #[IsReadOnly] but not literally true" if IS_READ_ONLY in cls.attributes
                           else f"{tool} lacks #[IsReadOnly]")
        if bad:
            raise CheckFailed("; ".join(bad[:5]))
        return f"{len(wanted)} allowlisted tools are #[IsReadOnly] and not WriteTool"

    record("code_route", route)
    record("code_write_gate", write_gate)
    record("code_server_registry", server_registry)
    record("code_tool_classes", tool_classes)
    record("code_write_no_bypass", write_bypass)
    record("code_tool_names", naming)
    record("code_allowlist_read_only", allowlist_read_only)
    return results, consulted
