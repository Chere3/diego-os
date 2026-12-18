"""Regla de publicación del gateway. Todo debe cumplirse:

1. La herramienta está en la allowlist de su servidor (deploy/gateway.toml).
2. El servidor remoto la ofrece ahora mismo.
3. Es de solo lectura: readOnlyHint true y destructiveHint no true. Si el servidor no manda NINGUNA
   anotación (o solo `title`) y la estrofa trae attest_read_only, cuenta como lectura. Un readOnlyHint false
   o un destructiveHint true explícitos nunca se pueden anular. Falla cerrado ante anotaciones raras: una
   pista que no es booleana ("true", null…) o claves desconocidas (¿una pista mal escrita?) → bad_annotations.
4. Su nombre no parece de escritura: tokens snake_case/camelCase/dígitos contra WRITE_TOKENS, y verbos
   núcleo pegados a otra palabra (turnon, poweroff, sendmessage, itemdelete). Falla cerrado: un falso
   positivo (p. ej. `spending_by_label`, `oralb_sync_health`) se queda fuera, y está bien.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

# Verbos (y algunas palabras) de escritura. Si cualquier token del nombre está aquí, no se publica.
WRITE_TOKENS = frozenset({
    "set", "create", "update", "delete", "remove", "send", "speak", "announce", "turn", "toggle", "switch",
    "power", "play", "stop", "start", "move", "transfer", "pay", "write", "add", "edit", "post", "reply",
    "forward", "archive", "trash", "mark", "label", "enable", "disable", "schedule", "cancel", "sync",
    "adjust", "ensure", "put", "patch", "insert", "upsert", "modify", "change", "replace", "rename", "reset",
    "clear", "restore", "apply", "run", "execute", "exec", "trigger", "invoke", "submit", "approve", "deny",
    "reject", "confirm", "publish", "share", "upload", "import", "push", "commit", "merge", "save", "store",
    "lock", "unlock", "open", "close", "mute", "unmute", "pause", "resume", "skip", "increase", "decrease",
    "dim", "brighten", "assign", "unassign", "revoke", "grant", "book", "buy", "order", "purchase", "refund",
    "withdraw", "deposit", "charge", "invite", "accept", "decline", "respond", "subscribe", "unsubscribe",
    "follow", "unfollow", "like", "vote", "notify", "remind", "dial", "call", "say", "tell", "kill", "restart",
    "reboot", "install", "uninstall", "spam", "unspam", "untrash", "unarchive", "unlabel", "unmark", "snooze",
    "dismiss", "block", "unblock", "connect", "disconnect", "pair", "unpair", "login", "logout", "register",
    "activate", "deactivate", "link", "unlink", "attach", "detach", "duplicate", "copy", "clone", "draft",
    "compose", "broadcast", "ring", "arm", "disarm", "refresh", "reload", "record", "log", "reserve", "make",
    "on", "off", "drop", "destroy", "erase", "wipe", "purge", "flush",
    # Diego Money: categorize_transaction, split_transaction, merge_transaction_splits (WriteTool).
    "categorize", "recategorize", "uncategorize", "split", "unsplit", "tag", "untag", "settle",
    "wake", "shutdown", "suspend", "dispatch", "emit", "revert", "rollback", "undo", "redo",
})
# Verbos núcleo que también se buscan pegados a otra palabra: al inicio de cualquier token (turnon,
# poweroff, sendmessage, setmode) y, los de más de 3 letras, al final (itemdelete, overwrite, unsplit).
FUSED_VERBS = ("set", "turn", "power", "send", "delete", "speak", "announce", "pay", "transfer", "toggle",
               "switch", "remove", "create", "update", "write", "categorize", "split")
# Sustantivos de lectura que empiezan como un verbo núcleo (no son órdenes): no se marcan por estar pegados.
FUSED_EXCEPTIONS = frozenset({"setting", "settings", "sender", "senders", "speaker", "speakers", "payment",
                              "payments", "payee", "payees"})

TOOL_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
HINT_KEYS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
# Lo único que puede traer una herramienta "sin anotaciones" para poder atestiguarse.
BARE_ANNOTATION_KEYS = frozenset({"title"})
# Hermes nombra mcp__diego_os__<nombre con "_">; su límite es 64 → nuestro nombre publicado ≤ 64 - 15.
HERMES_PREFIX = "mcp__diego_os__"
MAX_PUBLISHED_NAME = 64 - len(HERMES_PREFIX)
MAX_DESCRIPTION = 140
MAX_PROP_DESCRIPTION = 40

# Códigos de exclusión (gateway_status los muestra tal cual).
NOT_ALLOWLISTED = "not_allowlisted"
NOT_OFFERED = "not_offered"
NOT_READ_ONLY = "not_read_only"
NO_ANNOTATIONS = "no_annotations"
BAD_ANNOTATIONS = "bad_annotations"
WRITE_NAME = "write_name"
NAME_TOO_LONG = "name_too_long"
BAD_NAME = "bad_name"
BAD_SCHEMA = "bad_schema"


def name_tokens(name: str) -> list[str]:
    """snake_case, camelCase, puntos y dígitos separan tokens: `set2_mode` → set, 2, mode."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return re.findall(r"[a-z]+|[0-9]+", spaced.lower())


def _fused_write(token: str) -> bool:
    if token in FUSED_EXCEPTIONS:
        return False
    return any(token != verb and (token.startswith(verb) or (len(verb) > 3 and token.endswith(verb)))
               for verb in FUSED_VERBS)


def looks_like_write(name: str) -> bool:
    return any(token in WRITE_TOKENS or _fused_write(token) for token in name_tokens(name))


def published_name(namespace: str, tool: str) -> str:
    return f"{namespace}.{tool}"


def static_reason(namespace: str, tool: str) -> str | None:
    """Lo que se decide solo con el nombre (antes de hablar con el remoto)."""
    if not TOOL_NAME.fullmatch(tool):
        return BAD_NAME
    full = published_name(namespace, tool)
    if looks_like_write(full):
        return WRITE_NAME
    if len(full) > MAX_PUBLISHED_NAME:
        return NAME_TOO_LONG
    return None


def read_only_verdict(tool: Mapping[str, Any], attested: bool) -> str | None:
    """None si cuenta como solo lectura; si no, el código de exclusión."""
    annotations = tool.get("annotations")
    if annotations is None:
        annotations = {}
    if not isinstance(annotations, Mapping):
        return NOT_READ_ONLY
    hints = {k: annotations[k] for k in HINT_KEYS if k in annotations}
    if any(not isinstance(value, bool) for value in hints.values()):
        return BAD_ANNOTATIONS          # "true", null, 1…: no se adivina
    if not hints:
        if set(annotations) - BARE_ANNOTATION_KEYS:
            return BAD_ANNOTATIONS      # p. ej. `readonlyhint`: nunca cuenta como "sin anotaciones"
        return None if attested else NO_ANNOTATIONS
    if hints.get("destructiveHint") is True:
        return NOT_READ_ONLY
    if hints.get("readOnlyHint") is True:
        return None
    return NOT_READ_ONLY


def schema_ok(tool: Mapping[str, Any]) -> bool:
    schema = tool.get("inputSchema")
    return isinstance(schema, Mapping) and schema.get("type", "object") == "object"


def evaluate(namespace: str, allowlist: Sequence[str], offered: Mapping[str, Mapping[str, Any]],
             attested: bool) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """(publicadas, excluidas con motivo) para un servidor."""
    allowed = set(allowlist)
    published: dict[str, dict[str, Any]] = {}
    excluded: dict[str, str] = {}
    for name in offered:
        if name not in allowed and TOOL_NAME.fullmatch(name):
            excluded[name] = NOT_ALLOWLISTED
    for name in allowlist:
        reason = static_reason(namespace, name)
        tool = offered.get(name)
        if reason is None and tool is None:
            reason = NOT_OFFERED
        if reason is None and tool is not None:
            reason = read_only_verdict(tool, attested)
        if reason is None and tool is not None and not schema_ok(tool):
            reason = BAD_SCHEMA
        if reason is not None:
            excluded[name] = reason
        elif tool is not None:
            published[name] = dict(tool)
    return published, excluded


def _compact_text(text: str, limit: int, *, prefer_first_sentence: bool = False) -> str:
    clean = " ".join(text.split())
    if prefer_first_sentence and len(clean) > 36:
        dot = clean.find(". ")
        if 15 <= dot < limit:
            return clean[: dot + 1]
    if len(clean) <= limit:
        return clean
    window = clean[:limit]
    dot = window.rfind(". ")
    if dot >= max(15, limit // 3):
        return clean[: dot + 1]
    clipped = clean[: limit - 1].rsplit(" ", 1)[0]
    return (clipped if len(clipped) >= limit // 2 else clean[: limit - 1]) + "…"


_SCHEMA_META_KEYS = frozenset({"$schema", "title", "examples"})
_SCHEMA_MAP_KEYS = frozenset({"properties", "$defs", "definitions", "patternProperties", "dependentSchemas",
                              "dependencies"})
_SCHEMA_OPAQUE_KEYS = frozenset({"const", "default", "enum", "dependentRequired", "required"})


def _fold_nullable_anyof(node: dict[str, Any]) -> dict[str, Any]:
    """Fold `{"anyOf": [{"type": T, ...}, {"type": "null"}]}` into `{"type": [T, "null"], ...}` when equivalent."""
    branches = node.get("anyOf")
    if not isinstance(branches, list) or len(branches) != 2:
        return node
    null_branches = [b for b in branches if isinstance(b, dict) and b == {"type": "null"}]
    other_branches = [b for b in branches if b != {"type": "null"}]
    if len(null_branches) != 1 or len(other_branches) != 1:
        return node
    other = other_branches[0]
    if not isinstance(other, dict) or not isinstance(other.get("type"), str) or other["type"] == "null":
        return node
    # Skip if enum/const or nested combinators exist (null fails enum unless explicitly listed).
    if any(k in other for k in ("enum", "const", "anyOf", "oneOf", "allOf", "not")):
        return node
    if any(k in node and k != "anyOf" for k in other):
        return node
    merged = {k: v for k, v in node.items() if k != "anyOf"}
    if "default" in merged and merged["default"] is None:
        del merged["default"]
    merged.update(other)
    merged["type"] = [other["type"], "null"]
    return merged


def compact_schema(schema: Mapping[str, Any], *, max_prop_desc: int | None = MAX_PROP_DESCRIPTION) -> dict[str, Any]:
    """Return a validation-equivalent JSON Schema without redundant title/$schema/examples bloat."""
    out: dict[str, Any] = {}
    for key, value in schema.items():
        if key in _SCHEMA_META_KEYS:
            continue
        if key in _SCHEMA_OPAQUE_KEYS:
            # Literal JSON values or property-name lists (const/default/enum/dependentRequired/required):
            # never descend into them so object literals containing keys like "title" stay verbatim.
            out[key] = value
        elif key == "description" and isinstance(value, str):
            out[key] = (
                _compact_text(value, max_prop_desc, prefer_first_sentence=True)
                if max_prop_desc is not None
                else " ".join(value.split())
            )
        elif key in _SCHEMA_MAP_KEYS and isinstance(value, Mapping):
            # Keys inside `properties`/`$defs`/`dependentSchemas` are parameter or type names (e.g. a field literally
            # named `title`): preserve every key name and only compact child schema objects.
            out[key] = {
                prop: compact_schema(sub, max_prop_desc=max_prop_desc) if isinstance(sub, Mapping) else sub
                for prop, sub in value.items()
            }
        elif isinstance(value, Mapping):
            out[key] = compact_schema(value, max_prop_desc=max_prop_desc)
        elif isinstance(value, list):
            out[key] = [
                compact_schema(item, max_prop_desc=max_prop_desc) if isinstance(item, Mapping) else item
                for item in value
            ]
        else:
            out[key] = value
    return _fold_nullable_anyof(out)


def _is_redundant_title(name: str, title: str) -> bool:
    norm_name = re.sub(r"[^a-z0-9]+", "", name.lower())
    norm_title = re.sub(r"[^a-z0-9]+", "", title.lower())
    return bool(norm_name) and norm_name == norm_title


def schema_entry(tool: Mapping[str, Any]) -> dict[str, Any]:
    """Lo que se guarda en el caché y se republica: nombre, título, descripción, esquema y pistas seguras."""
    raw_schema = tool.get("inputSchema")
    entry: dict[str, Any] = {
        "name": tool["name"],
        "inputSchema": compact_schema(raw_schema) if isinstance(raw_schema, Mapping) else {},
    }
    description = tool.get("description")
    if isinstance(description, str) and description.strip():
        entry["description"] = _compact_text(description, MAX_DESCRIPTION)
    annotations = tool.get("annotations")
    title = tool.get("title") or (annotations.get("title") if isinstance(annotations, Mapping) else None)
    if isinstance(title, str) and title.strip() and not _is_redundant_title(tool["name"], title):
        entry["title"] = title[:120]
    if isinstance(annotations, Mapping):
        preserved = {
            k: annotations[k]
            for k in ("idempotentHint", "openWorldHint")
            if isinstance(annotations.get(k), bool)
        }
        if preserved:
            entry["annotations"] = preserved
    return entry
