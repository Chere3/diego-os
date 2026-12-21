"""Labels that come from untrusted places (log lines, working directories, other databases) become keys in the snapshots,
in Postgres and in what claude.ai reads. They are reduced to a short safe word and anything that looks like a credential
(a prefixed API key, a long opaque run) becomes `other`: an injected agent can write any string into a log line."""

from __future__ import annotations

import re
from typing import Any

_UNSAFE = re.compile(r"[^A-Za-z0-9._:/@+-]+")
_PREFIXED = re.compile(r"(?i)(sk-|ghp_|gho_|ghs_|ghu_|github_pat_|xox[abprs]-|akia|aiza|eyj|bearer)")
_OPAQUE = re.compile(r"[A-Za-z0-9+/=_-]{28,}")
_HEXY = re.compile(r"[0-9a-fA-F]{20,}")


def looks_secret(text: str) -> bool:
    return bool(_PREFIXED.search(text) or _OPAQUE.search(text) or _HEXY.search(text))


def safe_word(value: Any, limit: int = 64, default: str = "unknown") -> str:
    if not isinstance(value, str):
        return default
    word = _UNSAFE.sub("", value)[:limit]
    if not word:
        return default
    return "other" if looks_secret(word) else word
