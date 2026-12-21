"""cwd -> project name. Pure string rules (no filesystem), so the same path always gives the same name.

Order: T3 project roots (longest prefix wins) -> ~/proyectos/<name> -> ~/.t3/worktrees/<name>/... -> ~/.t3/projects/<name>
-> T3 scratch -> the first folder under home (dots stripped) -> "home". A path outside home keeps its last folder name.
A repo's git worktree (a sibling folder named <repo>-<suffix>) is NOT folded into the repo: only T3's own worktree
folders and the explicit aliases are.
"""

from __future__ import annotations

from pathlib import PurePosixPath

from .labels import safe_word


def clean_name(name: str) -> str:
    """A project name: a short safe word. A secret-looking folder name (an agent can `mkdir /tmp/<anything>`) is `other`."""
    return safe_word(name.strip(" ."), 60).strip(" .") or "unknown"


class ProjectResolver:
    def __init__(self, home: str, t3_roots: list[tuple[str, str]] | None = None,
                 aliases: dict[str, str] | None = None):
        self.home = home.rstrip("/")
        # longest prefix first
        self.t3_roots = sorted(((r.rstrip("/"), clean_name(n)) for r, n in (t3_roots or []) if r),
                               key=lambda x: -len(x[0]))
        self.aliases = aliases or {}
        self._cache: dict[str, str] = {}

    def resolve(self, cwd: str | None) -> str:
        if not cwd or not isinstance(cwd, str):
            return "unknown"
        hit = self._cache.get(cwd)
        if hit is None:
            hit = self._cache[cwd] = self.aliases.get(self._resolve(cwd)) or self._resolve(cwd)
        return hit

    def _resolve(self, cwd: str) -> str:
        path = str(PurePosixPath(cwd))
        for root, name in self.t3_roots:
            if path == root or path.startswith(root + "/"):
                if root == f"{self.home}/.t3/scratch":
                    return "t3-scratch"
                return name
        home = self.home
        if path == home:
            return "home"
        if path.startswith(home + "/"):
            parts = path[len(home) + 1:].split("/")
            first = parts[0]
            if first == "proyectos" and len(parts) > 1:
                return clean_name(parts[1])
            if first == ".t3":
                if len(parts) > 2 and parts[1] in ("worktrees", "projects"):
                    return clean_name(parts[2])
                if len(parts) > 1 and parts[1] == "scratch":
                    return "t3-scratch"
                return "t3"
            return clean_name(first.lstrip("."))
        return "other"                       # outside home and not a T3 project root: never name it after a folder
