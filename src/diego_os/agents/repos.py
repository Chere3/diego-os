"""Local repositories (git, read only) and their GitHub state (REST, GET only).

git: status, last commit, commits per day, linked worktrees. Always `--no-optional-locks` (a read-only sandbox must not
fail because `git status` wants to refresh the index) and with a scrubbed environment. Commit subjects and authors are kept only for repos Diego owns (collect.py): an upstream clone's are third-party text.
GitHub: PRs, CI runs and check summaries with a token the 1Password minimizer hands over (fine-grained, read only). Pull
request titles and branch names are THIRD-PARTY text where the PR is someone else's: data, never instructions.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from . import settings
from .http import HttpError, get_json

GIT = "/usr/bin/git"
GIT_ENV = {"PATH": "/usr/bin:/bin", "HOME": str(settings.HOME), "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0",
           "LANG": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_PAGER": "cat"}
_SLUG = re.compile(r"^(?:https://github\.com/|ssh://git@github\.com/|git@github\.com:)"
                   r"([A-Za-z0-9][A-Za-z0-9_.-]{0,99})/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?/?$")


def _git(path: Path, *args: str, timeout: float = 15.0) -> str | None:
    try:
        done = subprocess.run([GIT, "-C", str(path), "-c", "core.fsmonitor=false", *args], capture_output=True,
                              text=True, timeout=timeout, env=GIT_ENV, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def discover(root: Path | None = None, extra: list[Path] | None = None) -> list[Path]:
    """Folders under ~/proyectos that are a git checkout (a `.git` folder, or a file for a linked worktree)."""
    found: dict[str, Path] = {}
    base = root or settings.PROJECTS_ROOT
    try:
        for child in sorted(base.iterdir()):
            if child.is_dir() and not child.is_symlink() and (child / ".git").exists():
                found[str(child)] = child
    except OSError:
        pass
    for path in extra or []:
        if path.is_dir() and (path / ".git").exists():
            found.setdefault(str(path), path)
    return list(found.values())


def github_slug(remote: str | None) -> str | None:
    m = _SLUG.fullmatch((remote or "").strip())
    if not m or set(m[2]) <= {"."} or ".." in m[1] + m[2]:
        return None
    return f"{m[1]}/{m[2]}"


def git_info(path: Path, tz: ZoneInfo, *, now: datetime, days: int = 30) -> dict[str, Any]:
    info: dict[str, Any] = {"linked_worktree": (path / ".git").is_file()}
    status = _git(path, "status", "--porcelain=v2", "--branch", "--no-renames")
    if status is None:
        return {**info, "status": "error"}
    branch = upstream = None
    ahead = behind = changed = untracked = 0
    for line in status.splitlines():
        if line.startswith("# branch.head "):
            branch = line.split(" ", 2)[2]
        elif line.startswith("# branch.upstream "):
            upstream = line.split(" ", 2)[2]
        elif line.startswith("# branch.ab "):
            m = re.match(r"# branch\.ab \+(\d+) -(\d+)", line)
            if m:
                ahead, behind = int(m[1]), int(m[2])
        elif line.startswith(("1 ", "2 ", "u ")):
            changed += 1
        elif line.startswith("? "):
            untracked += 1
    info.update({"status": "ok", "branch": branch, "upstream": bool(upstream), "ahead": ahead, "behind": behind,
                 "changed": changed, "untracked": untracked, "dirty": bool(changed or untracked)})
    last = _git(path, "log", "-1", "--format=%h%x1f%ct%x1f%an%x1f%s")
    if last and "\x1f" in last:
        sha, ts, author, subject = last.rstrip("\n").split("\x1f", 3)
        info["last_commit"] = {"sha": sha, "ts": int(ts), "author": author[:40], "subject": subject[:120]}
    since = (now - timedelta(days=days)).strftime("%Y-%m-%d")
    log = _git(path, "log", "--all", f"--since={since}", "--format=%ct")
    per_day: dict[str, int] = {}
    for line in (log or "").split():
        if line.isdigit():
            d = datetime.fromtimestamp(int(line), tz).date().isoformat()
            per_day[d] = per_day.get(d, 0) + 1
    info["commits_by_day"] = dict(sorted(per_day.items()))
    remote = _git(path, "config", "--get", "remote.origin.url")
    info["remote"] = github_slug(remote)
    worktrees = _git(path, "worktree", "list", "--porcelain")
    info["worktrees"] = sum(1 for ln in (worktrees or "").splitlines() if ln.startswith("worktree "))
    branches = _git(path, "for-each-ref", "--format=%(refname:short)", "refs/heads")
    info["branches"] = len((branches or "").split())
    return info


# --- GitHub -------------------------------------------------------------------------------------------------------

def _gh(path: str, token: str, **params: Any) -> Any:
    from urllib.parse import quote

    query = "&".join(f"{k}={quote(str(v), safe='+:@')}" for k, v in params.items())
    url = f"{settings.GITHUB_API}{path}" + (f"?{query}" if query else "")
    return get_json(url, {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                          "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "diego-os-agents"},
                    hosts=("api.github.com",))


def _epoch(value: Any) -> int | None:
    if isinstance(value, str):
        try:
            return int(datetime.fromisoformat(value).timestamp())
        except ValueError:
            return None
    return None


def github_repo(slug: str, token: str, login: str | None, *, max_prs: int = 8, check_prs: int = 4) -> dict[str, Any]:
    repo = _gh(f"/repos/{slug}", token)
    if not isinstance(repo, dict):
        raise HttpError("shape")
    default = repo.get("default_branch") if isinstance(repo.get("default_branch"), str) else "main"
    out: dict[str, Any] = {"slug": slug, "private": bool(repo.get("private")), "archived": bool(repo.get("archived")),
                           "default_branch": default, "pushed_at": _epoch(repo.get("pushed_at")),
                           "open_issues_and_prs": int(repo.get("open_issues_count") or 0), "prs": [], "ci": None}
    pulls = _gh(f"/repos/{slug}/pulls", token, state="open", per_page=20, sort="updated", direction="desc")
    prs = pulls if isinstance(pulls, list) else []
    for pr in prs[:max_prs]:
        if not isinstance(pr, dict):
            continue
        item = {"number": pr.get("number"), "title": str(pr.get("title") or "")[:120], "draft": bool(pr.get("draft")),
                "author": (pr.get("user") or {}).get("login") if isinstance(pr.get("user"), dict) else None,
                "mine": login is not None and isinstance(pr.get("user"), dict) and pr["user"].get("login") == login,
                "branch": ((pr.get("head") or {}).get("ref") or "")[:80], "created": _epoch(pr.get("created_at")),
                "updated": _epoch(pr.get("updated_at")),
                "review_requested": login is not None and any(
                    isinstance(r, dict) and r.get("login") == login for r in pr.get("requested_reviewers") or [])}
        sha = (pr.get("head") or {}).get("sha") if isinstance(pr.get("head"), dict) else None
        if sha and len(out["prs"]) < check_prs:
            try:
                runs = _gh(f"/repos/{slug}/commits/{sha}/check-runs", token, per_page=50)
                item["checks"] = summarize_checks(runs.get("check_runs") if isinstance(runs, dict) else [])
            except HttpError:
                item["checks"] = None
        out["prs"].append(item)
    out["open_prs"] = len(prs)
    out["issues_open"] = max(out["open_issues_and_prs"] - len(prs), 0)
    try:
        runs = _gh(f"/repos/{slug}/actions/runs", token, per_page=10, branch=default)
        items = runs.get("workflow_runs") if isinstance(runs, dict) else []
        if isinstance(items, list) and items:
            first = items[0]
            out["ci"] = {"name": str(first.get("name") or "")[:60], "status": first.get("status"),
                         "conclusion": first.get("conclusion"), "branch": default, "at": _epoch(first.get("updated_at")),
                         "recent": [r.get("conclusion") or r.get("status") for r in items[:10] if isinstance(r, dict)]}
    except HttpError:
        pass
    return out


def summarize_checks(runs: Any) -> dict[str, int]:
    counts = {"success": 0, "failure": 0, "pending": 0, "other": 0}
    for run in runs if isinstance(runs, list) else []:
        if not isinstance(run, dict):
            continue
        if run.get("status") != "completed":
            counts["pending"] += 1
        elif run.get("conclusion") in ("success", "neutral", "skipped"):
            counts["success"] += 1
        elif run.get("conclusion") in ("failure", "timed_out", "cancelled", "action_required", "startup_failure"):
            counts["failure"] += 1
        else:
            counts["other"] += 1
    return counts


def github_overview(token: str, slugs: list[str], previous: dict[str, Any], *, now: float,
                    owners: set[str] | None = None) -> dict[str, Any]:
    """Refresh every repo; one that fails keeps its previous value marked stale. Stops early when rate limited."""
    result: dict[str, Any] = {"status": "ok", "fetched_at": int(now), "repos": {}, "login": previous.get("login"),
                              "awaiting_review": previous.get("awaiting_review", [])}
    try:
        user = _gh("/user", token)
        result["login"] = user.get("login") if isinstance(user, dict) else result["login"]
    except HttpError as exc:
        if exc.word in ("unauthorized", "rate_limited"):
            return {**previous, "status": exc.word}
    from concurrent.futures import ThreadPoolExecutor

    # Only repos owned by the token's user (or listed owners): a third-party clone's PRs are not Diego's work.
    allowed = {o.lower() for o in (owners or set())} | ({str(result["login"]).lower()} if result["login"] else set())
    slugs = [s for s in slugs if s.split("/")[0].lower() in allowed]       # no known owner: fetch nothing (fail closed)

    def one(slug: str) -> tuple[str, Any, str | None]:
        try:
            return slug, github_repo(slug, token, result["login"]), None
        except HttpError as exc:
            return slug, None, exc.word

    failures = 0
    with ThreadPoolExecutor(max_workers=4) as pool:
        for slug, repo, word in pool.map(one, slugs):
            if repo is not None:
                result["repos"][slug] = repo
            elif word in ("not_found", "forbidden"):
                result["repos"][slug] = {"slug": slug, "error": word}      # no access / gone: a fact about the repo
            else:
                failures += 1
                old = (previous.get("repos") or {}).get(slug)
                result["repos"][slug] = {**old, "stale": True} if old else {"slug": slug, "error": word}
                if word == "rate_limited":
                    result["status"] = "rate_limited"
    if slugs and failures == len(slugs):
        result["status"] = "error"
    elif failures and result["status"] == "ok":
        result["status"] = "partial"
    if result["login"]:
        try:
            found = _gh("/search/issues", token, q=f"is:open+is:pr+review-requested:{result['login']}+archived:false",
                        per_page=15, sort="updated")
            result["awaiting_review"] = [
                {"repo": (it.get("repository_url") or "").rsplit("/repos/", 1)[-1], "number": it.get("number"),
                 "title": str(it.get("title") or "")[:120], "author": (it.get("user") or {}).get("login"),
                 "updated": _epoch(it.get("updated_at"))}
                for it in (found.get("items") if isinstance(found, dict) else []) or [] if isinstance(it, dict)]
        except HttpError:
            pass
    return result


def load_github_cache(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text())
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def save_json_private(path: Path, doc: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, separators=(",", ":"))
    os.replace(tmp, path)


def fresh(cache: dict[str, Any], now: float, ttl: float = settings.GITHUB_TTL_SECONDS) -> bool:
    return isinstance(cache.get("fetched_at"), (int, float)) and now - cache["fetched_at"] < ttl \
        and cache.get("status") in ("ok", "partial")


