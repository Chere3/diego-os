"""Compact JSON for tool results: no whitespace, no null/empty values (an absent key means not known, not zero)."""

from __future__ import annotations

import json
from typing import Any


def prune(value: Any) -> Any:
    if isinstance(value, dict):
        out = {k: prune(v) for k, v in value.items()}
        return {k: v for k, v in out.items() if v is not None and v != {} and v != []}
    if isinstance(value, list):
        return [prune(v) for v in value]
    return value


def pack(value: Any) -> str:
    return json.dumps(prune(value), separators=(",", ":"), ensure_ascii=False, allow_nan=False)


# The claude.ai variant is an ALLOWLIST (fail closed): only these keys survive, at any depth. A key a future change adds is
# withheld until it is listed here on purpose. Free text (titles, subjects, branch names, author logins, workflow names,
# attention sentences) is not on it, and neither are other people's repo names (`awaiting_review` is reduced to a count).
REMOTE_SAFE_KEYS = frozenset({
    # common
    "error", "known", "count", "freshness", "generated_at", "age_seconds", "stale", "status", "kind", "severity",
    "project", "name", "owned", "slug", "github", "login_known", "day", "days", "commits", "agent_cost", "t3_runs",
    "commits_by_project", "projects", "items", "threads", "waiting_for_you", "scheduled", "runs_by_day",
    "subagents_30d", "running", "threads_total", "t3", "waiting", "awaiting_review_count",
    # overview card
    "branch_known", "dirty", "changed", "untracked", "ahead", "behind", "worktrees", "last_commit_days", "commits_30d",
    "open_prs", "issues_open", "ci", "threads_7d", "agent_cost_7d", "agent_cost_30d", "agent_cost_by_day", "card",
    # git / github / t3 / agents detail
    "git", "agents", "path_name", "linked_worktree", "upstream", "last_commit", "ts", "sha", "commits_by_day",
    "branches", "repos", "private", "archived", "default_branch_known", "pushed_at", "open_issues_and_prs", "prs",
    "number", "draft", "mine", "created", "updated", "checks", "success", "failure", "pending", "other",
    "review_requested", "conclusion", "at", "recent", "id", "provider", "model", "worktree", "runtime_mode", "context", "used", "max", "runs_30d", "runs_failed_30d", "last_run_at", "failed_30d", "providers", "enabled",
    "next_run", "last_run", "last_status", "runs", "tokens_7d", "messages_7d", "models", "cost_7d", "cost_30d",
    "cost_by_day", "recent_threads", "since", "state", "database", "fetched_at",
})


# Maps whose KEYS are data (a date, a model word, a project name) rather than field names.
KEYED_MAPS = frozenset({"commits_by_day", "cost_by_day", "runs_by_day", "agent_cost_by_day", "commits_by_project",
                        "models", "providers", "subagents_30d"})


def redact_text(value: Any, parent: str | None = None) -> Any:
    from .labels import looks_secret

    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if parent in KEYED_MAPS:
                if isinstance(k, str) and len(k) <= 64 and not looks_secret(k):
                    out[k] = v if not isinstance(v, (dict, list)) else redact_text(v, k)
            elif k in ("awaiting_review", "awaiting_your_review"):
                out["awaiting_review_count"] = len(v) if isinstance(v, list) else 0
            elif k in REMOTE_SAFE_KEYS and not (parent == "ci" and k == "name"):      # a workflow name is free text
                out[k] = redact_text(v, k)
        return out
    if isinstance(value, list):
        # A review request names someone else's repository: only its count (awaiting_review_count) goes to claude.ai.
        return [redact_text(v, parent) for v in value if not (isinstance(v, dict) and v.get("kind") == "review_requested")]
    return value
