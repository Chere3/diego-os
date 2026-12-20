"""Formatting, compact JSON serialization, and response-size caps for Diego OS MCP tools.

Keeps responses token-efficient while preserving fail-closed security invariants:
- Compact JSON (`separators=(",", ":")`) removes unnecessary indentation whitespace.
- `CHARACTER_LIMIT` caps oversized tool responses with explicit, self-correcting truncation guidance.
- Optional `markdown` rendering produces concise human/LLM-readable summaries on demand.
"""

from __future__ import annotations

import json
from typing import Any, Literal

from mcp.types import CallToolResult, TextContent

CHARACTER_LIMIT = 25_000
ResponseFormat = Literal["json", "markdown"]
DEFAULT_TRUNCATION_HINT = "Narrow the query with since/until, limit, domains, course, or detail='summary'."


def compact_json(payload: Any) -> str:
    """Serialize payload as compact UTF-8 JSON without wasted whitespace."""
    return json.dumps(payload, ensure_ascii=False, default=str, separators=(",", ":"))


def truncate_text(text: str, *, limit: int = CHARACTER_LIMIT, hint: str | None = None) -> tuple[str, bool]:
    """Truncate text to at most `limit` characters with an explicit marker. Returns `(text, truncated)`."""
    if len(text) <= limit:
        return text, False
    if limit <= 0:
        return "", True
    guidance = hint or DEFAULT_TRUNCATION_HINT
    # Reserve space for the footer so the final string never exceeds `limit`.
    footer_template = "\n...[TRUNCATED: showed {kept} of {total} chars. {guidance}]"
    probe = footer_template.format(kept=limit, total=len(text), guidance=guidance)
    keep = max(0, limit - len(probe))
    if keep == 0:
        short_marker = "...[TRUNCATED]"
        if limit <= len(short_marker):
            return short_marker[:limit], True
        return text[: limit - len(short_marker)] + short_marker, True
    footer = footer_template.format(kept=keep, total=len(text), guidance=guidance)
    out = text[:keep] + footer
    return out[:limit], True


def _block_size(block: Any) -> int:
    if isinstance(block, TextContent):
        return len(block.text)
    dump = getattr(block, "model_dump_json", None)
    if callable(dump):
        return len(dump())
    return len(compact_json(block))


def truncate_call_result(
    result: CallToolResult,
    *,
    limit: int = CHARACTER_LIMIT,
    hint: str | None = None,
) -> CallToolResult:
    """Enforce `limit` across ALL blocks (text and non-text) of a CallToolResult.

    Always called *after* drop_keys scrubbing so fail-closed redaction is never bypassed.
    Oversized non-text blocks (images, audio, embedded resources) are omitted with an explicit
    truncation notice so they cannot bypass the response cap. If truncation occurs, oversized
    `structured_content` is dropped so clients do not receive an unbounded duplicate JSON copy.
    """
    remaining = limit
    changed = False
    new_content = []
    for block in result.content:
        if isinstance(block, TextContent):
            if remaining <= 0:
                changed = True
                continue
            if len(block.text) <= remaining:
                new_content.append(block)
                remaining -= len(block.text)
            else:
                clipped, _ = truncate_text(block.text, limit=remaining, hint=hint)
                new_content.append(TextContent(type="text", text=clipped))
                remaining = 0
                changed = True
        else:
            size = _block_size(block)
            if size <= remaining:
                new_content.append(block)
                remaining -= size
            else:
                changed = True
                if remaining > 0:
                    kind = getattr(block, "type", type(block).__name__)
                    notice = f"[TRUNCATED: omitted {kind} block ({size} chars) exceeding {limit}-char cap]"
                    clipped, _ = truncate_text(notice, limit=remaining, hint=hint)
                    new_content.append(TextContent(type="text", text=clipped))
                    remaining = 0

    structured = result.structured_content
    if structured is not None and (changed or len(compact_json(structured)) > limit):
        structured = None
        changed = True

    if not changed:
        return result
    return CallToolResult(content=new_content, structured_content=structured, is_error=result.is_error)


def _md_events(data: dict[str, Any]) -> str:
    events = data.get("events") or []
    lines = [f"## Events ({len(events)} returned)"]
    if not events:
        lines.append("_No events matched._")
    for e in events:
        brief = compact_json(e.get("data", {}))
        if len(brief) > 200:
            brief = brief[:197] + "..."
        lines.append(f"- `{e.get('local_date')}` **{e.get('domain')}/{e.get('type')}** (`{e.get('source')}`): {brief}")
    if data.get("next_cursor"):
        lines.append(f"\n_More results available: pass `cursor=\"{data['next_cursor']}\"`._")
    return "\n".join(lines)


def _md_timeline(data: dict[str, Any]) -> str:
    domains = data.get("domains") or {}
    lines = [f"## Timeline {data.get('date')} ({data.get('timezone', '')})"]
    if not domains:
        lines.append("_No events recorded._")
    for dom, items in sorted(domains.items()):
        lines.append(f"\n### {dom} ({len(items)})")
        for e in items:
            brief = compact_json(e.get("data", {}))
            if len(brief) > 180:
                brief = brief[:177] + "..."
            lines.append(f"- **{e.get('type')}** (`{e.get('source')}`): {brief}")
    if data.get("desk_power"):
        dp = data["desk_power"]
        lines.append(f"\n_Desk power: {dp.get('desk_power_hours', 0)} hours recorded (use `get_desk_energy`)._")
    return "\n".join(lines)


def _md_source_status(data: dict[str, Any]) -> str:
    sources = data.get("sources") or []
    lines = [f"## Source Status (as of {data.get('now', '')})", "", "| Source | Domain | Status | Last Success |", "|---|---|---|---|"]
    for s in sources:
        lines.append(
            f"| `{s.get('source')}` | {s.get('domain')} | **{s.get('status')}** | {s.get('last_success_at') or '—'} |"
        )
    sec = data.get("secrets")
    if isinstance(sec, dict):
        line = f"- 1Password: backend **{sec.get('backend')}** (status {sec.get('status')}, cache {sec.get('cache')})"
        account = ((sec.get("service_account") or {}).get("ratelimit") or {}).get("account_read_write")
        if isinstance(account, dict):
            line += (f"; account reads {account.get('used')}/{account.get('limit')}"
                     f" (resets {account.get('reset_at') or 'n/a'})")
        failure = sec.get("last_failure")
        if isinstance(failure, dict):
            line += "; last failure " + ", ".join(f"{b}: {k}" for b, k in failure.get("failures") or [])
        lines += ["", line]
        lines += [f"- ⚠️ {w.get('warning')}" for w in sec.get("warnings") or [] if isinstance(w, dict)]
    ts = data.get("teams_session")
    if isinstance(ts, dict):
        line = (f"- Teams (UAG) session: **{ts.get('status')}**, {ts.get('session_minutes_remaining')} min left; "
                f"last refresh {ts.get('last_refresh_at') or 'never'}")
        if ts.get("last_refresh_error_class"):
            line += f"; last error {ts.get('last_refresh_error_class')}"
        if ts.get("needs_relogin"):
            line += " — Diego must sign in again (docs/diego-os/setup/teams-relogin.md)"
        lines += ["", line] if not isinstance(sec, dict) else [line]
    return "\n".join(lines)


def _md_debt_history(data: dict[str, Any]) -> str:
    summary = data.get("summary") or {}
    lines = [f"## Debt History ({data.get('since')} to {data.get('until')})"]
    if summary:
        lines.append(f"- Summary: `{compact_json(summary)}`")
    days = data.get("days") or []
    non_null = [d for d in days if d.get("total_debt_minor") is not None]
    lines.append(f"- Days in range: {len(days)} ({len(non_null)} with balance snapshots)")
    for d in non_null[-20:]:
        mxn = d["total_debt_minor"] / 100
        lines.append(f"- `{d.get('date')}`: {mxn:,.2f} MXN")
    if len(non_null) > 20:
        lines.append(f"_Showing last 20 of {len(non_null)} snapshot days._")
    return "\n".join(lines)


def _md_desk_energy(data: dict[str, Any]) -> str:
    totals = data.get("totals") or {}
    rows = data.get("rows") or []
    lines = [
        f"## Desk Energy ({data.get('resolution')}, echo_outlet=`{data.get('echo_outlet')}`)",
        f"- Totals: `{compact_json(totals)}`",
        f"- Rows: {len(rows)}",
    ]
    for r in rows[:40]:
        lines.append(
            f"- `{r.get('start')}` [{r.get('status')}]: desk={r.get('desk_total_wh')} Wh, echo={r.get('echo_wh')} Wh"
        )
    if len(rows) > 40:
        lines.append(f"_Showing first 40 of {len(rows)} rows; narrow `since`/`until` for full detail._")
    return "\n".join(lines)


def _md_uag_activities(data: dict[str, Any]) -> str:
    if data.get("status") != "ok":
        return f"## UAG Activities\nStatus: `{data.get('status')}`"
    summary = data.get("summary") or {}
    raw_filters = data.get("filters")
    items = data.get("activities") or []
    total = summary.get("total", len(items))
    counts = (
        f"Pending: {summary.get('pending', 0)} | Overdue: {summary.get('overdue', 0)} | "
        f"Submitted: {summary.get('submitted', 0)} | Graded: {summary.get('graded', 0)}"
    )
    if not isinstance(raw_filters, dict) or not raw_filters:
        lines = [
            f"## UAG Activities ({len(items)} shown / {total} matching)",
            f"- Matching items (filter scope unspecified) — {counts}",
        ]
    else:
        status_filter = raw_filters.get("status") or "all"
        active_filters: list[str] = []
        if status_filter != "all":
            active_filters.append(f"`status={status_filter}`")
        kind_filter = raw_filters.get("kind")
        if kind_filter and kind_filter != "all":
            active_filters.append(f"`kind={kind_filter}`")
        for key in ("course", "days_ahead", "since", "until"):
            val = raw_filters.get(key)
            if val is not None and val != "":
                active_filters.append(f"`{key}={val}`")
        if not active_filters:
            lines = [
                f"## UAG Activities ({len(items)} shown / {total} total)",
                f"- All activities — {counts}",
            ]
        elif status_filter != "all":
            lines = [
                f"## UAG Activities ({len(items)} shown / {total} matching filter)",
                f"- Filtered by {', '.join(active_filters)} ({total} matching; items outside this filter excluded)",
            ]
        else:
            lines = [
                f"## UAG Activities ({len(items)} shown / {total} matching filter)",
                f"- Active filter: {', '.join(active_filters)} (counts below apply ONLY within this filter, not all UAG activities)",
                f"- Within filter — {counts}",
            ]
    last_sync = data.get("last_sync") or {}
    if last_sync.get("grades_hidden"):
        lines.append(f"- Note: {last_sync['grades_hidden']} grade(s) hidden in Canvas (null, not 0).")
    for a in items:
        grade = a.get("grade") or {}
        grade_str = f" grade={grade.get('grade')}" if grade.get("grade") is not None else ""
        lines.append(
            f"- [{a.get('status')}] **{a.get('course_label')}** — {a.get('title')} "
            f"(due `{a.get('due_local_date')}`{grade_str})"
        )
    if data.get("has_more"):
        lines.append(f"\n_More activities available: pass `offset={data.get('next_offset')}`._")
    return "\n".join(lines)


_MARKDOWN_RENDERERS = {
    "query_events": _md_events,
    "get_timeline": _md_timeline,
    "get_source_status": _md_source_status,
    "get_debt_history": _md_debt_history,
    "get_desk_energy": _md_desk_energy,
    "get_uag_activities": _md_uag_activities,
}


def format_markdown(tool_name: str, data: Any) -> str:
    """Render structured tool output into concise Markdown."""
    renderer = _MARKDOWN_RENDERERS.get(tool_name)
    if renderer is not None and isinstance(data, dict):
        return renderer(data)
    return f"```json\n{compact_json(data)}\n```"
