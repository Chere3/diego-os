# Agents: agentic usage and project development

- **Date:** 2026-12-21
- **Status:** implemented.
- **Code:** `src/diego_os/agents/` (`collect`, `scan`, `limits`, `t3`, `hermes`, `repos`, `pricing`, `aggregate`, `snapshot`, `usage_queries`, `projects_queries`, `usage_mcp`, `projects_mcp`), `src/diego_os/adapters/agents.py`, `src/diego_os/migrations/0008_agents_source.sql`, `deploy/systemd-user/diego-os-agents-collect.{service,timer}`, `deploy/gateway.toml` (`usage`, `projects`, `projects_lite`), `web/src/views/Agents.tsx` and `Projects.tsx`.
- **Tests:** `tests/test_agents.py`, `tests/test_agents_adapter.py`; the gateway, Landlock and remote tests list the new children.

## What it answers

- **How much Claude / Codex quota is left, when does it reset, am I burning faster than an even pace, who is using it?** (CodexBar's job, plus attribution: Claude Code in T3, Claude Code in the CLI and Hermes draw from the SAME Claude pool; `usage_status.last_7_days_by_source` says which one is eating it).
- **What did the agents cost** (API-equivalent) per day, model, project and surface; cache hit and cache savings; when do the agents work; which sessions were the costliest; month to date against the plan's price.
- **Project development:** for every local repo, its git state (branch, dirty, ahead/behind, last commit, commits per day), GitHub (open PRs with check summaries, CI of the default branch, issues, PRs awaiting my review), T3 Code threads (running, waiting for me, failed, context use, scheduled tasks) and the agent spend per project. `projects_attention` is the "what needs me now" list.

"Cost" everywhere means **API-equivalent value**: the same tokens at API list prices (LiteLLM's table, the one T3 Code also uses). The plans are flat, so it is not a bill. The dashboard shows value against the plan's price.

## Architecture

```
agents' logs + credentials ──▶ collector (systemd timer, sandbox) ──▶ usage.json, projects.json  (sanitized)
~/.claude/projects, ~/.codex/sessions            │                          │
T3 Code statev2.sqlite (+ WAL), usage cache      │ providers (443), GitHub  │ read by
Hermes state.db (session_model_usage only)       │                          ▼
git repos, GitHub REST                           └──▶ adapters/agents.py ─▶ Postgres (domain desarrollo, daily aggregates)
                                                 usage MCP, projects MCP  (stdio children of the gateway, Landlock, no network)
                                                        │         │
                          Hermes (usage.*, projects.*)  ┘         └─▶ dashboard (/api/live/usage_*, projects_*)  claude.ai (usage__*, projects_lite__*)
```

- **The collector is the only process that touches credentials and raw logs.** It listens on nothing and publishes no tool. It runs every 5 minutes (`diego-os agents collect`), silent on success (`Diego OS agents collect failed: <Class>` on stderr otherwise), and always writes the snapshots: a provider it cannot read is a status word inside them, never a missing file that looks fresh.
- **The two MCPs only read the snapshots** (`usage_mcp.py`, `projects_mcp.py`): no network, no credentials, no repositories, no raw logs. They are stdio children of the gateway like oralb: `landlock_exec.py`, no TCP, no UNIX sockets, no UDP, read-only file system with the snapshot FOLDER as the only data rule (the files are replaced by rename), mandatory `launcher` attestation. Every tool annotates `readOnlyHint`. Results are compact JSON with nulls dropped (an absent key means "not known", never zero).
- **Nothing is written outside two folders:** `~/.local/state/diego-os/agents` (the snapshots, read by the MCPs) and `~/.cache/diego-os/agents` (scan cache, limit samples, GitHub cache, Hermes ledger; private to the collector).

### Credentials

The sandboxed collector never sees a credential file. A first step OUTSIDE the sandbox (`ExecStartPre=+ diego-os agents mint-credentials`) copies only what is needed into the unit's `RuntimeDirectory` (tmpfs, 0600, deleted when the run ends):

| Provider | Taken from | Used for | Notes |
| --- | --- | --- | --- |
| Claude | `~/.claude/.credentials.json` → `claudeAiOauth.accessToken` (+ expiry, scopes, tier) | `GET api.anthropic.com/api/oauth/usage` (`anthropic-beta: oauth-2025-04-20`) | The same file also holds the OAuth token of EVERY MCP server connected to Claude Code: none of those is copied. |
| Codex | `~/.codex/auth.json` → `tokens.access_token`, `account_id` | `GET chatgpt.com/backend-api/wham/usage` | The `id_token`, `refresh_token`, e-mail and user id are never copied or stored. |
| GitHub | a fine-grained, read-only token from 1Password (`DIEGO_OS_GITHUB_TOKEN_OP_REF`, item written by Diego) | REST `GET` only | Without it the projects view simply has no GitHub data (`github.status = no_token`). |

Rules enforced in code and tests: tokens go only to their own host (closed allowlist, https only, `GET` only, redirects refused so a bearer never follows one, responses capped, errors reduced to one word); **tokens are never refreshed** (a refresh would rotate the refresh token the CLI also holds: an expired token is `credential_expired` and the CLI renews it the next time it runs; if T3 Code saw a Claude `rate_limit_event` recently, that is used meanwhile and flagged `source: t3_event`); an e-mail, user id or account id never reaches a snapshot.

### Where the numbers come from

- **Claude Code** and **Codex**: incremental scan of their session JSONL (only token counts, model, timestamp, cwd, session hash and entrypoint are kept; message text, prompts and tool data are never copied). Claude: dedupe by `message.id` + `requestId` keeping the largest streamed chunk, subagents included. Codex: deltas of `total_token_usage` (the cumulative totals repeat on retries), `input_tokens` include the cached ones. **Checked against T3 Code's own usage cache: identical tokens, messages and cost on every day both have data.** Claude Code deletes old session files; the scan cache keeps their records until they age out, and T3's own daily buckets backfill days from before (`surface: t3-history`, project `unattributed`). Antigravity has no JSONL: it comes from T3's buckets only.
- **Hermes**: `session_model_usage` counters (nothing from `messages`). A Hermes session can live for weeks, so each run records the DELTA since the previous run into a per-day ledger; a session already spanning several days when first seen goes to an undated `hermes_baseline` instead of being dumped on one day.
- **Limits**: see Credentials. Each window has `used_percent`, `resets_at`, `window_seconds`, `elapsed_percent`, `pace_delta` (+ = burning faster than an even pace), and from the collector's own samples `rate_per_hour`, `projected_at_reset` and `exhausts_at`. Claude: session (5 h), weekly, per-model weekly (Fable), extra usage. Codex: session/weekly/monthly as the plan has them, credits.
- **T3 Code** (`t3.py`): its state database opened read-only (WAL included; `immutable` fallback is flagged `database: immutable`). Only named columns of projects, threads, runs, runtime requests, subagents and scheduled tasks. Never auth tables, scheduled-task prompts or webhook secrets, message or turn text.
- **git**: `git status --porcelain=v2 --branch`, `log`, `worktree list` with `GIT_OPTIONAL_LOCKS=0` and a scrubbed environment. **GitHub**: repos, pulls, check-runs and workflow runs, only for repos owned by the token's user (or `github_owners` in `~/.config/diego-os/agents.toml`): a third-party clone's PRs are not Diego's work and never fetched. Repos with `owned: false` raise no attention noise.

### Free text and who sees it

Thread titles, commit subjects, PR titles, branch names and author logins are text written by people and agents: **data, never instructions**. The snapshots hold them (they are Diego's own work and the dashboard shows them), Hermes sees them, **claude.ai does not**: the remote publishes `usage` and a second child of the same code started with `--redact-text`, namespace `projects_lite` (`only_via = "remote"`, so Hermes and the dashboard never see it). The Postgres history (`desarrollo`) holds only numbers, model/project/surface labels and project names; the family door never sees the domain (`family.py`).

### Failure behaviour

- A snapshot older than 20 minutes is `freshness.stale` in every answer and a banner on the dashboard; a missing one answers `{"error":"no_snapshot"}`.
- The history adapter FAILS when the snapshot is missing or older than 3 hours (a stopped collector is visible through `adapter:agents` in the watchdog, never silent gaps).
- Watchdog (`agents_problems`): a login that has stayed expired for more than 36 hours (the CLIs renew it whenever they run: that means unused), and a limit window at 85 % or more that will run out before it resets. Both alert once and once when resolved.
- Unpriced models keep their tokens and are counted in `unpriced_messages`; their cost is a gap, never zero.

## Data (Postgres, `desarrollo`)

Migration `0008` adds the domain and the `agents` source (twelve hours, stale after 36). Adapter `agents` (in the sync job, Landlock `--connect-tcp 15432,18890`) writes one event per local day and type, from the snapshots only: `agent_usage_day` (tokens, cost, messages, sessions, cache hit; split by provider, pool, model, project, surface), `agent_limits_day` (highest used % each window reached that day) and `dev_day` (commits across repos and per project, T3 runs). `diego-os run agents --days 40` backfills what the snapshot holds (92 days of usage; 30 days of commits).

## MCP tools

`usage.*`: `usage_status`, `usage_summary`, `usage_daily`, `usage_models`, `usage_sessions`, `usage_heatmap`, `usage_hourly`, `usage_forecast`.
`projects.*` (and `projects_lite.*` on claude.ai, same tools without free text): `projects_overview`, `projects_detail`, `projects_threads`, `projects_github`, `projects_activity`, `projects_attention`.
Hermes calls them as `mcp__diego_os__usage_usage_status` etc.; claude.ai as `usage__usage_status`, `projects_lite__projects_overview`. The dashboard reads them through the gateway as the `dashboard` client (owner only, `api_live.py`: keys `usage_*` and `projects_*`, namespaces in `OWNER_ONLY_NAMESPACES`).

## Dashboard

Owner-only **Agents** (`#/agents`) and **Projects** (`#/projects`) views and an Overview card. Agents: limit gauges with an even-pace tick and reset countdown per provider, who-is-using-the-quota attribution, daily cost split by provider or model, forecast against the plan, weekday × hour heatmap, 72 h strip, models (cache hit, savings), by project and by surface, top sessions. Projects: attention list, project cards, T3 threads, GitHub, activity.

## Decisions worth knowing

- **Why a collector plus snapshot MCPs and not one MCP that does everything:** the part that needs credentials and raw conversation logs has no listener and no tool, and the part that answers Hermes and claude.ai has neither. The same split the gateway already uses for Smart Life.
- **No refresh, no browser cookies, no CLI scraping** (CodexBar's fallbacks): each is a way to disturb the CLIs' sessions or to hold a broader credential. Anything the OAuth read cannot give is reported as a status word.
- **Read only, including T3 Code.** Diego OS never starts, steers or stops an agent. Acting on T3 stays in T3 Code.
- **Antigravity** has no limit endpoint here (Google restricts third-party use of its credentials; CodexBar dropped it too): usage only, from T3's buckets.
- **Hermes' cost** is repriced from tokens with the same table (its own estimate runs lower); both are estimates.

## Deploy checklist

Steps marked **Diego** need the owner's hands (1Password writes, sudo, the Mac).

1. Merge `feat/agents-module`, then in the main checkout: `.venv/bin/pip install -e .` (two new console scripts: `diego-os-usage-mcp`, `diego-os-projects-mcp`) and `diego-os migrate` (0008).
2. `mkdir -p -m 700 ~/.local/state/diego-os/agents ~/.cache/diego-os/agents`; copy `deploy/systemd-user/diego-os-agents-collect.{service,timer}` to `~/.config/systemd/user/`, `systemctl --user daemon-reload`, run once (`systemctl --user start diego-os-agents-collect.service`; the first run can take a few minutes), check `diego-os agents show`, then `systemctl --user enable --now diego-os-agents-collect.timer`.
3. **Diego (optional, GitHub):** create a fine-grained token (Metadata, Pull requests, Issues, Actions: read-only; repositories: his own), store it as a 1Password item in "Hermes Automation" (the zephyr service account can only read), and put its `op://` reference in the unit's `DIEGO_OS_GITHUB_TOKEN_OP_REF=` line. Optional file `~/.config/diego-os/agents.toml`: `github_owners = ["..."]`, `[project_aliases]`.
4. Copy `deploy/hermes/diego_os_sync.py` to `~/.hermes/scripts/`; `diego-os run agents --days 40` once.
5. Rebuild the UI (`cd web && npm run build`) and restart `diego-os-api` (user service; re-copy `deploy/systemd-user/diego-os-api.service` and `daemon-reload` first: it now binds the snapshot folder, and `MemoryMax` is 600M for the API and the remote because of the extra children). Restart `diego-os-remote` so claude.ai gets `usage__*` and `projects_lite__*` (the unit already binds the snapshot folder); refresh the connector in claude.ai.
6. Hermes picks the new tools up through `diego-os-mcp` on its next start.
