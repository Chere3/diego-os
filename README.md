<div align="center">

<img src="docs/assets/hero.svg" alt="Diego OS: one event log for health, money, learning and home, read-only by construction" width="100%">

# Diego OS

**A personal operating record: one encrypted event log for health, money, learning and home. You, your agents and Claude can read it, and nothing can write through it.**

[![CI](https://github.com/Chere3/diego-os/actions/workflows/ci.yml/badge.svg)](https://github.com/Chere3/diego-os/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-6d4cff.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-3776ab.svg)](https://www.python.org/)
[![MCP SDK 2.3](https://img.shields.io/badge/MCP-2025--11--25-38bdf8.svg)](https://modelcontextprotocol.io/)
[![Postgres 16](https://img.shields.io/badge/postgres-16-336791.svg)](https://www.postgresql.org/)
[![Tests](https://img.shields.io/badge/tests-2%2C085-34d399.svg)](tests/)

[Screenshots](#screenshots) · [Dashboard](#the-dashboard) · [Architecture](#architecture) · [Security](#security-by-design) · [Quick start](#quick-start) · [Docs](#documentation)

</div>

---

## Why

My data was spread across a dozen places: a watch, a bank, a self-hosted finance app, a university LMS, a smart plug, a toothbrush, an English-practice app and several agents. Each one answered a different question, and none of them could tell me what one day actually looked like.

Diego OS collects all of it into **one append-only event log in Postgres** through small deterministic adapters, then exposes that log **read-only** to three readers:

- **Hermes Agent**, my always-on personal agent: morning and evening briefs, watchdogs, and WhatsApp and Alexa delivery.
- **Claude**, through a remote MCP connector on claude.ai and a local stdio MCP server.
- **Me**, through a small dashboard reachable only inside my tailnet.

My family gets a fourth, narrower door: the same dashboard with one category of spending censored on the server, behind its own token and its own public port.

The hard part was not reading the data. It was making sure that **no reader can ever write, leak or be steered by the data it reads**. Most of this repository is about that.

> This repository supersedes [`hermes-automation-stack`](https://github.com/Chere3/hermes-automation-stack), which is archived. Those automations now read from Diego OS instead of each scraping their own sources.

## Screenshots

These come from the bundled demo (`scripts/demo.py`), which serves invented data. Nothing here is real.

<table>
<tr>
<td width="50%"><img src="docs/assets/screenshots/overview-dark.png" alt="Overview: today's numbers, live desk watts, steps for 30 days and the monthly card"></td>
<td width="50%"><img src="docs/assets/screenshots/health-dark.png" alt="Health: nights from bedtime to wake-up, cardio per week and daily steps"></td>
</tr>
<tr>
<td><b>Overview</b>: today's steps, sleep, heart rate, spending, desk watts (live), brushing, debt and Tenaz reviews, the 30-day steps chart and the latest monthly card.</td>
<td><b>Health</b>: nights from bedtime to wake-up, cardio per week, steps, resting heart rate, exercise and Oral-B brushing. Missing days are hatched gaps, never zeros.</td>
</tr>
<tr>
<td><img src="docs/assets/screenshots/finance-light.png" alt="Finance: spending and income per month, categories and recent transactions"></td>
<td><img src="docs/assets/screenshots/home-dark.png" alt="Home: desk energy by hour, hours on per device, presence indicator"></td>
</tr>
<tr>
<td><b>Finance</b>: spending and income per month with the finance app's own category types (transfers don't count), then debt per day, net worth, card cycles, budgets and statements.</td>
<td><b>Home</b>: desk energy by hour and by outlet, hours on per device, the at-home indicator, and live Smart Life status.</td>
</tr>
<tr>
<td><img src="docs/assets/screenshots/sleep-tenaz-light.png" alt="Sleep vs Tenaz learning activity"></td>
<td><img src="docs/assets/screenshots/overview-mobile.png" alt="Overview on a phone" width="60%"></td>
</tr>
<tr>
<td><b>Sleep × Tenaz</b>: the previous night's sleep next to that day's learning activity.</td>
<td><b>On a phone</b>: the same views, one column.</td>
</tr>
</table>

More views: [Routine](docs/assets/screenshots/routine-dark.png) · [Learning](docs/assets/screenshots/learning-dark.png) · [Career & social](docs/assets/screenshots/career-dark.png) · light versions of [Overview](docs/assets/screenshots/overview-light.png), [Health](docs/assets/screenshots/health-light.png) and [Home](docs/assets/screenshots/home-light.png), dark versions of [Finance](docs/assets/screenshots/finance-dark.png) and [Sleep × Tenaz](docs/assets/screenshots/sleep-tenaz-dark.png).

## The dashboard

Nine views: Overview, Health, Finance, Home, Routine, Places, Learning, Career & social, and Sleep × Tenaz. Most of it reads the event log. A few parts are newer and work differently:

- **Live reads.** Some cards read live services through the gateway: desk watts, Smart Life, bedroom sensors, Oral-B, the finance app and Hermes. It is a closed list of 16 reads, not a proxy. The server builds every argument, caches each read for 30 s to 5 min, caps real calls per namespace, and seals each call in an audit log. If the log can't seal, there is no call. Mail and Teams are never on the list. See [09 · UI](docs/diego-os/09-ui.md).
- **Family view.** A second token for my family. On the server, every JSON response for that token goes through a censor that folds one spending category and its budget into "Personal". The rules live outside the repo. The family uses its own local port, published with Tailscale Funnel, where my token is rejected; it has its own rate limits and gets 404 on location and presence. See [09 · UI](docs/diego-os/09-ui.md).
- **Places.** End-to-end encrypted location history. The phone (OwnTracks) encrypts each point with a key the server never has. A write-only ingest service appends ciphertext, and the API hands ciphertext only to the owner. The browser decrypts in memory and draws a heat map, a day timeline and frequent places on a local OpenStreetMap base map. Old Google Timeline exports are encrypted in the browser before upload. Lose the key and the history is lost; that is on purpose. See [13 · Places](docs/diego-os/13-places.md).
- **Presence.** Home, away or unknown, with no coordinates. A Smart Life geofence on the phone flips a spare outlet; the Smart Life snapshot reads it and drops that device from the snapshot and its history. Changes are sealed to an offline key. Only local automations and my own dashboard can read it: not claude.ai and not the family. See [15 · Presence](docs/diego-os/15-presence.md).
- **Smart Life snapshot.** A sandboxed timer reads Smart Life every 5 minutes into a file on the encrypted volume (current state plus 40 days of switch history). The gateway's Smart Life tools only read that file. A snapshot older than 15 minutes is reported as unavailable, not as the last known state. See [11 · Gateway](docs/diego-os/11-gateway.md).
- **Mac app.** The whole dashboard can be built and served on a Mac at `localhost:4317` from a pinned, reviewed commit, so a compromised server cannot hand the browser altered JavaScript that takes the Places key. The server allows cross-origin API calls from that exact origin only, and never on the family door. It is built and tested, but not yet installed on a real Mac. See [16 · Mac app](docs/diego-os/16-mac-app.md).


## Architecture

<img src="docs/assets/architecture.svg" alt="Architecture: sources → deterministic adapters → Postgres in a LUKS vault → MCP server, API and dashboard; an MCP gateway federates live read-only services; clients are Hermes Agent, claude.ai and a browser" width="100%">

| Layer | What it does | Where |
|---|---|---|
| **Adapters** | One per source. Idempotent upserts keyed by a content hash, with provenance on every event, soft deletes, a reconcile pass and run accounting. The writer role has no `DELETE` or `TRUNCATE`. | [`src/diego_os/adapters/`](src/diego_os/adapters) |
| **Store** | Postgres 16 in a rootless container, inside a LUKS2 volume (argon2id). Tables: `events`, `sources`, `adapter_runs` and `monthly_cards`. Separate owner, writer and reader roles. | [`migrations/`](src/diego_os/migrations), [`03-encryption`](docs/diego-os/03-encryption.md) |
| **MCP server** | `diego-os-mcp` over stdio, with no listener. 11 native read-only tools, 6 resources and 4 prompts. Compact schemas, markdown or JSON output, a 25k-character cap. | [`mcp_server.py`](src/diego_os/mcp_server.py) |
| **MCP gateway** | Federates live read-only services into the same connection (money, Teams, Proton mail, Oral-B, Hermes, Alexa, Kasa, Smart Life) under one publication rule, with backend attestation. | [`gateway/`](src/diego_os/gateway), [`11-gateway`](docs/diego-os/11-gateway.md) |
| **Remote MCP** | `diego-os-remote`: Streamable HTTP for claude.ai via Tailscale Funnel, OAuth 2.1 with RFC 8707 resource binding, a sealed audit log, and a Landlock + seccomp sandbox. | [`remote/`](src/diego_os/remote), [`12-remote`](docs/diego-os/12-remote.md) |
| **API + UI** | GET-only FastAPI on loopback with a bearer token and strict CSP. A closed list of live reads through the gateway, and a censored family door on its own port. The React, Tailwind and Recharts dashboard ships prebuilt. | [`api.py`](src/diego_os/api.py), [`api_live.py`](src/diego_os/api_live.py), [`family.py`](src/diego_os/family.py), [`web/`](web), [`09-ui`](docs/diego-os/09-ui.md) |
| **Places** | Write-only ingest for encrypted location points and uploads. The server stores ciphertext only; the browser decrypts. | [`location.py`](src/diego_os/location.py), [`13-places`](docs/diego-os/13-places.md) |
| **Presence** | Home, away or unknown from a Smart Life flag, read from the 5-minute Smart Life snapshot. Changes are sealed. | [`presence.py`](src/diego_os/presence.py), [`gateway/smartlife.py`](src/diego_os/gateway/smartlife.py), [`15-presence`](docs/diego-os/15-presence.md) |
| **Operations** | A watchdog that stays quiet unless something stopped arriving. Nightly age-encrypted backups with an automatic restore test. A monthly health card with goals, not scores. | [`watchdog.py`](src/diego_os/watchdog.py), [`backup.py`](src/diego_os/backup.py), [`card.py`](src/diego_os/card.py) |

A deeper tour, with sequence diagrams, is in **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

### What the MCP server offers

| Tools (read-only) | Resources | Prompts |
|---|---|---|
| `query_events` · `get_timeline` · `get_day_full`\* · `get_source_status` · `get_monthly_card` · `get_sleep_vs_tenaz` · `get_desk_energy` · `get_debt_history` · `get_debt_projection` · `get_finance_consistency` · `get_charged_at_coverage` · `get_uag_activities` · `gateway_status`\* | `diego-os://schema/events` · `diego-os://sources/status` · `diego-os://docs/finance` · `diego-os://docs/uag` · `diego-os://docs/desk-energy` · `diego-os://gateway/status`\* | `daily_brief` · `finance_check` · `uag_deadlines` · `health_review` |

\* Only when the gateway is attached. Federated tools appear as `<namespace>.<tool>` on stdio and `<namespace>__<tool>` remotely. The whole remote catalog (52 tools) is about 26k characters, roughly 6.6k tokens.

## Security by design

<img src="docs/assets/security-layers.svg" alt="Eight layers a remote tool call passes through" width="100%">

The goal, in my own words from the design doc: *"it should be impossible for an attacker to read the records even if they are exposed."*

- **Read-only by construction, not by convention.** No write tool exists anywhere on these paths. The gateway publishes a tool only if all of these hold: it's allowlisted, offered right now, annotated `readOnlyHint: true`, and its name doesn't look like a write. Name tokens are checked against a deny list (`set`, `send`, `delete`, `transfer`…), including fused verbs.
- **Attested backends.** A namespace marked `require_attestation` publishes nothing unless fresh evidence says its backend can't write:
  - `launcher`: the child runs under Landlock and seccomp, and probes run from inside the sandbox.
  - `imap-proxy`: the IMAP session is refused at the protocol level.
  - `external-file`: an out-of-band verifier is bound to the endpoint and the token hash. It checks database grants for money, and the proxy policy and child sandbox for Teams.
- **Sealed audit.** Every tool call, resource read and prompt is recorded with `age`, padded to 512 bytes, to a key whose private half isn't on the server. The server refuses to start if a recipient's private key is present locally, and it refuses calls when it can't seal.
- **Third-party text is data.** Bank descriptions, emails, Teams messages and Canvas titles are labelled untrusted. Tokens and device IDs are stripped at any depth (`drop_keys`). Database errors surface only as a class name.
- **Fail closed, one namespace at a time.** A broken or unattested service goes dark and returns `source_unavailable`. Everything else keeps working.
- **Absent ≠ zero.** A day without data is a gap in every chart, tool and brief. There are no health scores and no alerts based on health values.

Threat model, residual risks and review history: [`docs/diego-os/12-remote.md`](docs/diego-os/12-remote.md) and [`docs/diego-os/11-gateway.md`](docs/diego-os/11-gateway.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Quick start

Requirements: Linux or macOS, Python 3.12, and **podman or docker** (for a throwaway Postgres).

```bash
git clone https://github.com/Chere3/diego-os.git
cd diego-os
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

**See the dashboard with synthetic data.** This starts Postgres in a container on tmpfs, runs the real migrations, seeds about 10 weeks of invented events and serves the real read-only API. Live cards are answered by a small fake gateway inside the script, and Places shows its unlock screen:

```bash
.venv/bin/python scripts/demo.py
# dashboard: http://127.0.0.1:18994/os/   token: printed once, paste it in the login screen
```

**Run the test suite.** Each run gets its own Postgres container. To use a server you already have, set `DIEGO_OS_TEST_ADMIN_DSN`.

```bash
.venv/bin/ruff check src tests scripts deploy/teams-ro
.venv/bin/pytest
```

**Use the MCP server from Claude Code or Claude Desktop** against your own database:

```jsonc
{
  "mcpServers": {
    "diego-os": {
      "command": "/path/to/diego-os/.venv/bin/diego-os-mcp",
      "env": {
        "DIEGO_OS_DSN_DOS_READER": "postgresql://dos_reader:…@127.0.0.1:5432/diego_os",
        "DIEGO_OS_GATEWAY_CONFIG": ""   // empty = native tools only; point it at your own gateway.toml to federate
      }
    }
  }
}
```

> **About the deployment files.** `deploy/` is my real deployment with placeholders: systemd units, Quadlet, the gateway and remote configs, launchers and the money read-only container. It assumes a layout like `/home/user/proyectos/<repo>` and 1Password service-account refs (`op://…`). Treat it as a worked example to adapt, not an installer. Tests that check that exact layout skip when it's absent; see [`tests/host_deployment_tests.txt`](tests/host_deployment_tests.txt).

## Repository layout

```text
src/diego_os/
  adapters/        one module per source (fitbit, diego_money, cuadra, tenaz, uag_canvas, kasa_energy, oralb, …)
  gateway/         MCP gateway: config, policy, attestation, IMAP proxy, scrubbing, cache
  remote/          remote MCP for claude.ai: OAuth 2.1, consent page, limits, server
  migrations/      SQL migrations (roles, grants, sources)
  ui/              prebuilt dashboard served by the API
  mcp_server.py    native MCP server (tools, resources, prompts)
  queries.py       every read the API and MCP share
  api.py           read-only HTTP API (owner and family doors)
  api_live.py      the closed list of live reads for the dashboard
  family.py        server-side censoring for the family view
  location.py      Places: encrypted store and write-only ingest
  presence.py      home / away / unknown from the Smart Life flag
  sealed_log.py    age-sealed audit log
  landlock.py      Landlock + seccomp helpers
deploy/            reference deployment: systemd, Quadlet, gateway.toml, remote.toml, launchers, money-ro, teams-ro, mac
docs/diego-os/     design docs and runbooks
skills/diego-os/   agent skill describing how to use the MCP server
tests/             2,000+ tests, including an eval set and a model-in-the-loop eval harness
web/               dashboard source (React 18, Vite, Tailwind, Recharts) and the Mac app build
scripts/demo.py    synthetic-data demo
```

## Documentation

| Doc | Topic |
|---|---|
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Overview with sequence diagrams |
| [02 · Location](docs/diego-os/02-location.md) | Privacy design for location data |
| [03 · Encryption](docs/diego-os/03-encryption.md) | LUKS2 vault, Postgres and keys |
| [04 · Sources](docs/diego-os/04-sources.md) | Every source and its adapter |
| [05 · Operation](docs/diego-os/05-operation.md) | Services, ports and timers |
| [06 · Monthly card](docs/diego-os/06-monthly-card.md) | Health goals without scores |
| [07 · Backup & restore](docs/diego-os/07-backup-restore.md) | Encrypted dumps and restore tests |
| [08 · Watchdog](docs/diego-os/08-watchdog.md) | Alerts only when something stops arriving |
| [09 · UI](docs/diego-os/09-ui.md) | Dashboard design and CSP |
| [10 · Briefs](docs/diego-os/10-briefs.md) | Data-grounded briefs for Alexa and WhatsApp |
| [11 · Gateway](docs/diego-os/11-gateway.md) | Gateway rule, attestation and scrubbing |
| [12 · Remote](docs/diego-os/12-remote.md) | claude.ai connector, threat model and reviews |
| [13 · Places](docs/diego-os/13-places.md) | End-to-end encrypted location history |
| [14 · Teams session](docs/diego-os/14-teams-session.md) | Keeping the read-only Teams session alive |
| [15 · Presence](docs/diego-os/15-presence.md) | Home, away or unknown, without coordinates |
| [16 · Mac app](docs/diego-os/16-mac-app.md) | Serving the dashboard from the Mac |

## Principles

1. **One log, many readers.** Sources write events, and everything else reads them.
2. **Deterministic first.** Adapters and queries are plain code with tests. Models only read the results.
3. **Read-only everywhere a model can reach.**
4. **Fail closed and stay quiet.** Silence means healthy. An alert means something changed and needs a person.
5. **Absent ≠ zero, and no scores.** A missing measurement is never a bad measurement.

## License

[MIT](LICENSE) © 2026 Chere3
