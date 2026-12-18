<div align="center">

<img src="docs/assets/hero.svg" alt="Diego OS: one event log for health, money, learning and home, read-only by construction" width="100%">

# Diego OS

**A personal operating record: one encrypted event log for health, money, learning and home. You, your agents and Claude can read it, and nothing can write through it.**

[![CI](https://github.com/Chere3/diego-os/actions/workflows/ci.yml/badge.svg)](https://github.com/Chere3/diego-os/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-6d4cff.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-3776ab.svg)](https://www.python.org/)
[![MCP SDK 2.3](https://img.shields.io/badge/MCP-2025--11--25-38bdf8.svg)](https://modelcontextprotocol.io/)
[![Postgres 16](https://img.shields.io/badge/postgres-16-336791.svg)](https://www.postgresql.org/)
[![Tests](https://img.shields.io/badge/tests-1%2C800%2B-34d399.svg)](tests/)

[Español](README.es.md) · [Screenshots](#screenshots) · [Architecture](#architecture) · [Security](#security-by-design) · [Quick start](#quick-start) · [Docs](#documentation)

</div>

---

## Why

My data was spread across a dozen places: a watch, a bank, a self-hosted finance app, a university LMS, a smart plug, a toothbrush, an English-practice app and several agents. Each one answered a different question, and none of them could tell me what one day actually looked like.

Diego OS collects all of it into **one append-only event log in Postgres** through small deterministic adapters, then exposes that log **read-only** to three readers:

- **Hermes Agent**, my always-on personal agent: morning and evening briefs, watchdogs, and WhatsApp and Alexa delivery.
- **Claude**, through a remote MCP connector on claude.ai and a local stdio MCP server.
- **Me**, through a small dashboard reachable only inside my tailnet.

The hard part was not reading the data. It was making sure that **no reader can ever write, leak or be steered by the data it reads**. Most of this repository is about that.

> This repository supersedes [`hermes-automation-stack`](https://github.com/Chere3/hermes-automation-stack), which is archived. Those automations now read from Diego OS instead of each scraping their own sources.

## Screenshots

These come from the bundled demo (`scripts/demo.py`), which serves invented data. Nothing here is real.

<table>
<tr>
<td width="50%"><img src="docs/assets/screenshots/inicio-dark.png" alt="Home: source health, today's numbers and the monthly card"></td>
<td width="50%"><img src="docs/assets/screenshots/salud-dark.png" alt="Health: steps, main sleep, wake time and Active Zone Minutes"></td>
</tr>
<tr>
<td><b>Home</b>: health of every source, today and yesterday, and the latest monthly card.</td>
<td><b>Health</b>: steps, main sleep, wake-time regularity and cardio. Missing days are gaps, never zeros.</td>
</tr>
<tr>
<td><img src="docs/assets/screenshots/finanzas-light.png" alt="Finance: spending, income and categories"></td>
<td><img src="docs/assets/screenshots/cruce-dark.png" alt="Sleep vs Tenaz learning activity"></td>
</tr>
<tr>
<td><b>Finance</b>: spending, income and net savings per month, using the finance app's own category types. Transfers don't count as spending.</td>
<td><b>Sleep × Tenaz</b>: prior-night sleep next to learning activity. A source that isn't connected yet is shown as missing, not as zero.</td>
</tr>
</table>

## Architecture

<img src="docs/assets/architecture.svg" alt="Architecture: sources → deterministic adapters → Postgres in a LUKS vault → MCP server, API and dashboard; an MCP gateway federates live read-only services; clients are Hermes Agent, claude.ai and a browser" width="100%">

| Layer | What it does | Where |
|---|---|---|
| **Adapters** | One per source. Idempotent upserts keyed by a content hash, with provenance on every event, soft deletes, a reconcile pass and run accounting. The writer role has no `DELETE` or `TRUNCATE`. | [`src/diego_os/adapters/`](src/diego_os/adapters) |
| **Store** | Postgres 16 in a rootless container, inside a LUKS2 volume (argon2id). Tables: `events`, `sources`, `adapter_runs` and `monthly_cards`. Separate owner, writer and reader roles. | [`migrations/`](src/diego_os/migrations), [`03-encryption`](docs/diego-os/03-encryption.md) |
| **MCP server** | `diego-os-mcp` over stdio, with no listener. 11 native read-only tools, 6 resources and 4 prompts. Compact schemas, markdown or JSON output, a 25k-character cap. | [`mcp_server.py`](src/diego_os/mcp_server.py) |
| **MCP gateway** | Federates live read-only services into the same connection (money, Teams, Proton mail, Oral-B, Hermes, Alexa, Kasa) under one publication rule, with backend attestation. | [`gateway/`](src/diego_os/gateway), [`11-gateway`](docs/diego-os/11-gateway.md) |
| **Remote MCP** | `diego-os-remote`: Streamable HTTP for claude.ai via Tailscale Funnel, OAuth 2.1 with RFC 8707 resource binding, a sealed audit log, and a Landlock + seccomp sandbox. | [`remote/`](src/diego_os/remote), [`12-remote`](docs/diego-os/12-remote.md) |
| **API + UI** | GET-only FastAPI on loopback with a bearer token and strict CSP. The React, Tailwind and Recharts dashboard ships prebuilt. | [`api.py`](src/diego_os/api.py), [`web/`](web), [`09-ui`](docs/diego-os/09-ui.md) |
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

**See the dashboard with synthetic data.** This starts Postgres in a container on tmpfs, runs the real migrations, seeds about 10 weeks of invented events and serves the real read-only API:

```bash
.venv/bin/python scripts/demo.py
# dashboard: http://127.0.0.1:18794/os/   token: printed once, paste it in the login screen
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
  sealed_log.py    age-sealed audit log
  landlock.py      Landlock + seccomp helpers
deploy/            reference deployment: systemd, Quadlet, gateway.toml, remote.toml, launchers, money-ro, teams-ro
docs/diego-os/     design docs and runbooks (Spanish)
skills/diego-os/   agent skill describing how to use the MCP server
tests/             1,800+ tests, including an eval set and a model-in-the-loop eval harness
web/               dashboard source (React 18, Vite, Tailwind, Recharts)
scripts/demo.py    synthetic-data demo
```

## Documentation

The design docs are written in Spanish, as they were while building the system:

| Doc | Topic |
|---|---|
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | English overview with sequence diagrams |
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

## Principles

1. **One log, many readers.** Sources write events, and everything else reads them.
2. **Deterministic first.** Adapters and queries are plain code with tests. Models only read the results.
3. **Read-only everywhere a model can reach.**
4. **Fail closed and stay quiet.** Silence means healthy. An alert means something changed and needs a person.
5. **Absent ≠ zero, and no scores.** A missing measurement is never a bad measurement.

## License

[MIT](LICENSE) © 2026 Chere3
