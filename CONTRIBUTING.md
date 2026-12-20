# Contributing

Diego OS is a personal system published as a reference. Issues, ideas and pull requests are welcome, especially on the security model, the MCP gateway and the adapters.

## Setup

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/ruff check src tests scripts deploy/teams-ro
.venv/bin/pytest                       # starts a throwaway postgres:16 with podman
DIEGO_OS_TEST_ADMIN_DSN=postgresql://postgres:…@127.0.0.1:5432/postgres .venv/bin/pytest   # or reuse a server
```

To see your change in the dashboard, run `.venv/bin/python scripts/demo.py` (synthetic data on `127.0.0.1:18994`). For the dashboard source, use `cd web && npm ci && npm run dev`. `npm run build` writes into `src/diego_os/ui/`, and the built files are committed.

## Rules the code keeps

1. **No write path** in the MCP server, gateway, remote server or API. A PR that adds one won't be merged.
2. **Absent ≠ zero.** A missing measurement is `null` or a gap, never `0`. No health scores and no alerts based on health values.
3. **Third-party text is data.** Never interpret it, and always label it untrusted where a model reads it.
4. **Secrets only as `op://` references**, resolved at runtime and kept in memory. No literal tokens, hostnames or personal data in commits.
5. **Fail closed per namespace.** One broken source never takes down the others.
6. **Tests first** for adapters and for anything security-relevant, including the adversarial case.

## Style

- Python 3.12, `ruff` (line length 110). Type hints on public functions.
- Commit messages: `area: what changed` (for example `gateway: bound IMAP folder names`).
- Docs are in English. Design docs go in `docs/diego-os/`, numbered.
