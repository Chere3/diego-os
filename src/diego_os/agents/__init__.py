"""Agents module: agentic usage (Claude Code, Codex, Antigravity, Hermes) and project development (git, GitHub, T3 Code).

Layout (docs/diego-os/17-agents.md):

- collect.py       the ONLY process that touches credentials and raw agent logs. Runs from a systemd timer in a
                   sandbox, writes two sanitized snapshots (usage.json, projects.json). No listener, no MCP.
- usage_mcp.py,    read-only MCP servers (stdio children of the gateway, namespaces `usage` and `projects`). They only
  projects_mcp.py  read the snapshots: no network, no credentials, no raw logs.
- history.py       the Postgres history adapter (domain `desarrollo`): daily aggregates only.

Everything here is deterministic and LLM-free. Absent is not zero: a provider that cannot be read reports a status word,
never 0%.
"""
