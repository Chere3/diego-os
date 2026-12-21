"""Paths and fixed limits of the agents module. No secrets here."""

from __future__ import annotations

import os
from pathlib import Path

HOME = Path.home()

SCHEMA = 1
COLLECTOR_VERSION = "0.1.0"

# Sanitized snapshots (the ONLY thing the MCP children read). A dedicated folder holding nothing else: the children get a
# Landlock rule on the folder (a rule on a file sticks to the inode, and the snapshot is replaced by rename).
STATE_DIR = Path(os.environ.get("DIEGO_OS_AGENTS_STATE", HOME / ".local" / "state" / "diego-os" / "agents"))
USAGE_SNAPSHOT = STATE_DIR / "usage.json"
PROJECTS_SNAPSHOT = STATE_DIR / "projects.json"
# Collector-private state (scan cache, limit samples, GitHub cache): derived from raw logs, never read by the MCPs.
CACHE_DIR = Path(os.environ.get("DIEGO_OS_AGENTS_CACHE", HOME / ".cache" / "diego-os" / "agents"))
# Credentials reduced to the few fields the collector uses (collect.py mint-credentials): tmpfs, 0600.
RUNTIME_DIR = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")) / "diego-os-agents"
MINIMIZED_CREDENTIALS = RUNTIME_DIR / "credentials.json"

# Where the agents keep their own records (read-only by the collector).
CLAUDE_PROJECTS = Path(os.environ.get("CLAUDE_CONFIG_DIR", HOME / ".claude")) / "projects"
CLAUDE_CREDENTIALS = Path(os.environ.get("CLAUDE_CONFIG_DIR", HOME / ".claude")) / ".credentials.json"
CODEX_HOME = Path(os.environ.get("CODEX_HOME", HOME / ".codex"))
CODEX_SESSIONS = CODEX_HOME / "sessions"
CODEX_ARCHIVED = CODEX_HOME / "archived_sessions"
CODEX_AUTH = CODEX_HOME / "auth.json"
T3_HOME = Path(os.environ.get("T3_HOME", HOME / ".t3")) / "userdata"
T3_DB = T3_HOME / "statev2.sqlite"
T3_USAGE_SUMMARY = T3_HOME / "usage-summary-cache-v1.json"
T3_RATES = T3_HOME / "usage-model-rates.json"
T3_PROVIDER_LOGS = T3_HOME / "logs" / "provider"
HERMES_STATE_DB = Path(os.environ.get("HERMES_HOME", HOME / ".hermes")) / "state.db"
PROJECTS_ROOT = Path(os.environ.get("DIEGO_OS_PROJECTS_ROOT", HOME / "proyectos"))

# Retention of the snapshot's daily rows (T3 keeps 92 days too).
RETENTION_DAYS = 92
HOURLY_DAYS = 30
SESSION_DAYS = 14
TOP_SESSIONS = 40

# Provider endpoints (hosts are allowlisted in limits.py / github.py; nothing else is ever contacted).
CLAUDE_USAGE_URL = "https://api.anthropic.com/api/oauth/usage"
CODEX_USAGE_URL = "https://chatgpt.com/backend-api/wham/usage"
GITHUB_API = "https://api.github.com"
LITELLM_PRICES_URL = "https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json"

# 1Password reference for the GitHub token. Diego creates a FINE-GRAINED read-only token; the item is his to write.
OP_REF_GITHUB_TOKEN = os.environ.get("DIEGO_OS_GITHUB_TOKEN_OP_REF", "")
GITHUB_TTL_SECONDS = 600
LIMITS_TTL_SECONDS = 120

# Subscription price per month (USD) for the "API-equivalent value vs plan price" ratio, keyed by provider.
# Private: ~/.config/diego-os/agents.toml may override it. These are list prices, not Diego's billing.
PLAN_PRICE_USD = {"claude": {"pro": 20.0, "max 5x": 100.0, "max 20x": 200.0}, "codex": {"plus": 20.0, "pro": 200.0}}

HTTP_TIMEOUT_SECONDS = 12.0
HTTP_MAX_BYTES = 2_000_000
