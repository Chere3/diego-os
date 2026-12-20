-- Diego Money, phase 2: READ-ONLY MySQL user for the diego-money-mcp-ro MCP instance.
-- TEMPLATE: not applied on its own (see README.md, step 3). Run as root INSIDE whisper-money-diego_mysql_1,
-- rendered by `op inject` and passed through a pipe: the password never lands on disk, in argv or in the history.
--
-- Host: the subnet of the podman network whisper-money-diego_default (10.89.1.0/24 on 2026-12-14; check first with
--   podman network inspect whisper-money-diego_default (see Subnets; no double braces here because of op inject)
-- and, if it changed, replace 10.89.1.% on ALL lines).
--
-- What it can do (and nothing else; `diego-os attest money` checks it with SHOW GRANTS and fails on too much or too little):
-- - SELECT on `whisper\_money`.* : the whole database (the read tools in the gateway's allowlist).
--   The backslash matters: without it, "_" is a wildcard and the grant would cover any "whisper?money" database.
-- - UPDATE (last_used_at, updated_at) on personal_access_tokens: Sanctum (Guard.php) updates last_used_at on
--   EVERY request and does not catch the error; without this every call would be a 500. Only those two columns: not
--   abilities, not token, not expires_at, and no finance table.
-- - INSERT on mcp_tool_calls (only that table): McpTool::handle's usage metric (user, tool and time; the
--   main app already writes it in phase 1). Without it, EVERY call leaves in the container logs a caught
--   QueryException with the SQL and its values (user, tool, time): a plain-text trail, outside the
--   sealed log. This way, a 1142/1143 in `podman logs` always means an unexpected write (step 6). The
--   checker also accepts the variant without this GRANT (if Diego prefers to remove it).
--
-- The password: the db_password field of the "Diego Money MCP RO" item (vault Hermes Automation), generated ONLY with
-- letters and digits (it goes inside a single-quoted SQL string).

CREATE USER 'wm_mcp_ro'@'10.89.1.%'
  IDENTIFIED BY '{{ op://Hermes Automation/Diego Money MCP RO/db_password }}'
  WITH MAX_USER_CONNECTIONS 20
  PASSWORD EXPIRE NEVER
  ACCOUNT UNLOCK;

GRANT SELECT ON `whisper\_money`.* TO 'wm_mcp_ro'@'10.89.1.%';

GRANT UPDATE (`last_used_at`, `updated_at`) ON `whisper_money`.`personal_access_tokens` TO 'wm_mcp_ro'@'10.89.1.%';

GRANT INSERT ON `whisper_money`.`mcp_tool_calls` TO 'wm_mcp_ro'@'10.89.1.%';

SHOW GRANTS FOR 'wm_mcp_ro'@'10.89.1.%';
