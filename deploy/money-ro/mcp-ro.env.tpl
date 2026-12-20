# Diego Money, phase 2: environment of the diego-money-mcp-ro container. `op inject` template: mcp-ro-prestart.sh
# renders it to $XDG_RUNTIME_DIR/diego-money-mcp-ro.env (0600) and diego-money-mcp-ro.service deletes it on stop.
# No literal secrets: only 1Password references to the "Diego Money MCP RO" item (vault Hermes Automation).
# podman env-file format: KEY=value as is (no quotes). The non-secret values copy the main app's
# (read from the container on 2026-12-14); SUBSCRIPTIONS_ENABLED matters: the tools' plan gate
# depends on it.
APP_NAME=Diego-Money-MCP-RO
APP_ENV=production
APP_DEBUG=false
APP_URL=http://127.0.0.1:18882
APP_KEY={{ op://Hermes Automation/Diego Money MCP RO/app_key }}
APP_LOCALE=en
APP_FALLBACK_LOCALE=en
APP_FAKER_LOCALE=en_US
DB_CONNECTION=mysql
DB_DATABASE=whisper_money
DB_USERNAME=wm_mcp_ro
DB_PASSWORD={{ op://Hermes Automation/Diego Money MCP RO/db_password }}
CACHE_STORE=redis
REDIS_HOST=127.0.0.1
REDIS_PORT=6379
# No real sessions or mail. Queues stay on `database`: if something on the read path dispatched a
# job, the INSERT into jobs fails (1142) BEFORE anything runs (with `sync` the job would run right here).
SESSION_DRIVER=array
QUEUE_CONNECTION=database
MAIL_MAILER=array
# Logs: the container's stderr, which compose.mcp-ro.yml sends to its own capped file (k8s-file, 1 MB), not to the
# journal. With the INSERT on mcp_tool_calls (create-user.sql) a normal call leaves nothing; a 1142/1143 here is an
# unexpected write (README, step 6). No DB_URL, DB_SOCKET or other DB_CONNECTION: the entrypoint would refuse.
LOG_CHANNEL=stderr
LOG_LEVEL=warning
SUBSCRIPTIONS_ENABLED=false
REGISTRATION_ENABLED=false
