# Diego Money: read-only MCP instance (phase 2). PREPARED, NOT APPLIED

Nothing in this folder is installed or running. Diego runs the steps below, in order. The main stack
(`whisper-money-diego`, `compose.private.yml`, `diego-money.service`) is not changed in any step.

## What it is and why

Today the gateway's `money` namespace is read only because of three things, and none of them is in the database:

1. The Sanctum token "hermes" (id 4) only has the `mcp:read` ability.
2. `WriteTool::respond()` rejects the write if the token does not have `mcp:write`. It is an inherited gate in
   the upstream code, and that code updates itself every Sunday (`diego-money-update.timer`).
3. The gateway allowlist, plus `policy.py`.

The main app's database does not stop anything on its own: its user can write.

Phase 2 adds a boundary in MySQL. It is a second instance with the **same digest** as the main app:

- It listens only on `127.0.0.1:18882`. It never goes on Funnel or `tailscale serve`.
- It connects to the same MySQL with the user `wm_mcp_ro`, which only has `SELECT` on the database, `UPDATE` on
  two date columns (`personal_access_tokens.last_used_at` and `updated_at`, which Sanctum writes on every
  request) and `INSERT` on `mcp_tool_calls` (the usage metric; see step 3).

Even if upstream breaks the gate, MySQL rejects any write (error 1142 or 1143). This was checked on
2026-12-14 on a throwaway MySQL 8.0 with `create-user.sql` as is:

- `UPDATE` of `abilities`: 1143.
- `INSERT`, `DELETE` and `DROP` on other tables: 1142.
- `UPDATE` of `last_used_at`: works.

`diego-os attest money` (src/diego_os/attest_money.py) verifies it out of band and leaves its result in
`~/.local/state/diego-os/attest/money.json`. It checks three layers:

- **binding:** the image and the digest, the exact port and that the gateway points at it.
- **token_scope:** the abilities of the gateway's token, and the gate checked in the code that is running.
- **database:** `SHOW GRANTS` over the app's own connection.

The gateway reads it with `src/diego_os/gateway/attest_file.py:load_external_attestation` (`external-file` mechanism in
`src/diego_os/gateway/attest.py`; money stanza in `deploy/gateway.toml`: `attestation_file`, layers `token_scope` and
`database`, 8 h freshness, bound to the url and the bearer id). It is not mandatory: while database gives
`not_enforced`, `gateway_status` says `attested_read_only: false` with `reason: check_failed:external-file.database` and
money is still published. Making it mandatory (`require_attestation = true`) is Diego's decision after
phase 2. Inside `diego-os-remote.service` the folder is mounted read only
(`BindReadOnlyPaths=-%h/.local/state/diego-os/attest`): it has to exist before the service starts.

## Measured state (2026-12-14, phase 1, against 18881)

| layer | result |
|---|---|
| binding | ok: image `sha256:5eecbb7f…`, only `127.0.0.1:18881->80/tcp`, bridge network |
| token_scope | ok: token 4 has exactly `["mcp:read"]` |
| database | **`not_enforced: app user has ALL PRIVILEGES`** |

token_scope detail: the `/mcp` route goes to `WhisperMoneyServer` with `auth:sanctum`, and `WriteTool::respond` starts
with the rejection. There are 52 registered tools: 31 `WriteTool` and 21 `#[IsReadOnly]`. None overrides
`respond()`, `handle()` or `name()`, and the 13 in the allowlist are `#[IsReadOnly]` and not `WriteTool`.

## Files

| file | what |
|---|---|
| `create-user.sql` | `op inject` template for the user `wm_mcp_ro@10.89.1.%` and its `GRANT`s. Runs as root inside `whisper-money-diego_mysql_1`. |
| `compose.mcp-ro.yml` | The `diego-money-mcp-ro` container. Takes the image by digest from `compose.private.yml`. Only `127.0.0.1:18882`, `/app/storage` on tmpfs, `no-new-privileges`, external network `whisper-money-diego_default` and logs in their own bounded file (`k8s-file`, 1 MB), not in the journal. |
| `mcp-ro-entrypoint.sh` | Startup mounted read only. It does not run `migrate` or `passport:keys`. It does not generate or print `APP_KEY`, does not run `config:cache` and requires `DB_USERNAME=wm_mcp_ro`, `DB_CONNECTION=mysql` and that nothing else changes the account: `DB_URL`, `DATABASE_URL`, `PROD_DB_URL`, `DB_SOCKET` and `APP_CONFIG_CACHE` empty, no `bootstrap/cache/config.php` and no `.env` or `.env.<APP_ENV>` (the same thing the verifier checks). |
| `mcp-ro-supervisord.conf` | Only nginx, php-fpm and redis. No queues, scheduler, SSR or memcached. |
| `mcp-ro.env.tpl` | Container environment. Only `op://` references to the "Diego Money MCP RO" item. |
| `mcp-ro-prestart.sh` | `ExecStartPre`. Writes the digest and the rendered environment to `$XDG_RUNTIME_DIR`, both 0600. |
| `diego-money-mcp-ro.service` | User unit: `up -d` and `down` with podman-compose, queues `diego-os-attest.service` on start (without waiting for it), deletes the files on stop. |
| `diego-os-attest.service` / `.timer` | `diego-os attest money` every 6 h and 5 min after the user manager starts. |
| `mcp-ro-smoke.py` | Smoke test: calls each allowlist tool once against 18882. Prints only ok/ERROR and size, never data. |

Assumptions verified on 2026-12-14 in the running container (image `479c2f85`), with `podman exec … cat`:

- `/entrypoint.sh` runs `migrate --force`, generates `passport:keys` and, without `APP_KEY`, creates and prints one.
- `supervisord.conf` starts nginx, php-fpm, memcached, redis, inertia-ssr, 6 queue workers and the scheduler.
- php-fpm has `clear_env = no`, so the workers inherit the container environment and
  `config:cache` is not needed.
- There is no `/app/.env`. The image does ship `.env.example` and `.env.production.example`, but Laravel does not load them.
- The main app creates `bootstrap/cache/config.php` at startup (`config:cache`; `podman diff` marks it as
  added, it is not in the image). The verifier measures that cache's connection. The read-only instance does not
  create it and its entrypoint refuses to start if it exists (verified on 2026-12-14).
- The `whisper-money-diego_default` network is `10.89.1.0/24`.

## Phase 1 (optional, now): attestation only

It works without phase 2 and changes nothing in Diego Money: it only writes the file.

```sh
cp ~/proyectos/diego-os/deploy/money-ro/diego-os-attest.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user start diego-os-attest.service      # one run now
python3 -c 'import json,os; print(json.load(open(os.path.expanduser("~/.local/state/diego-os/attest/money.json")))["layers"])'
systemctl --user enable --now diego-os-attest.timer
```

The expected result is `binding` and `token_scope` ok, and `database` with `not_enforced`.

## Applying phase 2 (Diego)

0. **Review** this folder in the repo. The scripts must be executable:
   `ls -l ~/proyectos/diego-os/deploy/money-ro/*.sh`.

1. **1Password** (Diego's account; the service account is read only). Create the item **"Diego Money MCP RO"**
   in the **Hermes Automation** vault with two password fields:
   - `db_password`: generated, 32 characters, **letters and digits only**, because it goes inside an SQL string.
   - `app_key`: `base64:` followed by 32 random bytes in base64. Generate it in the terminal without saving it with
     `printf 'base64:%s\n' "$(head -c 32 /dev/urandom | base64)"` and paste it into the 1Password app. It is a different key,
     not the main app's.

2. **Subnet.** Confirm it is still `10.89.1.0/24`:
   ```sh
   podman network inspect whisper-money-diego_default --format '{{json .Subnets}}'
   ```
   If it changed, replace `10.89.1.%` throughout `create-user.sql`.

3. **MySQL user** (as root, through a pipe: the password does not touch disk, argv or history):
   ```sh
   cd ~/proyectos/diego-os/deploy/money-ro
   ~/.local/bin/op-hermes inject --in-file create-user.sql \
     | podman exec -i whisper-money-diego_mysql_1 sh -c \
       'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql --no-defaults -uroot --batch --raw --skip-column-names'
   ```
   It must print exactly these four lines (the order may vary):
   ```
   GRANT USAGE ON *.* TO `wm_mcp_ro`@`10.89.1.%`
   GRANT SELECT ON `whisper\_money`.* TO `wm_mcp_ro`@`10.89.1.%`
   GRANT INSERT ON `whisper_money`.`mcp_tool_calls` TO `wm_mcp_ro`@`10.89.1.%`
   GRANT UPDATE (`last_used_at`, `updated_at`) ON `whisper_money`.`personal_access_tokens` TO `wm_mcp_ro`@`10.89.1.%`
   ```
   The `INSERT` on `mcp_tool_calls` is there by default: without it, each call leaves in the container logs a
   caught error with the SQL and its values (user, tool and time), a plaintext trail outside the sealed
   log. The verifier also accepts the variant without that line.

4. **Install and start the instance:**
   ```sh
   cp ~/proyectos/diego-os/deploy/money-ro/diego-money-mcp-ro.service ~/.config/systemd/user/
   systemctl --user daemon-reload
   systemctl --user start diego-money-mcp-ro.service
   ```
   Leave it without `enable` until step 6 passes. On start, the unit only **queues** `diego-os-attest.service` (if
   it is installed) and does not wait for it: until step 8 that attestation keeps looking at the main app (phase 1).

5. **Check the container:**
   ```sh
   podman ps --filter name=diego-money-mcp-ro --format '{{.Names}} {{.Ports}}'
   # it must say: diego-money-mcp-ro 127.0.0.1:18882->80/tcp (and nothing else published)
   podman exec diego-money-mcp-ro supervisorctl -c /mcp-ro/supervisord.conf status
   # it must list only nginx, php-fpm and redis, in RUNNING
   ```

6. **Smoke test.** It uses the gateway token against 18882 and only allowlist reads:
   ```sh
   ~/proyectos/diego-os/.venv/bin/python -I ~/proyectos/diego-os/deploy/money-ro/mcp-ro-smoke.py
   podman logs diego-money-mcp-ro 2>&1 | grep -E '1142|1143|SQLSTATE' || echo "no privilege errors"
   ```
   All 13 must come out `ok`. Any 1142 or 1143 means a "read" tool writes: **do not continue** and
   report it. (Only if the `INSERT` on `mcp_tool_calls` was removed in step 3 is a 1142 on that table expected.)

7. **Move the consumers to 18882.** These are code or configuration changes, each with its own
   review:
   - `deploy/gateway.toml`: money's `url` becomes `http://127.0.0.1:18882/mcp`.
   - `deploy/systemd-user/diego-os-remote.service`: add `18882` to `--connect-tcp`. The tests compare that
     list with the config. Then restart `diego-os-remote.service`, which briefly cuts the
     claude.ai connector, and reconnect Hermes' `diego-os-mcp`.
   - `src/diego_os/config.py`: the default `DIEGO_MONEY_MCP_URL`, which the adapters use.
   - `~/.hermes/scripts/whisper_money_finance_context.py`: `MCP_URL`. It is outside the repo.

8. **Phase 2 attestation.**
   ```sh
   cp ~/proyectos/diego-os/deploy/money-ro/diego-os-attest.{service,timer} ~/.config/systemd/user/   # if not done in phase 1
   systemctl --user edit diego-os-attest.service
   #   [Service]
   #   Environment="DIEGO_OS_ATTEST_MONEY_ARGS=--app-container=diego-money-mcp-ro"
   systemctl --user daemon-reload
   systemctl --user start diego-os-attest.service
   python3 -c 'import json,os; print(json.load(open(os.path.expanduser("~/.local/state/diego-os/attest/money.json")))["layers"])'
   ```
   The drop-in line goes **as is**: in quotes and with `=` between the option and the value. systemd splits
   `Environment=` and `$DIEGO_OS_ATTEST_MONEY_ARGS` on spaces; with `--app-container diego-money-mcp-ro` the value is
   lost and every run exits with an error without writing anything.

   All three layers must come out `true`. If `systemctl --user start` fails, look first at
   `journalctl --user -u diego-os-attest.service` (e.g. a badly written drop-in). If `binding` fails with "published
   ports are not exactly…", the gateway still points at 18881 (step 7).

9. **Make it permanent:**
   `systemctl --user enable diego-money-mcp-ro.service diego-os-attest.timer && systemctl --user start diego-os-attest.timer`.

## Rollback

Each step is independent and the main stack was never touched.

```sh
systemctl --user disable --now diego-os-attest.timer                          # if you want to remove the attestation
# Put gateway.toml (and config.py and the Hermes script) back on 18881 and restart diego-os-remote.service.
systemctl --user disable --now diego-money-mcp-ro.service                     # runs `down` and deletes the .env files
rm -f ~/.config/systemd/user/diego-money-mcp-ro.service && systemctl --user daemon-reload
printf "DROP USER 'wm_mcp_ro'@'10.89.1.%%';\n" \
  | podman exec -i whisper-money-diego_mysql_1 sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql --no-defaults -uroot'
rm -f "$XDG_RUNTIME_DIR"/diego-money-mcp-ro*.env                                # in case anything is left
# Optional: delete the "Diego Money MCP RO" item from 1Password.
```

## Risks and notes

- **Weekly update.** `deployment/update.py` pins the digest in `compose.private.yml` again and restarts only
  the main stack. The read-only instance keeps the old digest until it is restarted, and meanwhile
  `binding` fails (`container image is not the pinned digest`). That is failing closed. To avoid it,
  `update.py` would also need to restart `diego-money-mcp-ro.service` and run `diego-os attest money` at the end. It is a
  separate change and needs approval.
- **Pennant.** If a new version adds a flag that the main app has not yet resolved for the user, the
  read-only instance cannot insert it into `features` (1142), and `tools/list` may fail until the main
  app resolves it. The symptom is a 1142 on `features` in `podman logs`.
- **Environment in the podman store.** While the container exists, podman keeps its environment, password
  included. `down` (in `ExecStop`) removes it. Same as in the main stack.
- **Verifier time.** `diego-os attest money` has its own 240 s cap (each `podman` gets whatever is
  left, at most 90 s). With a hung podman it writes a failed document before the unit's `TimeoutStartSec=300`,
  instead of systemd killing it and the last `ok` still standing.
- **Container logs.** They go to their own file (`k8s-file`, 1 MB cap) that `down` deletes, not to the persistent
  journal (podman's default driver here is journald). Step 6 still reads them with `podman logs`.
- **Possible hardening, not tested:** `read_only: true` on the container, with tmpfs for `/var/run`, `/var/log`,
  `/var/lib/nginx`, `/tmp` and `/app/bootstrap/cache`. It needs to be started to check.

## What needs Diego's approval

- Creating the "Diego Money MCP RO" item (with `db_password` and `app_key`) in 1Password.
- Creating the MySQL user `wm_mcp_ro` and its `GRANT`s as root (step 3), including the `INSERT` on `mcp_tool_calls`
  (by default; removing it is possible, see step 3).
- A new long-lived container and user unit, on the existing podman network (steps 4 and 9).
- Installing and enabling `diego-os-attest.timer`. It is not a Hermes cron.
- Moving the consumers to 18882 (step 7). This includes restarting `diego-os-remote.service` and editing the
  Hermes script, which is outside the repo.
- Optional:
  - The change to `update.py`.
  - The nginx rule for token 4.
