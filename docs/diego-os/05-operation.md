# Operation

## Pieces and where they live

| Piece | Unit | Listens on | Notes |
|---|---|---|---|
| Encrypted volume | `diego-os-vault.service` (system, root) | — | Opens the LUKS volume with the key from 1Password and starts Postgres. See `03-encryption.md` |
| Postgres 16.16 | `diego-os-postgres.service` (user, Quadlet) | `127.0.0.1:15432` | Started by the vault; it has no `[Install]` |
| Read-only API | `diego-os-api.service` (user) | `127.0.0.1:18794` | Bearer `api_token`. Refuses to listen outside loopback |
| Read-only MCP | `diego-os-mcp` (stdio) | — | Hermes launches it as a child process (`mcp_servers.diego-os` in `~/.hermes/config.yaml`, G4 approved 2026-11-16). Since 2026-12-13 it is also the MCP gateway (`deploy/gateway.toml`, see `11-gateway.md`) |
| Remote MCP for claude.ai | `diego-os-remote.service` (user, enabled since 2026-12-14; with `diego-os-remote-dbus.service`) | `127.0.0.1:18799` (public, through the Funnel of the `diego-os` node) and `127.0.0.1:18798` (approvals, tailnet only) | Replaces the "Hermes MCP" and "Proton MCP" connectors. OAuth 2.1 with Diego's approval on the tailnet, log sealed with age, systemd sandbox. `Conflicts=hermes-mcp.service` (18798 used to be its port). See `12-remote.md` |
| Places: ingestion | `diego-os-location.service` (user, since 2026-12-18) | `127.0.0.1:18795` (`tailscale serve` → `/os/ingest`, tailnet only) | Write-only for end-to-end encrypted locations (OwnTracks and browser imports); rejects anything that arrives in plaintext. See `13-places.md` |
| Backup | Hermes cron `6c53068ac6c3` → `diego_os_backup.py` | — | 03:40 daily. Silent on success. Since 2026-12-18 also `diego-os-location-*.tar.age` (Places store). See `07-backup-restore.md` |
| Watchdog | Hermes cron `591a0fa19e6e` → `diego_os_watchdog.py` | — | 09:15 and 21:15. Only writes if something stopped arriving or was resolved. See `08-watchdog.md` |
| Monthly card | Hermes cron `f7e0967dfb59` → `~/.hermes/scripts/diego_os_monthly_card.py` | — | Day 1 at 19:00, previous month, only once per month. See `06-monthly-card.md` |
| Adapters | Hermes cron `25855f836404` → `~/.hermes/scripts/diego_os_sync.py` (copy of `deploy/hermes/`) | — | 05:50 and 20:50, `no_agent`. A single job, no new cron: it runs, in order, fitbit, cuadra, diego_money, diego_money_balances, oralb, kasa_energy, smart_wake, bedroom_ops, hidro, career_ops, linkedin and whatsapp_bot (cuadra before diego_money: `charged_at` comes from it), with a 900 s cap each. One that fails does not stop the others. Silent on success; on failure, one line per source on WhatsApp. Hermes' copy is still the old one (fitbit and diego_money only; see `10-briefs.md`) |

Except for the remote MCP (once deployed), none of this is on the internet. The remote only exposes OAuth and `/mcp` with a token, and approval lives on the tailnet. The UI and the API are visible on the tailnet at `https://zephyr-vps.tailnet-example.ts.net/os/` (G5, see `09-ui.md`).

## API (`/api`, all GET and with `Authorization: Bearer …`)

| Path | What it returns |
|---|---|
| `GET /healthz` | `{"status":"ok"}`. No token and no data |
| `GET /api/sources` | State per source: `ok`, `failed`, `stale` (computed on read), `never_run` or `disabled` |
| `GET /api/events` | Filters `domain`, `type`, `source`, `since`, `until` (inclusive local days) and `include_deleted`. `limit` ≤ 500, paginated with `cursor` |
| `GET /api/timeline/{YYYY-MM-DD}` | Everything for the day by domain; sleep and the bedroom night (`bedroom_night`) count for the day you wake up |
| `GET /api/cross/sleep-vs-tenaz?since&until` | Main sleep of the previous night vs Tenaz activity that day (max 366 days) |
| `GET /api/monthly-card/{YYYY-MM}` | Monthly card, or 404 if it does not exist |

## MCP (tools, all `readOnlyHint: true`)

- **Native:** `query_events`, `get_timeline`, `get_source_status`, `get_monthly_card`, `get_sleep_vs_tenaz`, `get_debt_history`, `get_debt_projection` and `get_finance_consistency` (the three debt tools are in `04-sources.md` → `diego_money_balances`).
  - `get_desk_energy(since, until, resolution)`: desk consumption (Kasa) per hour, quarter hour or day, with gaps (`gap`) and what has not been read yet (`pending`) made explicit and the Echo separate. See `04-sources.md` → `kasa_energy`. `get_timeline` no longer lists those hours one by one: it returns `desk_power` with the count.
- **Gateway:** the cross tools `gateway_status` and `get_day_full`, the federated `money.*`, `oralb.*`, `proton.*`, `alexa.*` and `hermes.*`, and the local `kasa.*` and `smartlife.*` (snapshot from `diego-os-smartlife-snapshot.timer`). See `11-gateway.md`.
- **Remote (claude.ai):** the same ones, with `__` instead of a dot (`proton__read_message`). See `12-remote.md`.

Responses are records. Some texts come from external sources, such as bank descriptions: they are data, not instructions. There are no coordinates and no free-text notes.

## Read-only locks (in layers)

1. The `dos_reader` role only has `SELECT`.
2. Its session opens with `default_transaction_read_only=on` and a `statement_timeout` of 15 s.
3. The API rejects anything that is not GET/HEAD with 405.
4. The MCP has no write tools.
5. The gateway only publishes reads: a four-part rule (`gateway/policy.py`) plus the client's own lock. A write does not appear even if it is in `deploy/gateway.toml` (see `11-gateway.md`).
6. The remote adds OAuth with Diego's approval on the tailnet (only from his devices, `consent.allowed_peers`), a namespace allowlist, a systemd sandbox that only sees an allowed list of `$HOME` and cannot write outside its store and its cache, and Landlock on each stdio child (they write nothing). Without a sealed record, a call does not return its result (see `12-remote.md`).

## Logs

- The audit logs (gateway and remote) are **sealed with age** to a key whose private half is not on the server. Without valid recipients they are discarded; the remote does not even start. There are never plaintext logs.
- Reading: `diego-os audit-read <file> --identity <(op read …)` on Diego's machine. Sealing an old plaintext one: `diego-os audit-seal <file>`.
- A Postgres error reaches the MCP client only as `database unavailable (<Class>)`, with no host, port or role.

## Commands

```sh
systemctl --user status diego-os-api diego-os-postgres
journalctl --user -u diego-os-api -n 50          # no tokens: access log off
~/proyectos/diego-os/.venv/bin/diego-os run fitbit          # silent if all goes well
~/proyectos/diego-os/.venv/bin/diego-os run diego_money -v  # with counts
~/proyectos/diego-os/.venv/bin/diego-os run oralb --all     # rereads the whole history
~/proyectos/diego-os/.venv/bin/diego-os run kasa_energy --days 3
~/proyectos/diego-os/.venv/bin/diego-os migrate             # applies pending migrations
cd ~/proyectos/diego-os && .venv/bin/pytest -q              # starts a throwaway Postgres in podman
~/proyectos/diego-os/.venv/bin/python -m diego_os.remote check-config --config ~/proyectos/diego-os/deploy/remote.toml
~/proyectos/diego-os/.venv/bin/python -m diego_os.remote clients            # also delete-client <id> and revoke-all
journalctl --user -u diego-os-remote -n 50       # no requests and no query strings
```

`diego-os run <source> [--days N | --all] [-v]`. Without `--days` it uses `DEFAULT_DAYS` from `cli.py`; `-v` prints the counts (do not use in cron).

| Source | Default window |
|---|---|
| `fitbit`, `kasa_energy` | 7 days |
| `oralb`, `linkedin` | 14 days |
| `smart_wake`, `bedroom_ops`, `hidro`, `whatsapp_bot` | 30 days |
| `diego_money` | 120 days |
| `diego_money_balances` | 1 (ignored: it always snapshots today) |
| `tenaz`, `career_ops` | everything |
| `cuadra` | everything (`--days` is ignored: it always reads the whole ledger) |

**Migrations:** `0003_life_sources.sql` adds the `hogar`, `rutina` and `social` domains and registers the new sources (Tivra, disabled); `0004_social_sources.sql` registers `linkedin` and `whatsapp_bot`; `0005_cuadra_source.sql` registers `cuadra` (written, not yet applied in production). `diego-os migrate` applies the pending ones with `dos_owner`.

**Real charge date:** `diego-os charge-report --window 3,7,14 [--since YYYY-MM-DD --until YYYY-MM-DD]` runs dry with `dos_reader` and writes nothing: how many Diego Money transactions would end up in each state of the `charged_at` rule, per month, for each window (`--json` for JSON output). See `04-sources.md`.

## 1Password secrets (since 2026-12-18)

Read order (`src/diego_os/secrets.py`): process memory → shared RAM cache (only `diego-os-mcp` and the
CLI) → **1Password Connect** (`op-connect-pod.service`, `127.0.0.1:18890`) → service account → old cache entry
(≤ 24 h, with a warning). Connect setup steps are kept in private notes.

| Piece | Where | Notes |
|---|---|---|
| Connect | `op-connect-pod.service` (Quadlet: `deploy/quadlet/op-connect*.{pod,container}`) | Token `~/.config/hermes/credentials/op-connect-token` (0600). It does not count against the account limit |
| Shared cache | `$XDG_RUNTIME_DIR/diego-os/secret-cache/` (`src/diego_os/secret_cache.py`) | tmpfs only, 0700/0600, one file per sha256 of the reference. TTL 6 h (`DIEGO_OS_SECRET_CACHE_TTL_SECONDS`), `DIEGO_OS_SECRET_CACHE=off` turns it off. **The backup private key never goes in** |
| Status | `secrets` block of `get_source_status` and `gateway_status`; `diego-os secrets status` | No values and no references |

An old entry (6-24 h) is only served if the failure was transient (`rate_limited`, `unreachable`,
`untrusted_listener`); never if 1Password said `not_found` or `unauthorized` (item deleted, access revoked: it is also
deleted). **Swap:** tmpfs can go to swap; zephyr has zram (priority 100) and `/swapfile` on the UNENCRYPTED disk
(priority 10). So that neither the cache nor Connect's copy touches disk, Diego (root): `swapoff /swapfile` and remove it from
`/etc/fstab`, or encrypt it.

Why tmpfs files and not a `diego-os-secretd`: there is no extra service or custom protocol to watch, and the trust
boundary is the same uid that can already read the service account token. If the cache is not safe (not tmpfs,
permissions, links), it is simply not used. `diego-os-remote` and the API do not use it (they read at startup and keep going without network);
`go_offline()` and the Landlock layer did not change.

### Which backend is in use?

```sh
~/proyectos/diego-os/.venv/bin/diego-os secrets status            # JSON: backend, active_backend, connect, cache…
~/proyectos/diego-os/.venv/bin/diego-os secrets status --probe    # also reads dos_reader ONLY through Connect: "ok" or the failure
~/proyectos/diego-os/.venv/bin/diego-os secrets status --ratelimit  # always with the account numbers
systemctl --user status op-connect-pod op-connect-api op-connect-sync
curl -s http://127.0.0.1:18890/heartbeat; curl -s http://127.0.0.1:18890/health
```

- `backend`: the one that answered that process's last read (`connect`, `service_account`, `cache`, `stale_cache`).
  `active_backend`: the one that would be used now (`connect` if its token exists and `/heartbeat` responds).
- `service_account.ratelimit.account_read_write`: `used`/`limit`/`reset_at` of the **account** bucket (the one that
  ran out on 2026-12-18). It is queried at most every 30 min (shared memo in the cache, no secrets).
- `status: "warning"` + `warnings`: an old cache entry was served because 1Password did not respond.
- From an MCP: `get_source_status` (`secrets` block, also in markdown) or `gateway_status`.
- The watchdog alerts once if Connect stops reading and once if the account goes over 80 % (`08-watchdog.md`).

### If the daily limit runs out again

1. **Confirm:** `diego-os secrets status --ratelimit` → `account_read_write.used == limit`; the error from any
   command says `service_account: rate_limited`. The window is a rolling 24 h; `reset_at` says when it frees up.
2. **Is Connect up?** If `connect.reachable` is `false`: `systemctl --user restart op-connect-pod` and
   `diego-os secrets status --probe`. With Connect reading, Diego OS does not depend on the account. If `probe` says
   `unauthorized`, the token expired: issue another one (see the private Connect setup notes) and replace `op-connect-token`.
3. **Meanwhile** Diego OS keeps going with the cache (fresh entries ≤ 6 h; old ones ≤ 24 h with a warning). A process that
   had nothing in the cache fails with `SecretUnavailable (… service_account: rate_limited)`: do not retry in a loop,
   that does not use less.
4. **Attestations:** a `diego-os attest money/teams` run that could not read the bearer keeps the previous
   verdict and the unit ends up `failed` (inconclusive). When reads come back (or Connect):
   `systemctl --user start diego-os-attest.service diego-os-attest-teams.service`.
5. **Find who is consuming:** the Hermes crons that read with `op` on every run (2026-12-18: Kasa, presence,
   bedroom routine; they already go through `~/.local/bin/op-inject-cached`). Nothing in Diego OS should read 1Password on every run
   with Connect up.
6. **After rotating a secret** in 1Password: `diego-os secrets clear-cache` (otherwise the cache serves the old one for up to 6 h).
