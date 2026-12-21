# Watchdog ("stopped arriving" only)

- **Code:** `src/diego_os/watchdog.py`
- **Command:** `diego-os watchdog`. Its stdout is the WhatsApp message; empty if nothing changed.

| Checks | Alerts if | Notes |
|---|---|---|
| A source's data | the latest data point (`last_event_ts`) is older than its `stale_after` (table below) | **Not Diego Money:** its freshness is already watched by the existing `whisper_money_stale_alert` job, and it is not duplicated |
| Adapter | it has no successful run in 2 × `expected_every` + 1 h (25 h for all the new sources) | `never_run` sources (a new source before its first run) and disabled ones never alert |
| Backup | the last one failed or is more than 36 h old | Reads `backup-status.json` |
| 1Password Connect (`secrets:connect`) | it is configured (`op-connect-token` exists) and does not read `dos_reader` (down, token expired, no access to the vault) | `secrets.probe_connect()`: Connect only, never the service account. With no Connect configured it does not alert |
| 1Password daily limit (`secrets:quota`) | the **account** bucket goes over 80 % (`op service-account ratelimit`) | Rolling 24 h window shared with the Hermes crons. The numbers are queried at most every 30 min |
| UAG Teams session (`teams:relogin`) | `teams-session-refresh` concluded that Microsoft no longer renews without signing in (`needs_relogin` in `~/.local/state/diego-os/teams-session/status.json`) | ONE line with the exact steps (`setup/teams-relogin.md`). A network failure does not alert. See `14-teams-session.md` |

## `stale_after` per source

| Source | `stale_after` | Why |
|---|---|---|
| `fitbit` | 36 h | Two collections a day |
| `diego_money` | 8 days | Not checked here (see above) |
| `tenaz` | 48 h | — |
| `diego_money_balances` | 36 h | One snapshot per day with `ts` of the run day: it measures that the adapter runs, not that Diego imports transactions |
| `oralb` | 96 h | The Oral-B cloud fills up when the phone syncs: days with no new sessions are normal |
| `kasa_energy` | 36 h | The collector runs every 15 min |
| `smart_wake` | 96 h | The alarm only exists on weekdays: a long weekend is 72-96 h without a file |
| `bedroom_ops`, `hidro` | 72 h | — |
| `career_ops` | 14 days | Applications do not arrive every day |
| `linkedin` | 72 h | The Director writes `kpi.json` two or three times a day |
| `whatsapp_bot` | 96 h | The bot writes every day (greetings, decisions); 4 days of silence = it went down |
| `cuadra` | 45 days | Statements arrive by hand once a month; it measures the most recent `date_op` in the ledger. Until it has run (`never_run`), it does not alert |
| `uag_canvas` | 36 h | Two runs a day with the `uag_sync_day` heartbeat (`max_ts` capped at now). It also alerts once (`token:uag_canvas`) when `token_expires_in_days ≤ 10`, reading the latest `uag_sync_day` (without touching 1Password) |
| `tivra` | 36 h | Live since 2026-12-21 (`0007_tivra_source.sql`, adapter `adapters/tivra.py`). A locked or unmirrored Tivra emits no event for that day (a gap), so the alarm comes from this staleness if it lasts; if the API cannot be reached for any day, the run fails |

- The values live in the `sources` table (`0001_init.sql`, `0003_life_sources.sql`, `0004_social_sources.sql`, `0005_cuadra_source.sql`, `0006_uag_source.sql`, `0007_tivra_source.sql`).
- **Pending:** while `~/.hermes/scripts/diego_os_sync.py` is the old copy (fitbit and diego_money only), the new sources only run by hand. 25 h after their last run, the watchdog will say "The … adapter has not run successfully since …" (see `10-briefs.md`).
- **Alert frequency:** one when the problem appears and another when it is resolved. It never repeats.
- **No health values:** it never mentions steps, heart rate, sleep or any other figure (the "health without anxiety" rule). A test checks this.
- **If the watchdog fails** (for example, because Postgres is down), Hermes sends the error as an alert.
