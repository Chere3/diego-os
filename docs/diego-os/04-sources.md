# Sources and adapters

Each adapter is deterministic (no LLM), only READS from an existing system and writes with the `dos_writer` role. It cannot DELETE: deletes at the source are marked with `deleted_at`. Running an adapter twice duplicates nothing: the natural key is `(source, type, source_id)` and content is compared by `data_hash`.

Contract with cron: on success it prints nothing. On failure it prints one line `Diego OS run <source> failed: <Class>` to stderr and exits with code 1. Each run is recorded in `adapter_runs` and the state in `sources`.

**New sources (2026-12-13):** `diego_money_balances`, `oralb`, `kasa_energy`, `smart_wake`, `bedroom_ops`, `hidro` and `career_ops`, registered by `0003_life_sources.sql`, and the optional `linkedin` and `whatsapp_bot` (`social`), registered by `0004_social_sources.sql`. The first real run was on 2026-12-13 in production; a second run right after gave 0 inserted and 0 updated on all of them. They run in the same Hermes job as fitbit (see `05-operation.md`) as soon as Hermes' copy of `diego_os_sync.py` is updated; until then, by hand only (see `10-briefs.md`).

**New source (2026-12-14):** `cuadra` (`finanzas`), registered by `0005_cuadra_source.sql` (written, not yet applied in production). With it `diego_money` computes the real charge date (`charged_at`). In `diego_os_sync.py` it runs before `diego_money`.

## fitbit (`salud`)

- **Reads:** `~/.local/share/hermes/google-health/health.sqlite3` → `daily_kpis`, opened with `mode=ro`. It is written by the `google-health-kpis` collector, which runs in Hermes cron at 05:35 and 20:35.
- **Events:** one per day and type:
  - `steps_day`, `activity_day`, `sleep_day`, `resting_hr`, `hrv`, `heart_rate_day`, `workout_day`, `vitals_day`, `body_day`;
  - `ts` = local midnight and `source_id` = the day.
- **Missing ≠ zero:** `None`, `[]`, `NaN` and `inf` are omitted. On 2026-08-03 the source has a `NaN` skin temperature.
- **Window:** 7 days by default; `--all` rereads everything. Real history from 2026-08-01. The 26 days of July only have estimated basal calories, with the watch not worn.
- **Sessions** from `raw.sqlite3` (G6), also with `mode=ro`. If the file is missing, the adapter fails:
  - `sleep_session`: `ts` = start, plus `start`/`end`, local time with the data point's own offset, `wake_date` (the local day you wake up: the key for joining with Tenaz), `nap`, minutes asleep/awake and minutes per stage.
    - No `nap` in the source means main sleep: proto3 JSON omits `false` values.
    - Up to 2026-11-16: 91 nights and 27 naps.
  - `workout`: type, duration, active seconds, calories, average HR, minutes per zone, distance, steps and `has_gps`. No notes and no coordinates.
    - Up to 2026-11-16: 287 sessions, including 244 walks, 27 cardio and 10 strength.
  - If Fitbit re-segments a day (it happens with naps), a session that disappears from a reread raw day is marked with `deleted_at`. If more than max(5, 50 %) would disappear, it refuses.

## diego_money (`finanzas`)

- **Reads:** the Whisper Money MCP at `127.0.0.1:18881/mcp`, with the Sanctum token `hermes` (`op://Hermes Automation/examplemoneyitem0000000003/password`).
  - On 2026-11-16 I checked in the Diego Money database that its abilities are only `["mcp:read"]`.
  - The write tools (`WriteTool`) reject tokens without `mcp:write`.
- **Double lock:** the client (`mcp_client.ReadOnlyMcpClient`) only calls `search_transactions` and `list_categories` (the type of each category: expense, income, transfer…). Any other name is rejected without touching the network, and it also requires `readOnlyHint: true` from the server.
- **Limit:** 60 requests/min **per user**, shared with Hermes, with Diego, with `diego_money_balances` and with the gateway (`money.*`). The client waits 3 s between requests (max 20/min) and honors `Retry-After` on a 429.
- **`transaction` events:**
  - `source_id` = transaction id and `ts` = local midnight of `date`;
  - `amount_minor` (signed integer, in cents) and `currency`;
  - `description`, `category`, `category_id`, `category_type`, `account`, `account_id`, `labels`, `split_parent_id` and `origin` (`imported`/`manually_created`).
  - **`notes` do not go in**: they are free text from people and agents, and Hermes reads this log.
- **Which date `date` is:** Whisper's `transaction_date`, the date Diego **types** when entering it (almost always backdated already: of 349 transactions from Sep–Dec 2026, 333 have a typed date earlier than the entry day). It is **not** the entry date: the Whisper MCP does not expose `created_at` or `source_date`, so Diego OS does not have the entry date. It is not the bank's date either. `ts` and `local_date` never change.
- **Real charge date (v0.3.0, `charge_dates.py`), on every `transaction` event:**
  - `charged_at`: the operation date (`date_op`) of the matching statement line, `"YYYY-MM-DD"`, or `null`.
  - `posted_at`: the posting/settlement date (`date_post`) of that line, or `null`.
  - `charge_match`: `{status, statement_line, rule}`. `statement_line` (line id in cuadra) only if `status` is `matched`; `rule` = `"v1"`.
  - `charged_at` and `posted_at` are **always** present, with an explicit `null`: this is the only exception to "missing is not written", because Diego asked for `null`.
- **Rule v1** (pure and deterministic):
  - Candidate: the `cuadra` line with `whisper_account_id` equal to the transaction's `account_id`, same currency, same amount **to the cent and with sign**, and |`date_op` − typed date| ≤ 7 days.
  - Sign: both sides in cash flow (negative = outflow). On a credit card a purchase is negative on both; a refund never matches a purchase of the same amount. A line with the bank's native sign (`amount_sign` = `bank_native`) is not used.
  - Mutual uniqueness only: the transaction has a single candidate and that line does too. No tie-breaking by proximity, no descriptions, no tolerance.
  - Split children, transactions without an account and deletes (on either side) are excluded.
  - States: `matched`; `ambiguous` (2 or more candidates on either side: stays `null`); `no_candidate` (a usable statement for that account covers the date, but nothing matched); `not_covered` (no usable statement covers the date, the account is not mapped or the row is not eligible).
- **How it runs:** `Adapter.run` calls `prepare(conn)` inside the same transaction, before the upsert. It loads from Postgres the live `cuadra` lines in the window ± 7 days and the transactions already stored up to 14 days outside the window: without them, a line at the edge would look unique when it is not. Then it normalizes all Whisper rows, matches and writes.
  - If `events()` runs without `prepare()`, it fails (`ChargeInputsMissing`): a transaction is never written unevaluated.
  - **Order:** `cuadra` runs **before** `diego_money` in `diego_os_sync.py`. A statement just committed in cuadra shows up in the next `diego_money` run.
  - A rollback, replacement, quarantine or new competing line in cuadra is detected on the next normal `diego_money` run even if the transaction is outside the 120 days: `prepare` looks for stored `matched` rows whose match no longer meets rule v1 against the current events in Postgres (it stopped being eligible, its line died or stopped matching on account, sign, amount, currency, `date_op`, `date_post` or window, or another competing line/transaction appeared) and extends the window to their date (`charge_dates.stale_match_dates`; `adapter_runs` records the real window). Detection of deletes at the source stays limited to the 120-day base window so that old deletes in Whisper do not trigger `SuspiciousDeletion`. It converges: the next run goes back to 120 days.
  - When reconciling, transactions already stored in the context bands (± 14 days around the window read) and any other `stale_match_dates` outside what was read are re-evaluated with the events stored in Postgres (no extra calls to Whisper): if a new transaction comes in that competes with a context one, both become `ambiguous` in the same run. Old edits or deletes in Whisper outside the 120 days still need `--all`.
  - The first v0.3.0 run rewrites each transaction in the window once (`data_hash` changes); after that it is idempotent. Those outside the 120-day window stay without `charge_match` until an `--all`.
- **Reading:**
  - `query_events`, `get_timeline` and `get_day_full` already include `charged_at`, `posted_at` and `charge_match`. `money.*` (gateway) is live Whisper and does not have them.
  - `get_charged_at_coverage(since, until)` (native MCP, max 366 days): only counts per month × state and per account (id), plus `not_evaluated` for events without `charge_match`. No amounts and no descriptions.
  - `diego-os charge-report --window 3,7,14 [--since --until]`: dry run (`dos_reader` role, writes nothing), with the stored events, how many would end up in each state, per month, for each window. Use it to pick the window before fixing it.
  - **Today (2026-12-14, dry-run `charge-report` against production):** Sep 135, Oct 87, Nov 76 and Dec 51 (349): 0 `matched` and all 349 `not_covered` for the 3, 7 and 14-day windows, because there are no cuadra lines on zephyr yet. What is stored stays at 349 `not_evaluated` until v0.3.0 runs. The estimated ceiling, with every statement, is ≤ 292.
- **Windows:** `search_transactions` returns at most 200 rows and does not paginate.
  - If a range returns 200, it is split in half.
  - If a single day has 200 or more, it fails (`WindowTooDense`) instead of keeping incomplete data.
  - `from`/`to` are inclusive (verified).
- **Deletes at the source:** within the window read, whatever no longer appears is marked with `deleted_at`. If it shows up again, it is restored. If more than max(10, 20 %) of the window, or all of it, would disappear, it refuses (`SuspiciousDeletion`) and touches nothing.
- **Window:** 120 days by default, because the import is manual and can arrive late; it takes about 18 s. `--all` takes about 2 min.
- **History:** 1,859 live transactions as of 2026-12-14, from 2025-03-07 to 2026-12-14, all in MXN and with no splits: 971 imported (up to 2026-08-17) and 888 entered by hand (since 2025-12-30).

## diego_money_balances (`finanzas`)

- **Reads:** the same Diego Money MCP with the same token (`mcp:read`) and its own allowlist of three tools, each with `readOnlyHint: true`:
  - `list_accounts`: name, type, bank and currency, plus the cards module. No balances.
  - daily `get_net_worth` over 7 days: balance per account. The most recent row ≤ today is taken and its date is kept in `as_of`.
  - `list_budgets`: current period of each budget.
  - 3 s between requests, like `diego_money`; about 15 s per run.
- **One snapshot per day:** `ts` = local midnight of the run day and `source_id` = `<day>:<id>`. `--days` is accepted but ignored: there is no backfill.
- **Events:**
  - `balance_snapshot` (per account with a balance): account, type, bank, currency, `balance_minor` with the source's sign, `as_of` and `origin`.
  - `card_statement` (per card): limit, used, available, usage period, statement date, due date, statement amount and amount paid, `pending_to_pay_minor` (only if both are present), next statement date, current cycle and frequency. `origins` says which field each number came from.
    - Statement and due dates come only from `credit_card_statement.next_payment`: the dates in `credit_card_detail` are old anchors and would make a payment look overdue.
  - `loan_balance` (per loan with a balance). Diego Money gives no rate or term, so they are not stored.
  - `budget_status` (per budget): allocated, spent, remaining, rollover and period.
  - `balance_coverage` (one per day): accounts listed, how many had a balance and which did not. That way a debt with no balance shows as unknown and does not disappear.
- **Signs (verified 2026-12-13):** card with a negative balance = debt; loan with a positive balance = what is owed.
- **Two views that do not match:** the account balance (`get_net_worth`) and the cards module's `used`. Both are stored as is, each number with its origin, and never corrected.
- **Missing ≠ zero:** null, NaN and inf are omitted. An account without a balance has no `balance_snapshot`; it stays in `balance_coverage`. Integer amounts in cents: a non-integer decimal makes the run fail (`TypeError`).
- **Privacy:** no notes and no free text. Short names with no control characters (account and budget ≤ 60, bank ≤ 30). Budget categories and individual payments do not go in.
- **Deletes:** none; past days are the history. If it runs twice on the same day, the day's snapshot is the union of its runs and `balance_coverage` reflects the last one.
- **Reading (native MCP, `finance_history.py`):** amounts in cents and in pesos, MXN only.
  - `get_debt_history(since, until)`: per day (max 366), card debt according to balances, the module's `used` separately, loans, total (cards by balance + loans), `complete` and `accounts_without_balance`. A day with no snapshot is null.
  - `get_debt_projection(monthly_payment)`: payment in pesos; months to zero = ceiling(known debt / payment). No interest (there are no rates) and no new purchases, and the response says so. The trend needs two days with a snapshot.
  - `get_finance_consistency(day?)`: cards where −balance and `used` differ by more than 1 peso, with both figures and their origin, and the ones that only appear in one view.
- **Real history:** since 2026-12-13. First run: 37 events (17 `balance_snapshot`, 5 `card_statement`, 5 `loan_balance`, 9 `budget_status` and 1 `balance_coverage`). `get_finance_consistency` found 4 of 5 cards with the two views different.

## cuadra (`finanzas`)

- **What it is:** cuadra (github `Chere3/cuadra`) turns bank statements (PDF/CSV/XLSX) into a SQLite ledger. Diego runs its monthly flow (`finance ingest` → `finance commit`); Diego OS only reads what is committed and never writes to cuadra. Its MCP has write tools (`commit`, `rollback`, `apply_corrections`): it does not go through the gateway.
- **Reads:** `/srv/diego-os/cuadra/finance.sqlite` (`DIEGO_OS_CUADRA_DB`), inside the encrypted vault (folder 700, files 600).
  - It opens it with `mode=ro` and `PRAGMA query_only`, in a single read transaction: a consistent snapshot even if cuadra is committing.
  - It reads the whole ledger on every run; `--days` is accepted and ignored.
  - If the file is missing, it fails (`CuadraLedgerMissing`, with the path). If another user can write the ledger or its folder, it refuses (`CuadraLedgerInsecure`): whoever rewrites the ledger could invent charge dates.
  - If a table or column of the schema in use (cuadra v3) is missing, it fails (`CuadraSchemaError`) instead of guessing.
- **Which lines go in:**
  - The statement is `COMMITTED`, not replaced (`superseded_by_statement_id` null) and not in `quarantine`.
  - Its **most recent** reconciliation is `OK`. `WARNING`, `BLOCKED` and `REVIEW_REQUIRED` do not go in, nor does a tie between reconciliations with different results, nor a statement without a reconciliation.
  - The line: `dup_of` null, `review_status` other than `cuarentena` (`por_revisar` is only about the category and does go in), from a committed import, not rolled back and not a dry run.
- **Account mapping:** `~/.config/diego-os/cuadra_accounts.toml` (`DIEGO_OS_CUADRA_ACCOUNTS`), outside git, explicit and never by name:

  ```toml
  [accounts]
  bbva_debito = "<Whisper account_id>"
  bbva_tdc = "<Whisper account_id>"
  ```

  - It must be a regular file, owned by the user, with mode 600 (or stricter), not a symlink and in a folder only that user can write. Otherwise it refuses (`CuadraMappingInsecure`). If it is missing, it fails (`CuadraMappingMissing`).
  - Only the `[accounts]` table with `id = "id"` (`^[A-Za-z0-9_.:-]{1,64}$`) is accepted; anything else is `CuadraMappingInvalid`, without repeating the value in the message.
  - cuadra's `accounts.external_ref` is not used: cuadra writes accounts only once (`INSERT OR IGNORE`) and a later change would never arrive.
  - An unmapped account goes in without `whisper_account_id` and never matches.
- **`statement_line` event:** `source_id` = cuadra's `transaction_id` and `ts` = local midnight of `date_op`.
  - `data`: `cuadra_account`, `whisper_account_id` (if mapped), `bank`, `amount_minor` (cents, signed, cash flow), `amount_sign`, `currency`, `date_op`, `date_post` and `date_value` (if they are real dates), `statement_id`, `period_start`, `period_end` and `fx` (only if it has an exchange rate, bool).
  - **Never included:** raw or normalized description, merchant, raw text, `bank_ref`, balances, category or fingerprint.
- **Sign:** cuadra stores cash flow (negative = outflow) and, for cards, inverts the bank's native sign with `sign_convention = inverted`.
  - A card (`credito` or `credito_personal`) read with a native PDF template (`pdf_template:` or `pdf_ocr_template:`) and **without** `inverted` keeps the bank's sign (purchase positive) even if it reconciles OK, as cuadra documents.
  - That line goes in with `amount_sign` = `bank_native` and is never used for matching or as coverage. It is fixed in cuadra (set the account to `inverted` and import again).
- **Ids and odd values:** an id outside `^[A-Za-z0-9_.:-]{1,64}$`, a `date_op` that is not a date, a non-integer amount or a currency that is not ISO 4217 make the run fail (`CuadraFormatError`) without repeating the value.
- **Errors:** all are `CuadraError`, with safe messages (reason, counts and path, never ledger values). That is why the CLI does print their detail: `Diego OS run cuadra failed: CuadraLedgerMissing (cuadra ledger not found: … (is the vault mounted?))`.
- **Deletes:** a cuadra rollback DELETES its lines. Here, whatever stops appearing is marked with `deleted_at` and, if it comes back (same file, same ids), it is restored. If more than max(50, 20 %), or all of it, would disappear, it refuses (`SuspiciousDeletion`) and touches nothing. A rollback of the only ingested statement is refused for that same reason.
- **Freshness:** one run every 12 h is expected. The data goes stale after 45 days: statements arrive by hand once a month. Until it runs, it stays `never_run` and the watchdog does not alert.
- **History:** none. As of 2026-12-14 cuadra is not on zephyr (neither the ledger nor the 2026 statements); the adapter is ready for when Diego puts it in the vault.

## tenaz (`aprendizaje`)

- **Transport:** the Mac (`diegos-macbook-air`, 100.100.10.2) pushes a `tenaz-export/1` (.json.gz) over SSH every hour. The Mac side is in `prompts/tenaz-diego-os-export.md`.
- **Receiver:** `diego-os ingest-tenaz` (`src/diego_os/tenaz_ingest.py`) is the key's forced command.
  - It reads stdin (max 50 MB compressed and 400 MB uncompressed, against gzip bombs) and validates the schema.
  - It replies `OK <sha256> <bytes>` or `ERR too_large|bad_gzip|bad_json|bad_schema|io`.
- **Storage:** it saves to `/srv/diego-os/inbox/tenaz/` (inside the LUKS2 vault, 0700/0600): `latest.json.gz` + the last 24 copies.
  - **If the vault is not mounted, it refuses** (`ERR io`) so it never writes to the unencrypted disk.
  - Then it runs the adapter. If the adapter fails, the file is already stored and the next push retries.
- **`tenaz` adapter** (`adapters/tenaz.py`): `tenaz_review`, `tenaz_intrusion`, `tenaz_exam`, `tenaz_band`, `tenaz_writing`, `tenaz_contract` (one per row) and `tenaz_snapshot` (one per local day).
  - Allowlist per type. A text field only goes in if it looks like an enum or id (`^[A-Za-z0-9_.:-]{1,64}$`): `answerText`, writing, notes or card content never go in, even if the Mac sent them by mistake.
  - Rows that disappear are marked with `deleted_at`, only within the exported window, with a max(10, 20 %) brake.
- **Reading:**
  - Diego OS MCP: `query_events` (domain `aprendizaje`) and `get_sleep_vs_tenaz`, unchanged.
  - `diego-os brief-context` → `learning_tenaz`: 7 days against 7, streak, % failed, words mastered, band and the join with sleep.
  - The Alexa briefs say it in the attention part.
- **G7 (waiting for Diego's ok):** when Tenaz prints its public key, ONE line is added to `~/.ssh/authorized_keys` on zephyr:

  ```
  restrict,from="100.100.10.2",command="/home/user/proyectos/diego-os/.venv/bin/diego-os ingest-tenaz" ssh-ed25519 AAAA… diego-os-tenaz
  ```

  - `restrict` removes the pty, forwards, the agent and X11.
  - `from=` accepts only the Mac's Tailscale IP.
  - `command=` ignores whatever the client asks for.
  - To revoke, delete the line.

## oralb (`salud`)

- **Reads:** `~/.local/share/oralb-kpis/oralb-kpis.db` → `normalized_sessions`, with `mode=ro` (`DIEGO_OS_ORALB_DB` changes the path). It is written by `oralb-kpis`, which syncs the Oral-B cloud and rewrites the last 7 days.
  - It does not read `raw_observations` (raw payload with device ids). If the file is missing, the adapter fails.
- **Events:**
  - `brushing_session`: `source_id` = `session_id` and `ts` = start. `start_local`, `guided` and, if present, `duration_seconds` and `mode`. Only on guided sessions: `coverage_pct`, `zone_seconds`, `pressure_events`, `pressure_seconds` and `pressure_zone_seconds`.
  - `brushing_day`: one per local day with sessions: `sessions`, `guided_sessions`, first and last time and `avg_seconds`. `total_seconds` only if every session has a duration.
- **Guided** = it has coverage or time per zone (the rule from `oralb_kpis.cloud`). The iO Series 6 without iO Sense only measures pressure and coverage in guided sessions: in non-guided ones they do not go in even if the cloud sends them. In a guided session, 0 pressure events is data.
- **Missing ≠ zero:** null, NaN, negatives and 0 s durations are omitted. A session with no values is not emitted and does not count for its day.
- **States:** `partial` and `complete` are valid sessions. An unknown one makes the run fail (`UnknownSessionStatus`).
- **Duplicates:** a session without cloud data that starts ≤ 90 s from one with cloud data is the same brushing seen over BLE: it is not emitted. Today there are no BLE observations.
- **Deletes at the source:** the `oralb-kpis` id is the hash of the grouped observations and changes on reconciliation. Within the window, whatever disappears is marked with `deleted_at`, and if it comes back it is restored. If more than max(5, 20 %), or all of it, would disappear, it refuses (`SuspiciousDeletion`).
- **Window:** 14 days by default (the app uploads sessions late); `--all` rereads everything.
- **Real history:** 227 events: 149 sessions (24 guided) and 78 days, from 2026-08-26 to 2026-12-09.

## kasa_energy (`hogar`)

- **Reads:** `~/.local/share/kasa-energy/energy.sqlite3`, with `mode=ro` (`DIEGO_OS_KASA_DB`). It is written by the collectors in `~/proyectos/kasa-energy`, in Hermes cron:
  - `collect.py`, every 15 min: `readings` (W and the cumulative counter `total_wh` per outlet) and `daily` (Wh from the power strip's own daily counter).
  - `presence.py`, every 5 min from 07:00 to 23:55: `presence` (state, Mac idle minutes and power-off decisions).
  - If the file is missing, it fails. Without the `presence` table, there are no presence or power-off events.
- **Adapter version:** 1.1.0 (adds hourly consumption and the non-derivable presence flag).
- **Events** per local day (`ts` = midnight, `source_id` = the day):
  - `energy_day`: Wh per outlet and in total, `complete` (the day ended) and `final` (EACH outlet's counter is final).
    - Final per outlet: it was read after the day ended, or it is 0 Wh and THAT same outlet has a valid reading in `readings` in the same month after the day ended (if its emeter failed for the rest of the day or crossed the month boundary before recovering, the 0 stays `not_final`). A counter with consumption last read before its day ended is not final.
    - `updated_at` only goes in while the collector has not yet read the finished day: the collector rewrites the month every 15 min and, if it always went in, every run would update every day.
    - The last day of each month is never `final`: the collector only requests the current month.
    - **Outlet renamed, swapped or reused** (`stale_outlets`): `daily` is keyed by (day, alias). A row for a retired alias (no longer in the latest `readings` run) on a day rewritten after its last write, or a row > 0 that is more than 20 min behind that day's latest run (alias swap or reuse) —except normal HS300 FIFO aging (≥ 5 later days with consumption in the same month updated after midnight)—, does not go into `outlets_wh`, goes into `stale_outlets` and the day loses `total_wh` and `final`. To clear it, fix the old rows in the kasa-energy database (Diego OS never writes there) and run `kasa_energy` again.
    - **Duplicate alias** (`ambiguous_outlets`): if two outlets share an alias in the same `readings` run (collision on `PK(day, alias)`), that alias is excluded from `outlets_wh`, goes into `ambiguous_outlets` and the day loses `total_wh` and `final`; its ambiguous runs do not count in `device_on_hours` or in the hourly deltas either.
    - **Invalid alias** (`invalid_outlets`): an alias that fails validation (e.g. `TV & Luz`, `/`, emoji) never comes out, but it is not dropped either: it counts in `invalid_outlets` and the day has no `total_wh`.
  - `device_on_hours`: hours in use for Monitor (>10 W), Bocinas (>9.5 W) and Mac (>15 W), the same thresholds as the brief. Each 15-min slot above the threshold = 0.25 h. It includes `samples`, `expected_samples` (96) and `coverage`. It is the state of a device, not presence.
  - `desk_presence_day`: hours per state (`desk`, `room`, `none`, `unknown`), modes seen and 5-min samples. See "Presence not derivable".
  - `auto_off`: one per automatic decision (`ts` = the row, `source_id` = `ts|outlet|action`): outlet, action, error class and mode. Only outlets that exist in `daily`.
- **Hourly consumption** (`desk_power_hour`; `ts` = start of the local hour, `source_id` = that start with offset, e.g. `2026-12-14T13:00-06:00`):
  - **Method:** Wh per outlet = `total_wh` of the final boundary run − `total_wh` of the initial one. It is the HS300's cumulative counter (1 Wh resolution), so the value is exact, not an average of watts. It matches the power strip's own daily counter (verified: days with all 96 readings, ±8 Wh due to boundary offset).
  - **Boundary** of an instant B = the first collector run with at least one valid reading in [B, B + 450 s). The tolerance (7.5 min, half the cadence) absorbs the :00:31 run and those that arrive 1-4 min late; a run at 14:07:30 or later is no longer the 14:00 boundary. The windows of two consecutive boundaries never overlap.
  - **Valid** = voltage > 0 and `total_wh` finite and not negative. An outlet whose reading failed in the boundary run has no value at that boundary (no other run is searched). More than one row with the same alias in a run: ambiguous, missing.
  - **Never interpolated.** If a boundary is missing, the two hours it touches have no event (gap). If the counter goes down between the two boundaries (power strip reset), the outlet is omitted and recorded in `counter_reset`. If two outlets swap aliases mid-hour (or an outlet jumps > 2000 W sustained), both are excluded from `desk_wh`/`quarter_wh`/`max_w`/`desk_total_wh` and recorded in `alias_swap`. An hour with no value and no `alias_swap` has no event. The current hour does not come out until its final boundary exists, so an emitted hour no longer changes.
  - **Data:** `desk_wh` (per outlet), `desk_total_wh`, `echo_wh`, `from` and `to` (the real boundary runs), `samples` out of `expected_samples` (quarters with a run, out of 4), `max_w` (the highest measured per outlet in the hour; `echo_max_w` separately), `quarter_wh` (15-min differences with the same boundary rule; null = gap; `echo_quarter_wh` separately), `counter_reset` / `alias_swap` (only if it happened) and `resolution_wh: 1`. Provenance: `{"origin": "kasa-energy", "table": "readings", "method": "total_wh counter delta", "boundary_tolerance_s": 450}`.
  - **Echo:** the "Alexa" outlet is the Echo (`ECHO_OUTLETS` in `adapters/kasa_energy.py`, the same list the gateway's `kasa.*` uses; kasa-energy's switch.py protects the same alias). It goes into `echo_wh` and never into `desk_total_wh`. If it was not measured, `echo_wh` does not appear (never 0); a measured 0 does go in. If Diego renames that outlet in the Kasa app, `ECHO_OUTLETS` has to change: otherwise it would count as desk.
  - **Total:** `desk_total_wh` is only written if every desk outlet that appears in both boundary runs (valid, with a failed reading or with an invalid alias) has a value. A partial sum is never presented as a total. An invalid alias never comes out: it counts in `invalid_outlets`. "Plug 6" (unknown load, 0 Wh measured) counts as desk.
  - **Collector gaps** (`desk_power_gap`, `ts` = the initial boundary, `source_id` = `from|to`): when one or more boundaries are missing between two good ones, it stores the exact Wh between those two runs (`start`, `end`, `hours`, the same energy fields and `counter_reset`) with `attributable_to_hours: false`: the energy is exact, but it cannot be split across the hours of the gap. Hours and gaps together cover the whole measured span, with no overlap.
  - **Volume:** ~24 events per day (~8.8 thousand per year). From 2026-12-03 21:00 to 2026-12-14 20:00 there are 263 hours: 215 exact and 48 in 7 gaps (checked read-only against the real database; not ingested yet).
  - **Assumption:** the collector writes in order (a single process with flock) and never backfills. A boundary that appeared after a later one would leave an old `desk_power_gap` overlapping new hours; it is not deleted automatically.
- **Presence not derivable:** since 2026-11-25 `presence.py` cannot read the Mac's idle minutes (`tivra_context.py` points at the Mac's old MCP, which refuses connections; `tivra-server` on zephyr only exposes `/v2`, with no read API). That is why all presence comes out `unknown` and there are no power-off decisions.
  - If every sample of a day is `unknown` and none has `mac_idle_min`, `desk_presence_day` carries `derivable: false` and `reason: "mac_activity_unavailable"`: it is unknown, not "absent". The gateway's `kasa.day` does the same (`presence_derivable: false`, `presence_reason`) and `get_desk_energy` reports it in `presence`.
  - Power does not indicate presence (a monitor that is on does not say whether someone is there): it is not inferred from watts. The real fix is upstream: a read-only MCP in `tivra-server` with its token in 1Password (`op://`).
- **Missing ≠ zero:** no readings means no event; an outlet without a value is omitted; a measured 0 Wh does go in. A reading without voltage (the emeter did not respond and the collector wrote 0 W) is missing, not "off". A collector gap shows in `coverage` and, per hour, as an hour without an event.
- **Deletes:** none. The collector pruning old readings is not a delete at the source.
- **Window:** 7 days by default; `--all` rereads everything. The current day is updated on every run by `data_hash`; finished hours do not change (a second run gives 0 inserted and 0 updated). It reads readings from one day before the window, so the first hour of the first day comes out complete; an hour or a gap counts for the local day it starts in.
- **Real history:** 33 events, from 2026-12-03 to 2026-12-13: 11 of each daily type and 0 `auto_off` (the decision lists come back empty). So far all presence is `unknown`.

### `get_desk_energy` (native tool)

- **What it is:** desk consumption over the events above, through Postgres with `dos_reader` (parameterized SQL). It is published over stdio (Hermes) and on the claude.ai remote like any native tool. It is called "energy" and not "power" because `power` is a write token in the gateway policy (`poweroff`, `power_on`) and no published name may look like a write.
- **Arguments:** `since`, optional `until` and `resolution`.
  - `since`/`until`: `YYYY-MM-DD` (full local days; `until` included) or `YYYY-MM-DDTHH:MM` (Mexico City local time; `until` excluded). Nothing else: no seconds and no offsets. Without `until`, up to now (the current hour comes out `pending`).
  - `resolution`: `hour` (max 31 days), `quarter` (max 3 days; comes from `quarter_wh`) or `day` (max 366 days; comes from `energy_day`, the power strip's daily counter, with `hours_measured`; it is only a total if the day is `complete` and `final`).
  - Clear errors: `since` after `until`, range too long, unknown resolution or format.
- **Rows:** `start`, `end`, `status`, `desk_total_wh`, `echo_wh`, `desk_wh` and, per hour, `samples` (and `counter_reset` / `alias_swap` if it happened). `status`:
  - `ok`: there is an event. Per hour, `desk_total_wh` is null if any outlet is missing or one has an invalid alias (`invalid_outlets`).
  - `partial`: per hour or quarter if there was an `alias_swap` (`desk_total_wh`, `echo_wh` and `desk_wh` null); per day if `energy_day` is not a total: `reason` = `in_progress` (the day has not ended), `not_final` (some counter was not reread after the day ended: last day of the month, collector or emeter down at the day change), `stale_outlets` (outlet renamed/swapped) or `ambiguous_outlets` (duplicate alias). `desk_total_wh`, `echo_wh` and `desk_wh` are null; `desk_wh_lower_bound` and `echo_wh_lower_bound` are lower bounds only (the day's counter only grows).
  - `gap`: there is no event and a good adapter run already read that span (its window covers it): the collector did not measure. Values null, never zeros or averages.
  - `not_ingested`: there is no event, it is before `ingested_through`, but no adapter run read that span (outside the 7-day window, or before the event type existed). It says nothing about the collector. Fix it with `diego-os run kasa_energy --all`.
  - `pending`: after `ingested_through` (the last good adapter run minus the tolerance, by the hour): not read yet. It is not a gap.
- **Coverage** (`gap` vs `not_ingested`): the union of the windows (`window_from`/`window_to`; null = `--all`) of the `ok` runs of `kasa_energy` in `adapter_runs`, each one up to its `finished_at` minus 450 s. `adapter_runs` does not store the version: a run counts for hours only if it finished after the first `ingested_at` of a `desk_power_hour`/`desk_power_gap` (the first 1.1.0 run); for days, after the first `energy_day`. The two 1.1.0 `--all` runs on 2026-12-14 cover everything up to that time.
- **Totals:** only over `ok` rows (`desk_total_wh` only from those that have it), with `hours_ok`, `hours_partial`, `hours_gap`, `hours_not_ingested`, `hours_pending`, `hours_with_desk_total` and `hours_with_echo` (`quarters_*` or `days_*` depending on the resolution). With no data, null.
- **`gap_spans`** (per hour and quarter): the `desk_power_gap` events that touch the range, with `attributable_to_hours: false`.
- **Also:** `echo_outlet: "Alexa"`, `method` and `presence` (`{"status": "not_derivable", "reason": "mac_activity_unavailable"}` while Tivra does not respond).
- **Timeline:** `get_timeline` (and therefore `get_day_full` and `GET /api/timeline`) no longer lists the ~24 hours of the day one by one: it returns `desk_power: {"desk_power_hours": n, "see": "get_desk_energy"}` (and `desk_power_gaps` if there were any). They are still available with `query_events type=desk_power_hour`.
- **Privacy:** hourly consumption reveals when Diego is at the desk or at home, and like every native tool it is also published on the claude.ai remote (there is no per-native allowlist).

## smart_wake, bedroom_ops, hidro (`rutina`)

- **Reads:** Hermes' JSON ledgers, read only. Only `YYYY-MM-DD.json` files (max 2 MB), at most one event per file and `source_id` = the file's date. They are three sources so the watchdog sees each one:

  | Source | Folder | Event | `ts` |
  |---|---|---|---|
  | `smart_wake` | `~/.hermes/state/smart-wake/days/` | `wake` | planned alarm time, the original one if there was a snooze (or midnight) |
  | `bedroom_ops` | `~/.hermes/state/bedroom-ops/nights/` | `bedroom_night` | planned bedtime (or the night's midnight) |
  | `hidro` | `~/.hermes/state/hidro/` | `hidro_morning` | first pump start (or midnight) |

  - It never opens `config.json` (it has the `device_id`), `confirm.token`, the QR, `temporary-mode` or `days-off.json` (it has a free-text note).
- **`wake`:** planned and final time, snoozes, day off, reason, `confirmed_at` and `confirmation_method`, voice attempts per state, native alarm, missing-alarm warning and volume restore.
  - `minutes_to_confirm`: from the active alarm to the confirmation; negative = before it rang. Only with the bathroom QR or the challenge: a cancellation or a skip over WhatsApp does not measure getting up.
- **`bedroom_night`:** plan (bedtime, routine start, wake-up and where each time came from), start attempts, AC (before, result, setpoint, target and power-off), humidifier and the desk power strip (monitor and speakers).
  - `wake_date` is the key for joining with `sleep_session.wake_date`, and `get_timeline` puts the night on the day you wake up. To group by night use `evening` (= `source_id`), not `local_date`.
- **`hidro_morning`:** whether it was an office day and how that was known, requested and successful starts, error codes, first and last start, power-off and `state_read_fail_streak` (failure streak at the last check, not the morning's total).
- **Privacy:** per-field allowlist. A text field only goes in if it looks like an enum (`^[A-Za-z0-9_.:-]{1,64}$`) and errors are reduced to their code (`NOT_CONFIRMED:{…}` → `NOT_CONFIRMED`). Never `log[]`, calendar titles or `snoozes[].by`.
- **Missing ≠ zero:** whatever is missing, null or `[]` is not written; a file with no values produces no event. The error of an earlier attempt is not stored if the final result was good.
- **Unreadable:** a broken JSON is skipped and counted (`skipped_files`). If every file in the window is broken, it fails (`LedgerUnreadable`). If the folder is missing, it also fails (`FileNotFoundError`).
- **Deletes:** none. Hermes prunes the ledgers by retention and that is not a delete. Today's file still changes and is updated by `data_hash`.
- **Window:** 30 days by default by file date; `--all` rereads everything.
- **Real history:** `smart_wake` 54 days, 53 weekdays and 1 Sunday (2026-09-28 to 2026-12-11); `bedroom_ops` 40 nights (2026-11-03 to 2026-12-12); `hidro` 6 days (since 2026-12-08).

## career_ops (`carrera`)

- **Reads (read only, no locks taken and no writes):** `~/proyectos/career-ops/data/applications.md` (`DIEGO_OS_CAREER_OPS_TRACKER`, max 5 MB), the table `# | Date | Company | Role | Score | Status | PDF | Report | Notes`, with columns located by header.
  - Optional: `data/status-log.tsv`. Only `#`, date, from and to; the note, never.
  - Optional: `data/staged/*.json`. Only `reportPath`, `company`, `role`, `ats`, `appliedAt` and the requisition and Eightfold ids. Never `fields`, answers, notices or the CV.
- **Notes do not go in:** they are free text from agents and talk about the CV. Only facts extracted by strict regex come out, if their clause does not negate them or point to another row:
  - application date and time, only if the status, the log or the JSON confirm the application was sent;
  - rejection date, only with status Rejected;
  - requisition, job id and portal (fixed enum).
- **Status:** canonical id from `states.yml` (evaluated, applied, responded, interview, offer, rejected, discarded, skip, hired), with the aliases and rules from `normalize-statuses.mjs`. `status_label` only if it is exactly an alias.
- **Events:**
  - `application`, one per row: `source_id` = `#` and `ts` = local midnight of `Date` (evaluation day). Company (≤ 80) and role (≤ 120) without markdown, URLs or emails; score, status, PDF, report, requisition, job id, portal, `applied_date`/`applied_time`/`applied_source`, `rejected_date` and `staged`.
  - `status_change` (in `reconcile`): when the status differs from the last one recorded; the first time it records the current one (`first_sighting`). `source_id` = `#:seq:status`.
    - `ts` = the best known date and `date_source` says which: notes or JSON, log, tracker or `observed` (the run day). Within one application it never goes backwards.
    - Once written, it is never rewritten.
- **Missing ≠ zero:** company `?`, score `N/A` or an unknown status are omitted. `staged` is omitted if it cannot be decided.
- **Robustness:** malformed rows are skipped and counted. With no rows it fails (`EmptyTracker`); with no header, or with more than max(5, 20 %) bad rows, it fails (`TrackerFormatError`).
- **Window:** everything by default. `--days N` only limits the `application` events; the `status_change` events are computed over all rows.
- **Deletes:** none. If career-ops' `dedup-tracker.mjs` removes a duplicate row, its events keep the last status seen.
- **Real history:** 163 `application` and 163 `status_change` in the first run.

## linkedin (`social`)

- **Reads:** `~/linkedin/metrics/days/<YYYY-MM-DD>/kpi.json` (max 1 MB), read only. It is written by the LinkedIn Director's `scripts/kpi_daily.py` three times for day D: at the open of D (07:30), at the close of D (23:15) and at the open of D+1 (07:30, with the full day).
  - It never opens `plan.*`, `notes.md`, `ticks.jsonl`, `operator_reports.jsonl`, `close.md`, `brief-*.txt` or the Director's logs: they are free text.
  - `metrics/daily/HISTORY.jsonl` (since 2026-08-10) is ignored: it only has rolling 7 and 28-day windows, and turning them into daily values would be inventing them.
  - If the `days/` folder is missing, the adapter fails (the error only names the folder, not the full path).
- **`linkedin_day` event**, one per day: `source_id` = the date and `ts` = local midnight.
  - `interactions` (replies and reactions received on comments; reactions, comments and shares on posts) and `impressions`: the growth attributed to the day, interpolating between each artifact's snapshots. It starts at 0 on publishing and stays flat after the last snapshot: growth is not invented.
  - **A 0 in `interactions` or `impressions` only goes in if it is a measurement:** the day is closed (`partial_day` = false) and some artifact <7 days old had a snapshot in the 24 h up to the cutoff (`artifacts_7d − unmeasured − stale_24h > 0`). Otherwise kpi_daily.py left the series flat and that 0 means "nobody measured": it is omitted, along with its ratio against the target. A positive value does go in (something was measured); if there was a blind spot, `coverage` says so.
  - `messages_inbound` (incoming DMs handled) and `messages_inbound_people` (how many people, never who).
  - Profile, only if the reading was taken that same day (local time of `measured_at`): `followers`, `search_appearances_card_level` and `profile_viewers_card_level`, with `profile_measured_at` and `profile_measured_today` = true. If the profile was not read that day, only `profile_measured_today` = false goes in: kpi_daily.py carries the previous reading forward, but that level belongs to another day and is already in that day's own event.
  - **Profile viewers = the LEVEL of a rolling LinkedIn card, not a daily count.** According to kpi_daily.py, the card is the 90-day total. `profile_viewers_card_change_1d` and `_7d` are its change (what kpi_daily.py calls the day's and the 7-day `profile_viewers`). With no reading that day, there are no changes.
  - `output`: what was done that day (`comments_sent`, `thread_replies`, `posts_published`, `dms_sent`, `invites_sent`, `catchup_actions`). They are counts: 0 is data.
  - `targets`: numeric targets from the day's plan (a target of 0 is a target; they go in even if their KPI does not). `target_ratios` only when they exist and their KPI went in.
  - `coverage`: `artifacts_7d`, `unmeasured` (artifacts <7 days old with no snapshot at all) and `stale_24h` (no snapshot in the last 24 h: their growth stayed flat). Both are a blind spot that undercounts impressions and interactions, never a zero.
  - `generated_at` and `partial_day` (the file was generated before the local midnight that closes the day).
- **Privacy:** `unmeasured_slugs` (they name people and posts), `alerts`, `method`, `rolling_7d` and `output_7d` never go in. The card's window label is free text written by agents: it would only go in as `profile_viewers_card_window` if it had the shape of a window (`^\d{1,3}d$`, e.g. `90d`). Numeric fields only accept numbers: a text, a list or an object (e.g. names in `messages_detail.people`) is omitted.
- **Missing ≠ zero:** null, NaN, inf, negative or decimal counts and odd types are omitted. A file with no values produces no event.
- **Unreadable:** a `kpi.json` that is missing, broken, larger than 1 MB or with a `date` from another day is skipped and counted (`missing_days`, `malformed_days`). If none in the window can be read, it fails (`LinkedinUnreadable`).
- **Regeneration:** each Director regeneration updates the same event by `data_hash` and `ts` does not move. The day is closed with the next morning's run (`partial_day` = false). The Director does not regenerate it again: snapshots that arrive later are not reattributed to that day.
- **Deletes:** none. A folder disappearing is not a delete at the source.
- **Window:** 14 days by default by folder date (future dates are not read); `--all` rereads everything.
- **Real history (dry run 2026-12-13):** 35 days, from 2026-11-09 to 2026-12-13, none missing or unreadable.
  - 2 days without `interactions` or `impressions`: a closed day with no artifact <7 days old measured (2026-12-08) and today's 07:30 partial.
  - 12 closed days keep `interactions` = 0 as a real measurement.
  - 2 days with no profile reading that same day (no profile values) and 2 without targets.
  - The window label never goes in.

## whatsapp_bot (`social`)

- **Reads:** `~/.t3/projects/whatsapp-manager/data/ledger.jsonl` (or `DIEGO_OS_WHATSAPP_BOT_LEDGER`), opened in `rb` mode. It never writes, locks or renames anything.
  - It is the append-only log of the bot daemon (`bridge/src/store.js`, `ledger()`): one JSON line per action, `{"at": <toISOString(), UTC with Z>, "event": <name>, ...}`.
  - It splits only on `\n`, like `readJSONL`, because messages can contain U+2028.
- **COUNTS only.** From each line only these are used:
  - `at`;
  - `event`, against a closed list with the 32 names that `engine.js` passes to `store.ledger()`;
  - the value of `decision` (brain enum);
  - the length of `messages`;
  - the value of `key`, which lives only in memory to count distinct chats and is never written.
- **Never included:** messages, drafts, `why`, notes, corrections, categories, gates, names, phone numbers, chat keys, groups or sticker ids. Not even as a per-person count.
- **`whatsapp_bot_day` event:** one per local day with at least one readable line. `source_id` = the day and `ts` = local midnight.
  - `lines`: readable lines of the day.
  - `events`: count per name in the list. A name outside the list (a new bot event or anything else) is only counted, in `events_other`; it never comes out as is.
  - `sent_auto`: turns the bot sent on its own (`auto_sent`, `initiative_sent`, `goodnight_sent`, `goodmorning_sent`).
  - `sent_auto_messages`: text messages in those turns, without stickers. Omitted if any of those lines lacks the list. A turn aborted halfway (`auto_aborted`) does not count even if some message went out: the ledger does not say how many.
  - `sent_approved`: drafts that Diego approved (`draft_approved`) or corrected (`draft_edited`) and that went out.
  - `sent_on_request`: `send_once` (`wam send`: Diego's text, no brain). It does not count as automatic.
  - `drafts_created`, `drafts_approved`, `drafts_edited`, `drafts_rejected` and `drafts_superseded` (Diego replied himself).
  - `skips`: the bot did not reply because Diego was typing in that chat.
  - `decisions`: per value (`reply`/`hold`/`ignore`/`error`; any other value goes to `other`). Only from `decision` lines, that is, from incoming messages. Initiative and greetings show in `events`.
  - `conversations`: distinct chats the bot handled that day (decision, draft, send or abort, wait, `skip`, `reply_now`, initiative, greeting). Transcriptions and media seen (they run in any chat, including what Diego sends), memory and `send_once` do not count. Only the number; the keys never come out. Omitted if one of those lines has no text key (`goodmorning_skipped` outside hours belongs to no chat). The same contact can count twice on the day the bot learns that its `lid:` is its `pn:`.
  - `unreadable_lines`: only appears if there are unreadable lines that may belong to that day (see below). If it appears, the day's totals are a minimum.
  - `complete`: the day has ended. Today keeps growing and is updated by `data_hash`.
- **Measured zeros:** without `unreadable_lines`, the day's totals are real zeros, because the ledger records everything the bot did. It does not say whether the daemon was down; the bot's loop sees that in `health.json`.
- **Unreadable:** broken JSON, non-object, no text `event`, no `at` with a zone, or a line over 1 MiB.
  - They are skipped and counted in `skipped_lines` (in the adapter).
  - The ledger is in order: each unreadable line is added to `unreadable_lines` for the day of the previous readable line and of the next one (if they fall on different days, it counts in both).
  - A tail with no newline is an append in progress: it is read on the next run.
  - It fails (`LedgerUnreadable`) if there are lines but none can be read, or if the last 3 complete lines are unreadable (the format changed), with or without a window. A crash mid-write leaves a single broken line: it is flagged on its days and does not fail.
- **Empty file:** no events and no error. The watchdog alerts after 96 h with no new data.
- **Missing file:** fails (`FileNotFoundError`).
- **No soft deletes:** rotating or pruning the ledger is not a delete at the source.
- **Window:** 30 days by default; `--all` rereads everything; `days` < 1 is an error. The whole file is always read (it weighs ~165 KB per month). The filter is by local day.
- **History:** since 2026-11-11; 1016 lines over 33 days as of 2026-12-13, none unreadable.

## tivra (`atencion`)

- **What it is:** Tivra (Mac + Pixel phone) attention data. The live reads (dashboard Attention page, Overview card, briefs, claude.ai remote) go through the gateway (`11-gateway.md`); since 2026-12-21 a **daily history adapter** also stores aggregates in Postgres (`0007_tivra_source.sql` turned the `sources` row on; `0003` had it disabled).
- **Adapter** (`src/diego_os/adapters/tivra.py`, in the 05:50 and 20:50 sync job, `deploy/hermes/diego_os_sync.py`): reads the dashboard API on loopback (`/os/api/live/tivra_day` and `tivra_adherence_day`, the owner token) and writes **one `attention_day` event per local day** (`source_id` = the day, `ts` = local midnight). It holds no Tivra token and no gateway: the API already owns the gateway, the sealed audit log and the quotas. Default window 3 days (today's partial day is rewritten each run); `diego-os run tivra --days 40` backfills (the API refuses older days; a day costs about 30 s the first time). It runs under `landlock_exec.py` (`--connect-tcp 15432,18794,18890`: Postgres, the API and 1Password Connect; no 443, no bind) plus `--confine-fs`. The owner token is read per run and is in `NEVER_SHARED` (never in the shared tmpfs cache). Before every request the adapter checks (`secrets.loopback_listener_owned`) that port 18794 is held by this uid, so a process that grabs the port while the API restarts never receives the owner bearer; if the check fails the day fails (closed).
- **Stored (aggregates only):** `screen_minutes` (any device, overlap counted once), `minutes_by_device`, `minutes_by_hour` (24), `minutes_by_category` (Tivra's words), `verdict_minutes` (Tivra's per-minute verdicts), `adherence_pct` and `coverage_pct`, `plan_blocks` (category, start/end, on/off-plan and no-data minutes), `first_activity_ts`, `last_activity_ts`, `mirror_through_ts`, `complete`.
- **Never stored:** app names, domains, titles, URLs, spans or minute rows. Those stay in Tivra and are read live. The history is readable by Hermes and by the claude.ai remote (`query_events`), so it holds only what would be acceptable there.
- **Family:** the family door never sees the history: the events and timeline queries exclude it in SQL for the family role (so even `next_cursor` says nothing), and `family.py` drops every JSON object with `domain` = `atencion` or `source` = `tivra`, and any key or list item with those words, in every response (events, the day timeline, the sources list).
- **Words, not text:** category and verdict keys must be lowercase `[a-z0-9_]` words of at most 30 characters and device keys one of `mac`, `phone`, `other`; anything else (a host, a title, a path) is dropped, not cleaned.
- **Gaps, not zeros:** a day Tivra answers with `locked`, `no_derived_data` or `paused` emits no event (a later run fills it once the Mac has mirrored it). A day the mirror has not reached (`coverage.through_ts` missing or before the day started) is also a gap, and the hours past `through_ts` are `null`, never 0. Adherence with no coverage is absent, never 0 %. A locked Tivra is not a failed run; the watchdog alerts by staleness (36 h). If the API gives no usable answer for any day, the run fails.
- **No deletes:** a day Tivra stops reporting is simply not rewritten.
- **Live path (unchanged):** the gateway reads Tivra 0.3.1 (read-only `/mcp` on `127.0.0.1:4251`, own read tokens; locked on every restart, unlocked from the Mac app; the Mac mirror is on since 2026-12-20). Locked is a gap everywhere, never zero minutes. Never screen text: no titles, URLs, projects or calendars (Tivra's filter, the gateway's `drop_keys`, and a value check); app name and domain (host only) only live, as data, never instructions. The briefs read Tivra only through the gateway.

## uag_canvas (`aprendizaje`)

- **Reads:** the Canvas LMS REST API (`uagonline.instructure.com` by default; closed allowlist `{uag.instructure.com, uagonline.instructure.com}`) through `CanvasReadClient` (`src/diego_os/canvas_client.py`): **GET only**, strict path allowlist (`^/api/v1/courses$` and `^/api/v1/courses/[1-9][0-9]*/assignments$`), query parameter allowlist, no redirects (`CanvasUnexpectedRedirect`), `Link` pagination validated against the same allowlist, a cap of 5 MiB and 50 pages, 1 s between calls and backoff on 403/429.
- **Credentials:** 1Password item `op://Hermes Automation/UAG Canvas` (`credential`, and optional `base_url` and `expires` in `YYYY-MM-DD`). It is read only into memory per run; it is never written to disk or logs and **is never loaded in `diego-os-mcp` or `diego-os-remote`** (there is no `uag__*` namespace).
- **Isolation:** in `deploy/hermes/diego_os_sync.py` it runs as active in `SOURCES` with two Landlock layers: `landlock_exec.py` (`--connect-tcp 443,15432 --bind-tcp none --scope --no-dbus`) from `execve`, and `--confine-fs` preloads the 1Password secrets, shuts down `op daemon` and locks the FS read-only (with no access to the 1Password token) before talking to Canvas.
- **Events emitted:**
  - `uag_deadline` (`<course_id>:<assignment_id>`, `ts = due_at`): `course_id`, `course_label` (≤40, sanitized), `assignment_id`, `title` (≤120, sanitized of HTML/URLs/emails/control characters), `due_at`, `unlock_at`, `lock_at`, `points_possible`, `submission_types`, `grading_type`, `is_quiz`, `workflow_state`, `submitted`, `late`, `missing`, `excused`. Without `due_at` there is no event (it is counted in `without_due_at`).
  - `uag_submission` (`<course_id>:<assignment_id>:<attempt>`, `ts = submitted_at`): only if `submitted_at` is not null; it never invents intermediate attempts.
  - `uag_grade` (`<course_id>:<assignment_id>:<seq>`, append only in `reconcile`, `ts = posted_at`): only **posted** grades (`posted_at` not null) with a finite `score` or `excused=true` (with `excused`, `score` is not stored). A regrade that changes `(score, grade, excused)` adds `seq+1`.
  - `uag_sync_day` (`<local day>`): daily heartbeat with counts (`courses_seen`, `assignments_seen`, `with_due_at`, `without_due_at`, `submitted`, `grades_posted`, `grades_hidden`, `malformed_skipped`, `token_expires_in_days`).
- **Never stored:** assignment descriptions, rubrics, comments, attachments, submission bodies, users, teachers, classmates, peer reviews or `html_url`.
- **Missing ≠ zero:** a hidden grade (`posted_at: null`) stays missing and is counted in `grades_hidden`; `final_score` is never stored. If it has never run (`never_run`), `get_uag_activities` returns `summary: null`.
- **Deletes and `max_ts`:** soft delete (`deleted_at`) only of `uag_deadline` in active courses seen in the run (finished courses untouched), with a `SuspiciousDeletion` brake (> max(5, 20 %)). In `reconcile()`, `stats.max_ts` is capped at `now` so that future submissions do not freeze the freshness alarm.
- **MCP query:** native read-only tool `get_uag_activities` (`dos_reader`, available on Hermes stdio and on the claude.ai remote). It brings together deadlines, submissions and posted grades, with filters by `status`, `kind` (`quiz`/`assignment`), `course`, `days_ahead` and `since`/`until`, plus `unscheduled` for assessments without a deadline.

## agents (`desarrollo`)

- **What it is:** the agents module (`17-agents.md`): agentic usage (Claude Code, Codex, Antigravity, Hermes) and project activity (git, T3 Code). Live reads go through the `usage` / `projects` MCPs; this adapter stores **daily aggregates** in Postgres (`0008_agents_source.sql`, new domain `desarrollo`).
- **Adapter** (`src/diego_os/adapters/agents.py`, in the sync job under `--connect-tcp 15432,18890`): reads ONLY the collector's sanitized snapshots (`~/.local/state/diego-os/agents/usage.json`, `projects.json`): no credentials, no logs, no network. Events per local day: `agent_usage_day` (tokens, API-equivalent cost, messages, sessions, cache hit, split by provider/pool/model/project/surface), `agent_limits_day` (highest used % per limit window) and `dev_day` (commits across repos, T3 runs). Default window 3 days; `--all` the whole snapshot (92 days of usage, 30 of commits).
- **Never stored:** prompts, thread/PR titles, commit subjects, branch names, author logins, tokens, paths.
- **Failure:** a missing or stale (> 3 h) snapshot fails the run, so a stopped collector shows up as `adapter:agents` in the watchdog instead of silent gaps. The family door never sees the domain or the source.
