# Executive briefs with all the data (v2, 2026-11-26)

Diego asked that the Alexa briefs (06:50 morning, 21:10 evening) stop being generic: insights, explicit figures and every domain of his life. He also authorized saying confidential data (balances, debts, merchants, apps) because the brief is private and only plays on his Echo `DIEGO ALEXA`.

## What changed

| Piece | Where it lives | Change |
|---|---|---|
| `life_brief_context.py` (new) | `deploy/hermes/` → `~/.hermes/scripts/` | Gathers full finances, full Mac attention, longitudinal Diego OS, the wake-up and bedtime routine, and Hermes jobs that failed. |
| `alexa_morning_context.py` / `alexa_evening_context.py` | `deploy/hermes/` → `~/.hermes/scripts/` | Replace `financial_kpis_month_to_date` (aggregates only) and `mac_attention_tivra` with `life_previous_day` / `life_today`. `cron_health` was removed (4 KB of noise); now `automation_failures` goes in with only the ones that fail. |
| `diego-os brief-context` (new) | `src/diego_os/brief.py` | Read-only JSON: real sleep and wake times, regularity, 14 days against the previous 14, naps, days since strength or cardio; 30-day spending against the previous 30 by category, merchant and weekday; 6 months. |
| Contracts | `~/proyectos/alexa-mcp-server-secure/docs/alexa-{morning,evening}-brief-cron.md` | Number + comparison + consequence, links between domains, 2-3 actions with a number or date, minimum coverage (money, body, attention, calendar), 1800-2800 characters. |
| Player | `~/proyectos/alexa-mcp-server-secure/scripts/speak_alexa_*` | Up to 2800 characters as **two back-to-back messages** (≤1400 each, cut at the last period that fits) inside ONE Alexa `SerialNode` sequence: a single call, a single receipt. With ≤1400 characters the payload is identical to before. |

## Sources of `life_brief_context.py`

- **Diego Money** (MCP, `mcp:read` token, allowlist of 6 tools that must carry `readOnlyHint: true`, 1.2 s between calls, 9 calls):
  - exact cash flow for the month and its projection;
  - budgets with pace (`exceeded`, `ahead_of_pace`, `spent_with_zero_budget`);
  - balance per account and its 7-day change;
  - liquidity, card debt and loans, AFORE, and Diego Money's official net worth;
  - cards: statement date, payment, due date, usage and `upcoming_payments` for the next 21 days;
  - month spending by category, 6 months, 7-day transactions and the 10 largest of the month, goals.
  - Loans come with a positive balance (what is owed). Diego Money's net worth is not the simple sum of balances, so the brief uses its figure as is.
  - `notes` never come out: they are free text from people and agents.
- **Tivra** (since 2026-12-19, only through the Diego OS gateway: a stdio session with `diego-os-mcp` and the `tivra.*` tools, which read tivra-server's read-only `/mcp` on zephyr; it no longer uses `tivra_context.py` or the Mac's old MCP, and Hermes keeps no Tivra token):
  - first `tivra_health`: locked = `{"status":"unavailable","reason":"locked"}` without asking for anything else;
  - Tivra locked (`locked`) or with no derived data from the Mac (`no_derived_data`): these are server states, so the whole section is a single gap even if only one tool says so;
  - stanza off (`not_published`), withheld by `drop_keys` (`withheld`) or down: gap with that reason in `data_gaps`, never zeros. If the spans fail halfway, `status: "partial"` and no totals;
  - apps with minutes and percentage, and domains (only from `captured_domain`, validated; a URL is never read);
  - minutes per hour, first and last activity;
  - plan blocks with minutes on plan and off plan;
  - adherence today and over 7 days.
  - It drops `seed` and `locked` spans (tivra-server already removes them for the read token; `filtered_spans` counts the ones it removed).
  - Up to 60 pages of 100 spans; if the cap is hit, `spans_truncated: true` (the minutes are a minimum).
  - Tests: `tests/test_life_brief_tivra.py`.
- **Diego OS:** `diego-os brief-context` (`dos_reader` role).
- **Local ledgers:** `state/smart-wake/days/*.json` (minutes from the alarm to the bathroom QR) and `state/bedroom-ops/nights/*.json` (planned bedtime).
- **Hermes:** `cron/jobs.json` (only the enabled jobs that fail).

Each section runs in its own thread and fails on its own (`status: unavailable`). Measured on 2026-11-26: about 15 s and about 30 KB of extra context.

## Verification done

- `pytest`: 83 tests pass, including `tests/test_brief.py` (missing ≠ zero, deletes excluded, hostile text treated as data).
- Player tests in `alexa-mcp-server-secure/scripts/test_speak_alexa_*.py`: cut at a sentence, `SerialNode`, rejection of more than 2800 characters or of text with no period to cut at.
- Real run of both collectors with the Hermes venv: every section `available`.
- Dry run of both players with a 1621-character script: `parts` = [1302, 318].
- **Not tested live:** that Amazon accepts the `SerialNode` sequence of two `Alexa.Speak`. It is the format alexa-remote2 uses and the first brief tests it. If it fails, the ledger stays `uncertain_or_failed`, the receipt watchdog alerts and there is no retry. How to roll back: ask the contract for at most 1400 characters; the single-message payload did not change.

## Integrations that would add more detail

Pending: Tenaz (zephyr side + G7), automatic bank sync, nutrition, water and weight (null in Fitbit), blood pressure (no meter). The brief names them out loud from `data_gaps`. Done: Tivra already includes the Pixel (`by_device`); Oral-B connected on 2026-11-26 (SECRET_HASH fix with `auth_username`, 127 sessions), synced by `oralb_sync.py`.

## Debt trend and gaps for every source (2026-12-13)

### `debt_trend` in `diego-os brief-context`

It comes from the daily `diego_money_balances` snapshots (`finance_history.py`): it uses the most recent snapshot between 30 days before and the brief day. Amounts in MXN pesos; `status` is `available` or `unavailable`.

| Field | What it is |
|---|---|
| `snapshot_date`, `complete` | Day of the snapshot used; `complete: false` = the balance of some debt is missing (unknown, not zero) |
| `total_debt_mxn` | Cards according to the account balance + loans |
| `credit_card_debt_mxn`, `loan_debt_mxn` | The two parts of the total |
| `card_module_used_mxn` | The cards module's `used`, separately: it does not go into the total |
| `change_7d_mxn`, `change_30d_mxn` | Total against the snapshot 7 and 30 days before `snapshot_date`; negative = the debt went down |
| `days_with_snapshot_30d` | Days with a snapshot in the window |
| `cards_not_matching_card_module` | How many cards do not match between the two views (`get_finance_consistency`) |

- **Null, not zero:** a change is null if there is no snapshot exactly 7 (or 30) days before, or if one of the two totals is null; a total is null if there is no known figure at all. With no snapshots: `{"status":"unavailable","reason":"no_snapshots"}`.
- **Short history:** the first snapshot is from 2026-12-13, so both changes are null at the start. With daily snapshots, the 7-day one appears on 2026-12-20 and the 30-day one on 2027-01-12.

### `_data_gaps` with every Diego OS source

- `life_brief_context.py` no longer checks only `fitbit` and `diego_money`: any Diego OS source in `failed` or `stale` comes out by name ("Diego OS is not receiving brushing (Oral-B)"), in the `systems` area, medium priority, with `since` = last success.
- `stale` here is the one from `get_source_status`: the adapter's last success is older than `stale_after`.
- `disabled` (Tivra) and `never_run` (a source that has not run yet) are not gaps. Tenaz keeps its own alert.

### Deployment in Hermes (pending)

- Hermes runs copies in `~/.hermes/scripts/` of `deploy/hermes/life_brief_context.py` and `deploy/hermes/diego_os_sync.py`. On 2026-12-13 both copies are still the old ones: **the new ones still need to be copied.**
- `life_brief_context.py` now also protects `_energy_section` with the same guards as `KasaEnergyAdapter` (`total_wh: null` + `total_wh_reason` if the day is still in progress, has renamed/swapped/duplicate aliases, NULL or `not_final` counters; `hours_in_use` requires voltage > 0 and deduplicates 15-min blocks).
- `debt_trend` already reaches the brief context even with the old copy: it comes from `diego-os brief-context`, which runs from the repo (editable install). What is missing is copying `life_brief_context.py` (`_data_gaps` and `_energy_section`) and `diego_os_sync.py`.
- Until then, the new adapters only run by hand. When they go stale (25 h after their last run), the watchdog will report them as "has not run successfully" (see `08-watchdog.md`).
