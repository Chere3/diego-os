# Monthly health card

- **Code:** `src/diego_os/card.py`
- **Delivery:** Hermes cron `f7e0967dfb59`, day 1 at 19:00, over WhatsApp, with the previous month. It is also stored in the database, where the dashboard (`GET /api/monthly-card/YYYY-MM`) and the MCP (`get_monthly_card`) read it.

## What it measures (decided by Diego)

| Metric | Goal | How it is computed |
|---|---|---|
| Steps | ≥8,000/day | Average of the days **with data**, plus how many days reached 8,000 |
| Wake time | SD ≤30 min | (Sample) standard deviation of the local wake time. Main sleep only (`nap: false`), by `wake_date`. The goal is checked against the rounded number that is shown |
| Cardio | 150–300 min/week | Fitbit **Active Zone Minutes** (decision 2026-11-16): daily average of the days with data × 7. Over 300 is shown as "above the range; it still counts", with no scolding |
| Strength | ≥2 sessions/week | `workout` sessions of type `STRENGTH_TRAINING`/`WEIGHTLIFTING` ÷ days in the month × 7. Needs ≥10 days with the watch on |
| Resting HR | (no goal) | Month average and linear slope over the last 90 days, in bpm per month. Only if there are ≥45 days with data |
| Blood pressure | — | No source yet |

- **Missing ≠ zero:** with fewer than 10 days of data, the metric says "not enough data" and does not compete for the action.
- **Trend:** each metric shows its value for the previous month.

## One action, no score

- **How it is picked:** the unmet goal with the largest relative gap wins. On a tie, the order is strength → cardio → steps → wake time.
- **If everything is on goal**, the action is: "Everything measurable is on goal. Keep it up this month."
- **There is no composite score** and no alarm language.

## Delivered exactly once

- `diego-os card --deliver` computes and stores the card.
- It prints the text only if that month had not been delivered (`monthly_cards.delivered_at`) and marks it in the same transaction. If the job runs again, it sends nothing.
- **Known limit:** if WhatsApp failed after printing, the month is already marked. The error stays in the job's `last_delivery_error`, and it is resent with `diego-os card --month YYYY-MM --print`.

## Commands

```sh
diego-os card --month 2026-10 --print   # computes, stores and prints (does not mark as delivered)
diego-os card                           # previous month, store only
```
