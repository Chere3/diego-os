# Teams (UAG): signing in again

This is only needed when Microsoft revokes the session: you get **"Teams (UAG): Microsoft no longer renews the session
on its own…"** on WhatsApp, or `get_source_status` / `gateway_status` say `teams_session.status = relogin_required`. Typical causes:
a password change, UAG IT closed sessions, a policy asked for MFA again, or ~90 days passed.
Context: [`../14-teams-session.md`](../14-teams-session.md).

## Steps (on zephyr, with a graphical session: Microsoft asks for MFA in a Chrome window)

1. Sign in:

   ```sh
   ~/.local/share/fnm/node-versions/v20.19.6/installation/bin/node ~/proyectos/msteams-mcp/dist/cli.js login
   ```

   - Chrome opens: sign in with your UAG account and complete MFA.
   - At **"Stay signed in?"** choose **Yes**. That is the cookie that lets the session renew on its own
     for weeks; with "No", renewal fails again the next day.
   - If it says "Already authenticated" but the alert is still there, or another account is signed in: repeat with `login --forceNew`
     (it deletes msteams-mcp's browser profile and starts from scratch).

2. Publish the new session to the read-only proxy (nothing needs restarting):

   ```sh
   systemctl --user start teams-session-refresh.service
   ```

3. Check:

   ```sh
   ~/proyectos/diego-os/.venv/bin/python ~/proyectos/diego-os/deploy/teams-ro/session_refresh.py --status
   ```

   It must say `"status": "ok"`, `"needs_relogin": false` and `session_minutes_remaining` > 0. On the next
   watchdog run you get "The Teams (UAG) session is renewing on its own again."

## If it does not get fixed

- `journalctl --user -u teams-session-refresh -n 20`: each run leaves ONE line (`ok …` or `failed <Class> (<code>)`).
  It never prints tokens; look up the code (e.g. `AADSTS50058`, `interaction_required`) as is in the
  Microsoft Entra error documentation.
- `systemctl --user list-timers teams-session-refresh.timer`: the timer must be active (every 30 min).
- Do not run msteams-mcp by hand with another `HOME` and do not copy `session-state.json`: the proxy only reads the copy that the
  refresher publishes (without a refresh token).
