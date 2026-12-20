# Microsoft Teams session (UAG): why it died and how it stays alive

- **Code:** `deploy/teams-ro/session_refresh.py` (launcher), `deploy/teams-ro/session_refresh.mjs` (Node
  helper), `src/diego_os/teams_session.py` (status, report, alert), `deploy/teams-ro/server.py` (read-only proxy).
- **Units:** `teams-session-refresh.service` + `.timer` (every 30 min), `teams-mcp-ro.service` (proxy).
- **Re-login (when Microsoft finally revokes it):** [`setup/teams-relogin.md`](setup/teams-relogin.md).

## Symptom (2026-12-17 → 2026-12-19)

`teams.teams_status` returned `messaging.available=false`, `directApi.available=false`, `session.likelyExpired=true`
almost all the time; right after Diego's login it showed 65-78 min and then never renewed. The gateway kept
saying `attested_read_only: true` (attestation checks the proxy's read-only boundary, not the session), and the
`uag_teams` section of the Hermes brief always said "session expired".

## Evidence (metadata only; no token was printed)

| Fact | Value |
|---|---|
| Diego's interactive login | 2026-12-17 18:51:20Z (cookie `ESTSAUTHPERSISTENT` created at that moment) |
| `expiresOn` of the MSAL refresh token (RT) | **2026-12-18 18:51:20Z = login + exactly 24 h** |
| Last HTTP refresh that worked | 2026-12-18 13:22:57Z (07:22 CST): it rotated the RT but **kept the same expiry** |
| `ESTSAUTHPERSISTENT` (Microsoft SSO) | valid until 2027-03-17 (90 days) |
| Chrome core dumps **inside the `teams-mcp-ro.service` cgroup** | 12-18 16:22, 18:51 (×2), 12-19 08:37, all `SIGTRAP` |
| `session-state.json` written by the "no writes" child | mtime 2026-12-18 07:22 with the proxy running since 12-17 |

Reproduced with an empty profile (no credentials): `chrome --headless` exits with 133 (= 128 + SIGTRAP) under
`landlock_exec.py --bind-tcp none`, and works without that option. `--bind-tcp none` adds a seccomp filter that denies
`listen()` in ALL families, and Chrome needs `listen()` on a UNIX socket (its ProcessSingleton).

## Root cause (three parts)

1. **The Teams RT lives a fixed 24 h.** The Teams web client id (`5e3ce6c0-…`) is a SPA; Microsoft issues SPAs
   fixed-lifetime 24 h refresh tokens that rotation does not extend (new ones inherit the expiry). The msteams-mcp HTTP
   refresh (`token-refresh-http.ts`) can only renew access tokens up to that limit.
2. **After 24 h, msteams-mcp only knows how to renew by opening headless Chrome** (`token-refresh.ts`:
   HTTP → browser with the persistent profile, whose Microsoft SSO cookies do last 90 days). That Chrome was
   launched INSIDE the proxy child, whose sandbox denies `listen()`: Chrome died with SIGTRAP on every attempt.
3. **msteams-mcp only refreshes when a tool is called** (no timer). Between calls nothing was renewed, and the first
   call after 24 h fell into point 2.

Also, the premise "the proxy child does not write" was false: `--hide` only hides paths (it does not restrict writes) and the
unit mounted `~/.teams-mcp-server` read-write; the child rewrote the session and its token cache.

## Fix

### Separate refresher (`teams-session-refresh`, every 30 min, oneshot)

1. Working copy of the canonical session (`~/.teams-mcp-server/session-state.json`) in the unit's private `/tmp`.
2. **RT renewal without a browser**, when it has < 3 h left (once a day): the same silent flow as the
   MSAL iframe in Teams web: `GET /authorize?prompt=none` (redirect `https://teams.microsoft.com/v2/authv2`,
   PKCE) with the `ESTSAUTHPERSISTENT` cookie → code → `POST /token` with `Origin: https://teams.microsoft.com` → new
   24 h RT. The RT and the login cookies that Microsoft rotates (`Set-Cookie`) are saved.
3. **Access token refresh** with msteams-mcp's own `refreshTokensViaHttp('core')` (Substrate, Skype
   Spaces, chatsvcagg and the `skypetoken_asm`): same session format, without reimplementing it.
4. Install with an atomic 0600 replace (temporary `O_EXCL` file in the same folder, fsync, `rename`, folder fsync):
   - the full copy → `~/.teams-mcp-server/session-state.json` (if the canonical one changed during the run, e.g.
     because of a login, nothing is touched: `ConcurrentLogin`);
   - a copy **without the refresh token or Microsoft login cookies** →
     `~/.local/state/diego-os/teams-ro/home/.teams-mcp-server/session-state.json` (the only thing the proxy sees).
5. Status in `~/.local/state/diego-os/teams-session/status.json` (0600): times, error class and short error code,
   `needs_relogin`, egress proxy counts. Never Microsoft tokens, cookies, emails or messages.

Refresher least privilege:

| Part | Network | Files |
|---|---|---|
| Launcher (Python) | Landlock: TCP `connect()` only to 443, no `bind()`/`listen()` (its UNIX socket is already listening before the restriction), no UDP (DNS through nss-resolve, UNIX socket), `--scope`. Its CONNECT proxy only lets through `login.microsoftonline.com:443` and `authsvc.teams.microsoft.com:443`, and only to public IPs (`is_global`: no loopback, LAN or tailnet) | systemd: `ProtectSystem=strict`, `ProtectHome=tmpfs`; it writes only `~/.teams-mcp-server`, `teams-session/`, `teams-ro/` and its private `/tmp`. `/run/user/1000` hidden (no D-Bus, no systemd) |
| Helper (Node) | **No TCP, no UDP, no `listen()`**: its only way out is the launcher's UNIX socket (end-to-end TLS, verified against the real name) | Landlock: reads `/usr`, `/etc`, Node, msteams-mcp and its working copy; writes **only** its two working files |
| Chrome | **Not used** | — |

No listening TCP socket is opened.

### Read-only proxy (`teams-mcp-ro`): child with no writes and no RT

- Landlock with a `--read` list (`/usr`, `/etc`, Node, msteams-mcp and the published copy), `--write` **only** `/dev/null`,
  `--connect-tcp 443`, `--bind-tcp none`, `--no-unix-socket` (no D-Bus, no systemd), `--scope`, `--no-dbus`.
- `HOME=~/.local/state/diego-os/teams-ro/home`; `token-cache.json` there is a symlink to `/dev/null` (msteams-mcp always
  writes that cache; this way it does not need to write anywhere). The unit no longer mounts `~/.teams-mcp-server`.
- No RT and no SSO cookie: the child, which processes third-party messages, only has ~1 h access tokens. If they expire,
  it fails fast (it cannot renew or launch Chrome: `EACCES`) until the refresher's next run.
- `diego-os attest teams` requires this policy (it fails closed if it widens: `--hide` instead of `--read`, another
  `--write`, reading `~/.teams-mcp-server` or 1Password, another port, no `--no-unix-socket`) and that the live
  child's `HOME` is the published copy.

### Visibility and alert

- `gateway_status` → `teams` entry of `remotes` → `session`; `get_source_status` → `teams_session`:
  `status` (`ok` | `warning` | `expired` | `relogin_required` | `refresher_stale` | `unavailable`),
  `session_minutes_remaining`, `last_refresh_at`, `last_refresh_error_class`, `last_refresh_error_code`,
  `needs_relogin`, `refresh_token_minutes_remaining`. **Separate** from `attested_read_only`.
- The remote (claude.ai) reads it through `BindReadOnlyPaths=-%h/.local/state/diego-os/teams-session` in
  `diego-os-remote.service`: until that service is restarted, it shows `unavailable` there.
- Watchdog (`diego-os watchdog`, 09:15 and 21:15): **one** `teams:relogin` alert with the exact steps when the
  refresher concludes `ReloginRequired`/`SessionMissing`/`SessionUnreadable`; another when it is resolved. A network failure
  does not alert.

## How long it lasts now

- Access tokens: renewed every 30 min (they live 60-90 min) → always ≥ ~25 min left.
- Refresh token: renewed once a day with the SSO cookie, without Chrome or interaction.
- Real limit: the `ESTSAUTHPERSISTENT` cookie ("Stay signed in") and UAG policies. The current one expires
  on 2027-03-17; Microsoft reissues it on each renewal (it is saved), but if it does not extend it, Diego will have to sign
  in at most every ~90 days. Sooner if he changes his password, UAG IT revokes sessions, or a conditional
  access policy asks for MFA again. Then the WhatsApp alert arrives.

## Error codes (`last_refresh_error_class`)

| Class | What it means | Alerts? |
|---|---|---|
| `ReloginRequired` | Microsoft does not give silent SSO (`interaction_required`, `login_required`, `invalid_grant`…) and the RT no longer works | Yes |
| `SessionMissing` / `SessionUnreadable` | There is no canonical session or it cannot be decrypted (another machine, damaged file) | Yes |
| `NetworkError` / `Timeout` | Network failure (retried once in the same run and in the next one) | No |
| `UpstreamError` | Microsoft answered something unexpected (5xx, no code, invalid JSON) | No |
| `ConcurrentLogin` / `Busy` | A login or another run at the same time: nothing is touched | No |
| `EgressRefused` / `SandboxError` / `HelperFailed` / `InstallError` | Failure of the refresher itself (fails closed) | No (shows as `refresher_stale`/`expired`) |

## Residual risks (honest)

- Landlock filters by **port**, not by host: if the launcher (own code, small) were compromised, it could
  connect to any IP on 443. The host list lives in its CONNECT proxy.
- The silent flow is MSAL's flow done by hand: if Microsoft changes the Teams redirect URI, requires browser
  signals (token protection, managed device) or UAG sets a sign-in frequency policy,
  renewal fails closed → `ReloginRequired` → alert.
- The proxy child keeps UDP (DNS through `127.0.0.53`; without UNIX sockets there is no nss-resolve). It already had it before.
- `msteams login` (upstream) writes the canonical file without `rename`; the refresher does not overwrite it if it changed during its run.
