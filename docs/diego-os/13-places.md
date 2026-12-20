# Places: end-to-end encrypted location history

- **Date:** 2026-12-18
- **Status:** deployed on zephyr (`diego-os-location.service`, routes `/os/api/location/*`, the **Places** dashboard view). Live since 2026-12-19: `/os/ingest` published on the tailnet only, and the Pixel (OwnTracks, encrypted HTTP) sending points. On disk there is only `{r, d, c}`, with `c` = secretbox. Optional, still pending: import Google Timeline, and capture from the Mac (Tivra).
- **Diego's request:** "location history like Google, but better", with a heat map of places and a timeline on the dashboard, "security first".
- **Follows:** `02-location.md` (v0.1: exercise routes encrypted with `age`).

## What makes it better than Google Timeline

| | Google Timeline (2026) | Places |
|---|---|---|
| Where it lives | Only on the phone (since 2024-2025); lost with the phone if there is no Google encrypted backup | On zephyr (LUKS volume) and in the daily backup, **always encrypted** |
| Who can read it | Google (before); today the phone | **Only whoever has the Places key**: not zephyr, not an agent, not someone who steals the disk or the backup |
| Desktop | No longer exists | Dashboard `/os/#/places` in any of Diego's browsers |
| Heat map | No | Yes: by **time spent** (not only by points), with hour and weekday filters |
| Places | Google's names | Your own labels, **encrypted like the points**; typical hour and days for each place |
| Gaps | Filled with inferences | Explicit "No data": absent ≠ zero |
| Base map | Google Maps (tells Google what you look at) | **Local** OpenStreetMap (Protomaps on zephyr): no tile is requested from third parties |
| Old history | Exportable | Imported (Timeline.json, Records.json, Semantic Location History) **encrypted in the browser** |

## Sources considered

| Source | Decision | Why |
|---|---|---|
| **OwnTracks** (Android, open source), HTTP mode with *payload encryption* | **Chosen** for live points | Encrypts on the phone with libsodium `secretbox` (XSalsa20-Poly1305) and a key zephyr never has. Talks to zephyr over the tailnet. No third-party accounts |
| **Google Timeline** (export from the phone) and old Takeout | **Chosen** for history | No API: exported by hand and imported in the browser, which encrypts per month and uploads only ciphertext |
| **Life360** | **Rejected** | No official API (it stopped supporting automations). The community integration (`pnbruckner/ha-life360`) is unofficial, breaks, needs the Life360 session stored on zephyr, and gives presence, not history. Also, points pass in the clear through the Life360 cloud and would reach zephyr in the clear: that breaks the main rule |
| **Tivra** (Mac) | **Optional, later** | Tivra does not capture location today and its code lives on the Mac. The Mac is almost always in the same place as the phone, so it adds little. If wanted, the task is in `prompts/tivra-location-capture.md`: Tivra sends points **in the same encrypted OwnTracks format** and nothing changes on zephyr |
| Google Health GPS routes (`02-location.md`) | Kept separate | They are encrypted with `age` to an SSH key (`Diego OS Location`) the browser does not handle. They could be imported later by decrypting them on the Mac |

## Design

```
Pixel (OwnTracks) ──encrypts with the key──▶ HTTPS tailnet /os/ingest/owntracks ──▶ diego-os-location (127.0.0.1:18795)
                                                                                    │ only appends ciphertext
browser (Places) ──encrypts imports/labels──▶ /os/ingest/blob/*  ──────────────────▶ /srv/diego-os/location (LUKS)
        ▲                                                                           │
        └── decrypts in memory ◀── /os/api/location/* (diego-os-api, owner role only) ◀┘
```

### The Places key
- An ASCII string of 24 to 32 characters. The page generates one of 32 (`[A-Za-z0-9]`, ~190 bits) with `crypto.getRandomValues`.
- It lives in the 1Password **Personal** vault (item "Diego OS Lugares"), in OwnTracks ("Encryption key") and, while unlocked, in the tab's memory.
- Never on zephyr, in `localStorage`, in the URL or in the API. zephyr's service account and Connect cannot read the Personal vault.
- Key bytes: the string's bytes, padded with zeros up to 32 (what OwnTracks does; checked against libsodium with PyNaCl).
- Format of each message: `nonce(24) || secretbox`. For imports and labels the content is gzip-compressed JSON.
- **If the key is lost, the history is lost.** There is no recovery, by design.
- **Changing the key** (since 2026-12-19): the "Change key" button with Places open. See [Changing the key (keyring)](#changing-the-key-keyring) below.

### Store (`src/diego_os/location.py`, `Store`)
- `/srv/diego-os/location/owntracks/<local day of arrival>.ndjson`: one line per point, `{"r": arrival ms, "d": device|null, "c": base64}`.
  - `O_APPEND` only, with `O_NOFOLLOW` and `fsync`.
  - Cap of 64 MiB per day (507 after that).
- `/srv/diego-os/location/blobs/{import,labels,keyring}/<from>_<to>_<ms>_<sha256>.bin`.
  - Created with `O_EXCL` and published with `link()`, which never overwrites a file.
  - Same content = idempotent.
  - Cap of 8 MiB per blob and 5000 per kind.
  - Labels: the newest one that decrypts wins.
  - Keyring (`keyring`): 8 KiB per blob, 500 and 4 MiB in total. `purge --before` never deletes it (it holds the old keys); only `purge --blob NAME`.

### Ingest: `diego-os-location`, write only
- **`POST /owntracks`**, with the phone token (Basic: any user, password = token; or Bearer).
  - Accepts only `{"_type":"encrypted","data":…}`.
  - **A plaintext message gives 422 `encryption_required` and nothing is written.** If someone forgets the key in OwnTracks, the app shows an error and nothing leaks.
  - Empty body (OwnTracks sends one when a friend is removed): 200 and ignored.
- **`POST /blob/{import,labels,keyring}`**, with the dashboard token (Bearer).
  - Binary body of 8 MiB at most.
  - `import` requires `period_start`/`period_end` (from 2005 to tomorrow, 400 days at most). `labels` and `keyring` are dated with the day they arrive.
- **There is no route that reads.** `GET` gives 405; `/healthz` answers `ok`.
- **Rejections and limits:**
  - `Tailscale-Funnel-Request` gives 403.
  - 1200 points and 120 blobs per minute.
  - 30 authentication failures per minute (then 429).
  - Body of 64 KiB at most on `/owntracks`.
- **Startup, in this order:**
  1. The store must be private (0700, owned by diego); if not, 78.
  2. Reads the tokens: the phone token from 1Password `Diego OS/location_ingest_token` or, if missing, from `~/.config/diego-os/location-ingest-token` (0600); the dashboard token from 1Password.
  3. `go_offline`.
  4. Opens the listener.
  5. Landlock + seccomp layer: **no `connect()`**, no `bind`/`listen`, no UDP, with the service account and Connect tokens hidden. It is checked; if it did not apply, 78.
- **Unit** `deploy/systemd-user/diego-os-location.service`:
  - `ProtectHome=tmpfs`;
  - only `/srv/diego-os/location` writable;
  - 200 MB of RAM.
- **Without the dashboard token** (1Password down): uploads from the browser give 503 until the next start. Points from the phone keep arriving.

### Reading: `diego-os-api`, owner role only
- **Routes:**
  - `GET /os/api/location/index`: days with their size, blobs with their range, and base maps. No content.
  - `GET /os/api/location/day/{YYYY-MM-DD}`: the ciphertext NDJSON.
  - `GET /os/api/location/blob/{kind}/{name}`.
  - `GET /os/api/location/tiles/{name}.pmtiles`: with `Range`, for the base map.
- **The family gets 404 on all of them,** both inside the tailnet and on the public family door (Funnel), as if they did not exist. There, Diego's token gives 401.
- **No MCP tool returns location:** not Hermes, not claude.ai.
- `diego-os-api.service` mounts `/srv/diego-os/location` and `/srv/diego-os/tiles` read-only.

### Local base map
- Protomaps extracts (OpenStreetMap, ODbL) from build `20261217`, in `/srv/diego-os/tiles` (0600):
  - `mexico.pmtiles`: all of Mexico up to zoom 12, 282 MB;
  - `jalisco.pmtiles`: Guadalajara and surroundings up to zoom 15, 27 MB.
- Downloaded once with `pmtiles extract` (go-pmtiles 1.31.2, sha256 checked against GitHub). Protomaps saw one download of the Mexico and Jalisco area from zephyr, nothing else.
- **To update or add an area**, from zephyr. Allowed names are `[a-z0-9-]{1,32}.pmtiles`. A new area needs its line in `TILE_HINTS` (`web/src/components/PlacesMap.tsx`):
  ```sh
  pmtiles extract https://build.protomaps.com/<YYYYMMDD>.pmtiles /srv/diego-os/tiles/<area>.pmtiles --bbox=<west,south,east,north> [--maxzoom=N]
  ```

### The page (`web/src/views/Places.tsx`, `web/src/lib/places/*`)
- **Lock screen:**
  - a password field 1Password recognizes (user `diego-os-lugares`);
  - "Generate new key" (once, in the browser);
  - the key is checked against the latest saved data ("That key does not open your history").
- **Locks itself:**
  - after 20 min with no activity;
  - after 5 min with the tab hidden;
  - with "Lock": the key is overwritten with zeros and the data is discarded.
- **Model, in memory:**
  - points, then **stays** (≤ 110 m for ≥ 8 min; with sparse data, "stayed there until leaving");
  - stays, then **places** (≤ 150 m, weighted by time);
  - Google visits win if they cover more than half of a detected stay;
  - the day is built from stays, trips (distance between points and mode by speed, or Google's) and "No data" gaps.
- **Heat map:**
  - "Time": minutes at each place plus time on trips;
  - "Tracks": point density;
  - logarithmic scale;
  - filters by range, hours and weekdays.
- **Place card:** visits, total time, first and last, at what hours and on which days.
- **Summary and Patterns** (`web/src/lib/places/stats.ts`, `web/src/components/PlacesStats.tsx`). Everything is computed in the browser with the same cut as the map (range, hours and days), in 15 min slices.
  - **Home:** the place you named «Home» (or «Casa»); if none, the one Google marked as home; if neither, where you spend the most nights (00 to 06 h).
  - **Summary:** hours away from home per day, % at home, distance, places (and new ones) and the farthest point from home. Days with data, points and what did not decrypt go on a separate line.
  - **Charts:** "Away from home" and "Distance" per day (per week past 92 days, per month past 2 years), with an average line. "When you are away" is a day × hour map in a single tone. "Where your time goes" shows home, the top 4 places, on the way and other. "How you move" comes from Google's trips and is a single sentence if there is only one mode.
  - "On the way" is the gap between two stays of up to 3 h. A longer gap counts as no data, and periods with no data are hatched, never shown as zero.
  - Each chart has its table ("View as table").
- **Names:** "Name" uploads an encrypted `labels` blob.
- **Import:** the "Import from Google" button in the header, or drop the `.json` on the page. The file is read in the browser (up to 1 GB per file; several at once), encrypted per month and uploaded. A strip under the header shows what it found, the progress and the result.
  - **Damaged files** (it happened with a real Android `Timeline.json`: invalid JSON at 27.5 MB): `parseJsonLenient` recovers the top-level arrays entry by entry and skips only the ones it cannot read. The page says how many were skipped and, if the damage cut off the rest, that what came after was lost.
  - For diagnosis it shows where the damage is by its shape only: field names stay, every quoted text becomes "…" and every digit "#". So no coordinates, times, places or addresses show up.
- **Open with Touch ID / fingerprint (optional, per device; `web/src/lib/places/passkey.ts`):**
  - After opening with the key, "Use Touch ID or fingerprint here" creates a passkey (WebAuthn, `userVerification: required`).
  - The Places key is stored in `localStorage` **wrapped**: AES-GCM with a key derived by HKDF from the passkey's PRF secret. The authenticator only releases that secret after Touch ID / fingerprint / PIN, and it never leaves the device.
  - Without PRF (some passkey managers) nothing is stored and the page says so: there is no plaintext fallback.
  - When you enter the view, the passkey is requested once. After "Lock" or the automatic lock it is not requested again on its own.
  - "Forget on this device" deletes what was stored. The passkey stays in the manager (iCloud / Google) and can be deleted there.
  - Same limit as typing the key: a compromised zephyr serving malicious JS could request the passkey and take the key.
- **Page security:**
  - text always as `textContent` (Leaflet tooltips too);
  - CSP unchanged (`'self'`);
  - the mouse wheel only zooms after a click on the map.
- **Weight:** the view is lazy-loaded (its own chunk of ~110 KB gzip).

### Changing the key (keyring)
`web/src/lib/places/keyring.ts`. For when a key may have leaked, or for hygiene.
- **How:** with Places open, "Change key".
  1. The page generates a new key.
  2. Diego saves it in 1Password (Personal vault, "Diego OS Lugares") and pastes it back to confirm.
  3. The page uploads a `keyring` blob **encrypted with the new key**. Inside are **all** previous keys (the 32 bytes of each) and, for each, **when it was retired**.
  4. It reads it back the way the new key will read it. Only if it matches does the tab switch to the new key.
  5. If this device has Touch ID / fingerprint, it wraps the new key with the same passkey (one more touch, no new passkey).
  - Meanwhile, names are not saved, and the key cannot be changed while an import is running.
- **Opening:** with the newest key alone. Only the keyring that the **current** key opens counts. It is cumulative, so there are no chains to follow, and junk does not push it out of any window.
- **Retirement rule:** a previous key only opens what **arrived** at zephyr before it was retired (zephyr sets the time).
  - Phone points: 14 more days, because OwnTracks keeps using the previous key until Diego changes it there.
  - What arrives later with an old key is not shown. If it is from the key just retired, it is counted ("arrived with the previous key after the deadline: change it in OwnTracks").
  - Nothing is lost: opening Places with the old key shows it.
- **Always encrypt with the current key. Nothing is re-encrypted or deleted.**
- **Old key in use** (another tab, a passkey on another device):
  - the page warns "This key is no longer the current one" if there are keyrings that arrived after that key was created and that it cannot open;
  - before saving names or importing it checks again and **asks**. What was saved with the old key would be readable by whoever has it, and the new key ignores it;
  - changing the key from there requires an extra checkbox, because it would split the history in two.
- **What it buys:** a previous key that leaks opens nothing saved afterwards with the current key, and cannot slip in names, imports or new keys.
- **What it does not buy:**
  - the newest key opens the whole history (that is its job);
  - what was already encrypted with a leaked key stays readable to whoever has it, on zephyr and in the backups (14 days and 12 months). That would need re-encrypting, then `purge`, then waiting for backups to rotate. Not done;
  - **residual:** someone with an old key **and** the dashboard token can upload a keyring encrypted with that old key, and so turn off the warning on devices still using it. The current key is not affected.
  - Junk uploaded with the dashboard token can trigger a false warning (and the question on save), but it does not remove keys or data.
- **Adversarial review (independent agent, 2026-12-19).** It first found, and these were fixed:
  - a tab with the old key kept saving with it, unchecked;
  - 100 junk keyrings left the new key without the old ones, and with 500 the key could no longer be changed;
  - a leaked old key could slip in names and keys;
  - hostile keyrings froze the page (gzip bombs, key chains);
  - locking midway left an orphan keyring;
  - the passkey could wrap an all-zero key;
  - closing the view mid-open left keys not wiped.
  - **Now:** retirement rule, keyring only from the current key, a question before saving, caps (8 KiB encrypted and 64 KiB decompressed per keyring; 32 MiB for labels; 512 MiB per import), copies of the keys before each wait, and the passkey rejects zeros.
- **Verified on 2026-12-19:**
  - 24 tests of `keyring.ts` against a fake server, including the review's attacks: 120 junk keyrings (12 ms), fake names and keyrings with the old key, gzip bomb, lock midway;
  - real browser (headless Chromium, isolated server with synthetic data): rotate; open with the new key (the 40 old points show); open with the old key (warning, naming asks, and "no" uploads nothing); checkbox when rotating from the old key; zero outside requests; no errors;
  - live: `/blob/keyring` with the phone token gives 401 and `GET` gives 405.

### Who sees what
- **zephyr, and anyone who steals it or has a shell as diego:**
  - the arrival time of each point (≈ when you move: OwnTracks reports more while moving);
  - the device name (`X-Limit-D`) and the size of each message;
  - how many days there are and the date range of each import.
  - **No coordinate, place or label.**
- **With the phone token** (it is on the Pixel and in `~/.config/diego-os/location-ingest-token`): it can only **append** encrypted junk.
  - The page ignores it and counts it under "Not decrypted".
  - It cannot read or delete anything.
- **Agents, MCP and family:** nothing.
- **An unlocked tab:** everything. This is the accepted weak point: a compromised Mac with the page open sees everything, the same as with 1Password open.
- **A limit encryption does NOT cover: an *actively* compromised zephyr.** zephyr serves the page (CSP `'self'`). Someone with a shell as diego, or who takes over the API process, can serve altered JavaScript. That JavaScript would take the key **the next time Diego unlocks**.
  - Encryption protects against whoever **reads** (stolen disk or backup, an agent, the family, the phone token), not against whoever **changes** the served code.
  - Possible mitigation (not done): serve the Places bundle from a root-owned path, checked against a manifest signed outside zephyr, or a local or signed client.
- **Size metadata:** there is no padding. The size of each message lets you guess its type and whether it carried optional fields (e.g. SSID on iOS). The arrival time says when you move.

### Backups
`diego-os backup` (Hermes, daily) now also makes `diego-os-location-<date>.tar.age`.
- It is the whole store (already ciphertext), tarred and encrypted **again** with `age` to `Diego OS Backup`.
- Same retention as Postgres: 14 days and 12 months.
- Restore:
  1. decrypt with the backup key;
  2. `tar -x` into `/srv/diego-os/location`;
  3. the Places key opens the content.

## Operation

```sh
systemctl --user status diego-os-location          # ingest
diego-os-location stats                            # days and blobs (no content)
diego-os-location purge --day 2026-12-18 --yes     # deletes a day (shred -u); also --before YYYY-MM-DD and --blob NAME
journalctl --user -u diego-os-location             # only warnings with no data
node web/scripts/lugares-names.mjs /srv/diego-os/tiles   # rebuilds names.json.gz if the maps change (~20 s)
```

**Names for unnamed places** (`web/src/lib/places/names.ts`):
- They come from the same OpenStreetMap maps already on zephyr: `names.json.gz`, about 2 MB with 11 thousand large places, 12 thousand businesses, streets every 60 m, neighborhoods (colonias) and towns.
- The browser downloads the whole file through `/os/api/location/names` (Diego only) and searches it. No request says which place is being named, and there is no external geocoder.
- Search order:
  1. a business within ≤ 25 m (you were there);
  2. a large place within ≤ 80 m (university, hospital, mall, park…);
  3. street and neighborhood;
  4. neighborhood or town.
- It shows in gray, as a suggestion, and is the placeholder text when naming. Your name always wins.

Test without the phone, with a test key. What comes in stays as "Not decrypted" for the real key; delete it with `purge`:

```sh
curl -u "diego:$(cat ~/.config/diego-os/location-ingest-token)" -H 'Content-Type: application/json' \
  -d '{"_type":"location","lat":1,"lon":2,"tst":3}' http://127.0.0.1:18795/owntracks   # → 422 encryption_required
```

## Verified on 2026-12-18
- **Tests:**
  - `tests/test_location.py`: 22;
  - `tests/test_backup.py`: 2 new;
  - full suite green.
- **Browser:** `decodeDay` decrypts a message created with **libsodium** (PyNaCl `SecretBox`, 26-character key padded with zeros). That proves it is compatible with OwnTracks and its Recorder.
- **Live, through 127.0.0.1:18795:**
  - plaintext gives 422 and nothing is written;
  - encrypted gives 200 (only ciphertext on disk);
  - bad token, 401; Funnel, 403; GET, 405.
- **Live, through the API:**
  - the index and the maps answer `Range` with 206;
  - family, 404 inside and on the public door; Diego on the public door, 401.
  - The test point was deleted with `purge`.
- **Real browser** (headless Chrome, Playwright, isolated server with synthetic data):
  - wrong key rejected;
  - heat map, day, naming a place and importing a `Timeline.json`;
  - **zero requests outside the server**;
  - 1440 px and 390 px, light and dark.

## Adversarial review (2026-12-18) and what was fixed

An independent review (agent, read-only plus experiments) found, and these were fixed:
- **HIGH: an upload in progress when locking was encrypted with the wiped key (32 zeros), readable by anyone.**
  - Now `seal()` refuses an all-zero key (`KeyGone`).
  - Import and name saving check, before each month, that the key is still the same.
  - Verified: no blob existed yet in the real store.
- **The Connect token was still readable after startup** in `diego-os-api`. `hidden_after_startup()` now hides it if the unit mounts it. `diego-os-remote` still has no Connect: changing that is Diego's decision (`setup/op-connect.md`).
- **Hostile dates and shapes in decrypted or imported data:**
  - Before, `tst=1e20` hung the tab, and a `semanticType: "__proto__"` or `{"toString":1}` brought down the dashboard.
  - Now everything is validated field by field: dates in [2005, tomorrow], stays of 31 days at most, `Object.hasOwn`, exact types. Loops are bounded.
  - The view runs inside its own `SafeBoundary`.
- **Points whose `tst` is far from their arrival `r`** (more than 14 days before or more than 10 min after) are set aside and counted. That is the case of a stolen phone making up history.
- **Checking the key:**
  - It checks every line of the last 3 days and up to 20 blobs, not just the end: junk at the end no longer rejects the right key.
  - If it says "does not open", there is "Open anyway".
  - If there is no data to check against, you must type the key twice.
- **Labels:** all are walked, newest to oldest. New junk no longer wipes the names; it warns how many did not open.
- **Ingest keeps only the `sha256` of the tokens** and empties the `secrets.py` cache after startup.
- **Caps:** 4 KiB per point, 600 per minute, at least 2 GiB free on the volume, 4 GiB of imports and 256 MiB of labels in total.
- **Lock screen:**
  - Now uses wall-clock time: it also locks when waking from sleep.
  - The key field no longer offers to save it in the browser's password manager.
  - Locking also clears the selected place.
- **Functional:**
  - imports for the current month gave `bad_period`;
  - `push(...arr)` failed with more than ~150 000 points (a normal `Records.json`).
- **Kept:**
  - only ciphertext on disk and plaintext rejected;
  - ingest with no reading;
  - family 404;
  - no `innerHTML`;
  - zero requests to third parties;
  - file names with no path traversal.

## Pending

The remaining setup steps (publishing ingest on the tailnet, phone setup) are tracked privately.
