# Local Places: a compromised zephyr cannot steal the key (proposal)

- **Date:** 2026-12-19
- **Status:** built on 2026-12-19, and widened at Diego's request: **the whole** Diego OS app on the Mac, not only Places. It still has to be installed on the Mac (`prompts/diego-os-mac-app.md`).
  - **zephyr:**
    - exact CORS for `http://localhost:4317` (`config.APP_ORIGINS`): in the API only under `/os/api` and never on the family door; in ingest only `/blob/*`. Live;
    - `npm run build:mac` (origin fixed in `web/vite.config.ts`, icon and manifest in `web/mac-public`);
    - `diego-os mac-snapshot`: the `mac-app` branch with `web/` and `deploy/mac` from disk, without touching HEAD, the index or the files.
  - **Mac:** `deploy/mac/diego-os-mac`, which installs, fetches (`fetch`, with the diff to review), approves (`approve <sha>`: `npm ci --ignore-scripts` and the build) and serves. It serves only on `127.0.0.1:4317`, with the `Host` check, the CSP with `connect-src` to zephyr, and the files in memory checked against the pinned manifest. If anything changed, it does not start (78).
  - **It opens in Safari** with "Add to Dock".
  - **Tests:**
    - `tests/test_mac_app.py` (9);
    - a full dry run on zephyr: clone, `fetch`, `approve` (60 s) and `serve`;
    - a real browser against an isolated server: Places decrypts, naming uploads through CORS, presence in Home, data only from the API origin, zero requests to anyone else and no errors.
    - **Not tested on a real Mac** yet.
- **It closes the gap** that `13-places.md` leaves open ("A limit encryption does NOT cover"): today zephyr serves the page's JavaScript. Whoever controls it (a shell as diego, or the API process) can serve altered JavaScript, and that JavaScript would take the key **the next time Diego unlocks**, with Touch ID too, because the passkey hands it to the page.

## Why signing on zephyr is not enough
- **SRI, a hash in the HTML or a "pinned" Service Worker:** zephyr also serves the HTML and `sw.js`. A compromised zephyr changes the verifier along with what it verifies. The browser updates a Service Worker as soon as the file changes.
- **WebCrypto with a non-extractable key:** OwnTracks uses XSalsa20 (secretbox), which WebCrypto does not have; the key has to go through JavaScript. And even if it did not, the altered JavaScript would see the decrypted coordinates.
- **Conclusion:** the code that touches the key has to **come from something zephyr does not control**.

## Proposal: Places as a local app on the Mac
```
Mac: http://localhost:4317 (fixed files, built on the Mac) ──CORS, token──▶ zephyr: /os/api/location/* (ciphertext)
                                                                            └──▶ /os/ingest/blob/* (encrypted upload)
```
- **The page runs from the Mac:** a read-only file server on `127.0.0.1:4317`, as a launchd agent. zephyr only hands out and receives ciphertext, as today.
- **CSP of the local page:** `default-src 'self'; connect-src https://zephyr-vps.tailnet-example.ts.net`. Not even the local page can talk to anyone else.
- **It is built on the Mac** (`npm ci`, which checks each dependency against its npm registry hash) from a **pinned commit**. A manifest holds the sha256 of each file and the local server serves nothing that does not match.
- **Updating is a deliberate step:** `lugares-local update`.
  1. It fetches the new commit from zephyr (over ssh; the repo has no other remote).
  2. It shows the diff **only of what goes into the local page** (the import graph, taken from the esbuild metafile, plus `package-lock.json`).
  3. It builds only if Diego approves, and pins the new commit.
- **What it buys:** compromising zephyr is no longer enough for an attacker; they also have to get Diego to accept an update with their code inside. Today it is enough that Diego opens the page.
- **What it does not buy:**
  - a compromised Mac sees everything (as today, as with 1Password);
  - if Diego approves a diff without reading it, he trusts zephyr again, but only at that moment, not on every visit.
- **Passkey:** on `localhost` it is a different passkey (different origin). The zephyr one should be "Forgotten" on the Mac: a compromised zephyr could ask Diego for it.

## Changes on zephyr (small)
- **CORS in `diego-os-api`, only for `http://localhost:4317` and only on `/os/api/location/*`:**
  - allows the `Authorization` header (preflight);
  - no cookies or browser credentials;
  - the dashboard token is still required; another origin gets no CORS headers.
- **Same CORS on ingest** (`/os/ingest/blob/*`), to import and name from the local app.
- **A separate vite entry** (`lugares-local.html`) that loads only Places and a field for the token, with the zephyr URL fixed.
- **A notice on the zephyr page** when it is opened from the Mac: "Use local Places". A compromised zephyr can remove it; it is a reminder, not a defense.

## Diego decides
1. **The local app on the Mac**, as above.
2. **The phone:** there is no reasonable local client on Android (Termux works, but it is fragile). Options:
   - (a) the Pixel keeps using the zephyr page, with today's risk;
   - (b) turn off the zephyr page and view Places only on the Mac.
3. **Who reviews updates:** Diego reads the diff, or an agent reviews it on the Mac (outside zephyr) and Diego only approves.

## What I would do after the "ok"
1. On zephyr: CORS, the `lugares-local` entry, the manifest, tests and the notice.
2. Task for the Mac (`prompts/lugares-local-mac.md`): install the launchd agent, the first build with the pinned commit and the `lugares-local update` command.
3. Verification:
   - the local page works with the real key;
   - with altered JavaScript served from zephyr (on an isolated test server), the local page does not change.
