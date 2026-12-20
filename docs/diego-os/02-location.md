# Location: privacy design

- **Date:** 2026-11-16
- **Status (2026-11-16):** key `Diego OS Location` created by Diego in his private vault (fingerprint `SHA256:KTRDVYfh…BQ`). Verified that the zephyr service account cannot read it. Backfill: 19 encrypted routes (the 19 sessions with `hasGps`, 2026-08-04 → 2026-09-01), 9.4 MB, 0 TCX plaintext matches in the database. The collector only requests the TCX if `exerciseMetadata.hasGps` is `true` (google-health-kpis `70d97f6`).
- **Diego's decision:** store the GPS routes "under plenty of encryption and with very few ways to get them". Later he wants a location history for smart automations.

## v0.1: workout routes (Google Health, TCX)

| Layer | What it protects against |
|---|---|
| The collector downloads the TCX and **encrypts it in memory** with `age` to a public key (`ssh-ed25519`). The plaintext never touches disk, logs or the database | A readable copy existing anywhere |
| Only the ciphertext is stored in `raw.sqlite3` → `gps_tracks(point_name, day, fetched_at, recipient_sha256, ciphertext)` | — |
| The **private** key lives only in Diego's **private vault** in 1Password (item `Diego OS Location`). The zephyr service account **has no access** to that vault | An agent, script or attacker with a shell on zephyr (even root, thanks to passwordless sudo) being able to decrypt |
| Later, `raw.sqlite3` moves into the LUKS volume | A second layer at rest |
| Without the public key configured (`~/.config/diego-os/location-recipient.pub`), routes **are not even downloaded** | The default state is safe |

**Ways to read a route: exactly one.** Diego, on a machine with his 1Password unlocked (biometrics or master password):

```sh
op read "op://Private/Diego OS Location/private key?ssh-format=openssh" | \
  age -d -i /dev/stdin <file.age>
```

There is no MCP tool, API or UI that returns coordinates. The metadata that is visible (time, workout type, aggregated distance and elevation) was already in the daily snapshot.

**What this does NOT protect against:**
- Google keeps the routes in its cloud.
- An attacker who compromises Diego's Mac while 1Password is open.
- The public key is public by design: anyone can encrypt to it, but not decrypt.

## v0.2+: location history for automations (design pending)

- **There is no source yet.** Google Timeline now lives only on the phone, with no API. Options: an app on the Pixel that reports over Tailscale (like OwnTracks), or derive it from what already exists (home Wi-Fi, Tailscale, routes).
- **There is a real conflict:** an automation that reacts to location needs to read it without Diego stepping in, and that opens one more way to get it. Proposed principle: the server **never** receives plaintext coordinates for automations. The phone computes and sends only **coarse states** ("home", "away", "at the gym", "traveling"), and the raw coordinates follow the same encrypted scheme as above. This is decided in its own piece, with its own "ok".
