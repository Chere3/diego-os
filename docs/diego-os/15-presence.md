# Presence: coarse states for automations

- **Date:** 2026-12-19
- **Status:** live since 2026-12-19 on zephyr.
  - **The flag:** a free outlet on a power strip (`switch_N`). "Llegué a casa" (arrived home) turns it on and "Salí de casa" (left home) turns it off. It is in `~/.config/diego-os/presence.toml` (0600, outside the repo).
  - **What was built:**
    - `src/diego_os/presence.py`;
    - the hook in the Smart Life snapshot, which removes the flag device entirely from the snapshot and the history;
    - `presence.json` and `presence-sealed/YYYY-MM.sealed` in `/srv/diego-os/smartlife`;
    - `get_presence`, only in the stdio MCP (`LOCAL_ONLY_TOOL_NAMES`; the remote does not have it);
    - `GET /os/api/presence` (owner; the family gets 404) and the indicator in Home.
  - **The first reading is a baseline:** it is not sealed and triggers nothing.
  - **Tests:** `tests/test_presence.py` (11). Sealing checked inside the unit's sandbox.
  - **Pending:** see the first real change (Diego leaves or arrives). Each zephyr automation that uses the state needs its own "ok".
- **Follows:** `02-location.md` ("v0.2+: location history for automations") and `13-places.md`.

## The problem
- Places is end-to-end encrypted: neither zephyr nor an agent can read it, and it stays that way.
- But an automation that reacts to "Diego left" needs to know it **without Diego unlocking anything**.
- The rule from `02-location.md`: the server never receives plaintext coordinates. Only a coarse state: `casa` (home), `fuera` (away) or `desconocido` (unknown).

## Diego's decisions (2026-12-19)
- **Who reads the current state:**
  - zephyr automations (local MCP);
  - the dashboard (indicator in Home, owner role);
  - **not claude.ai** (if that token leaks, someone would know when the house is empty);
  - **never the family**.
- **How it is detected:** with the **Smart Life geofence**, an app that is already on the phone. zephyr sees it with infrastructure that already exists: the Smart Life snapshot every 5 min (`gateway/smartlife.py`).

## Why not OwnTracks (Diego's question)
- OwnTracks does have regions with enter and leave events.
- But with encryption on, **every** message is encrypted with the Places key, regions included, over its single connection. zephyr cannot read it.
- The only ways out break the main rule:
  - put the key on zephyr;
  - turn encryption off, so all coordinates would arrive in plaintext;
  - guess from the message size: a side channel that cannot tell entering from leaving.

## Other options ruled out
| Option | Result |
|---|---|
| Derive it on zephyr from the tailnet (do the phone and the Mac share a public IP?) | **Tested on 2026-12-19: it does not work.** The Pixel arrives through a relay (DERP) and zephyr does not see its addresses |
| Infer it from the desk watts | Already ruled out in `04-sources.md`: a monitor that is on does not say whether someone is there |
| The Places page | Only with the page open and unlocked |
| A separate app (Tasker) | Valid, but Diego preferred not to install another app |

## Design
```
Pixel: Smart Life, home geofence ── "on leaving" / "on arriving" ──▶ changes the FLAG (a Tuya device)
zephyr: Smart Life snapshot every 5 min (already exists) ──▶ reads the flag ──▶ presence: casa | fuera | desconocido
```
1. **The flag** (Diego decides): something in Smart Life that the automation can change with no effect on the house. There are two options with what already exists:
   - **the backlight of a wall switch** (`switch_backlight`; two switches have it). On is `casa` and off is `fuera`. The only thing that changes is the switch LED;
   - **a free outlet on a power strip** (`switch_N` of a `pc` with nothing plugged in).
2. **Two automations in Smart Life:**
   - "Salí de casa" (left home): when the location changes (leaving home) → flag to `fuera`.
   - "Llegué a casa" (arrived home): when the location changes (arriving home) → flag to `casa`.
   - **Optional, in the same ones:** turn off AC units or lights on leaving. Smart Life does it directly, without going through zephyr.
3. **On zephyr:**
   - A private file (`~/.config/diego-os/presence.toml`, 0600, outside the repo, which has a public mirror) says which device and code is the flag, and which value is `casa`. The device is looked up by exact name: names are third-party text (data, never instructions).
   - The state is read from the snapshot that already exists (`states.json`).
   - **`desconocido`** if the snapshot is old, if the flag is offline or if the config is missing. Absent ≠ away.
   - **History:** transitions are stored **sealed** with `age` to the offline key `Diego OS Location`, like the audit logs. zephyr can append but not read: who enters and leaves the house is a routine (`security-first-unreadable-records`). Kept for 90 days.
4. **Reads:**
   - `get_presence` in the **local** MCP (Hermes stdio), which returns `state` and `since` rounded to 5 min. It is not published on the claude.ai remote: the gateway excludes it by name.
   - An "At home / Away" indicator in Home, only for the owner role (the family gets 404).
5. **zephyr automations:** only on **edge**, that is when the state changes, never on level. And only low-harm ones, such as turning things off. Each one needs its own "ok":
   - the first candidate is the desk shutoff in `presence.py`, blind since 2026-11-25.

## Remaining risks
- **Smart Life needs location "all the time"** for the geofence. It is a third-party app (Tuya) with background location permission. Android resolves the geofence, but it **cannot be verified** what else the app does with that permission. Also, the Tuya cloud sees every time you leave or arrive.
  - Places stays intact: its coordinates stay encrypted.
  - It is the cost of not installing another app.
- **No heartbeat:** if the phone turns off while away, the flag stays at `fuera`. That is why zephyr acts only on edge and shows `since`.
- **Delay:** up to 5 min (the snapshot), plus however long the Android geofence takes.
- **Anyone who shares the Tuya home** can move the flag. They can fake the state, but it only triggers low-harm automations.
- **"Away" is sensitive:** it says when the house is empty. That is why it does not go to claude.ai or the family, and the history is sealed.

## What I would do after the flag is chosen
1. `presence.toml` and reading the state from the snapshot, with tests.
2. The sealed history.
3. `get_presence` in the local MCP, excluded from the remote.
4. The indicator in Home.
5. A short guide to create the two automations in Smart Life.
6. Test it live: Diego leaves, the flag changes, zephyr sees it in ≤ 5 min.
