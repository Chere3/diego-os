// Places keyring: change keys without losing the old data.
//
// On a key change, the page uploads a `keyring` blob ENCRYPTED WITH THE NEW KEY. Inside are ALL the previous keys (the
// 32 bytes of each, in base64) and, for each, when it was retired (`until`, ms). So a single key, the newest, opens
// everything, and zephyr still sees nothing (the keyring is ciphertext like the rest). Nothing is re-encrypted or deleted.
//
// Rules (adversarial review of 2026-12-19):
// - Only the keyring that the CURRENT key opens counts. It is cumulative, so there are no chains to follow, and junk
//   someone uploads with the dashboard token cannot push it out of any window or add keys.
// - An older key only opens what ARRIVED before its retirement (crypto.ts, keysAt). Phone points: 14 more days.
//   Whoever holds a leaked old key cannot slip in names, imports or keyrings after the change.
// - "No longer current": there are keyrings that arrived after this key's birth and that it cannot open.
//
// What it does NOT buy: the newest key opens the whole history (that is its job), and anything already encrypted with
// a leaked key stays readable to whoever has it (backups included). See docs/diego-os/13-places.md.
import { AuthError } from "@/lib/api";
import { b64decode, b64encode, type Key, type KeySet, openJson, sealJson, usable } from "./crypto";
import { type BlobMeta, bytes, MAX_RING_BOX, MAX_RING_PLAIN, pool, upload } from "./data";

export interface KeyringPayload { v: 2; kind: "keyring"; keys: { k: string; until: number }[]; saved_at: number }

const MAX_KEYS = 64;
const MIN_TIME = Date.UTC(2005, 0, 1);

export interface Ring {
  /** Older keys with their retirement, newest to oldest. Without the current one. */
  older: { key: Key; until: number }[];
  /** Keyrings that arrived after this key's birth and that it cannot open: there is a newer key (or junk). */
  stale: number;
  newestStale: string | null;
  /** When this key's newest keyring arrived (its "birth"); null if the key was never switched to. */
  bornAt: number | null;
}

const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);
const arrivedMs = (m: BlobMeta) => { const t = Date.parse(m.received_at); return Number.isFinite(t) ? t : 0; };

function entriesOf(payload: unknown, ringArrived: number, current: Key): { key: Key; until: number }[] | null {
  if (!payload || typeof payload !== "object") return null;
  const p = payload as Record<string, unknown>;
  if (p.v !== 2 || p.kind !== "keyring" || !Array.isArray(p.keys)) return null;
  const out: { key: Key; until: number }[] = [];
  for (const e of p.keys.slice(0, MAX_KEYS)) {
    if (!e || typeof e !== "object") continue;
    const { k, until } = e as Record<string, unknown>;
    if (typeof k !== "string" || k.length > 64 || typeof until !== "number" || !Number.isFinite(until) || until < MIN_TIME) continue;
    let raw: Uint8Array;
    try { raw = b64decode(k); } catch { continue; }
    if (raw.length !== 32 || !usable(raw as Key) || same(raw, current)) { raw.fill(0); continue; }
    // A key cannot stay valid after the keyring that retires it arrived (browser clock running ahead).
    out.push({ key: raw as Key, until: Math.min(until, ringArrived) });
  }
  return out;
}

/** Reads the current key's keyring. Fails closed: if a keyring cannot be downloaded, it throws (better not to open
 * than to open without the old keys and have the old data look lost). */
export async function loadRing(current: Key, metas: BlobMeta[]): Promise<Ring> {
  const all = [...metas].sort((a, b) => arrivedMs(a) - arrivedMs(b));
  const small = all.filter((m) => m.bytes <= MAX_RING_BOX);
  const boxes = await pool(small, 6, async (m) => {
    try { return await bytes(`/os/api/location/blob/keyring/${encodeURIComponent(m.name)}`); }
    catch (e) { if (e instanceof AuthError) throw e; throw new Error("Could not read the Places keyring."); }
  });
  const mine = new Set<BlobMeta>();
  const older = new Map<string, { key: Key; until: number }>();
  for (let i = 0; i < small.length; i++) {
    let payload: unknown = null;
    try { payload = await openJson(current, boxes[i], MAX_RING_PLAIN); } catch { payload = null; }
    const entries = payload ? entriesOf(payload, arrivedMs(small[i]), current) : null;
    if (!entries) continue;
    mine.add(small[i]);
    for (const e of entries) {
      const id = b64encode(e.key);
      const had = older.get(id);
      if (had) { had.until = Math.min(had.until, e.until); e.key.fill(0); } else older.set(id, e);
    }
  }
  const bornAt = mine.size ? Math.max(...[...mine].map(arrivedMs)) : null;
  const staleMetas = all.filter((m) => !mine.has(m) && (bornAt === null || arrivedMs(m) > bornAt));
  const list = [...older.values()].sort((a, b) => b.until - a.until);
  for (const extra of list.slice(MAX_KEYS)) extra.key.fill(0);
  return {
    older: list.slice(0, MAX_KEYS), stale: staleMetas.length,
    newestStale: staleMetas.length ? staleMetas[staleMetas.length - 1].received_at : null, bornAt,
  };
}

/** Uploads the keyring for a key change: the current key (`set.current`, retired now) and the older ones with their
 * retirement, encrypted with `next`. Before returning, it reads it back the way `next` will: if anything is off, the
 * change does not happen. Works on COPIES: if the tab locks halfway, wiping its keys does not break the check. */
export async function saveRing(next: Key, set: KeySet, refreshIndex: () => Promise<BlobMeta[]>): Promise<{ key: Key; until: number }[]> {
  if (!usable(next) || !usable(set.current) || same(next, set.current) || set.older.some((o) => same(o.key, next))) throw new Error("bad keys");
  const retired = [{ key: set.current.slice() as Key, until: Date.now() }, ...set.older.map((o) => ({ key: o.key.slice() as Key, until: o.until }))]
    .slice(0, MAX_KEYS);
  const wipeAll = () => retired.forEach((r) => r.key.fill(0));
  try {
    const payload: KeyringPayload = { v: 2, kind: "keyring", keys: retired.map((r) => ({ k: b64encode(r.key), until: r.until })), saved_at: Date.now() };
    await upload("keyring", await sealJson(next, payload));
    const back = await loadRing(next, await refreshIndex());
    const ok = back.stale === 0 && retired.every((r) => back.older.some((o) => same(o.key, r.key)));
    back.older.forEach((o) => o.key.fill(0));
    if (!ok) throw new Error("Could not verify the keyring; the key was not changed. If you already saved the new one in 1Password, keep it.");
    return retired; // copies: they become the tab's keyring
  } catch (e) {
    wipeAll();
    throw e;
  }
}
