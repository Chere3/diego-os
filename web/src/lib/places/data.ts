// Places: what travels over the network is ciphertext. Here it is downloaded, decrypted (in memory) and uploaded encrypted.
import { AuthError, getToken } from "@/lib/api";
import { API_ORIGIN } from "@/lib/origin";
import { type Key, type KeySet, keysAt, openJson, openOwnTracks, POINT_GRACE_MS, sealJson } from "./crypto";
import { type Label, okTime, type Point, type Trip, validCoord, type Visit } from "./model";
import { fromPayload, type ImportPayload } from "./parse";

export interface BlobMeta { kind: string; name: string; period_start: string; period_end: string; received_at: string; bytes: number }
export interface LocIndex {
  days: { day: string; bytes: number }[];
  blobs: { import: BlobMeta[]; labels: BlobMeta[]; keyring?: BlobMeta[] };
  tiles: { name: string; bytes: number }[];
  names?: boolean;
}
export interface LabelsPayload { v: 1; kind: "labels"; labels: Label[]; saved_at: number }
/** An encrypted keyring weighs ~4 KB with 64 keys; the server accepts up to 8 KiB (location.py, MAX_KEYRING_BOX). */
export const MAX_RING_BOX = 8 * 1024;
export const MAX_RING_PLAIN = 64 * 1024;

async function req(path: string, init?: RequestInit): Promise<Response> {
  const res = await fetch(`${API_ORIGIN}${path}`, {
    ...init, cache: "no-store",
    headers: { ...(init?.headers ?? {}), Authorization: `Bearer ${getToken() ?? ""}` },
  });
  if (res.status === 401) throw new AuthError("unauthorized");
  return res;
}

/** Public OSM names for unnamed places (the whole file; the lookup is local). */
export async function fetchNames(): Promise<unknown | null> {
  const res = await req("/os/api/location/names");
  if (!res.ok || !res.body) return null;
  const text = await new Response(res.body.pipeThrough(new DecompressionStream("gzip"))).text();
  return JSON.parse(text) as unknown;
}

export async function fetchIndex(): Promise<LocIndex | null> {
  const res = await req("/os/api/location/index");
  if (res.status === 404) return null; // turned off on the server (or you are not Diego)
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json() as Promise<LocIndex>;
}

export async function bytes(path: string): Promise<Uint8Array> {
  const res = await req(path);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

/** `late`: points encrypted with an older key that arrived after its deadline (OwnTracks still uses the old one). They
 * are not shown: they are counted to warn. Opening Places with that old key shows them. */
export interface DayData { points: Point[]; bad: number; skewed: number; late: number; devices: Set<string> }

// A point says when it was taken (tst); the server records when it arrived (r). OwnTracks queues what it could not
// send, but a point "from a month ago" arriving today is more likely someone making up history with the stolen
// phone: it is set aside (and counted), same as one "from the future".
const MAX_QUEUE_S = 14 * 86400;
const MAX_AHEAD_S = 10 * 60;

/** A daily file: each line is an encrypted OwnTracks message. What doesn't decrypt (wrong key, or junk from someone
 * with the phone's token) is counted in `bad` and ignored. */
export function decodeDay(keys: Key | KeySet, ndjson: string): DayData {
  const points: Point[] = [];
  const devices = new Set<string>();
  let bad = 0, skewed = 0, late = 0;
  const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : null);
  for (const line of ndjson.split("\n")) {
    if (!line.trim()) continue;
    let rec: { c?: unknown; d?: unknown; r?: unknown };
    try { rec = JSON.parse(line); } catch { bad += 1; continue; }
    if (!rec || typeof rec.c !== "string") { bad += 1; continue; }
    const arrivedMs = num(rec.r);
    const allowed = keysAt(keys, arrivedMs, POINT_GRACE_MS);
    const msg = openOwnTracks(allowed, rec.c);
    if (!msg) {
      // The key just retired, past its deadline? (OwnTracks still uses it.) Only to count it and warn; it is not used.
      // Only that one: trying every old key on each junk line would be slow by design.
      const last = isKeySetWithMore(keys, allowed) ? keys.older[0]?.key : undefined;
      if (last && !allowed.includes(last) && openOwnTracks(last, rec.c)) late += 1; else bad += 1;
      continue;
    }
    if (msg._type !== "location") continue;
    const lat = num(msg.lat), lon = num(msg.lon), t = num(msg.tst);
    if (lat === null || lon === null || t === null || !validCoord(lat, lon)) { bad += 1; continue; }
    if (!okTime(t) || (arrivedMs !== null && (t > arrivedMs / 1000 + MAX_AHEAD_S || t < arrivedMs / 1000 - MAX_QUEUE_S))) { skewed += 1; continue; }
    const vel = num(msg.vel), acc = num(msg.acc);
    points.push({ t, lat, lon, acc: acc !== null && acc >= 0 ? acc : 50, src: "owntracks", vel: vel !== null ? vel / 3.6 : undefined });
    if (typeof rec.d === "string") devices.add(rec.d.slice(0, 32));
  }
  return { points, bad, skewed, late, devices };
}

function isKeySetWithMore(keys: Key | KeySet, allowed: Key[]): keys is KeySet {
  return !(keys instanceof Uint8Array) && keys.older.length + 1 > allowed.length;
}

export async function fetchDay(keys: Key | KeySet, day: string): Promise<DayData> {
  const res = await req(`/os/api/location/day/${day}`);
  if (res.status === 404) return { points: [], bad: 0, skewed: 0, late: 0, devices: new Set() };
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return decodeDay(keys, await res.text());
}

const arrived = (meta: BlobMeta) => { const t = Date.parse(meta.received_at); return Number.isFinite(t) ? t : null; };

export interface ImportData { points: Point[]; visits: Visit[]; trips: Trip[]; format: string | null; ok: boolean }

export async function fetchImport(keys: Key | KeySet, meta: BlobMeta): Promise<ImportData> {
  const sealed = await bytes(`/os/api/location/blob/import/${encodeURIComponent(meta.name)}`);
  const empty = { points: [], visits: [], trips: [], format: null, ok: false };
  try {
    const payload = await openJson<ImportPayload>(keysAt(keys, arrived(meta)), sealed);
    if (!payload || typeof payload !== "object" || payload.kind !== "import" || payload.v !== 1) return empty;
    return { ...fromPayload(payload), format: typeof payload.format === "string" ? payload.format.slice(0, 80) : null, ok: true };
  } catch {
    return empty; // unexpected shape: counted as not decrypted, never takes down the page
  }
}

function cleanLabel(v: unknown): Label | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  if (typeof o.id !== "string" || typeof o.name !== "string" || typeof o.lat !== "number" || typeof o.lon !== "number") return null;
  if (!validCoord(o.lat, o.lon)) return null;
  const r = typeof o.r === "number" && Number.isFinite(o.r) ? Math.min(Math.max(o.r, 30), 1000) : 150;
  return { id: o.id.slice(0, 64), lat: o.lat, lon: o.lon, r, name: o.name.slice(0, 80) };
}

/** Labels: the NEWEST set that decrypts wins. All of them are walked (not just the latest), so uploading junk doesn't
 * erase the names; `skipped` says how many newer ones didn't open (to warn). */
export async function fetchLabels(keys: Key | KeySet, metas: BlobMeta[]): Promise<{ labels: Label[]; skipped: number }> {
  let skipped = 0;
  for (const meta of [...metas].sort((a, b) => b.received_at.localeCompare(a.received_at))) {
    try {
      const payload = await openJson<LabelsPayload>(keysAt(keys, arrived(meta)),
        await bytes(`/os/api/location/blob/labels/${encodeURIComponent(meta.name)}`), 32 * 1024 * 1024);
      if (payload && typeof payload === "object" && payload.kind === "labels" && Array.isArray(payload.labels)) {
        const labels: Label[] = [];
        for (const l of payload.labels.slice(0, 5000)) { const c = cleanLabel(l); if (c) labels.push(c); }
        return { labels, skipped };
      }
    } catch (e) {
      if (e instanceof AuthError) throw e;
    }
    skipped += 1;
  }
  return { labels: [], skipped };
}

export async function upload(kind: "import" | "labels" | "keyring", sealed: Uint8Array, period?: [string, string]): Promise<void> {
  const q = period ? `?period_start=${period[0]}&period_end=${period[1]}` : "";
  const res = await req(`/os/ingest/blob/${kind}${q}`, {
    method: "POST", body: sealed, headers: { "Content-Type": "application/octet-stream" },
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try { detail = (await res.json()).detail ?? detail; } catch { /* */ }
    throw new Error(detail);
  }
}

export async function uploadImport(key: Key, payload: ImportPayload, period: [string, string]) {
  await upload("import", await sealJson(key, payload), period);
}

export async function uploadLabels(key: Key, labels: Label[]) {
  const payload: LabelsPayload = { v: 1, kind: "labels", labels, saved_at: Date.now() };
  await upload("labels", await sealJson(key, payload));
}

/** Does the key open what is already there? "ok", "wrong" (nothing opens) or "unknown" (no data yet to test with). */
export async function checkKey(key: Key, index: LocIndex): Promise<"ok" | "wrong" | "unknown"> {
  // Every line of the last days (not just the final ones: someone with the phone's token can append junk at the end
  // so the right key looks wrong) and up to 20 blobs.
  const lastDays = index.days.slice(-3).reverse();
  for (const d of lastDays) {
    const res = await req(`/os/api/location/day/${d.day}`);
    if (!res.ok) continue;
    for (const line of (await res.text()).split("\n")) {
      if (!line.trim()) continue;
      try { if (openOwnTracks(key, JSON.parse(line).c)) return "ok"; } catch { /* */ }
    }
  }
  // The keyring first: after a key change, the new key doesn't open any point yet (the phone may keep using the old
  // one for a while), but it does open the keyring it sealed itself.
  // All of them (not just the latest): someone with the dashboard token could upload junk to push the good keyring out
  // of the window. They are small and the server has a cap.
  const rings = [...(index.blobs.keyring ?? [])].filter((m) => m.bytes <= MAX_RING_BOX).sort((a, b) => b.received_at.localeCompare(a.received_at));
  const metas = [...rings, ...[...index.blobs.labels, ...index.blobs.import].sort((a, b) => b.received_at.localeCompare(a.received_at)).slice(0, 20)];
  for (const meta of metas) {
    const sealed = await bytes(`/os/api/location/blob/${meta.kind}/${encodeURIComponent(meta.name)}`);
    const cap = meta.kind === "keyring" ? MAX_RING_PLAIN : meta.kind === "labels" ? 32 * 1024 * 1024 : undefined;
    try { if (await openJson(key, sealed, cap)) return "ok"; } catch { /* */ }
  }
  return lastDays.length || metas.length ? "wrong" : "unknown";
}

export async function pool<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>, onProgress?: (done: number) => void): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0, done = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
      done += 1;
      onProgress?.(done);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}
