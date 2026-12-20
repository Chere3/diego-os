// Google Timeline import, 100 % in the browser: the file never leaves this device in the clear. It is read,
// normalized, encrypted per month, and only the ciphertext is uploaded.
//
// Formats (there is no official spec; see docs/diego-os/13-places.md):
//  - Android, phone export (Timeline.json): { semanticSegments, rawSignals, userLocationProfile }
//  - iOS, phone export: an array of segments with "geo:lat,lng" strings
//  - Old Takeout, Records.json: { locations: [{ latitudeE7, longitudeE7, accuracy, timestamp | timestampMs }] }
//  - Old Takeout, Semantic Location History (per month): { timelineObjects: [{ placeVisit } | { activitySegment }] }
import type { Point, Trip, Visit } from "./model";
import { cleanTrip, cleanVisit, okTime, validCoord } from "./model";

export interface Parsed { format: string; points: Point[]; visits: Visit[]; trips: Trip[] }

type J = Record<string, unknown>;
const isObj = (v: unknown): v is J => typeof v === "object" && v !== null && !Array.isArray(v);
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);
const num = (v: unknown): number | undefined => {
  const n = typeof v === "number" ? v : typeof v === "string" && v.trim() !== "" ? Number(v) : NaN;
  return Number.isFinite(n) ? n : undefined;
};

/** "20.6736°, -103.3440°", "geo:20.67,-103.34", "20.67,-103.34" → [lat, lon]. */
export function coordString(v: unknown): [number, number] | null {
  const s = str(v);
  if (!s) return null;
  const parts = s.replace(/^geo:/i, "").replace(/°/g, "").split(",").map((x) => Number(x.trim()));
  if (parts.length < 2 || !validCoord(parts[0], parts[1])) return null;
  return [parts[0], parts[1]];
}

function e7(lat: unknown, lon: unknown): [number, number] | null {
  const a = num(lat), b = num(lon);
  if (a === undefined || b === undefined) return null;
  const la = a / 1e7, lo = b / 1e7;
  return validCoord(la, lo) ? [la, lo] : null;
}

/** ISO (with Z or an offset) or epoch in ms/s (number or string) → seconds. */
export function parseTime(v: unknown): number | null {
  if (v === undefined || v === null) return null;
  const n = num(v);
  if (n !== undefined && (typeof v === "number" || /^\d+$/.test(String(v)))) return n > 1e11 ? n / 1000 : n;
  const s = str(v);
  if (!s) return null;
  const ms = Date.parse(s);
  return Number.isFinite(ms) ? ms / 1000 : null;
}

function addVisit(out: Parsed, s: number | null, e: number | null, c: [number, number] | null, extra: Partial<Visit>) {
  if (s === null || e === null || !c || e < s) return;
  out.visits.push({ s, e, lat: c[0], lon: c[1], src: "google", ...extra });
}

function androidSegments(root: J, out: Parsed) {
  for (const raw of arr(root.semanticSegments)) {
    if (!isObj(raw)) continue;
    const s = parseTime(raw.startTime), e = parseTime(raw.endTime);
    if (isObj(raw.visit)) {
      const top = isObj(raw.visit.topCandidate) ? raw.visit.topCandidate : {};
      const loc = isObj(top.placeLocation) ? coordString(top.placeLocation.latLng) : coordString(top.placeLocation);
      addVisit(out, s, e, loc, { placeId: str(top.placeId), sem: str(top.semanticType), conf: num(top.probability) });
    } else if (isObj(raw.activity)) {
      const a = raw.activity;
      const top = isObj(a.topCandidate) ? a.topCandidate : {};
      if (s !== null && e !== null) out.trips.push({ s, e, mode: str(top.type), dist: num(a.distanceMeters) });
      const from = isObj(a.start) ? coordString(a.start.latLng) : coordString(a.start);
      const to = isObj(a.end) ? coordString(a.end.latLng) : coordString(a.end);
      if (from && s !== null) out.points.push({ t: s, lat: from[0], lon: from[1], acc: 80, src: "google" });
      if (to && e !== null) out.points.push({ t: e, lat: to[0], lon: to[1], acc: 80, src: "google" });
    }
    for (const p of arr(raw.timelinePath)) {
      if (!isObj(p)) continue;
      const c = coordString(p.point);
      let t = parseTime(p.time);
      const off = num(p.durationMinutesOffsetFromStartTime);
      if (t === null && s !== null && off !== undefined && off >= 0) t = s + off * 60;
      if (c && t !== null) out.points.push({ t, lat: c[0], lon: c[1], acc: 50, src: "google" });
    }
  }
}

function androidRaw(root: J, out: Parsed) {
  for (const raw of arr(root.rawSignals)) {
    if (!isObj(raw) || !isObj(raw.position)) continue;
    const p = raw.position;
    const c = coordString(p.LatLng ?? p.latLng);
    const t = parseTime(p.timestamp);
    if (c && t !== null) {
      out.points.push({ t, lat: c[0], lon: c[1], acc: num(p.accuracyMeters) ?? 100, src: "google", vel: num(p.speedMetersPerSecond) });
    }
  }
}

function records(root: J, out: Parsed) {
  for (const raw of arr(root.locations)) {
    if (!isObj(raw)) continue;
    const c = e7(raw.latitudeE7, raw.longitudeE7);
    const t = parseTime(raw.timestamp ?? raw.timestampMs);
    if (c && t !== null) out.points.push({ t, lat: c[0], lon: c[1], acc: num(raw.accuracy) ?? 100, src: "google", vel: num(raw.velocity) });
  }
}

function semanticHistory(root: J, out: Parsed) {
  for (const raw of arr(root.timelineObjects)) {
    if (!isObj(raw)) continue;
    if (isObj(raw.placeVisit)) {
      const pv = raw.placeVisit;
      const d = isObj(pv.duration) ? pv.duration : {};
      let loc = isObj(pv.location) ? pv.location : {};
      let c = e7(loc.latitudeE7, loc.longitudeE7);
      if (!c) {
        const alt = arr(pv.otherCandidateLocations)[0];
        if (isObj(alt)) { loc = alt; c = e7(alt.latitudeE7, alt.longitudeE7); }
      }
      addVisit(out, parseTime(d.startTimestamp ?? d.startTimestampMs), parseTime(d.endTimestamp ?? d.endTimestampMs), c,
        { placeId: str(loc.placeId), sem: str(loc.semanticType), name: str(loc.name) });
    } else if (isObj(raw.activitySegment)) {
      const a = raw.activitySegment;
      const d = isObj(a.duration) ? a.duration : {};
      const s = parseTime(d.startTimestamp ?? d.startTimestampMs), e = parseTime(d.endTimestamp ?? d.endTimestampMs);
      if (s !== null && e !== null) out.trips.push({ s, e, mode: str(a.activityType), dist: num(a.distance) });
      const from = isObj(a.startLocation) ? e7(a.startLocation.latitudeE7, a.startLocation.longitudeE7) : null;
      const to = isObj(a.endLocation) ? e7(a.endLocation.latitudeE7, a.endLocation.longitudeE7) : null;
      if (from && s !== null) out.points.push({ t: s, lat: from[0], lon: from[1], acc: 80, src: "google" });
      if (to && e !== null) out.points.push({ t: e, lat: to[0], lon: to[1], acc: 80, src: "google" });
      const raw2 = isObj(a.simplifiedRawPath) ? arr(a.simplifiedRawPath.points) : [];
      for (const p of raw2) {
        if (!isObj(p)) continue;
        const c = e7(p.latE7, p.lngE7);
        const t = parseTime(p.timestamp ?? p.timestampMs);
        if (c && t !== null) out.points.push({ t, lat: c[0], lon: c[1], acc: num(p.accuracyMeters) ?? 50, src: "google" });
      }
    }
  }
}

function iosArray(items: unknown[], out: Parsed) {
  // Same walk as Android: the fields come as "geo:" strings instead of objects.
  androidSegments({ semanticSegments: items }, out);
}

// ---------------------------------------------------------------- lenient file reading

/** Result of reading a file that may be damaged: what was salvaged, how many entries were skipped and, if there was
 * damage, a sample of the spot with the digits masked (no coordinates or dates) for diagnosis. */
export interface LenientJson { value: unknown; skipped: number; damage: string | null; truncated: boolean }

const WS = new Set([" ", "\n", "\r", "\t"]);

function skipWs(text: string, i: number): number {
  while (i < text.length && WS.has(text[i])) i++;
  return i;
}

/** End (exclusive) of the JSON value starting at i: stops at the `,` or the parent's closer at depth 0.
 * Respects strings and escapes; it doesn't validate, it only delimits. */
function valueEnd(text: string, i: number): number {
  let depth = 0, inStr = false;
  for (; i < text.length; i++) {
    const ch = text[i];
    if (inStr) {
      if (ch === "\\") i++;
      else if (ch === '"') inStr = false;
    } else if (ch === '"') inStr = true;
    else if (ch === "{" || ch === "[") depth++;
    else if (ch === "}" || ch === "]") { if (depth === 0) return i; depth--; }
    else if (ch === "," && depth === 0) return i;
  }
  return text.length;
}

/** A ~80-character sample around pos that keeps only the shape: field names stay, any quoted text that is not a
 * field name becomes "…" and every digit becomes # (no coordinates, times, places or addresses). */
export function maskedSample(text: string, pos: number): string {
  const a = Math.max(0, pos - 40), b = Math.min(text.length, pos + 40);
  // Does a fall inside a string? Count from the start of its line (in JSON a string doesn't span lines).
  let inStr = false;
  for (let i = text.lastIndexOf("\n", a) + 1; i < a; i++) {
    if (inStr && text[i] === "\\") i++;
    else if (text[i] === '"') inStr = !inStr;
  }
  let out = "", i = a;
  if (inStr) {                                           // rest of a cut string: never shown
    while (i < b && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
    out += "…";
    i++;
  }
  while (i < b) {
    const ch = text[i];
    if (ch === '"') {
      let q = i + 1;
      while (q < text.length && text[q] !== '"') q += text[q] === "\\" ? 2 : 1;
      let k = q + 1;
      while (k < text.length && WS.has(text[k])) k++;
      out += text[k] === ":" && q - i <= 40 ? text.slice(i, q + 1) : '"…"';
      i = q + 1;
    } else {
      out += /[0-9]/.test(ch) ? "#" : /\s/.test(ch) ? " " : /[A-Za-z]/.test(ch) ? "?" : ch;
      i++;
    }
  }
  return out.replace(/ +/g, " ").trim();
}

function errorPos(e: unknown): number | null {
  const m = /position (\d+)/.exec((e as Error)?.message ?? "");
  return m ? Number(m[1]) : null;
}

/** JSON.parse; if it fails, salvages the top-level arrays entry by entry (semanticSegments, rawSignals,
 * locations, timelineObjects or the iOS array) and skips only the entries that can't be read. */
export function parseJsonLenient(text: string): LenientJson {
  try {
    return { value: JSON.parse(text), skipped: 0, damage: null, truncated: false };
  } catch (e) {
    const pos = errorPos(e);
    const state = { skipped: 0, truncated: false };
    const damage = pos !== null ? maskedSample(text, pos) : (e as Error).message;
    let i = skipWs(text, 0);
    if (text.charCodeAt(0) === 0xfeff) i = skipWs(text, 1);
    let value: unknown = null;
    if (text[i] === "[") value = salvageArray(text, i, state).items;
    else if (text[i] === "{") value = salvageObject(text, i, state);
    else throw e;
    return { value, skipped: state.skipped, damage, truncated: state.truncated };
  }
}

function salvageArray(text: string, i: number, state: { skipped: number; truncated: boolean }): { items: unknown[]; end: number } {
  const items: unknown[] = [];
  i++;                                                   // after "["
  for (;;) {
    i = skipWs(text, i);
    if (i >= text.length) { state.truncated = true; return { items, end: i }; }
    if (text[i] === "]") return { items, end: i + 1 };
    const end = valueEnd(text, i);
    try { items.push(JSON.parse(text.slice(i, end))); } catch { state.skipped++; }
    if (end >= text.length) { state.truncated = true; return { items, end }; }
    if (text[end] === ",") { i = end + 1; continue; }
    return { items, end: end + 1 };                      // "]" (or "}" from a badly closed array)
  }
}

function salvageObject(text: string, i: number, state: { skipped: number; truncated: boolean }): Record<string, unknown> {
  const out: Record<string, unknown> = Object.create(null);
  i++;                                                   // after "{"
  for (;;) {
    i = skipWs(text, i);
    if (i >= text.length) { state.truncated = true; return out; }
    if (text[i] === "}") return out;
    if (text[i] !== '"') { state.truncated = true; return out; }
    let q = i + 1;
    while (q < text.length && text[q] !== '"') q += text[q] === "\\" ? 2 : 1;
    const colon = skipWs(text, q + 1);
    if (q >= text.length || text[colon] !== ":") { state.truncated = true; return out; }
    let key: string;
    try { key = JSON.parse(text.slice(i, q + 1)); } catch { state.truncated = true; return out; }
    i = skipWs(text, colon + 1);
    let end: number;
    if (text[i] === "[") {
      const r = salvageArray(text, i, state);
      out[key] = r.items;
      end = skipWs(text, r.end);
    } else {
      end = valueEnd(text, i);
      try { out[key] = JSON.parse(text.slice(i, end)); } catch { state.skipped++; }
    }
    if (end >= text.length) { state.truncated = true; return out; }
    if (text[end] === ",") { i = end + 1; continue; }
    return out;
  }
}

export function parseTimeline(json: unknown): Parsed {
  // "desconocido" (unknown) is a sentinel: views/Places.tsx filters it out of the combined format name.
  const out: Parsed = { format: "desconocido", points: [], visits: [], trips: [] };
  if (Array.isArray(json)) {
    out.format = "Google Timeline (iOS)";
    iosArray(json, out);
  } else if (isObj(json)) {
    if ("semanticSegments" in json || "rawSignals" in json) {
      out.format = "Google Timeline (Android)";
      androidSegments(json, out);
      androidRaw(json, out);
    } else if ("locations" in json) {
      out.format = "Google Takeout Records.json";
      records(json, out);
    } else if ("timelineObjects" in json) {
      out.format = "Google Takeout Semantic Location History";
      semanticHistory(json, out);
    }
  }
  return clean(out);
}

/** Imports come from an arbitrary file: dates outside [2005, tomorrow], stays longer than 31 days, odd types or
 * impossible coordinates are dropped (no `push(...)`: a Records.json carries millions). */
function clean(p: Parsed): Parsed {
  const points: Point[] = [];
  for (const x of p.points) if (okTime(x.t) && validCoord(x.lat, x.lon) && Number.isFinite(x.acc)) points.push(x);
  const visits: Visit[] = [];
  for (const v of p.visits) { const c = cleanVisit(v); if (c) visits.push(c); }
  const trips: Trip[] = [];
  for (const t of p.trips) { const c = cleanTrip(t); if (c) trips.push(c); }
  return { format: p.format, points, visits, trips };
}

// ---------------------------------------------------------------- encrypted format of an import (per month)

export interface ImportPayload {
  v: 1; kind: "import"; format: string; month: string;
  // deltas: t in seconds, la/lo in microdegrees; ac in whole meters
  points: { t: number[]; la: number[]; lo: number[]; ac: number[] };
  visits: Visit[]; trips: Trip[];
}

function monthOf(t: number): string {
  const d = new Date(t * 1000);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;
}

export function monthBounds(month: string): [string, string] {
  const [y, m] = month.split("-").map(Number);
  const last = new Date(y, m, 0).getDate();
  return [`${month}-01`, `${month}-${String(last).padStart(2, "0")}`];
}

export function toMonthlyPayloads(parsed: Parsed): ImportPayload[] {
  const months = new Map<string, ImportPayload>();
  const get = (t: number) => {
    const m = monthOf(t);
    let p = months.get(m);
    if (!p) { p = { v: 1, kind: "import", format: parsed.format, month: m, points: { t: [], la: [], lo: [], ac: [] }, visits: [], trips: [] }; months.set(m, p); }
    return p;
  };
  const pts = [...parsed.points].sort((a, b) => a.t - b.t);
  const last = new Map<ImportPayload, [number, number, number]>();
  for (const p of pts) {
    const pay = get(p.t);
    const t = Math.round(p.t), la = Math.round(p.lat * 1e6), lo = Math.round(p.lon * 1e6);
    const prev = last.get(pay) ?? [0, 0, 0];
    pay.points.t.push(t - prev[0]); pay.points.la.push(la - prev[1]); pay.points.lo.push(lo - prev[2]);
    pay.points.ac.push(Math.round(Math.min(p.acc, 65535)));
    last.set(pay, [t, la, lo]);
  }
  for (const v of parsed.visits) get(v.s).visits.push(v);
  for (const tr of parsed.trips) get(tr.s).trips.push(tr);
  return [...months.values()].sort((a, b) => a.month.localeCompare(b.month));
}

/** What is decrypted isn't trusted either (whoever has the key can upload anything): it is checked field by field. */
export function fromPayload(p: ImportPayload): { points: Point[]; visits: Visit[]; trips: Trip[] } {
  const points: Point[] = [];
  const cols = p && typeof p.points === "object" && p.points ? p.points : { t: [], la: [], lo: [], ac: [] };
  const col = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
  const ts = col(cols.t), las = col(cols.la), los = col(cols.lo), acs = col(cols.ac);
  let t = 0, la = 0, lo = 0;
  const n = Math.min(ts.length, las.length, los.length, 5_000_000);
  for (let i = 0; i < n; i++) {
    const dt = ts[i], dla = las[i], dlo = los[i];
    if (typeof dt !== "number" || typeof dla !== "number" || typeof dlo !== "number") break;
    t += dt; la += dla; lo += dlo;
    const ac = acs[i];
    const pt = { t, lat: la / 1e6, lon: lo / 1e6, acc: typeof ac === "number" && Number.isFinite(ac) ? ac : 100, src: "google" as const };
    if (okTime(pt.t) && validCoord(pt.lat, pt.lon)) points.push(pt);
  }
  const visits: Visit[] = [];
  for (const v of col(p?.visits)) { const c = cleanVisit(v); if (c) visits.push(c); }
  const trips: Trip[] = [];
  for (const tr of col(p?.trips)) { const c = cleanTrip(tr); if (c) trips.push(c); }
  return { points, visits, trips };
}
