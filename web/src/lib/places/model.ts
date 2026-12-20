// Places: in-memory model (browser only, already decrypted). Points → stays → places → day.
//
// House rules: absent ≠ zero. A gap with no points is shown as "no data", never as "stayed home".

export type Src = "owntracks" | "google";

export interface Point { t: number; lat: number; lon: number; acc: number; src: Src; vel?: number }
export interface Visit { s: number; e: number; lat: number; lon: number; src: Src; placeId?: string; sem?: string; conf?: number; name?: string }
export interface Trip { s: number; e: number; mode?: string; dist?: number }
export interface Label { id: string; lat: number; lon: number; r: number; name: string }

export interface Place {
  id: string; lat: number; lon: number; name: string | null; label: Label | null; sem: string | null;
  seconds: number; visits: number; first: number; last: number;
}
export interface Stay extends Visit { place?: Place }
export type Segment =
  | { kind: "stay"; s: number; e: number; stay: Stay }
  | { kind: "move"; s: number; e: number; meters: number; mode: string; points: number }
  | { kind: "gap"; s: number; e: number };

const STAY_RADIUS_M = 110;
const STAY_MIN_S = 8 * 60;
const MAX_ACC_M = 250;
const PLACE_RADIUS_M = 150;
const SPARSE_GAP_S = 10 * 60;
const TRAVEL_MPS = 8.3; // ~30 km/h to estimate when he left, with sparse data
const DATA_GAP_S = 60 * 60;

export function meters(aLat: number, aLon: number, bLat: number, bLon: number): number {
  const r = 6371008.8, rad = Math.PI / 180;
  const dLat = (bLat - aLat) * rad, dLon = (bLon - aLon) * rad;
  const h = Math.sin(dLat / 2) ** 2 + Math.cos(aLat * rad) * Math.cos(bLat * rad) * Math.sin(dLon / 2) ** 2;
  return 2 * r * Math.asin(Math.min(1, Math.sqrt(h)));
}

// Limits for everything that comes out of a decryption or an imported file: none of it is trusted (whoever has the
// phone has the key). Absurd dates or stays lasting years would hang the tab.
export const T_MIN = Date.UTC(2005, 0, 1) / 1000;
export const MAX_STAY_S = 31 * 86400;
export const okTime = (t: unknown): t is number => typeof t === "number" && Number.isFinite(t) && t >= T_MIN && t <= Date.now() / 1000 + 86400;
const shortStr = (v: unknown, max = 200): string | undefined => (typeof v === "string" ? v.slice(0, max) : undefined);
const finite = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

export function cleanVisit(v: unknown): Visit | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  if (!okTime(o.s) || !okTime(o.e) || o.e < o.s || o.e - o.s > MAX_STAY_S) return null;
  if (!finite(o.lat) || !finite(o.lon) || !validCoord(o.lat, o.lon)) return null;
  return { s: o.s, e: o.e, lat: o.lat, lon: o.lon, src: "google", placeId: shortStr(o.placeId), sem: shortStr(o.sem, 40),
    conf: finite(o.conf) ? o.conf : undefined, name: shortStr(o.name, 120) };
}

export function cleanTrip(v: unknown): Trip | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  if (!okTime(o.s) || !okTime(o.e) || o.e < o.s || o.e - o.s > MAX_STAY_S) return null;
  return { s: o.s, e: o.e, mode: shortStr(o.mode, 40), dist: finite(o.dist) && o.dist >= 0 && o.dist < 2e7 ? o.dist : undefined };
}

export function validCoord(lat: number, lon: number): boolean {
  return Number.isFinite(lat) && Number.isFinite(lon) && Math.abs(lat) <= 90 && Math.abs(lon) <= 180 && !(lat === 0 && lon === 0);
}

/** Points sorted and without duplicates (same second and almost the same spot). */
export function normalizePoints(points: Point[]): Point[] {
  const sorted = points.filter((p) => validCoord(p.lat, p.lon) && okTime(p.t) && Number.isFinite(p.acc)).sort((a, b) => a.t - b.t);
  const out: Point[] = [];
  for (const p of sorted) {
    const prev = out[out.length - 1];
    if (prev && prev.t === p.t && meters(prev.lat, prev.lon, p.lat, p.lon) < 5) continue;
    out.push(p);
  }
  return out;
}

/** Stays: points within ~110 m for ≥ 8 min. With sparse data (the phone reports little when it doesn't move), a long
 * gap followed by a far point counts as "stayed there until leaving" (leaving at ~30 km/h). */
export function detectStays(points: Point[]): Stay[] {
  const stays: Stay[] = [];
  let n = 0, sLat = 0, sLon = 0, first = 0, last = 0;
  const flush = (until: number) => {
    if (n > 0 && until - first >= STAY_MIN_S) stays.push({ s: first, e: until, lat: sLat / n, lon: sLon / n, src: "owntracks" });
  };
  for (const p of points) {
    if (p.acc > MAX_ACC_M) continue;
    if (n === 0) { n = 1; sLat = p.lat; sLon = p.lon; first = last = p.t; continue; }
    const cLat = sLat / n, cLon = sLon / n;
    const d = meters(cLat, cLon, p.lat, p.lon);
    if (d <= STAY_RADIUS_M + Math.min(p.acc, 60)) {
      n += 1; sLat += p.lat; sLon += p.lon; last = p.t;
      continue;
    }
    const gap = Math.min(p.t - last, MAX_STAY_S);
    const leftAt = gap >= SPARSE_GAP_S ? Math.max(last, p.t - Math.min(gap, d / TRAVEL_MPS)) : last;
    flush(leftAt);
    n = 1; sLat = p.lat; sLon = p.lon; first = last = p.t;
  }
  flush(last);
  return stays;
}

/** Merges detected stays with Google visits: if a Google visit covers more than half of a detected stay, the Google
 * one wins (it carries placeId and type). */
export function mergeStays(detected: Stay[], google: Visit[]): Stay[] {
  const g = [...google].sort((a, b) => a.s - b.s);
  const keep = detected.filter((d) => {
    const dur = Math.max(1, d.e - d.s);
    let covered = 0;
    for (const v of g) {
      if (v.s >= d.e) break;
      if (v.e > d.s) covered += Math.min(v.e, d.e) - Math.max(v.s, d.s);
    }
    return covered / dur <= 0.5;
  });
  return [...keep, ...g.map((v) => ({ ...v }))].sort((a, b) => a.s - b.s);
}

const SEM_LABEL: Record<string, string> = {
  HOME: "Home", INFERRED_HOME: "Home", WORK: "Work", INFERRED_WORK: "Work",
};

export function labelFor(lat: number, lon: number, labels: Label[]): Label | null {
  let best: Label | null = null, bestD = Infinity;
  for (const l of labels) {
    const d = meters(lat, lon, l.lat, l.lon);
    if (d <= l.r && d < bestD) { best = l; bestD = d; }
  }
  return best;
}

/** Groups stays into places (≤ 150 m), weighted by time. Sets `stay.place`. */
export function buildPlaces(stays: Stay[], labels: Label[]): Place[] {
  const cell = 0.003;
  const grid = new Map<string, Place[]>();
  const places: Place[] = [];
  const sums = new Map<Place, { w: number; lat: number; lon: number; sem: Map<string, number>; names: Map<string, number> }>();
  const order = [...stays].sort((a, b) => (b.e - b.s) - (a.e - a.s));
  for (const st of order) {
    const gx = Math.floor(st.lat / cell), gy = Math.floor(st.lon / cell);
    let found: Place | null = null, bestD = Infinity;
    for (let dx = -1; dx <= 1; dx++) for (let dy = -1; dy <= 1; dy++) {
      for (const pl of grid.get(`${gx + dx}:${gy + dy}`) ?? []) {
        const d = meters(pl.lat, pl.lon, st.lat, st.lon);
        if (d <= PLACE_RADIUS_M && d < bestD) { found = pl; bestD = d; }
      }
    }
    if (!found) {
      found = { id: "", lat: st.lat, lon: st.lon, name: null, label: null, sem: null, seconds: 0, visits: 0, first: st.s, last: st.e };
      places.push(found);
      const key = `${gx}:${gy}`;
      grid.set(key, [...(grid.get(key) ?? []), found]);
      sums.set(found, { w: 0, lat: 0, lon: 0, sem: new Map(), names: new Map() });
    }
    const dur = Math.max(60, st.e - st.s);
    const acc = sums.get(found)!;
    acc.w += dur; acc.lat += st.lat * dur; acc.lon += st.lon * dur;
    if (st.sem) acc.sem.set(st.sem, (acc.sem.get(st.sem) ?? 0) + dur);
    if (st.name) acc.names.set(st.name, (acc.names.get(st.name) ?? 0) + dur);
    found.seconds += st.e - st.s; found.visits += 1;
    found.first = Math.min(found.first, st.s); found.last = Math.max(found.last, st.e);
    st.place = found;
  }
  for (const pl of places) {
    const acc = sums.get(pl)!;
    pl.lat = acc.lat / acc.w; pl.lon = acc.lon / acc.w;
    pl.id = `${pl.lat.toFixed(4)},${pl.lon.toFixed(4)}`;
    const topSem = [...acc.sem.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null;
    pl.sem = topSem;
    pl.label = labelFor(pl.lat, pl.lon, labels);
    const topName = [...acc.names.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null;
    pl.name = pl.label?.name ?? (topSem && Object.hasOwn(SEM_LABEL, topSem) ? SEM_LABEL[topSem] : topName);
  }
  return places.sort((a, b) => b.seconds - a.seconds);
}

export function modeFor(mps: number, google?: string): string {
  if (google) {
    const g = google.toUpperCase();
    if (g.includes("WALK") || g.includes("FOOT") || g.includes("RUN")) return "on foot";
    if (g.includes("CYCL") || g.includes("BIKE")) return "by bike";
    if (g.includes("BUS") || g.includes("TRAM") || g.includes("SUBWAY") || g.includes("TRAIN") || g.includes("RAIL")) return "by transit";
    if (g.includes("FLY") || g.includes("PLANE")) return "by plane";
    if (g.includes("VEHICLE") || g.includes("CAR") || g.includes("DRIVE") || g.includes("TAXI") || g.includes("MOTOR")) return "by car";
  }
  if (mps < 1.9) return "on foot";
  if (mps < 6.5) return "by bike or slow";
  if (mps < 70) return "by car";
  return "by plane";
}

function lowerBound(points: Point[], t: number): number {
  let lo = 0, hi = points.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (points[mid].t < t) lo = mid + 1; else hi = mid; }
  return lo;
}

export function pointsBetween(points: Point[], s: number, e: number): Point[] {
  return points.slice(lowerBound(points, s), lowerBound(points, e));
}

export function pathMeters(points: Point[]): number {
  let m = 0;
  for (let i = 1; i < points.length; i++) {
    if (points[i].acc > MAX_ACC_M) continue;
    m += meters(points[i - 1].lat, points[i - 1].lon, points[i].lat, points[i].lon);
  }
  return m;
}

/** The day [s, e): clipped stays, trips between them (distance from the points, mode) and gaps with no data. */
export function daySegments(s: number, e: number, stays: Stay[], points: Point[], trips: Trip[]): Segment[] {
  const out: Segment[] = [];
  const inDay = stays.filter((st) => st.e > s && st.s < e).map((st) => ({ ...st, s: Math.max(st.s, s), e: Math.min(st.e, e) }));
  let cursor = s;
  const pushBetween = (from: number, to: number) => {
    if (to - from < 60) return;
    const pts = pointsBetween(points, from, to);
    const googleTrip = trips.find((tr) => tr.e > from && tr.s < to);
    if (pts.length < 2 && !googleTrip) {
      if (to - from >= DATA_GAP_S || pts.length === 0) out.push({ kind: "gap", s: from, e: to });
      return;
    }
    const m = pts.length >= 2 ? pathMeters(pts) : googleTrip?.dist ?? 0;
    const first = pts[0]?.t ?? from, last = pts[pts.length - 1]?.t ?? to;
    const moveS = Math.max(from, Math.min(first, to)), moveE = Math.min(to, Math.max(last, from));
    if (pts.length >= 2 && moveS - from >= DATA_GAP_S) out.push({ kind: "gap", s: from, e: moveS });
    out.push({ kind: "move", s: pts.length >= 2 ? moveS : from, e: pts.length >= 2 ? moveE : to, meters: m,
      mode: modeFor(m / Math.max(60, (pts.length >= 2 ? moveE - moveS : to - from)), googleTrip?.mode), points: pts.length });
    if (pts.length >= 2 && to - moveE >= DATA_GAP_S) out.push({ kind: "gap", s: moveE, e: to });
  };
  for (const st of inDay) {
    if (st.s > cursor) pushBetween(cursor, st.s);
    out.push({ kind: "stay", s: st.s, e: st.e, stay: st });
    cursor = Math.max(cursor, st.e);
  }
  const end = Math.min(e, Date.now() / 1000);
  if (end > cursor) pushBetween(cursor, end);
  return out;
}

/** Heat map points: [lat, lon, weight]. "tiempo" (time) weighs by minutes spent there (whole stays + moving
 * stretches); "recorridos" (routes) is the density of raw points. The mode values are shared with views/Places.tsx. */
export function heatPoints(mode: "tiempo" | "recorridos", stays: Stay[], points: Point[], keep: (t: number) => boolean,
  lo = -Infinity, hi = Infinity): [number, number, number][] {
  const out: [number, number, number][] = [];
  if (mode === "recorridos") {
    for (const p of points) if (p.acc <= MAX_ACC_M && keep(p.t)) out.push([p.lat, p.lon, 1]);
    return out;
  }
  for (const st of stays) {
    // split the stay into hours so the hour and day filter applies to it
    const s0 = Math.max(st.s, lo), e0 = Math.min(st.e, hi, st.s + MAX_STAY_S);
    for (let t = s0; t < e0; t += 3600) {
      const slice = Math.min(3600, e0 - t);
      if (keep(t)) out.push([st.lat, st.lon, slice / 60]);
    }
  }
  let si = 0;
  const sorted = [...stays].sort((a, b) => a.s - b.s);
  for (let i = 0; i < points.length; i++) {
    const p = points[i];
    while (si < sorted.length && sorted[si].e < p.t) si++;
    if (si < sorted.length && sorted[si].s <= p.t && p.t <= sorted[si].e) continue; // already counted in the stay
    if (p.acc > MAX_ACC_M || !keep(p.t)) continue;
    const next = points[i + 1];
    const dt = next ? Math.min(next.t - p.t, 15 * 60) : 60;
    out.push([p.lat, p.lon, Math.max(0.2, dt / 60)]);
  }
  return out;
}

export function localDayStart(d: Date): number {
  return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime() / 1000;
}

export function isoDay(tSec: number): string {
  const d = new Date(tSec * 1000);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}
