// Places statistics, in the browser and over what is already decrypted. Everything follows the same cut as the map:
// date range, hours and weekdays (keep). The counts go in 15-minute slices so the hour filters cut the same way in
// every chart.
import { isoDay, MAX_STAY_S, meters, modeFor, type Place, type Point, type Stay, type Trip } from "./model";

const SLICE_S = 900;
const MOVE_MAX_GAP_S = 3 * 3600;     // between two stays: up to 3 h counts as "on the way"; longer, no data
const MAX_ACC_M = 250;
const TOP_PLACES = 4;

export type Grain = "day" | "week" | "month";

export interface Bucket {
  key: string; start: number; days: number;            // days in the period with any data
  known: number; home: number; away: number;            // seconds
  meters: number; places: number;
}
export interface Share { key: string; label: string; seconds: number; place?: Place }
export interface ModeShare { mode: string; seconds: number; meters: number; trips: number }
export interface Cell { known: number; away: number }

export interface PlacesStats {
  home: Place | null; grain: Grain; buckets: Bucket[];
  known: number; homeS: number; awayS: number; movingS: number; meters: number; daysWithData: number;
  grid: Cell[];                                          // 7 × 24, index day*24 + hour; day 0 = Sunday
  shares: Share[]; modes: ModeShare[];
  farthest: { meters: number; t: number } | null;
  newPlaces: number; places: number;
}

// Matches the names Diego gives his labels (Spanish or English): data, so the Spanish words stay.
const HOME_NAME = /^\s*(mi\s+)?(casa|home|hogar)\s*$/i;

/** Home: the place Diego named that; otherwise the one Google marked as home; otherwise where he spends most nights (00–06 h). */
export function findHome(places: Place[], stays: Stay[]): Place | null {
  const named = places.find((p) => p.label && HOME_NAME.test(p.label.name));
  if (named) return named;
  const sem = places.filter((p) => p.sem === "HOME" || p.sem === "INFERRED_HOME").sort((a, b) => b.seconds - a.seconds)[0];
  if (sem) return sem;
  const night = new Map<Place, number>();
  for (const s of stays) {
    if (!s.place) continue;
    const end = Math.min(s.e, s.s + MAX_STAY_S);
    for (let t = s.s; t < end; t += 1800) {
      if (new Date(t * 1000).getHours() < 6) night.set(s.place, (night.get(s.place) ?? 0) + Math.min(1800, end - t));
    }
  }
  let best: Place | null = null, bestS = 10 * 3600;   // at least ~2 full nights
  for (const [p, s] of night) if (s > bestS) { best = p; bestS = s; }
  return best;
}

export function grainFor(fromTs: number, toTs: number): Grain {
  const days = (toTs - fromTs) / 86400;
  return days <= 92 ? "day" : days <= 731 ? "week" : "month";
}

function bucketKey(t: number, grain: Grain): string {
  const d = new Date(t * 1000);
  if (grain === "day") return isoDay(t);
  if (grain === "month") return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;
  const monday = new Date(d.getFullYear(), d.getMonth(), d.getDate() - ((d.getDay() + 6) % 7), 12);
  return isoDay(monday.getTime() / 1000);
}

export function computeStats(input: {
  stays: Stay[]; points: Point[]; trips: Trip[]; places: Place[]; home: Place | null;
  fromTs: number; toTs: number; keep: (t: number) => boolean;
}): PlacesStats {
  const { points, trips, places, home, fromTs, toTs, keep } = input;
  const grain = grainFor(fromTs, toTs);

  // periods of the whole range, empty ones too (drawn as "no data")
  const buckets: Bucket[] = [];
  const byKey = new Map<string, Bucket>();
  const placeSets = new Map<Bucket, Set<string>>();
  for (let d = new Date(fromTs * 1000); d.getTime() / 1000 < toTs; d = new Date(d.getFullYear(), d.getMonth(), d.getDate() + 1)) {
    const t = d.getTime() / 1000, key = bucketKey(t, grain);
    if (!byKey.has(key)) {
      const b: Bucket = { key, start: t, days: 0, known: 0, home: 0, away: 0, meters: 0, places: 0 };
      byKey.set(key, b); buckets.push(b); placeSets.set(b, new Set());
    }
  }
  const dayHas = new Set<string>();
  const grid: Cell[] = Array.from({ length: 168 }, () => ({ known: 0, away: 0 }));
  const perPlace = new Map<Place, number>();
  let known = 0, homeS = 0, awayS = 0, movingS = 0;

  const slices = (a: number, b: number, fn: (t: number, len: number) => void) => {
    const lo = Math.max(a, fromTs), hi = Math.min(b, toTs, a + MAX_STAY_S);
    for (let t = lo; t < hi; t += SLICE_S) if (keep(t)) fn(t, Math.min(SLICE_S, hi - t));
  };
  const count = (t: number, len: number, atHome: boolean) => {
    const b = byKey.get(bucketKey(t, grain));
    if (!b) return;
    const d = new Date(t * 1000);
    const cell = grid[d.getDay() * 24 + d.getHours()];
    b.known += len; known += len; cell.known += len;
    if (atHome) { b.home += len; homeS += len; } else { b.away += len; awayS += len; cell.away += len; }
    dayHas.add(isoDay(t));
  };

  const stays = input.stays.filter((s) => s.e > fromTs && s.s < toTs).sort((a, b) => a.s - b.s);
  let prevEnd: number | null = null;
  for (const s of stays) {
    const atHome = Boolean(home && s.place === home);
    slices(s.s, s.e, (t, len) => {
      count(t, len, atHome);
      if (s.place) {
        perPlace.set(s.place, (perPlace.get(s.place) ?? 0) + len);
        const b = byKey.get(bucketKey(t, grain));
        if (b) placeSets.get(b)!.add(s.place.id);
      }
    });
    if (prevEnd !== null && s.s - prevEnd > 60 && s.s - prevEnd <= MOVE_MAX_GAP_S) {
      slices(prevEnd, s.s, (t, len) => { count(t, len, false); movingS += len; });
    }
    prevEnd = prevEnd === null ? s.e : Math.max(prevEnd, s.e);
  }

  // distance: same rules as the day line (no impossible jumps or imprecise points)
  let totalM = 0;
  let farthest: { meters: number; t: number } | null = null;
  let prev: Point | null = null;
  for (const p of points) {
    if (p.t < fromTs || p.t >= toTs) continue;
    if (home && p.acc <= MAX_ACC_M && keep(p.t)) {
      const m = meters(home.lat, home.lon, p.lat, p.lon);
      if (!farthest || m > farthest.meters) farthest = { meters: m, t: p.t };
    }
    if (prev && keep(p.t) && prev.acc <= MAX_ACC_M && p.acc <= MAX_ACC_M && p.t - prev.t <= 3600 && p.t > prev.t) {
      const m = meters(prev.lat, prev.lon, p.lat, p.lon);
      if (m / (p.t - prev.t) < 70) {
        totalM += m;
        const b = byKey.get(bucketKey(p.t, grain));
        if (b) b.meters += m;
      }
    }
    prev = p;
  }
  if (home) {
    for (const s of stays) {
      if (!keep(s.s)) continue;
      const m = meters(home.lat, home.lon, s.lat, s.lon);
      if (!farthest || m > farthest.meters) farthest = { meters: m, t: s.s };
    }
  }

  for (const b of buckets) {
    b.places = placeSets.get(b)!.size;
    let days = 0;
    for (let d = new Date(b.start * 1000), n = 0; n < 31 && d.getTime() / 1000 < toTs; d = new Date(d.getFullYear(), d.getMonth(), d.getDate() + 1), n++) {
      if (bucketKey(d.getTime() / 1000, grain) !== b.key) break;
      if (dayHas.has(isoDay(d.getTime() / 1000))) days++;
    }
    b.days = days;
  }

  // time split: home, the places with the most time, on the way, and the rest
  const ranked = [...perPlace.entries()].filter(([p]) => p !== home).sort((a, b) => b[1] - a[1]);
  const shares: Share[] = [];
  if (home && homeS > 0) shares.push({ key: "home", label: "Home", seconds: perPlace.get(home) ?? 0, place: home });
  for (const [p, s] of ranked.slice(0, TOP_PLACES)) shares.push({ key: p.id, label: "", seconds: s, place: p });
  if (movingS > 0) shares.push({ key: "move", label: "On the way", seconds: movingS });
  shares.sort((a, b) => b.seconds - a.seconds);
  const rest = ranked.slice(TOP_PLACES).reduce((a, [, s]) => a + s, 0);
  if (rest > 0) shares.push({ key: "other", label: "Other places", seconds: rest });

  // how you get around (Google trips only: they carry the mode)
  const modes = new Map<string, ModeShare>();
  for (const tr of trips) {
    if (!tr.mode || tr.e <= fromTs || tr.s >= toTs || !keep(tr.s)) continue;
    const mode = modeFor(0, tr.mode);
    const m = modes.get(mode) ?? { mode, seconds: 0, meters: 0, trips: 0 };
    m.seconds += Math.min(tr.e, toTs) - Math.max(tr.s, fromTs); m.meters += tr.dist ?? 0; m.trips += 1;
    modes.set(mode, m);
  }

  return {
    home, grain, buckets, known, homeS, awayS, movingS, meters: totalM, daysWithData: dayHas.size, grid, shares,
    modes: [...modes.values()].sort((a, b) => b.seconds - a.seconds), farthest,
    places: perPlace.size, newPlaces: places.filter((p) => p.first >= fromTs && p.first < toTs && perPlace.has(p)).length,
  };
}
