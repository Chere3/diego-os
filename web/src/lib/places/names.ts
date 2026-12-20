// Approximate name for an unnamed place, from public OpenStreetMap data that the browser downloads IN FULL
// (web/scripts/lugares-names.mjs). The lookup is local: nobody, not even zephyr, knows which coordinates are queried.

type Cat = "poi" | "spot" | "road" | "hood" | "town";
interface Index { lat: Float64Array; lon: Float64Array; name: Int32Array; cell: number; grid: Map<string, number[]> }
export interface Gazetteer { names: string[]; idx: Record<Cat, Index> }

// grid cell per category: at least the search radius, so checking the 9 neighbors is enough
const CELL: Record<Cat, number> = { poi: 0.002, spot: 0.001, road: 0.002, hood: 0.02, town: 0.25 };
// poi = large places (university, hospital, mall, park); spot = shops and restaurants: only if you were there
const MAX_M: Record<Cat, number> = { poi: 80, spot: 25, road: 50, hood: 1500, town: 20000 };
const MAX_ROWS = 2_000_000;

function build(packed: unknown, cell: number, nNames: number): Index {
  const arr = Array.isArray(packed) ? packed : [];
  const n = Math.min(MAX_ROWS, Math.floor(arr.length / 3));
  const lat = new Float64Array(n), lon = new Float64Array(n), name = new Int32Array(n);
  const grid = new Map<string, number[]>();
  let la = 0, lo = 0, k = 0;
  for (let i = 0; i < n; i++) {
    const dLa = Number(arr[3 * i]), dLo = Number(arr[3 * i + 1]), nm = Number(arr[3 * i + 2]);
    if (!Number.isFinite(dLa) || !Number.isFinite(dLo) || !Number.isInteger(nm) || nm < 0 || nm >= nNames) break;
    la += dLa; lo += dLo;
    const a = la / 1e5, b = lo / 1e5;
    if (a < -90 || a > 90 || b < -180 || b > 180) continue;
    lat[k] = a; lon[k] = b; name[k] = nm;
    const key = `${Math.floor(a / cell)}:${Math.floor(b / cell)}`;
    const list = grid.get(key);
    if (list) list.push(k); else grid.set(key, [k]);
    k++;
  }
  return { lat: lat.subarray(0, k), lon: lon.subarray(0, k), name: name.subarray(0, k), cell, grid };
}

/** The file is untrusted data (it came from the server): shape and size are checked, nothing is read as HTML. */
export function parseGazetteer(json: unknown): Gazetteer | null {
  if (!json || typeof json !== "object") return null;
  const o = json as Record<string, unknown>;
  if (o.v !== 1 || !Array.isArray(o.names)) return null;
  const names = (o.names as unknown[]).slice(0, 500_000).map((x) => (typeof x === "string" ? x.slice(0, 80) : ""));
  const idx = {} as Record<Cat, Index>;
  for (const c of Object.keys(CELL) as Cat[]) idx[c] = build(o[c], CELL[c], names.length);
  return { names, idx };
}

function nearest(g: Gazetteer, cat: Cat, lat: number, lon: number): { name: string; m: number } | null {
  const ix = g.idx[cat];
  const cy = Math.floor(lat / ix.cell), cx = Math.floor(lon / ix.cell);
  const kx = 111320 * Math.cos((lat * Math.PI) / 180);
  let best = -1, bestM = MAX_M[cat];
  for (let dy = -1; dy <= 1; dy++) for (let dx = -1; dx <= 1; dx++) {
    for (const i of ix.grid.get(`${cy + dy}:${cx + dx}`) ?? []) {
      const m = Math.hypot((ix.lat[i] - lat) * 111320, (ix.lon[i] - lon) * kx);
      if (m <= bestM) { best = i; bestM = m; }
    }
  }
  return best < 0 ? null : { name: g.names[ix.name[best]], m: bestM };
}

/** The business where you were (~25 m), or a large place nearby (~80 m: "Plaza Galerías"); otherwise the street and
 * the neighborhood ("Avenida Vallarta, Providencia"); otherwise the neighborhood or the town. null if nothing is near. */
export function describePlace(g: Gazetteer, lat: number, lon: number): string | null {
  const spot = nearest(g, "spot", lat, lon);
  if (spot?.name) return spot.name;
  const poi = nearest(g, "poi", lat, lon);
  if (poi?.name) return poi.name;
  const road = nearest(g, "road", lat, lon), hood = nearest(g, "hood", lat, lon), town = nearest(g, "town", lat, lon);
  const area = hood?.name ?? (town && town.m <= 4000 ? town.name : null);
  if (road?.name) return area && area !== road.name ? `${road.name}, ${area}` : road.name;
  if (hood?.name) return town && town.name !== hood.name ? `${hood.name}, ${town.name}` : hood.name;
  if (town?.name) return town.m <= 4000 ? town.name : `Near ${town.name}`;
  return null;
}
