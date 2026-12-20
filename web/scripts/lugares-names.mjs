// Names for the unnamed places in Places, taken from the same OSM tiles that are already on zephyr.
//
//   node web/scripts/lugares-names.mjs /srv/diego-os/tiles
//
// Writes <dir>/names.json.gz: points of interest, streets (sampled every ~60 m), neighborhoods and towns, with
// coordinates in 1e-5 degrees, delta-encoded. It is public OpenStreetMap data: the browser downloads the WHOLE file
// and searches it, so no request reveals which places you visit. Uses no network.
import { createRequire } from "node:module";
import { open, writeFile, rename, chmod } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import path from "node:path";

const require = createRequire(new URL("../package.json", import.meta.url));
const pmMod = await import(require.resolve("pmtiles"));
const PMTiles = pmMod.PMTiles ?? pmMod.default?.PMTiles;
const vtMod = await import(require.resolve("@mapbox/vector-tile"));
const VectorTile = vtMod.VectorTile ?? vtMod.default?.VectorTile;
const pbfMod = await import(require.resolve("pbf"));
const Pbf = pbfMod.default?.default ?? pbfMod.default ?? pbfMod;

const dir = process.argv[2] ?? "/srv/diego-os/tiles";
const ROAD_STEP_M = 60;
// Noise: not places where anyone stays.
const SKIP_POI = new Set(["administrative", "bench", "waste_basket", "bicycle_parking", "parking_entrance", "post_box", "atm",
  "vending_machine", "toilets", "bus_stop", "stop", "halt", "platform", "water", "artwork", "residential", "yes", "pedestrian",
  "footway", "living_street", "tree", "speed_camera", "drinking_water", "information", "parking", "recycling", "bicycle_rental",
  "fountain", "grass", "track", "construction", "industrial", "farmyard", "wood", "forest", "heath", "meadow", "subway_entrance",
  "bicycle_repair_station", "charging_station", "taxi", "viewpoint", "memorial", "monument", "tree_row", "kiosk"]);
// Large, well-known places: they count up to ~80 m. Everything else (shops, restaurants) only if you were within ~25 m.
const LANDMARK = new Set(["university", "college", "college;university", "school", "kindergarten", "hospital", "clinic", "mall",
  "department_store", "supermarket", "marketplace", "park", "garden", "stadium", "sports_centre", "fitness_centre", "pitch",
  "bus_station", "station", "aerodrome", "airport", "museum", "theatre", "cinema", "library", "townhall", "courthouse",
  "place_of_worship", "zoo", "attraction", "hotel", "motel", "cemetery", "conference_centre", "events_venue", "arts_centre",
  "recreation_ground", "community_centre", "police", "fire_station", "post_office", "nature_reserve", "golf_course",
  "language_school", "driving_school", "casino", "nightclub", "theme_park", "water_park", "dog_park", "playground"]);

class FileSource {
  constructor(file) { this.file = file; this.fh = null; }
  getKey() { return this.file; }
  async getBytes(offset, length) {
    this.fh ??= await open(this.file);
    const buf = Buffer.alloc(length);
    await this.fh.read(buf, 0, length, offset);
    return { data: buf.buffer.slice(buf.byteOffset, buf.byteOffset + length) };
  }
}

const toLon = (x, z) => (x / 2 ** z) * 360 - 180;
const toLat = (y, z) => { const n = Math.PI - (2 * Math.PI * y) / 2 ** z; return (180 / Math.PI) * Math.atan(Math.sinh(n)); };
const metersBetween = (a, b) => {
  const dLat = (b[0] - a[0]) * 111320, dLon = (b[1] - a[1]) * 111320 * Math.cos((a[0] * Math.PI) / 180);
  return Math.hypot(dLat, dLon);
};

const names = [], nameIdx = new Map();
const idOf = (s) => { let i = nameIdx.get(s); if (i === undefined) { i = names.length; names.push(s); nameIdx.set(s, i); } return i; };
const cats = { poi: new Map(), spot: new Map(), road: new Map(), hood: new Map(), town: new Map() };
const add = (cat, lat, lon, name, cellDeg) => {
  const clean = String(name).trim().slice(0, 80);
  if (!clean) return;
  const key = `${clean}|${Math.round(lat / cellDeg)}|${Math.round(lon / cellDeg)}`;
  if (!cats[cat].has(key)) cats[cat].set(key, [Math.round(lat * 1e5), Math.round(lon * 1e5), idOf(clean)]);
};

async function* tilesOf(pm, z) {
  const h = await pm.getHeader();
  const x0 = Math.floor(((h.minLon + 180) / 360) * 2 ** z), x1 = Math.floor(((h.maxLon + 180) / 360) * 2 ** z);
  const yOf = (lat) => Math.floor(((1 - Math.log(Math.tan((lat * Math.PI) / 180) + 1 / Math.cos((lat * Math.PI) / 180)) / Math.PI) / 2) * 2 ** z);
  for (let x = x0; x <= x1; x++) for (let y = yOf(h.maxLat); y <= yOf(h.minLat); y++) {
    const t = await pm.getZxy(z, x, y);
    if (t) yield { x, y, vt: new VectorTile(new Pbf(new Uint8Array(t.data))) };
  }
}

function geo(ft, x, y, z) {
  const ext = ft.extent;
  return ft.loadGeometry().map((ring) => ring.map((p) => [toLat(y + p.y / ext, z), toLon(x + p.x / ext, z)]));
}
const centroid = (rings) => { let a = 0, b = 0, n = 0; for (const p of rings[0] ?? []) { a += p[0]; b += p[1]; n++; } return n ? [a / n, b / n] : null; };

async function city(file) {
  const pm = new PMTiles(new FileSource(file));
  const z = (await pm.getHeader()).maxZoom;
  let n = 0;
  for await (const { x, y, vt } of tilesOf(pm, z)) {
    n++;
    for (const [layerName, layer] of Object.entries(vt.layers)) {
      for (let i = 0; i < layer.length; i++) {
        const ft = layer.feature(i), pr = ft.properties;
        if (!pr.name) continue;
        if (layerName === "pois" && !SKIP_POI.has(pr.kind)) {
          const c = centroid(geo(ft, x, y, z)); if (c) add(LANDMARK.has(pr.kind) ? "poi" : "spot", c[0], c[1], pr.name, 0.0003);
        } else if (layerName === "places" && (pr.kind === "neighbourhood" || pr.kind === "macrohood")) {
          const c = centroid(geo(ft, x, y, z)); if (c) add("hood", c[0], c[1], pr.name, 0.002);
        } else if (layerName === "places" && pr.kind === "locality") {
          const c = centroid(geo(ft, x, y, z)); if (c) add("town", c[0], c[1], pr.name, 0.01);
        } else if (layerName === "roads" && ft.type === 2) {
          for (const line of geo(ft, x, y, z)) {
            let carry = ROAD_STEP_M;                      // sample a point every ~60 m along the street
            for (let k = 1; k < line.length; k++) {
              const a = line[k - 1], b = line[k], d = metersBetween(a, b);
              let at = ROAD_STEP_M - carry;
              while (at <= d) { const f = d ? at / d : 0; add("road", a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f, pr.name, 0.0005); at += ROAD_STEP_M; }
              carry = (carry + d) % ROAD_STEP_M;
            }
          }
        }
      }
    }
  }
  return n;
}

async function country(file) {
  const pm = new PMTiles(new FileSource(file));
  const z = Math.min(10, (await pm.getHeader()).maxZoom);
  let n = 0;
  for await (const { x, y, vt } of tilesOf(pm, z)) {
    n++;
    const layer = vt.layers.places;
    if (!layer) continue;
    for (let i = 0; i < layer.length; i++) {
      const ft = layer.feature(i), pr = ft.properties;
      if (pr.name && pr.kind === "locality") { const c = centroid(geo(ft, x, y, z)); if (c) add("town", c[0], c[1], pr.name, 0.01); }
    }
  }
  return n;
}

const pack = (rows) => {
  rows.sort((p, q) => p[0] - q[0] || p[1] - q[1]);
  const out = [];
  let la = 0, lo = 0;
  for (const [a, b, n] of rows) { out.push(a - la, b - lo, n); la = a; lo = b; }
  return out;
};

const t0 = Date.now();
const counts = {};
for (const f of ["jalisco.pmtiles"]) counts[f] = await city(path.join(dir, f)).catch((e) => { console.error(f, e.message); return 0; });
for (const f of ["mexico.pmtiles"]) counts[f] = await country(path.join(dir, f)).catch((e) => { console.error(f, e.message); return 0; });
const body = { v: 1, names, poi: pack([...cats.poi.values()]), spot: pack([...cats.spot.values()]), road: pack([...cats.road.values()]), hood: pack([...cats.hood.values()]), town: pack([...cats.town.values()]) };
const gz = gzipSync(Buffer.from(JSON.stringify(body)), { level: 9 });
const out = path.join(dir, "names.json.gz"), tmp = `${out}.tmp`;
await writeFile(tmp, gz, { mode: 0o600 });
await chmod(tmp, 0o600);
await rename(tmp, out);
console.log(JSON.stringify({ tiles: counts, names: names.length, poi: cats.poi.size, spot: cats.spot.size, road: cats.road.size, hood: cats.hood.size, town: cats.town.size,
  bytes: gz.length, seconds: Math.round((Date.now() - t0) / 1000) }));
