// Places map: Leaflet + a LOCAL base map (Protomaps .pmtiles from OpenStreetMap, served by the Diego OS API with its
// token) + our own canvas heat layer. Nothing is requested from third parties: no tiles, no fonts, no icons.
// Text (place names) goes in as textContent, never as HTML.
import { API_ORIGIN } from "@/lib/origin";
import "leaflet/dist/leaflet.css";
import L from "leaflet";
import { FetchSource, PMTiles } from "pmtiles";
import { leafletLayer } from "protomaps-leaflet";
import { useEffect, useRef } from "react";
import { getToken } from "@/lib/api";
import type { Place, Point } from "@/lib/places/model";

export interface MapTile { name: string; bytes: number }

// Known base maps: up to which zoom they carry data and what they cover (to draw the detailed one over the general one).
const TILE_HINTS: Record<string, { maxDataZoom: number; bounds?: L.LatLngBoundsExpression; z: number }> = {
  "mexico.pmtiles": { maxDataZoom: 12, z: 1 },
  "jalisco.pmtiles": { maxDataZoom: 15, bounds: [[20.1, -104.2], [21.2, -102.8]], z: 2 },
};

// ---- heat layer (screen canvas; redrawn on move/zoom) ----
const GRADIENT: [number, string][] = [[0.0, "rgba(37,99,235,0)"], [0.25, "#2563eb"], [0.5, "#06b6d4"], [0.7, "#84cc16"], [0.85, "#f59e0b"], [1.0, "#ef4444"]];

function palette(): Uint8ClampedArray {
  const c = document.createElement("canvas");
  c.width = 256; c.height = 1;
  const ctx = c.getContext("2d")!;
  const g = ctx.createLinearGradient(0, 0, 256, 0);
  for (const [stop, color] of GRADIENT) g.addColorStop(stop, color);
  ctx.fillStyle = g;
  ctx.fillRect(0, 0, 256, 1);
  return ctx.getImageData(0, 0, 256, 1).data;
}

class HeatLayer extends L.Layer {
  private canvas: HTMLCanvasElement | null = null;
  private points: [number, number, number][] = [];
  private colors = palette();
  private radius = 16;

  setData(points: [number, number, number][]) {
    this.points = points;
    this.redraw();
  }

  onAdd(map: L.Map) {
    this.canvas = L.DomUtil.create("canvas", "leaflet-zoom-hide") as HTMLCanvasElement;
    this.canvas.style.pointerEvents = "none";
    map.getPanes().overlayPane.appendChild(this.canvas);
    map.on("moveend zoomend resize", this.redraw, this);
    this.redraw();
    return this;
  }

  onRemove(map: L.Map) {
    map.off("moveend zoomend resize", this.redraw, this);
    this.canvas?.remove();
    this.canvas = null;
    return this;
  }

  redraw() {
    const map = (this as unknown as { _map?: L.Map })._map;
    const canvas = this.canvas;
    if (!map || !canvas) return;
    const size = map.getSize();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = size.x * dpr; canvas.height = size.y * dpr;
    canvas.style.width = `${size.x}px`; canvas.style.height = `${size.y}px`;
    L.DomUtil.setPosition(canvas, map.containerPointToLayerPoint([0, 0]));
    const ctx = canvas.getContext("2d", { willReadFrequently: true })!;
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    if (!this.points.length) return;
    // 1) bin into screen cells (fast with hundreds of thousands of points)
    const r = this.radius * dpr, cell = Math.max(2, Math.round(r / 3));
    const bins = new Map<number, [number, number, number]>();
    const pad = this.radius * 2;
    const bounds = map.getBounds().pad(0.1);
    const cols = Math.ceil(canvas.width / cell) + 4;
    for (const [lat, lon, w] of this.points) {
      if (!bounds.contains([lat, lon])) continue;
      const p = map.latLngToContainerPoint([lat, lon]);
      if (p.x < -pad || p.y < -pad || p.x > size.x + pad || p.y > size.y + pad) continue;
      const cx = Math.floor((p.x * dpr) / cell) + 2, cy = Math.floor((p.y * dpr) / cell) + 2;
      const k = cy * cols + cx;
      const b = bins.get(k);
      if (b) b[2] += w; else bins.set(k, [(cx - 2 + 0.5) * cell, (cy - 2 + 0.5) * cell, w]);
    }
    if (!bins.size) return;
    // 2) log scale against the real maximum: 300 h at home still sit above 2 min passing down a street, but
    //    places with only a few hours don't disappear.
    let max = 0;
    for (const b of bins.values()) if (b[2] > max) max = b[2];
    const logMax = Math.log1p(max) || 1;
    const sprite = document.createElement("canvas");
    sprite.width = sprite.height = Math.ceil(r * 2);
    const sctx = sprite.getContext("2d")!;
    const grad = sctx.createRadialGradient(r, r, 0, r, r, r);
    grad.addColorStop(0, "rgba(0,0,0,1)"); grad.addColorStop(1, "rgba(0,0,0,0)");
    sctx.fillStyle = grad;
    sctx.fillRect(0, 0, sprite.width, sprite.height);
    for (const [x, y, w] of bins.values()) {
      ctx.globalAlpha = Math.min(1, 0.08 + 0.92 * (Math.log1p(w) / logMax));
      ctx.drawImage(sprite, x - r, y - r);
    }
    ctx.globalAlpha = 1;
    // 3) color by intensity
    const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const px = img.data;
    for (let i = 3; i < px.length; i += 4) {
      const a = px[i];
      if (!a) continue;
      const j = a * 4;
      px[i - 3] = this.colors[j]; px[i - 2] = this.colors[j + 1]; px[i - 1] = this.colors[j + 2];
      px[i] = Math.min(255, a * 1.15);
    }
    ctx.putImageData(img, 0, 0);
  }
}

function tooltip(text: string): HTMLElement {
  const el = document.createElement("span");
  el.textContent = text;
  return el;
}

export interface MapProps {
  tiles: MapTile[];
  heat: [number, number, number][];
  path: Point[] | null;
  places: Place[];
  focus: { lat: number; lon: number; zoom?: number } | null;
  dark: boolean;
  onPlace?: (p: Place) => void;
  placeTitle: (p: Place) => string;
}

export function PlacesMap({ tiles, heat, path, places, focus, dark, onPlace, placeTitle }: MapProps) {
  const holder = useRef<HTMLDivElement>(null);
  const map = useRef<L.Map | null>(null);
  const heatLayer = useRef<HeatLayer | null>(null);
  const overlay = useRef<L.LayerGroup | null>(null);
  const base = useRef<L.Layer[]>([]);
  const fitted = useRef(false);

  useEffect(() => {
    if (!holder.current || map.current) return;
    const m = L.map(holder.current, { center: [20.6736, -103.344], zoom: 11, minZoom: 3, maxZoom: 18, worldCopyJump: false,
      attributionControl: true, zoomControl: true, preferCanvas: true, scrollWheelZoom: false });
    m.attributionControl.setPrefix(false);
    // The wheel doesn't hijack page scroll: the map takes it only after a click, and releases it on leaving.
    m.on("click focus", () => m.scrollWheelZoom.enable());
    m.on("mouseout blur", () => m.scrollWheelZoom.disable());
    heatLayer.current = new HeatLayer().addTo(m) as HeatLayer;
    overlay.current = L.layerGroup().addTo(m);
    map.current = m;
    const ro = new ResizeObserver(() => m.invalidateSize());
    ro.observe(holder.current);
    // If it unmounts mid zoom animation (locking right after opening), Leaflet leaves a timer that later reads
    // panes that are already gone: it is cancelled and neutralized before removing the map.
    return () => {
      ro.disconnect();
      m.stop(); m.off(); m.remove(); map.current = null;
      // Animated zoom is scheduled with requestAnimationFrame and then a setTimeout: they can fire after
      // remove(). Those steps become no-ops on this dead instance.
      const dead = m as unknown as Record<"_animateZoom" | "_onZoomTransitionEnd" | "_move" | "_moveStart", unknown>
        & { _transitionEndTimer?: number };
      window.clearTimeout(dead._transitionEndTimer);
      const noop = function (this: unknown) { return this; };
      dead._animateZoom = noop; dead._onZoomTransitionEnd = noop; dead._move = noop; dead._moveStart = noop;
    };
  }, []);

  // base map (local, with Diego's token on every Range request)
  useEffect(() => {
    const m = map.current;
    if (!m) return;
    for (const layer of base.current) m.removeLayer(layer);
    base.current = [];
    const headers = new Headers({ Authorization: `Bearer ${getToken() ?? ""}` });
    const sorted = [...tiles].sort((a, b) => (TILE_HINTS[a.name]?.z ?? 0) - (TILE_HINTS[b.name]?.z ?? 0));
    for (const tile of sorted) {
      const hint = TILE_HINTS[tile.name] ?? { maxDataZoom: 14, z: 0 };
      const pm = new PMTiles(new FetchSource(`${API_ORIGIN}/os/api/location/tiles/${tile.name}`, headers));
      const layer = leafletLayer({ url: pm, flavor: dark ? "dark" : "light", lang: "es" /* map labels: local place names */, maxDataZoom: hint.maxDataZoom,
        bounds: hint.bounds, noWrap: true, zIndex: hint.z,
        attribution: "© OpenStreetMap · Protomaps (local)" }) as unknown as L.Layer;
      layer.addTo(m);
      base.current.push(layer);
    }
  }, [tiles, dark]);

  useEffect(() => { heatLayer.current?.setData(heat); }, [heat]);

  useEffect(() => {
    const m = map.current, group = overlay.current;
    if (!m || !group) return;
    group.clearLayers();
    const ink = dark ? "#e5e7eb" : "#111827";
    for (const p of places.slice(0, 60)) {
      const marker = L.circleMarker([p.lat, p.lon], { radius: 5, weight: 1.5, color: ink, fillColor: ink, fillOpacity: 0.25 });
      marker.bindTooltip(tooltip(placeTitle(p)), { direction: "top", offset: [0, -6] });
      if (onPlace) marker.on("click", () => onPlace(p));
      group.addLayer(marker);
    }
    if (path && path.length > 1) {
      const line = L.polyline(path.map((p) => [p.lat, p.lon] as [number, number]), { color: dark ? "#93c5fd" : "#1d4ed8", weight: 3, opacity: 0.85 });
      group.addLayer(line);
      m.invalidateSize();
      if (!focus) m.fitBounds(line.getBounds(), { padding: [30, 30], maxZoom: 16 });
    } else if (!fitted.current && heat.length) {
      const lats = heat.map((h) => h[0]).sort((a, b) => a - b), lons = heat.map((h) => h[1]).sort((a, b) => a - b);
      const q = (a: number[], f: number) => a[Math.floor((a.length - 1) * f)];
      m.invalidateSize(); // the container may have been measured after the map was created (lazy-loaded view)
      m.fitBounds([[q(lats, 0.02), q(lons, 0.02)], [q(lats, 0.98), q(lons, 0.98)]], { padding: [20, 20], maxZoom: 14 });
      fitted.current = true;
    }
  }, [places, path, dark, onPlace, placeTitle, heat, focus]);

  useEffect(() => {
    if (focus && map.current) map.current.setView([focus.lat, focus.lon], focus.zoom ?? 16);
  }, [focus]);

  // isolate: Leaflet's z-indexes (400+) stay inside the map and don't cover the dashboard's sticky bar.
  return <div ref={holder} className="places-map relative isolate z-0 h-full w-full overflow-hidden rounded-md" />;
}
