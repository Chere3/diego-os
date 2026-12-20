// Defensive reading of third-party JSON: nothing is assumed, absent ≠ zero.
export type Obj = Record<string, unknown>;

export const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
export const str = (v: unknown): string | null => (typeof v === "string" && v.length ? v : null);
export const obj = (v: unknown): Obj | null => (v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : null);
export const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
// A 200 whose body is just {error:"…"} counts as a failure; an "error" field inside real data (e.g. null) is data.
export const isLiveError = (v: unknown): boolean => {
  const o = v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  return o !== null && typeof o.error === "string" && Object.keys(o).length <= 2;
};
export const bool = (v: unknown): boolean | null => (typeof v === "boolean" ? v : null);

// Trims third-party text to show it as text (never HTML).
export const clip = (v: unknown, n = 48): string => {
  const s = typeof v === "string" ? v : v === null || v === undefined ? "" : String(v);
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
};

// JSON that arrives as text (e.g. {result:"{...}"}).
export function parseMaybe(v: unknown): unknown {
  if (typeof v !== "string") return v;
  try { return JSON.parse(v); } catch { return v; }
}

// List of YYYY-MM-DD dates from since to until, both included.
export function dayList(since: string, until: string): string[] {
  const out: string[] = [];
  const d = new Date(`${since}T12:00:00`);
  const end = new Date(`${until}T12:00:00`);
  while (d <= end && out.length < 400) {
    out.push(`${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`);
    d.setDate(d.getDate() + 1);
  }
  return out;
}

export const addDays = (iso: string, n: number) => {
  const d = new Date(`${iso}T12:00:00`);
  d.setDate(d.getDate() + n);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
};

// Monday of a date's week.
export function weekStart(iso: string): string {
  const d = new Date(`${iso}T12:00:00`);
  return addDays(iso, -((d.getDay() + 6) % 7));
}

// Local time written in an ISO with offset ("…T06:04:31-06:00") → minutes since midnight.
export function wallMinutes(iso: unknown): number | null {
  const s = str(iso);
  if (!s || s.length < 16 || s[10] !== "T") return null;
  const h = Number(s.slice(11, 13)), m = Number(s.slice(14, 16));
  return Number.isFinite(h) && Number.isFinite(m) ? h * 60 + m : null;
}
// "HH:MM" → minutes.
export function hmToMinutes(v: unknown): number | null {
  const s = str(v);
  if (!s || !/^\d{1,2}:\d{2}/.test(s)) return null;
  const [h, m] = s.split(":").map(Number);
  return h * 60 + m;
}
// "Bedtime" axis: anything before noon counts as the next day (+24 h).
export const bedAxis = (min: number | null) => (min === null ? null : min < 12 * 60 ? min + 24 * 60 : min);

// The most recent event per key (e.g. one per day).
export function latestBy<T extends { ts: string }>(rows: T[], key: (r: T) => string): Map<string, T> {
  const out = new Map<string, T>();
  for (const r of rows) {
    const k = key(r);
    const prev = out.get(k);
    if (!prev || prev.ts < r.ts) out.set(k, r);
  }
  return out;
}

// Time-of-day axis with margin: domain on whole hours and one tick per hour (or every 2 h if wide).
export function timeAxis(values: (number | null | undefined)[]): { domain: [number, number]; ticks: number[] } {
  const v = values.filter((x): x is number => typeof x === "number");
  if (!v.length) return { domain: [0, 1440], ticks: [] };
  const lo = Math.floor((Math.min(...v) - 15) / 60) * 60, hi = Math.ceil((Math.max(...v) + 15) / 60) * 60;
  const step = hi - lo > 8 * 60 ? 120 : 60;
  const ticks: number[] = [];
  for (let t = lo; t <= hi; t += step) ticks.push(t);
  return { domain: [lo, hi], ticks };
}
