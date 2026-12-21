import { type Live } from "@/lib/api";
import { clip, num, obj, type Obj, str } from "@/lib/data";
import { dtf, fmtDateTime } from "@/lib/format";

// Tivra (attention, Mac + Pixel) read through the gateway, Diego only. Shared by the Attention page and the Overview
// card. Everything here is a gap until Tivra says otherwise: locked, no derived data and paused are NEVER 0 minutes.
// Third-party text (app names, domains) is cut short and stripped of control and bidi characters before it is shown.

export type Reading =
  | { kind: "loading" }
  | { kind: "off" }                       // no live connection (service down, 503, odd shape)
  | { kind: "gap"; reason: string }       // Tivra answered, with nothing to show
  | { kind: "data"; data: Obj; live: Live<Obj> };

export const GAP_TITLE: Record<string, string> = { locked: "Locked", no_derived_data: "No data yet", paused: "Paused" };
export const GAP_TEXT: Record<string, string> = {
  locked: "Tivra is locked. It locks on every restart; unlock it from the Mac app.",
  no_derived_data: "The Mac has not sent this day to Tivra yet (mirror off or still catching up).",
  paused: "Tracking is paused on the device.",
};
// Own-property lookups only: a word like "toString" must never resolve to something from Object.prototype.
export const gapTitle = (reason: string) => (Object.hasOwn(GAP_TITLE, reason) ? GAP_TITLE[reason] : "No data");
export const gapText = (reason: string) => (Object.hasOwn(GAP_TEXT, reason) ? GAP_TEXT[reason] : "No data yet");
// Timestamps from a third party: a finite number inside the range a Date accepts, or nothing.
export const ts = (v: unknown): number | null => { const n = num(v); return n !== null && Math.abs(n) <= 8.64e15 ? n : null; };
// Third-party text shown as plain text: no control or bidi-override characters (they can reorder what is read).
export const clean = (v: unknown, n: number) => clip(v, n).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, "");
export const label = (v: unknown, n = 30) => clean(v, n).replace(/_/g, " ");

export function read(live: { data: Live<Obj> | null; error: string | null }): Reading {
  if (live.error) return { kind: "off" };
  if (!live.data) return { kind: "loading" };
  const payload = obj(live.data.data);
  if (!payload) return { kind: "off" };
  const gap = str(payload.gap);
  if (gap) return Object.hasOwn(GAP_TITLE, gap) ? { kind: "gap", reason: gap } : { kind: "off" };
  // Tivra wraps its own answers: {"aviso": …, "data": {…}}. The server's day summary is already flat.
  return { kind: "data", data: obj(payload.data) ?? payload, live: live.data };
}

export const dayOnly = (v: string | null) => (v !== null && /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : null);
export const clock = (ms: number) => dtf({ hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(new Date(ms));
/** A day's adherence only counts if the day has coverage: with none, the 0 Tivra sends means "not measured". */
export function observed(row: Obj): number | null {
  const coverage = num(row.coverage_pct);
  const adherence = num(row.adherence_pct);
  return row.found === false || coverage === null || coverage <= 0 ? null : adherence;
}

/** The server state, from tivra_health: what Tivra says about itself, never inferred from missing data. */
export function healthState(health: Reading, now: number): { title: string; hint: string } {
  if (health.kind === "loading") return { title: "…", hint: "Loading" };
  if (health.kind === "off") return { title: "Offline", hint: "No live connection to Tivra" };
  if (health.kind === "gap") return { title: gapTitle(health.reason), hint: gapText(health.reason) };
  const d = health.data;
  if (d.state === "locked" || d.database === "locked") return { title: GAP_TITLE.locked, hint: GAP_TEXT.locked };
  const derived = obj(d.derived_data);
  if (derived && derived.available === false) return { title: GAP_TITLE.no_derived_data, hint: GAP_TEXT.no_derived_data };
  const paused = ts(d.paused_until_ts);
  if (paused !== null && paused > now) return { title: GAP_TITLE.paused, hint: `Until ${clock(paused)}` };
  // Healthy only if Tivra says so in so many words; anything else it sends is "unknown", never a quiet green.
  if (d.state !== "unlocked" || d.database !== "ok") return { title: "Unknown", hint: "Tivra answered with a state this page does not recognize" };
  const through = ts(obj(d.mirror)?.through_ts);
  const stale = num(obj(d.mirror)?.stale_rule_days);
  return {
    title: "Unlocked",
    hint: through === null ? "The Mac has not mirrored a day yet"
      : `Mirror through ${fmtDateTime(new Date(through).toISOString())}${stale ? ` · ${stale} ${stale === 1 ? "day" : "days"} waiting to be re-sent` : ""}`,
  };
}
