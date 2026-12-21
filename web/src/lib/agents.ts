import { useEffect, useState } from "react";
import { type Live, useLive } from "@/lib/api";
import { arr, num, obj, type Obj, str } from "@/lib/data";
import { dtf, LOCALE } from "@/lib/format";
import { clean } from "@/lib/tivra";

// Agents and Projects (the `usage` and `projects` read-only MCPs through the gateway), owner only. Everything is read
// defensively: the collector drops null and empty values, so any optional field may be missing, and a missing value is
// a labeled gap, never a 0. Every cost is API-equivalent value (tokens at API list prices), never a bill.

export type Read<T = Obj> =
  | { kind: "loading" }
  | { kind: "owner" }                       // the family door answers 404: this is Diego's, nothing to show
  | { kind: "off" }                         // no live connection (503, odd shape)
  | { kind: "error"; word: string }         // the tool answered {"error":"no_snapshot"} (or a named gap)
  | { kind: "data"; data: T; at: string };  // `at` = when the dashboard fetched it (gateway cache), ISO

const POLL_MS = 90_000;

/** One live key as a Reading, refreshed in the background while the page is open and visible. */
export function useKey(key: string, onAuthError: () => void): Read {
  const live = useLive<Obj>(key, onAuthError);
  const { reload } = live;
  useEffect(() => {
    const id = window.setInterval(() => { if (!document.hidden) void reload(); }, POLL_MS);
    return () => window.clearInterval(id);
  }, [reload]);
  return readKey(live);
}

export function readKey(live: { data: Live<Obj> | null; error: string | null }): Read {
  if (!live.data) {
    if (!live.error) return { kind: "loading" };
    return live.error === "HTTP 404" ? { kind: "owner" } : { kind: "off" };
  }
  const payload = obj(live.data.data);
  if (!payload) return { kind: "off" };
  const word = str(payload.error) ?? str(payload.gap);
  if (word && Object.keys(payload).length <= 2) return { kind: "error", word: clean(word, 40) };
  return { kind: "data", data: payload, at: live.data.fetched_at };
}

const ERROR_TEXT: Record<string, string> = {
  no_snapshot: "No snapshot yet: the collector has not run on this machine.",
  snapshot_too_large: "The snapshot is larger than the reader accepts.",
  snapshot_unreadable: "The snapshot could not be read.",
  snapshot_schema: "The snapshot is from another version of the collector.",
  source_unavailable: "The collector is not reachable right now.",
  unknown_project: "Unknown project.",
};
export const errorText = (word: string) => (Object.hasOwn(ERROR_TEXT, word) ? ERROR_TEXT[word] : `Unavailable (${word.replace(/_/g, " ")}).`);

// ---- freshness ----
export interface Fresh { generatedAt: number | null; stale: boolean; ageSeconds: number | null }
export function freshness(d: Obj | null): Fresh | null {
  const f = d ? obj(d.freshness) : null;
  if (!f) return null;
  const iso = str(f.generated_at);
  const t = iso ? Date.parse(iso) : NaN;
  return { generatedAt: Number.isFinite(t) ? t : null, stale: f.stale === true || (iso === null && f.stale !== false), ageSeconds: num(f.age_seconds) };
}

/** Re-renders every `ms`, so countdowns and "x ago" keep up while the page stays open. */
export function useNow(ms = 30_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), ms);
    return () => window.clearInterval(id);
  }, [ms]);
  return now;
}

// ---- formatting ----
const usd0 = new Intl.NumberFormat(LOCALE, { style: "currency", currency: "USD", maximumFractionDigits: 0 });
const usd2 = new Intl.NumberFormat(LOCALE, { style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: 2 });
const compact = new Intl.NumberFormat(LOCALE, { notation: "compact", maximumFractionDigits: 1 });
const int = new Intl.NumberFormat(LOCALE, { maximumFractionDigits: 0 });

/** API-equivalent value in USD: cents under $100, whole dollars above. Absent = a dash. */
export const usd = (v: number | null | undefined) => (v === null || v === undefined ? "—" : Math.abs(v) >= 100 ? usd0.format(v) : usd2.format(v));
export const usdAxis = (v: number) => (Math.abs(v) >= 1000 ? `$${compact.format(v)}` : `$${Math.round(v)}`);
export const tok = (v: number | null | undefined) => (v === null || v === undefined ? "—" : compact.format(v));
export const count = (v: number | null | undefined) => (v === null || v === undefined ? "—" : int.format(v));
export const pctText = (v: number | null | undefined, digits = 0) => (v === null || v === undefined ? "—" : `${v.toFixed(digits)}%`);
/** A 0..1 share as a percentage. */
export const share = (v: number | null | undefined, digits = 0) => (v === null || v === undefined ? "—" : `${(v * 100).toFixed(digits)}%`);

/** "2h 53m", "3d 4h", "12m", "<1m". */
export function span(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return "<1m";
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return m % 60 ? `${h}h ${m % 60}m` : `${h}h`;
  const d = Math.floor(h / 24);
  return h % 24 ? `${d}d ${h % 24}h` : `${d}d`;
}
export const ago = (ms: number, now: number) => {
  const s = (now - ms) / 1000;
  return s < 45 ? "just now" : `${span(s)} ago`;
};
const WHEN = dtf({ weekday: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
const STAMP = dtf({ month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
export const whenText = (ms: number) => WHEN.format(new Date(ms));
export const stampText = (ms: number) => STAMP.format(new Date(ms));
/** Epoch seconds from the collector (never from the browser), kept in range for a Date. */
export const secToMs = (v: unknown): number | null => { const n = num(v); return n !== null && n > 0 && n < 4e9 ? n * 1000 : null; };
export const isoToMs = (v: unknown): number | null => { const s = str(v); const t = s ? Date.parse(s) : NaN; return Number.isFinite(t) ? t : null; };

/** Third-party text (titles, branches, logins) shown as plain text. */
export const text = (v: unknown, n = 80) => clean(v, n);

export const arrObj = (v: unknown): Obj[] => arr(v).map(obj).filter((o): o is Obj => o !== null);

// ---- limits ----
export type Severity = "normal" | "warning" | "critical" | "unknown";
export interface Win {
  id: string; label: string; used: number; severity: Severity; scope: string | null;
  resetsAt: number | null; windowSeconds: number | null; elapsed: number | null; pace: number | null;
  projected: number | null; exhaustsAt: number | null; ratePerHour: number | null;
}
export interface Provider {
  id: string; status: string; plan: string | null; source: string | null; fetchedAt: number | null; windows: Win[];
  extra: { enabled: boolean; used: number | null; limit: number | null; currency: string; reached: boolean } | null;
  credits: { has: boolean; unlimited: boolean } | null; limitReached: boolean;
}
const SEVERITIES = new Set(["normal", "warning", "critical"]);

export function parseProviders(status: Obj): Provider[] {
  const limits = obj(status.limits) ?? {};
  const order = ["claude", "codex"];
  const ids = [...order.filter((k) => Object.hasOwn(limits, k)), ...Object.keys(limits).filter((k) => !order.includes(k))];
  return ids.flatMap((id): Provider[] => {
    const l = obj(limits[id]);
    if (!l) return [];
    const windows = arrObj(l.windows).flatMap((w): Win[] => {
      const used = num(w.used_percent);
      if (used === null) return [];
      const sev = str(w.severity);
      return [{
        id: str(w.id) ?? "window", label: text(w.label, 32) || "Window", used, severity: (sev && SEVERITIES.has(sev) ? sev : "unknown") as Severity,
        scope: str(w.scope) ? text(w.scope, 24) : null, resetsAt: isoToMs(w.resets_at), windowSeconds: num(w.window_seconds),
        elapsed: num(w.elapsed_percent), pace: num(w.pace_delta), projected: num(w.projected_at_reset), exhaustsAt: isoToMs(w.exhausts_at),
        ratePerHour: num(w.rate_per_hour),
      }];
    });
    const ex = obj(l.extra), cr = obj(l.credits);
    return [{
      id: text(id, 24), status: str(l.status) ?? "error", plan: str(l.plan) ? text(l.plan, 24) : null, source: str(l.source),
      fetchedAt: isoToMs(l.fetched_at), windows,
      extra: ex ? { enabled: ex.enabled === true, used: num(ex.used), limit: num(ex.limit), currency: str(ex.currency) ?? "USD", reached: ex.limit_reached === true } : null,
      credits: cr ? { has: cr.has_credits === true, unlimited: cr.unlimited === true } : null,
      limitReached: l.limit_reached === true,
    }];
  });
}

export const PROVIDER_NAME: Record<string, string> = { claude: "Claude", codex: "Codex", gemini: "Gemini", antigravity: "Antigravity", hermes: "Hermes" };
export const providerName = (id: string) => (Object.hasOwn(PROVIDER_NAME, id) ? PROVIDER_NAME[id] : text(id, 24));
export const POOL_NOTE: Record<string, string> = { claude: "Claude Code, T3 Code and Hermes share this quota", codex: "Codex quota, also drawn by Hermes", gemini: "Gemini models", antigravity: "Antigravity" };

/** The status word of a provider that could not be read: what it means and what to do. Never a 0% gauge. */
export function statusGap(id: string, status: string): { title: string; hint: string } {
  const cli = id === "claude" ? "claude" : id === "codex" ? "codex" : null;
  switch (status) {
    case "credential_expired": return { title: "Credential expired", hint: cli ? `Run ${cli} once to renew it.` : "Sign in again to renew it." };
    case "no_credential": return { title: "No credential", hint: cli ? `Sign in with ${cli} on this machine so usage can be read.` : "No sign-in found on this machine." };
    case "scope_missing": return { title: "Credential cannot read usage", hint: "Sign in again so the credential includes the usage permission." };
    case "unauthorized": return { title: "Unauthorized", hint: "The provider rejected the credential." };
    case "rate_limited": return { title: "Rate limited", hint: "The usage endpoint is throttling the collector; it will retry." };
    case "network": return { title: "Unreachable", hint: "The collector could not reach the provider." };
    default: return { title: "Unreadable", hint: "The provider answered with something this view does not recognize." };
  }
}

/** Surfaces: where usage came from. */
export const SURFACE: Record<string, string> = {
  "t3-code": "T3 Code", cli: "CLI", "sdk-cli": "SDK CLI", cron: "Cron", whatsapp: "WhatsApp", codex_exec: "Codex exec",
  "t3-history": "T3 history (backfilled)", subagent: "Subagents", api_server: "API server",
};
export const surfaceName = (k: string) => (Object.hasOwn(SURFACE, k) ? SURFACE[k] : text(k, 30));
