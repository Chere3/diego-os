// Token, requests and the tab cache, without React: boot.ts uses it too, and it runs before everything else.
import { API_ORIGIN } from "@/lib/origin";

const TOKEN_KEY = "diego-os-token";

export class AuthError extends Error {}

export function getToken(): string | null {
  try { return localStorage.getItem(TOKEN_KEY); } catch { return null; }
}
export function setToken(token: string | null) {
  clearApiCache(); // another token (or signing out) never sees what was read with the previous one
  try { token ? localStorage.setItem(TOKEN_KEY, token) : localStorage.removeItem(TOKEN_KEY); } catch { /* no storage */ }
}

export async function api<T>(path: string): Promise<T> {
  const res = await fetch(`${API_ORIGIN}/os/api/${path}`, { headers: { Authorization: `Bearer ${getToken() ?? ""}` }, cache: "no-store" });
  if (res.status === 401) throw new AuthError("unauthorized");
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json() as Promise<T>;
}

// Tab cache, in memory only (nothing on disk; cleared on token change or reload):
// - going back to a view shows the last read at once and refreshes it behind;
// - two readers asking for the same thing at once share a single request;
// - anything read less than FRESH_MS ago is not fetched again (e.g. what boot.ts fetched early for Overview).
const CACHE_MAX = 64;
export const FRESH_MS = 10_000;
const cache = new Map<string, { at: number; data: unknown }>();
const inflight = new Map<string, Promise<unknown>>();
let generation = 0;

function clearApiCache() { cache.clear(); inflight.clear(); generation += 1; }

export function cached<T>(path: string): { at: number; data: T } | undefined {
  return cache.get(path) as { at: number; data: T } | undefined;
}

export function shared<T>(path: string, maxAgeMs = FRESH_MS): Promise<T> {
  const hit = cache.get(path);
  if (hit && Date.now() - hit.at < maxAgeMs) return Promise.resolve(hit.data as T);
  let p = inflight.get(path) as Promise<T> | undefined;
  if (!p) {
    const gen = generation;
    p = api<T>(path).then((data) => {
      if (gen === generation) {
        cache.delete(path);
        cache.set(path, { at: Date.now(), data });
        if (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value as string);
      }
      return data;
    }).finally(() => { if (inflight.get(path) === p) inflight.delete(path); });
    inflight.set(path, p);
  }
  return p;
}
