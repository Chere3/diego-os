import { useCallback, useEffect, useState } from "react";

const TOKEN_KEY = "diego-os-token";

export class AuthError extends Error {}

export function getToken(): string | null {
  try { return localStorage.getItem(TOKEN_KEY); } catch { return null; }
}
export function setToken(token: string | null) {
  try { token ? localStorage.setItem(TOKEN_KEY, token) : localStorage.removeItem(TOKEN_KEY); } catch { /* sin almacenamiento */ }
}

export async function api<T>(path: string): Promise<T> {
  const res = await fetch(`/os/api/${path}`, { headers: { Authorization: `Bearer ${getToken() ?? ""}` }, cache: "no-store" });
  if (res.status === 401) throw new AuthError("unauthorized");
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json() as Promise<T>;
}

export function useApi<T>(path: string | null, onAuthError: () => void) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    if (!path) return;
    setError(null);
    try { setData(await api<T>(path)); } catch (e) {
      if (e instanceof AuthError) onAuthError(); else setError((e as Error).message);
    }
  }, [path, onAuthError]);
  useEffect(() => { void load(); }, [load]);
  return { data, error, reload: load };
}

// ---- tipos de la API ----
export interface Source { source: string; domain: string; status: string; last_event_ts: string | null; last_success_at: string | null; last_error_class: string | null; }
export interface DayRow { date: string; steps: number | null; azm: number | null; resting_hr: number | null; sleep_minutes: number | null; wake: string | null; bed: string | null; workouts: number; strength: number; }
export interface Workout { date: string; kind: string; name: string | null; minutes: number | null; avg_hr: number | null; }
export interface HealthDaily { days: DayRow[]; workouts: Workout[]; }
export interface FinanceMonth { month: string; expenses_minor: number; income_minor: number; savings_investment_minor: number; transfers_minor: number; transactions: number; by_category: Record<string, number>; }
export interface FinanceMonthly { months: FinanceMonth[]; last_transaction_date: string | null; }
export interface EventRow { id: string; ts: string; local_date: string; domain: string; type: string; source: string; data: Record<string, unknown>; }
export interface Events { events: EventRow[]; next_cursor: string | null; }
export interface CardMetric { value?: number; status: string; n_days?: number; prev?: number; delta?: number; median?: string; days_at_goal?: number; n_sessions?: number; trend_90d_per_30d?: number | null; }
export interface MonthlyCard { month: string; text: string; card: { metrics: Record<string, CardMetric>; action: { metric: string | null; text: string }; data_through: string | null }; }
export interface CrossDay { date: string; sleep: { minutes_asleep: number; bed_local: string; wake_local: string } | null; tenaz: Record<string, number> | null; }
export interface Cross { tenaz_connected: boolean; days: CrossDay[]; }
