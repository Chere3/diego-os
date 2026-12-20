import { useCallback, useEffect, useState } from "react";
import { AuthError, cached, shared } from "@/lib/http";

export { api, AuthError, getToken, setToken } from "@/lib/http";

export function useApi<T>(path: string | null, onAuthError: () => void) {
  const [data, setData] = useState<T | null>(() => (path ? cached<T>(path)?.data ?? null : null));
  const [error, setError] = useState<string | null>(null);
  // reload() always fetches again; on mount or path change, a recent read (FRESH_MS) is enough.
  const fetchPath = useCallback(async (force: boolean) => {
    if (!path) return;
    setError(null);
    const hit = cached<T>(path);
    if (hit) setData(hit.data);
    try { setData(await shared<T>(path, force ? 0 : undefined)); } catch (e) {
      if (e instanceof AuthError) onAuthError(); else setError((e as Error).message);
    }
  }, [path, onAuthError]);
  useEffect(() => { void fetchPath(false); }, [fetchPath]);
  const reload = useCallback(() => fetchPath(true), [fetchPath]);
  return { data, error, reload };
}

// ---- API types ----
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

// Follows next_cursor up to `maxPages` pages (500 events each) for types that can exceed 500 in a range.
export function useEventsAll(query: string | null, onAuthError: () => void, maxPages = 10) {
  const [data, setData] = useState<EventRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [truncated, setTruncated] = useState(false);
  useEffect(() => {
    if (!query) return;
    let cancelled = false;
    setError(null);
    (async () => {
      const out: EventRow[] = [];
      let cursor: string | null = null;
      let pages = 0;
      try {
        do {
          const page: Events = await shared<Events>(`events?${query}&limit=500${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`);
          out.push(...page.events);
          cursor = page.next_cursor;
          pages += 1;
        } while (cursor && pages < maxPages && !cancelled);
        if (!cancelled) { setData(out); setTruncated(Boolean(cursor)); }
      } catch (e) {
        if (cancelled) return;
        if (e instanceof AuthError) onAuthError(); else setError((e as Error).message);
      }
    })();
    return () => { cancelled = true; };
  }, [query, onAuthError, maxPages]);
  return { data, error, truncated };
}

// Live data from the gateway (slow, cached by the server). Any error = "no live connection".
export interface Live<T = unknown> { key: string; tool: string; fetched_at: string; cached: boolean; data: T; }
export function useLive<T = unknown>(key: string, onAuthError: () => void, day?: string) {
  return useApi<Live<T>>(`live/${key}${day ? `?day=${day}` : ""}`, onAuthError);
}

export interface DebtAccount { account: string | null; type: string; balance_minor: number | null; debt_minor: number | null; card_used_minor?: number | null; }
export interface DebtDay {
  date: string; has_snapshot: boolean; complete: boolean | null;
  credit_card_debt_minor: number | null; card_module_used_minor: number | null; loan_debt_minor: number | null; total_debt_minor: number | null;
  accounts_without_balance: { account: string | null; type: string }[] | null; accounts: DebtAccount[] | null;
}
export interface DebtHistory { days: DebtDay[]; }
export interface EnergyRow {
  start: string; end: string; date?: string; status: string; reason?: string;
  desk_total_wh: number | null; echo_wh: number | null; desk_wh: Record<string, number> | null;
  desk_wh_lower_bound?: Record<string, number> | null; hours_measured?: number; samples?: number | null;
}
export interface Energy { rows: EnergyRow[]; totals?: Record<string, unknown>; }
export interface TenazDay { date: string; reviews: number | null; again: number | null; hard: number | null; good: number | null; easy: number | null; minutes: number | null; timed_reviews?: number | null; minutes_timed?: number | null; }
export interface UagActivity {
  course_label: string; title: string; due_at: string | null; due_local_date: string | null; is_quiz: boolean; points_possible: number | null;
  status: string; late: boolean; missing: boolean;
  submission: { submitted_at: string | null; late: boolean; seconds_late: number | null } | null;
  grade: { score: number | null; points_possible: number | null; excused: boolean } | null;
}
export interface UagCourse { course_label: string; total: number; pending: number; overdue: number; submitted: number; graded: number; missing: number; }
export interface Uag {
  status: string;
  last_sync: { day: string; courses_seen?: number; assignments_seen?: number; submitted?: number; grades_posted?: number; grades_hidden?: number; token_expires_in_days?: number | null } | null;
  summary: { total: number; pending: number; overdue: number; submitted: number; graded: number; missing: number; late: number; excused: number; quizzes: number; courses: UagCourse[] } | null;
  activities: UagActivity[];
}
