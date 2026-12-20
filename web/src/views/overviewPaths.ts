// What Overview reads. Shared by the view and boot.ts (which requests it before React loads), so both ask for the same.
import { daysAgo } from "@/lib/format";

export function overviewQueries() {
  return {
    // 36 days so the 7-day average is already complete at the start of the 30-day window.
    health: `salud/daily?since=${daysAgo(35)}&until=${daysAgo(0)}`,
    sources: "sources",
    finance: "finanzas/monthly?months=2",
    cards: "monthly-cards",
    debt: `finanzas/debt?since=${daysAgo(13)}&until=${daysAgo(0)}`,
    tenaz: `aprendizaje/tenaz-daily?since=${daysAgo(6)}&until=${daysAgo(0)}`,
    brushing: `type=brushing_day&source=oralb&since=${daysAgo(1)}`, // useEventsAll query (one page)
  };
}
export const OVERVIEW_LIVE = { watts: "kasa_realtime", gateway: "gateway_status" } as const;

// The same paths, exactly as useApi, useLive and useEventsAll build them.
export function overviewPrefetchPaths(): string[] {
  const q = overviewQueries();
  return [q.health, q.sources, q.finance, q.cards, q.debt, q.tenaz, `events?${q.brushing}&limit=500`,
    ...Object.values(OVERVIEW_LIVE).map((k) => `live/${k}`)];
}

// The Overview charts (and Recharts with them). A single promise: boot.ts starts it and Overview reuses it; if it
// fails, the next attempt fetches it again.
let charts: Promise<typeof import("@/views/OverviewCharts")> | null = null;
export function loadOverviewCharts() {
  return (charts ??= import("@/views/OverviewCharts").catch((e) => { charts = null; throw e; }));
}
