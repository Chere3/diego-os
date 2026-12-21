import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { GapSwatch, INK, STEPS } from "@/components/ui/chart-tokens";
import { Empty } from "@/components/widgets";
import { arr, num, obj, type Obj, str } from "@/lib/data";
import { dtf } from "@/lib/format";
import { clean, dayOnly, gapText, gapTitle, healthState, observed, type Reading } from "@/lib/tivra";

// Overview card for Tivra: today's adherence and the last 7 days, from the cheap live keys only (never `tivra_day`,
// which reads ~30 pages). A day without coverage is a hatched gap, never a 0 % bar. The card is Diego's: when Tivra is
// not reachable for this viewer (the family door gets a 404) the Overview does not draw it at all.

const BAR_PX = 56;
const initial = (day: string) => dtf({ weekday: "narrow" }).format(new Date(`${day}T12:00:00`));
const pct = (v: number) => `${Math.round(v)}%`;

export function AttentionCard({ health, dayRead, weekRead, today, className }:
  { health: Reading; dayRead: Reading; weekRead: Reading; today: string; className?: string }) {
  const state = healthState(health, Date.now());
  const day = dayRead.kind === "data" ? dayRead.data : null;
  const adherence = day ? observed(day) : null;
  const coverage = day ? num(day.coverage_pct) : null;
  const rows = weekRead.kind === "data"
    ? arr(weekRead.data.days).map(obj).filter((r): r is Obj => r !== null)
        .map((r) => ({ day: dayOnly(str(r.day) ?? str(r.date)), value: observed(r) }))
        .filter((r): r is { day: string; value: number | null } => r.day !== null)
    : [];
  const gap = [health, dayRead].find((r): r is Extract<Reading, { kind: "gap" }> => r.kind === "gap");
  const summary = rows.map((r) => `${r.day} ${r.value === null ? "no data" : pct(r.value)}`).join(", ");

  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>Attention</CardTitle>
        <CardDescription>{state.title} · {state.hint}</CardDescription>
      </CardHeader>
      <CardContent>
        {gap ? <Empty>{gapTitle(gap.reason)}: {gapText(gap.reason)}</Empty> : <>
          <div className="flex items-baseline gap-2">
            <span className="text-[28px] font-medium leading-8 tabular">{adherence !== null ? pct(adherence) : "—"}</span>
            <span className="text-sm text-muted-foreground">on plan today</span>
          </div>
          <div className="mt-1 text-xs leading-4 text-muted-foreground">
            {adherence === null ? "Nothing measured yet today" : coverage !== null ? `${pct(coverage)} of the planned time observed` : "Coverage unknown"}
          </div>
          {rows.length ? (
            <div className="mt-4">
              <div className="flex items-end gap-[6px]" style={{ height: BAR_PX }} role="img" aria-label={`Adherence, last 7 days: ${summary}`}>
                {rows.map((r) => (
                  <div key={r.day} className="flex h-full flex-1 items-end" title={`${r.day} · ${r.value === null ? "no data" : pct(r.value)}`}>
                    {r.value === null
                      ? <div className="gap-hatch h-full w-full rounded-[2px] border border-border" />
                      : <div className="w-full rounded-t-[4px]" style={{ height: `${Math.max(2, Math.min(100, r.value))}%`, background: r.day === today ? INK : STEPS[2] }} />}
                  </div>
                ))}
              </div>
              <div className="mt-1 flex gap-[6px] text-[11px] leading-4 text-muted-foreground">
                {rows.map((r) => <span key={r.day} className="flex-1 text-center">{clean(initial(r.day), 2)}</span>)}
              </div>
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                <GapSwatch label="no coverage" />
                <a href="#/attention" className="text-xs text-subtle underline-offset-2 hover:underline">Open Attention</a>
              </div>
            </div>
          ) : <a href="#/attention" className="mt-3 block text-xs text-subtle underline-offset-2 hover:underline">Open Attention</a>}
        </>}
      </CardContent>
    </Card>
  );
}
