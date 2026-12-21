import { useMemo } from "react";
import { Bar, CartesianGrid, ComposedChart, Line, Tooltip, XAxis, YAxis } from "recharts";
import { axisProps, ChartContainer, ChartTooltip, gapAreas, GRID, INK, STEPS } from "@/components/ui/chart";
import { Empty, RankedList, Swatches } from "@/components/widgets";
import { arrObj, count, type Read, text, usd, usdAxis } from "@/lib/agents";
import { dayList, num, obj, type Obj, str } from "@/lib/data";
import { fmtDay } from "@/lib/format";
import { DataTable, Panel } from "@/components/agents/Panel";

// Commits, agent cost and T3 runs per day. The collector lists only the days it has something for, so the days in
// between are drawn as hatched gaps rather than guessed as zeros.

interface Row { day: string; commits: number | null; cost: number | null; runs: number | null; known: boolean }

function parse(d: Obj): Row[] {
  const rows = arrObj(d.days).flatMap((r) => (str(r.day) && /^\d{4}-\d{2}-\d{2}$/.test(str(r.day) as string)
    ? [{ day: str(r.day) as string, commits: num(r.commits), cost: num(r.agent_cost), runs: num(r.t3_runs), known: true }] : []));
  if (rows.length < 2) return rows;
  const byDay = new Map(rows.map((r) => [r.day, r]));
  return dayList(rows[0].day, rows[rows.length - 1].day).map((day) => byDay.get(day) ?? { day, commits: null, cost: null, runs: null, known: false });
}

export function Activity({ read }: { read: Read }) {
  const rows = useMemo(() => (read.kind === "data" ? parse(read.data) : []), [read]);
  return (
    <Panel title="Activity" read={read}
      description="Commits, agent cost (API-equivalent) and T3 Code runs per day">
      {(d) => {
        if (!rows.length) return <Empty>No activity in this range</Empty>;
        const known = rows.filter((r) => r.known);
        const commits = known.reduce((a, r) => a + (r.commits ?? 0), 0);
        const cost = known.reduce((a, r) => a + (r.cost ?? 0), 0);
        const runs = known.reduce((a, r) => a + (r.runs ?? 0), 0);
        const summary = `${rows.length} days: ${commits} commits, ${usd(cost)} of agent usage, ${runs} T3 Code runs`;
        const byProject = Object.entries(obj(d.commits_by_project) ?? {}).flatMap(([k, v]) => (num(v) !== null ? [{ label: text(k, 40), value: num(v) as number }] : []));
        return (
          <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_16rem]">
            <div className="min-w-0">
              <div role="img" aria-label={`Daily activity. ${summary}. The table below has the same numbers.`}>
                <ChartContainer height={260}>
                  <ComposedChart data={rows} margin={{ left: 0, right: 0, top: 8 }}>
                    <CartesianGrid {...GRID} />
                    {gapAreas(rows, "day", (r) => !r.known, "band", "count")}
                    <XAxis dataKey="day" tickFormatter={fmtDay} {...axisProps} minTickGap={28} />
                    <YAxis yAxisId="count" {...axisProps} width={32} allowDecimals={false} />
                    <YAxis yAxisId="cost" orientation="right" {...axisProps} width={44} tickFormatter={usdAxis} />
                    <Tooltip cursor={{ fill: "hsl(var(--raised) / 0.7)" }}
                      content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v, name) => (name === "Agent cost" ? usd(v) : String(Math.round(v)))} />} />
                    <Bar yAxisId="count" dataKey="commits" name="Commits" fill={STEPS[2]} maxBarSize={14} radius={[2, 2, 0, 0]} isAnimationActive={false} />
                    <Line yAxisId="count" dataKey="runs" name="T3 runs" type="monotone" stroke={STEPS[0]} strokeWidth={1.5} strokeDasharray="4 3" dot={false} connectNulls={false} isAnimationActive={false} />
                    <Line yAxisId="cost" dataKey="cost" name="Agent cost" type="monotone" stroke={INK} strokeWidth={2} dot={false} activeDot={{ r: 3, strokeWidth: 0 }} connectNulls={false} isAnimationActive={false} />
                  </ComposedChart>
                </ChartContainer>
              </div>
              <div className="mt-2 flex flex-wrap items-center justify-between gap-x-6 gap-y-1">
                <Swatches items={[{ label: "Commits", color: STEPS[2] }, { label: "T3 Code runs", color: STEPS[0] }, { label: "Agent cost (right axis)", color: INK }]} />
                <span className="text-xs text-muted-foreground tabular">{summary}</span>
              </div>
              <DataTable summary="Show as a table" head={["Day", "Commits", "Agent cost", "T3 runs"]}
                rows={rows.map((r) => [fmtDay(r.day), r.known ? count(r.commits) : "no data", r.known ? usd(r.cost) : "—", r.known ? count(r.runs) : "—"])} />
            </div>
            <div className="min-w-0">
              <h4 className="mb-3 text-xs font-medium text-muted-foreground">Commits by project</h4>
              {byProject.length ? <RankedList items={byProject.slice(0, 8)} format={(v) => `${v} commits`} lead={byProject[0].label} /> : <p className="text-[13px] text-muted-foreground">No commits in this range.</p>}
            </div>
          </div>
        );
      }}
    </Panel>
  );
}
