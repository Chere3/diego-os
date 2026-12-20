import { cloneElement, useState } from "react";
import { Bar, CartesianGrid, ComposedChart, Line, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { axisProps, ChartContainer, ChartTooltip, GapSwatch, gapAreas, GRID, INK, STEPS } from "@/components/ui/chart";
import { ErrorBox, Loading, MiniStat, PageHeader, RangeTabs, Swatches } from "@/components/widgets";
import { type Cross, useApi } from "@/lib/api";
import { daysAgo, fmtDay, fmtN, fmtWeekday, hm } from "@/lib/format";

export function SleepTenaz({ onAuthError }: { onAuthError: () => void }) {
  const [range, setRange] = useState(30);
  const data = useApi<Cross>(`cross/sleep-vs-tenaz?since=${daysAgo(range - 1)}&until=${daysAgo(0)}`, onAuthError);
  const header = (
    <PageHeader title="Sleep × Tenaz" subtitle="How you slept the night before, next to your Tenaz activity that day"
      actions={<RangeTabs value={range} onChange={setRange} />} />
  );
  if (data.error) return <>{header}<ErrorBox message={data.error} /></>;
  if (!data.data) return <>{header}<Loading /></>;
  const { days, tenaz_connected } = data.data;
  const total = (t: Record<string, number> | null) => (t ? Object.values(t).reduce((a, b) => a + b, 0) : null);
  const series = days.map((d) => ({ date: d.date, sleep: d.sleep ? d.sleep.minutes_asleep / 60 : null, tenaz: tenaz_connected ? total(d.tenaz) : null }));
  const slept = days.filter((d) => d.sleep !== null);
  const avgSleep = slept.length ? slept.reduce((a, d) => a + d.sleep!.minutes_asleep, 0) / slept.length : null;
  const tenazDays = series.filter((d) => d.tenaz !== null && d.tenaz > 0);
  const tenazTotal = tenazDays.reduce((a, d) => a + (d.tenaz ?? 0), 0);

  return (
    <>
      {header}
      {!tenaz_connected ? (
        <div className="mb-4 rounded-md border px-4 py-3 text-[13px] leading-5 text-subtle">
          Tenaz is not connected yet: for now only sleep shows. The Tenaz line appears on its own when its first export arrives.
        </div>
      ) : null}

      <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <MiniStat label="Nights with data" value={`${slept.length} of ${days.length}`} sub="main sleep" />
        <MiniStat label="Asleep per night" value={hm(avgSleep === null ? null : Math.round(avgSleep))} sub="average of the nights with data" />
        <MiniStat label="Days with Tenaz" value={tenaz_connected ? `${tenazDays.length} of ${days.length}` : "—"} sub={tenaz_connected ? "with at least one event" : "not connected"} />
        <MiniStat label="Tenaz events" value={tenaz_connected ? fmtN(tenazTotal) : "—"} sub={tenaz_connected ? `${fmtN(tenazDays.length ? tenazTotal / tenazDays.length : null)} per active day` : "not connected"} />
      </div>

      <div className="grid gap-4 xl:grid-cols-3 [&>*]:min-w-0">
        <Card className="xl:col-span-2">
          <CardHeader><CardTitle>Hours asleep and Tenaz activity</CardTitle><CardDescription>Bars: main sleep · line: Tenaz events that day</CardDescription></CardHeader>
          <CardContent>
            <ChartContainer height={340}>
              <ComposedChart data={series} margin={{ left: 0, right: 0, top: 8 }}>
                <CartesianGrid {...GRID} />
                {gapAreas(series, "date", (r) => r.sleep === null, "band").map((el) => cloneElement(el, { yAxisId: "h" }))}
                <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                <YAxis yAxisId="h" {...axisProps} width={36} tickFormatter={(v) => `${v}h`} />
                <YAxis yAxisId="t" orientation="right" {...axisProps} width={36} hide={!tenaz_connected} />
                <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v, n) => (n === "Sleep" ? hm(Math.round(v * 60)) : fmtN(v))} />} />
                <Bar yAxisId="h" dataKey="sleep" name="Sleep" fill={STEPS[2]} radius={[2, 2, 0, 0]} maxBarSize={18} isAnimationActive={false} />
                {tenaz_connected ? <Line yAxisId="t" dataKey="tenaz" name="Tenaz" type="monotone" stroke={INK} strokeWidth={2} dot={false} activeDot={{ r: 3, strokeWidth: 0 }}
                  connectNulls={false} isAnimationActive={false} /> : null}
              </ComposedChart>
            </ChartContainer>
            <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
              <Swatches items={[{ label: "Sleep (h, left axis)", color: STEPS[2] }, ...(tenaz_connected ? [{ label: "Tenaz (events, right axis)", color: INK }] : [])]} />
              <GapSwatch label="no sleep data" />
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Night by night</CardTitle><CardDescription>From most recent to oldest</CardDescription></CardHeader>
          <CardContent className="overflow-x-auto xl:max-h-[424px] xl:overflow-y-auto">
            <table className="w-full text-[13px]">
              <thead className="sticky top-0 bg-card text-xs text-muted-foreground"><tr className="h-9">
                <th className="text-left font-normal">Day</th><th className="text-right font-normal">Asleep</th>
                <th className="text-right font-normal">Bedtime</th><th className="text-right font-normal">Wake</th>
                <th className="text-right font-normal">Tenaz</th></tr></thead>
              <tbody className="divide-y">{[...days].reverse().map((d) => (
                <tr key={d.date} className="h-9">
                  <td className="whitespace-nowrap pr-2 first-letter:uppercase">{fmtWeekday(d.date)}</td>
                  <td className="whitespace-nowrap pl-2 text-right font-mono text-xs tabular">{d.sleep ? hm(d.sleep.minutes_asleep) : <span className="text-muted-foreground">no data</span>}</td>
                  <td className="pl-2 text-right font-mono text-xs text-muted-foreground tabular">{d.sleep?.bed_local?.slice(11, 16) ?? "—"}</td>
                  <td className="pl-2 text-right font-mono text-xs text-muted-foreground tabular">{d.sleep?.wake_local?.slice(11, 16) ?? "—"}</td>
                  <td className="pl-2 text-right font-mono text-xs tabular">{tenaz_connected ? fmtN(total(d.tenaz)) : "—"}</td>
                </tr>))}</tbody>
            </table>
          </CardContent>
        </Card>
      </div>
    </>
  );
}
