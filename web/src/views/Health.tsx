import { type ReactElement, useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, ComposedChart, Line, LineChart, ReferenceLine, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { axisProps, ChartContainer, ChartTooltip, GapSwatch, gapAreas, GRID, INK, REF_STROKE, STEPS } from "@/components/ui/chart";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Empty, ErrorBox, Loading, MiniStat, MonthlyCardView, PageHeader, RangeTabs, RankedList, Swatches } from "@/components/widgets";
import { type DayRow, type HealthDaily, type MonthlyCard, useApi } from "@/lib/api";
import { daysAgo, EXERCISE_LABEL, fmtDay, fmtN, fmtN1, hhmm, hm, monthName, toMinutes } from "@/lib/format";
import { HealthOralB } from "@/views/HealthOralB";

const RANGES = [14, 30, 90, 180];

function avg(days: DayRow[], k: keyof DayRow) {
  const v = days.map((d) => d[k]).filter((x): x is number => typeof x === "number");
  return v.length ? { mean: v.reduce((a, b) => a + b, 0) / v.length, n: v.length } : { mean: null, n: 0 };
}

// AZM per week (Monday to Sunday): average of the days with data × 7, same as the monthly card.
function weekly(days: DayRow[]) {
  const weeks = new Map<string, number[]>();
  for (const d of days) {
    const dt = new Date(`${d.date}T12:00:00`);
    dt.setDate(dt.getDate() - ((dt.getDay() + 6) % 7));
    const key = dt.toISOString().slice(0, 10);
    if (!weeks.has(key)) weeks.set(key, []);
    if (d.azm !== null) weeks.get(key)!.push(d.azm);
  }
  return [...weeks.entries()].map(([week, v]) => ({ week, azm: v.length ? Math.round((v.reduce((a, b) => a + b, 0) / v.length) * 7) : null, n: v.length }));
}

// Night on a continuous axis: minutes since midnight of the day before waking. Going to bed before noon counts
// as early morning (+24 h); waking always falls after going to bed.
type Night = { date: string; range: [number, number] | null; wakeY: number | null; asleep: number | null; bed: string | null; wake: string | null };
function nights(days: DayRow[]): Night[] {
  return days.map((d) => {
    const b = toMinutes(d.bed), w = toMinutes(d.wake);
    const bedY = b === null ? null : b < 12 * 60 ? b + 1440 : b;
    let wakeY = w === null ? null : w + 1440;
    if (wakeY !== null && bedY !== null && wakeY < bedY) wakeY += 1440;
    return { date: d.date, range: bedY !== null && wakeY !== null ? [bedY, wakeY] : null, wakeY, asleep: d.sleep_minutes, bed: d.bed, wake: d.wake };
  });
}

function nightAxis(rows: Night[]) {
  const v = rows.flatMap((r) => (r.range ? r.range : r.wakeY !== null ? [r.wakeY] : []));
  if (!v.length) return { domain: [1320, 1920] as [number, number], ticks: [] as number[] };
  const lo = Math.floor(Math.min(...v) / 60) * 60, hi = Math.ceil(Math.max(...v) / 60) * 60;
  const span = hi - lo, step = span > 16 * 60 ? 240 : span > 8 * 60 ? 120 : 60;
  const ticks: number[] = [];
  for (let t = Math.ceil(lo / step) * step; t <= hi; t += step) ticks.push(t);
  return { domain: [lo, hi] as [number, number], ticks };
}

function NightTip({ active, payload }: { active?: boolean; payload?: { payload: Night }[] }) {
  if (!active || !payload?.length) return null;
  const n = payload[0].payload;
  return (
    <div className="min-w-[160px] rounded-md border bg-card px-3 py-2 text-xs shadow-[0_8px_24px_rgba(0,0,0,0.12)]">
      <div className="mb-1 text-foreground">Night ending {fmtDay(n.date)}</div>
      <div className="flex justify-between gap-4 leading-5 text-muted-foreground">Bed → wake
        <span className="font-mono text-foreground tabular">{n.bed ?? "—"} → {n.wake ?? "—"}</span></div>
      <div className="flex justify-between gap-4 leading-5 text-muted-foreground">Asleep
        <span className="font-mono text-foreground tabular">{n.asleep === null ? "no data" : hm(n.asleep)}</span></div>
    </div>
  );
}

// Row of a compact "day by day" chart: label and average on the left, the series on the right.
function Strip({ label, figure, sub, children }: { label: string; figure: string; sub: string; children: ReactElement }) {
  return (
    <div className="grid gap-2 border-b py-4 first:pt-0 last:border-b-0 last:pb-0 md:grid-cols-[144px_1fr] md:gap-4">
      <div className="min-w-0">
        <div className="text-[13px] leading-5 text-subtle">{label}</div>
        <div className="text-xl font-medium leading-7 tabular">{figure}</div>
        <div className="font-mono text-xs leading-4 text-muted-foreground">{sub}</div>
      </div>
      <div className="min-w-0">{children}</div>
    </div>
  );
}

export function Health({ onAuthError }: { onAuthError: () => void }) {
  const [range, setRange] = useState(30);
  const health = useApi<HealthDaily>(`salud/daily?since=${daysAgo(range - 1)}&until=${daysAgo(0)}`, onAuthError);
  const cards = useApi<{ months: string[] }>("monthly-cards", onAuthError);
  const [cardMonth, setCardMonth] = useState<string | null>(null);
  const month = cardMonth ?? cards.data?.months[0] ?? null;
  const card = useApi<MonthlyCard>(month ? `monthly-card/${month}` : null, onAuthError);
  const days = useMemo(() => health.data?.days ?? [], [health.data]);
  const weeks = useMemo(() => weekly(days), [days]);
  const night = useMemo(() => nights(days), [days]);

  const header = (
    <PageHeader title="Health" subtitle="Data and trend; no scores or alerts on values"
      actions={<RangeTabs value={range} onChange={setRange} options={RANGES} />} />
  );
  if (health.error) return <>{header}<ErrorBox message={health.error} /></>;
  if (!health.data) return <>{header}<Loading /></>;

  const steps = avg(days, "steps"), sleep = avg(days, "sleep_minutes"), rhr = avg(days, "resting_hr"), azm = avg(days, "azm");
  const strength = days.reduce((a, d) => a + d.strength, 0);
  const axis = nightAxis(night);
  const hasNights = night.some((n) => n.range !== null || n.wakeY !== null);
  const sleepRows = days.map((d) => ({ date: d.date, sleep: d.sleep_minutes }));
  const stepRows = days.map((d) => ({ date: d.date, steps: d.steps }));
  const rhrRows = days.map((d) => ({ date: d.date, rhr: d.resting_hr }));
  const workouts = health.data.workouts;
  const xHidden = { dataKey: "date", hide: true } as const;
  const xShown = { dataKey: "date", tickFormatter: fmtDay, ...axisProps, minTickGap: 24 } as const;

  return (
    <>
      {header}
      <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-5">
        <MiniStat label="Steps per day" value={fmtN(steps.mean)} sub={`${steps.n} ${steps.n === 1 ? "day" : "days"} with data`} />
        <MiniStat label="Sleep per night" value={hm(sleep.mean === null ? null : Math.round(sleep.mean))} sub={`${sleep.n} ${sleep.n === 1 ? "night" : "nights"} with data`} />
        <MiniStat label="Cardio per week" value={azm.mean === null ? "—" : `${fmtN(azm.mean * 7)} min`} sub="AZM · goal 150–300" />
        <MiniStat label="Strength" value={`${strength} ${strength === 1 ? "session" : "sessions"}`} sub={`${fmtN1(strength / range * 7)} per week · goal ≥2`} />
        <MiniStat label="Resting HR" value={rhr.mean === null ? "—" : `${fmtN1(rhr.mean)} bpm`} sub={`${rhr.n} ${rhr.n === 1 ? "day" : "days"} with data`} />
      </div>

      <div className="grid gap-4 xl:grid-cols-3 [&>*]:min-w-0">
        <Card className="xl:col-span-2">
          <CardHeader>
            <CardTitle>Nights</CardTitle>
            <CardDescription>Each bar runs from going to bed to waking; the dot marks the wake time (goal: variation ≤30 min)</CardDescription>
          </CardHeader>
          <CardContent>{hasNights ? <>
            <ChartContainer height={340}>
              <ComposedChart data={night} margin={{ left: 0, right: 8, top: 8 }}>
                <CartesianGrid {...GRID} />
                {gapAreas(night, "date", (r) => r.range === null && r.wakeY === null, "band")}
                <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                <YAxis reversed {...axisProps} width={52} domain={axis.domain} ticks={axis.ticks} tickFormatter={hhmm} allowDataOverflow={false} />
                <Tooltip content={<NightTip />} />
                <Bar dataKey="range" name="Bed → wake" fill={STEPS[1]} radius={2} maxBarSize={12} isAnimationActive={false} />
                <Line dataKey="wakeY" name="Wake" stroke="none" dot={{ r: 3, fill: INK, strokeWidth: 0 }} activeDot={{ r: 4, fill: INK, strokeWidth: 0 }}
                  connectNulls={false} isAnimationActive={false} />
              </ComposedChart>
            </ChartContainer>
            <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
              <Swatches items={[{ label: "Bed → wake", color: STEPS[1] }, { label: "Wake", color: INK }]} />
              <GapSwatch />
            </div>
          </> : <Empty>No nights recorded</Empty>}</CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Cardio per week</CardTitle><CardDescription>Active Zone Minutes, Monday to Sunday · goal 150–300; above 300 still counts</CardDescription></CardHeader>
          <CardContent className="xl:max-h-[392px] xl:overflow-auto">
            {weeks.length ? (
              <RankedList items={[...weeks].reverse().map((w) => ({ label: `Week of ${fmtDay(w.week)}`, value: w.azm, sub: w.n && w.n < 7 ? `${w.n} of 7 days with data` : undefined }))}
                format={(v) => `${fmtN(v)} min`} />
            ) : <Empty>No weeks in this range</Empty>}
          </CardContent>
        </Card>

        <Card className="xl:col-span-2">
          <CardHeader><CardTitle>Day by day</CardTitle><CardDescription>Period average on the left · steps with a line at 8,000 · hatching is a day with no data, not a zero</CardDescription></CardHeader>
          <CardContent>
            <Strip label="Steps" figure={fmtN(steps.mean)} sub="per day">
              <ChartContainer height={96}>
                <BarChart data={stepRows} margin={{ left: 0, right: 8, top: 4, bottom: 0 }}>
                  <CartesianGrid {...GRID} />
                  {gapAreas(stepRows, "date", (r) => r.steps === null, "band")}
                  <XAxis {...xHidden} />
                  <YAxis {...axisProps} width={36} tickCount={3} tickFormatter={(v) => `${Math.round(v / 1000)}k`} />
                  <ReferenceLine y={8000} stroke={REF_STROKE} strokeDasharray="4 4" />
                  <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => fmtN(v)} />} />
                  <Bar dataKey="steps" name="Steps" fill={STEPS[1]} radius={[2, 2, 0, 0]} maxBarSize={12} isAnimationActive={false} />
                </BarChart>
              </ChartContainer>
            </Strip>
            <Strip label="Hours asleep" figure={hm(sleep.mean === null ? null : Math.round(sleep.mean))} sub="per night">
              <ChartContainer height={96}>
                <BarChart data={sleepRows} margin={{ left: 0, right: 8, top: 4, bottom: 0 }}>
                  <CartesianGrid {...GRID} />
                  {gapAreas(sleepRows, "date", (r) => r.sleep === null, "band")}
                  <XAxis {...xHidden} />
                  <YAxis {...axisProps} width={36} tickCount={3} tickFormatter={(v) => `${Math.round(v / 60)}h`} />
                  <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => hm(v)} />} />
                  <Bar dataKey="sleep" name="Asleep" fill={STEPS[1]} radius={[2, 2, 0, 0]} maxBarSize={12} isAnimationActive={false} />
                </BarChart>
              </ChartContainer>
            </Strip>
            <Strip label="Resting HR" figure={rhr.mean === null ? "—" : `${fmtN1(rhr.mean)} bpm`} sub="per day">
              <ChartContainer height={120}>
                <LineChart data={rhrRows} margin={{ left: 0, right: 8, top: 4, bottom: 0 }}>
                  <CartesianGrid {...GRID} />
                  {gapAreas(rhrRows, "date", (r) => r.rhr === null, "point")}
                  <XAxis {...xShown} />
                  <YAxis {...axisProps} width={36} tickCount={3} domain={["dataMin - 2", "dataMax + 2"]} allowDecimals={false} />
                  <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => `${fmtN(v)} bpm`} />} />
                  <Line dataKey="rhr" name="Resting HR" stroke={STEPS[0]} strokeWidth={1.5} dot={false} activeDot={{ r: 3, strokeWidth: 0 }}
                    connectNulls={false} isAnimationActive={false} />
                </LineChart>
              </ChartContainer>
            </Strip>
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Exercise</CardTitle><CardDescription>{workouts.length} {workouts.length === 1 ? "session" : "sessions"} in the period</CardDescription></CardHeader>
          <CardContent className="max-h-[392px] overflow-auto">
            {workouts.length ? (
              <table className="w-full text-[13px]">
                <thead className="sticky top-0 bg-card text-xs text-muted-foreground"><tr className="h-9">
                  <th className="text-left font-normal">Day</th><th className="text-left font-normal">Type</th>
                  <th className="text-right font-normal">Min</th><th className="text-right font-normal">Avg HR</th></tr></thead>
                <tbody className="divide-y">{workouts.map((w, i) => (
                  <tr key={`${w.date}-${i}`} className="h-9">
                    <td className="whitespace-nowrap pr-3 font-mono text-xs text-muted-foreground tabular">{fmtDay(w.date)}</td>
                    <td className="pr-3"><span className="block max-w-[160px] truncate">{EXERCISE_LABEL[w.kind] ?? w.name ?? w.kind}</span></td>
                    <td className="text-right font-mono text-xs tabular">{fmtN(w.minutes)}</td>
                    <td className="text-right font-mono text-xs tabular">{fmtN(w.avg_hr)}</td></tr>))}</tbody>
              </table>
            ) : <Empty>No sessions in this period</Empty>}
          </CardContent>
        </Card>

        <Card className="xl:col-span-3">
          <CardHeader className="flex-row flex-wrap items-start justify-between gap-3 space-y-0">
            <div className="min-w-0"><CardTitle>Monthly cards</CardTitle><CardDescription className="mt-1">{month ? monthName(month) : "None yet"}</CardDescription></div>
            {cards.data?.months.length ? <Tabs value={month ?? ""} onValueChange={setCardMonth}><TabsList>
              {cards.data.months.slice(0, 4).map((m) => <TabsTrigger key={m} value={m}>{m.slice(5)}/{m.slice(2, 4)}</TabsTrigger>)}
            </TabsList></Tabs> : null}
          </CardHeader>
          <CardContent className="max-w-3xl">{card.data ? <MonthlyCardView text={card.data.text} hideTitle /> : <Empty>The first one arrives on the 1st at 19:00</Empty>}</CardContent>
        </Card>
      </div>
      <HealthOralB range={Math.min(range, 90)} onAuthError={onAuthError} />
    </>
  );
}
