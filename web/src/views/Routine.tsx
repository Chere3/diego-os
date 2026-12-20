// Routine: wake alarm, bedroom night and hidro. The view's moment: bedtime plan against the real time (Fitbit).
// Unslop, by Damir Sokolovsky (@heydamir), CC BY 4.0.
import { useMemo, useState } from "react";
import { Area, Bar, BarChart, Cell, ComposedChart, Line, LineChart, Tooltip, XAxis, YAxis, CartesianGrid } from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { axisProps, ChartContainer, ChartTooltip, gapAreas, GapSwatch, GRID, INK, STEPS } from "@/components/ui/chart";
import { Empty, ErrorBox, LiveCard, Loading, MiniStat, PageHeader, RangeTabs, Section, Swatches } from "@/components/widgets";
import { type EventRow, type HealthDaily, useApi, useEventsAll, useLive } from "@/lib/api";
import { addDays, arr, bedAxis, timeAxis, bool, clip, dayList, hmToMinutes, latestBy, num, obj, type Obj, str, wallMinutes } from "@/lib/data";
import { daysAgo, fmtDay, fmtN, fmtN1, fmtWeekday, hhmm, wallClock } from "@/lib/format";
import { cn } from "@/lib/utils";

const METHOD_LABEL: Record<string, string> = { bathroom_qr: "bathroom QR", voice: "voice", app: "app", manual: "manual" };
const POWER_LABEL: Record<string, string> = { on: "on", off: "off" };
const MODE_LABEL: Record<string, string> = { cool: "cool", cold: "cool", heat: "heat", hot: "heat", auto: "auto", fan: "fan", wind: "fan", dry: "dry", wet: "dry" };
// Result of switching the pump off. Anything unknown shows as "—", never the raw value.
const PUMP_OFF_LABEL: Record<string, string> = {
  off_confirmed: "confirmed", off_not_confirmed: "not confirmed", was_already_on_or_not_started: "already on or not started", was_already_on_or_not_found: "already on or not found",
};

const TH = "font-normal";
const Placeholder = ({ h = 220 }: { h?: number }) => <div className="rounded-md bg-raised/60" style={{ height: h }} />;
const signedMin = (v: number | null) => (v === null ? "—" : `${v >= 0 ? "+" : "−"}${fmtN(Math.abs(v))} min`);

export function Routine({ onAuthError }: { onAuthError: () => void }) {
  const [range, setRange] = useState(30);
  const since = daysAgo(range - 1), until = daysAgo(0);
  const wake = useEventsAll(`type=wake&source=smart_wake&since=${since}&until=${until}`, onAuthError);
  const nights = useEventsAll(`type=bedroom_night&source=bedroom_ops&since=${addDays(since, -1)}&until=${until}`, onAuthError);
  const hidro = useEventsAll(`type=hidro_morning&source=hidro&since=${since}&until=${until}`, onAuthError);
  const health = useApi<HealthDaily>(`salud/daily?since=${since}&until=${until}`, onAuthError);
  const bedroom = useLive<Obj>("alexa_bedroom", onAuthError);

  const wakeDays = useMemo(() => {
    const by = latestBy(wake.data ?? [], (e) => str(e.data.date) ?? e.local_date);
    return dayList(since, until).map((date) => {
      const d = by.get(date)?.data;
      const off = d ? bool(d.day_off) === true : null;
      const alarm = d ? wallMinutes(d.wake_at ?? d.planned_at) : null;
      return {
        date, has: Boolean(d), off,
        alarm: off === false ? alarm : null, alarmOff: off ? alarm : null,
        confirmed: d ? wallMinutes(d.confirmed_at) : null,
        minutes: d ? num(d.minutes_to_confirm) : null,
        method: d ? str(d.confirmation_method) : null, attempts: d ? num(d.attempts) : null, raw: d,
      };
    });
  }, [wake.data, since, until]);

  const nightRows = useMemo(() => {
    const by = latestBy(nights.data ?? [], (e) => str(e.data.evening) ?? e.local_date);
    const sleep = new Map((health.data?.days ?? []).map((d) => [d.date, d]));
    return dayList(addDays(since, -1), until).map((evening) => {
      const d = by.get(evening)?.data;
      const wakeDate = (d && str(d.wake_date)) || addDays(evening, 1);
      const bed = sleep.get(wakeDate)?.bed ?? null;
      const planned = d ? bedAxis(wallMinutes(d.bedtime)) : null;
      const actual = bedAxis(hmToMinutes(bed));
      return {
        evening, d, planned, routine: d ? bedAxis(wallMinutes(d.routine_start)) : null, actual,
        diff: planned !== null && actual !== null ? actual - planned : null, bed,
        // Band between plan and real sleep (only when both exist). The __ prefix keeps it out of the tooltip.
        __band: planned !== null && actual !== null ? [Math.min(planned, actual), Math.max(planned, actual)] : null,
      };
    });
  }, [nights.data, health.data, since, until]);

  const header = <PageHeader title="Routine" subtitle="Wake alarm, bedroom night and hidro. Anything not recorded stays empty"
    actions={<RangeTabs value={range} onChange={setRange} />} />;
  const err = wake.error || nights.error;
  if (err) return <>{header}<ErrorBox message={err} /></>;
  if (!wake.data || !nights.data) return <>{header}<Loading /></>;

  const withConfirm = wakeDays.filter((d) => d.minutes !== null);
  const avgConfirm = withConfirm.length ? withConfirm.reduce((a, d) => a + (d.minutes ?? 0), 0) / withConfirm.length : null;
  const workdays = wakeDays.filter((d) => d.off === false).length;
  const offDays = wakeDays.filter((d) => d.off === true).length;
  const wakeAxis = timeAxis(wakeDays.flatMap((d) => [d.alarm, d.alarmOff, d.confirmed]));
  const nightAxis = timeAxis(nightRows.flatMap((d) => [d.planned, d.routine, d.actual]));
  const diffs = nightRows.filter((n) => n.diff !== null).map((n) => n.diff as number);
  const avgDiff = diffs.length ? diffs.reduce((a, b) => a + b, 0) / diffs.length : null;
  const noWake = (r: Record<string, unknown>) => !r.has;
  const recentWakes = [...wakeDays].reverse().filter((d) => d.has).slice(0, 8);

  return (
    <>
      {header}
      <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <MiniStat label="Days with alarm" value={fmtN(workdays)} sub={`${offDays} ${offDays === 1 ? "day" : "days"} off recorded`} />
        <MiniStat label="Minutes to confirm" value={avgConfirm === null ? "—" : `${fmtN1(avgConfirm)} min`} sub={`average of ${withConfirm.length} ${withConfirm.length === 1 ? "day" : "days"}`} />
        <MiniStat label="Nights with a plan" value={fmtN(nightRows.filter((n) => n.d).length)} sub="bedroom (AC and humidifier)" />
        <MiniStat label="Asleep vs plan" value={signedMin(avgDiff === null ? null : Math.round(avgDiff))} sub={`average of ${diffs.length} ${diffs.length === 1 ? "night" : "nights"} with both`} />
      </div>

      <div className="grid gap-4 xl:grid-cols-5">
        <Card className="min-w-0 xl:col-span-3">
          <CardHeader><CardTitle>Alarm and confirmation</CardTitle><CardDescription>Alarm time and the time you confirmed you were awake; below, the minutes between them</CardDescription></CardHeader>
          <CardContent>
            {wakeDays.some((d) => d.has) ? <>
              <ChartContainer height={168}>
                <LineChart data={wakeDays} margin={{ left: 0, right: 16, top: 8 }}>
                  <CartesianGrid {...GRID} />
                  {gapAreas(wakeDays, "date", noWake, "band")}
                  <XAxis dataKey="date" hide />
                  <YAxis reversed {...axisProps} ticks={wakeAxis.ticks} domain={wakeAxis.domain} tickFormatter={hhmm} width={52} />
                  <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => hhmm(v)} />} />
                  <Line dataKey="alarm" name="Alarm" stroke="none" dot={{ r: 3.5, fill: STEPS[1], stroke: "hsl(var(--card))", strokeWidth: 1.5 }} activeDot={{ r: 4 }} connectNulls={false} isAnimationActive={false} />
                  <Line dataKey="alarmOff" name="Alarm, day off" stroke="none" dot={{ r: 3.5, fill: "hsl(var(--card))", stroke: STEPS[1], strokeWidth: 1.5 }} activeDot={{ r: 4 }} connectNulls={false} isAnimationActive={false} />
                  <Line dataKey="confirmed" name="Confirmed" stroke="none" dot={{ r: 3.5, fill: INK, stroke: "hsl(var(--card))", strokeWidth: 1.5 }} activeDot={{ r: 4 }} connectNulls={false} isAnimationActive={false} />
                </LineChart>
              </ChartContainer>
              <div className="mt-2 border-t pt-2 text-xs text-muted-foreground">Minutes to confirm</div>
              <ChartContainer height={96}>
                <BarChart data={wakeDays} margin={{ left: 0, right: 16, top: 4 }}>
                  <CartesianGrid {...GRID} />
                  {gapAreas(wakeDays, "date", noWake, "band")}
                  <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                  <YAxis {...axisProps} width={52} tickCount={3} allowDecimals={false} />
                  <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => `${fmtN1(v)} min`} />} />
                  <Bar dataKey="minutes" name="Minutes" radius={[2, 2, 0, 0]} maxBarSize={16} isAnimationActive={false}>
                    {wakeDays.map((d) => <Cell key={d.date} fill={d.off ? STEPS[2] : STEPS[0]} />)}
                  </Bar>
                </BarChart>
              </ChartContainer>
              <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
                <Swatches items={[{ label: "Confirmed", color: INK }, { label: "Alarm", color: STEPS[1] }, { label: "Alarm, day off", color: STEPS[1], hollow: true },
                  { label: "Minutes", color: STEPS[0] }, { label: "Minutes, day off", color: STEPS[2] }]} />
                <GapSwatch />
              </div>
            </> : <Empty>No wake alarm records in this range</Empty>}
          </CardContent>
        </Card>

        <Card className="min-w-0 xl:col-span-2">
          <CardHeader><CardTitle>Latest wake-ups</CardTitle></CardHeader>
          <CardContent className="overflow-x-auto">
            {recentWakes.length ? <table className="w-full min-w-[400px] text-[13px]">
              <thead className="text-xs text-muted-foreground"><tr className="h-9 border-b">
                <th className={cn(TH, "text-left")}>Day</th><th className={cn(TH, "pl-3 text-right")}>Alarm</th>
                <th className={cn(TH, "pl-3 text-right")}>Confirmed</th><th className={cn(TH, "pl-3 text-right")}>Min</th><th className={cn(TH, "pl-4 text-left")}>How</th>
                <th className={cn(TH, "pl-3 text-right")}>Attempts</th></tr></thead>
              <tbody>{recentWakes.map((d) => (
                <tr key={d.date} className="h-9 border-b last:border-0">
                  <td className="whitespace-nowrap capitalize">{fmtWeekday(d.date)}{d.off ? <span className="normal-case text-muted-foreground"> · off</span> : null}</td>
                  <td className="pl-3 text-right font-mono tabular">{wallClock(d.raw?.wake_at ?? d.raw?.planned_at)}</td>
                  <td className="pl-3 text-right font-mono tabular">{wallClock(d.raw?.confirmed_at)}</td>
                  <td className="pl-3 text-right font-mono tabular">{fmtN1(d.minutes)}</td>
                  <td className="max-w-[120px] truncate pl-4 text-muted-foreground">{d.method ? METHOD_LABEL[d.method] ?? clip(d.method, 20) : "—"}</td>
                  <td className="pl-3 text-right font-mono tabular">{fmtN(d.attempts)}</td>
                </tr>))}</tbody>
            </table> : <Empty>No wake-ups recorded</Empty>}
          </CardContent>
        </Card>
      </div>

      <Section title="Bedroom night" subtitle="Planned bedtime (bedroom_ops) against the time Fitbit detected you fell asleep" />
      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="min-w-0 xl:col-span-2">
          <CardHeader><CardTitle>Plan vs real sleep</CardTitle><CardDescription>Per night (evening date). Lower = later; past midnight the same scale continues</CardDescription></CardHeader>
          <CardContent>
            {health.error ? <Empty>Could not load sleep</Empty> : !health.data ? <Placeholder h={320} /> : nightRows.some((n) => n.planned !== null || n.actual !== null) ? <>
              <ChartContainer height={320}>
                <ComposedChart data={nightRows} margin={{ left: 0, right: 16, top: 8 }}>
                  <CartesianGrid {...GRID} />
                  {gapAreas(nightRows, "evening", (r) => r.actual === null, "point")}
                  <XAxis dataKey="evening" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                  <YAxis reversed {...axisProps} ticks={nightAxis.ticks} domain={nightAxis.domain} tickFormatter={hhmm} width={52} />
                  <Tooltip content={<ChartTooltip labelFormatter={(l) => `Night of ${fmtDay(l)}`} valueFormatter={(v) => hhmm(v)} />} />
                  <Area dataKey="__band" stroke="none" fill={INK} fillOpacity={0.1} connectNulls={false} isAnimationActive={false} activeDot={false} />
                  <Line dataKey="routine" name="Routine start" stroke="none" dot={{ r: 2.5, fill: STEPS[2], stroke: "none" }} activeDot={{ r: 3 }} connectNulls={false} isAnimationActive={false} />
                  <Line dataKey="planned" name="Bedtime plan" type="linear" stroke={STEPS[0]} strokeWidth={1.5} strokeDasharray="4 3" dot={false} activeDot={{ r: 3 }} connectNulls={false} isAnimationActive={false} />
                  <Line dataKey="actual" name="Fell asleep (Fitbit)" type="linear" stroke={INK} strokeWidth={2} dot={{ r: 3, fill: INK, stroke: "hsl(var(--card))", strokeWidth: 1.5 }} activeDot={{ r: 4 }} connectNulls={false} isAnimationActive={false} />
                </ComposedChart>
              </ChartContainer>
              <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
                <Swatches items={[{ label: "Fell asleep (Fitbit)", color: INK }, { label: "Bedtime plan", color: STEPS[0] }, { label: "Routine start", color: STEPS[2] }]} />
                <span className="flex items-center gap-2 text-xs text-subtle"><span className="h-2 w-3 rounded-[2px] bg-ink/20" />gap to plan</span>
                <GapSwatch />
              </div>
            </> : <Empty>No nights recorded in this range</Empty>}
          </CardContent>
        </Card>

        <LiveCard title="Bedroom now" description="Bedroom Echo sensors" live={bedroom}>{(d) => <BedroomNow data={d} />}</LiveCard>

        <Card className="min-w-0 xl:col-span-3">
          <CardHeader><CardTitle>Latest nights</CardTitle></CardHeader>
          <CardContent className="overflow-x-auto">
            <table className="w-full min-w-[620px] text-[13px]">
              <thead className="text-xs text-muted-foreground"><tr className="h-9 border-b">
                <th className={cn(TH, "text-left")}>Night</th><th className={cn(TH, "text-right")}>Routine</th><th className={cn(TH, "text-right")}>Plan</th>
                <th className={cn(TH, "text-right")}>Asleep</th><th className={cn(TH, "text-right")}>Difference</th><th className={cn(TH, "pl-6 text-left")}>AC</th>
                <th className={cn(TH, "text-left")}>Humidifier</th></tr></thead>
              <tbody>{[...nightRows].reverse().filter((n) => n.d || n.bed).slice(0, 10).map((n) => {
                const ac = obj(n.d?.ac), hum = obj(n.d?.humidifier);
                const power = str(ac?.power)?.toLowerCase(), mode = str(ac?.mode)?.toLowerCase();
                const acText = ac ? [power ? POWER_LABEL[power] ?? null : null, mode ? MODE_LABEL[mode] ?? null : null, num(ac.setpoint) !== null ? `${num(ac.setpoint)}°` : null].filter(Boolean).join(" · ")
                  || (bool(ac.ok) === false ? "failed" : "—") : "—";
                return (
                  <tr key={n.evening} className="h-9 border-b last:border-0">
                    <td className="capitalize">{fmtWeekday(n.evening)}</td>
                    <td className="text-right font-mono text-muted-foreground tabular">{wallClock(n.d?.routine_start)}</td>
                    <td className="text-right font-mono tabular">{wallClock(n.d?.bedtime)}</td>
                    <td className="text-right font-mono tabular">{n.bed ?? "—"}</td>
                    <td className="text-right font-mono tabular">{signedMin(n.diff)}</td>
                    <td className="max-w-[180px] truncate pl-6 text-muted-foreground">{clip(acText, 32)}</td>
                    <td className="text-muted-foreground">{hum ? (bool(hum.ok) === true ? "turned on" : bool(hum.ok) === false ? "failed" : "—") : "—"}</td>
                  </tr>);
              })}</tbody>
            </table>
          </CardContent>
        </Card>
      </div>

      <Section title="Hidro" subtitle="Water pump on office mornings" />
      <Card className="min-w-0">
        <CardContent className="overflow-x-auto pt-5">
          {hidro.error ? <Empty>Could not load</Empty> : !hidro.data ? <Placeholder h={120} /> : hidro.data.length ? <HidroTable rows={hidro.data} /> : <Empty>No mornings recorded in this range</Empty>}
        </CardContent>
      </Card>
    </>
  );
}

function HidroTable({ rows }: { rows: EventRow[] }) {
  const by = [...latestBy(rows, (e) => str(e.data.date) ?? e.local_date).entries()].sort((a, b) => (a[0] < b[0] ? 1 : -1));
  return (
    <table className="w-full min-w-[600px] text-[13px]">
      <thead className="text-xs text-muted-foreground"><tr className="h-9 border-b">
        <th className={cn(TH, "text-left")}>Day</th><th className={cn(TH, "text-left")}>Office</th>
        <th className={cn(TH, "text-right")}>Turned on</th><th className={cn(TH, "text-right")}>First</th><th className={cn(TH, "text-right")}>Last</th>
        <th className={cn(TH, "pl-6 text-left")}>Off</th><th className={cn(TH, "text-left")}>Errors</th></tr></thead>
      <tbody>{by.map(([day, e]) => {
        const d = e.data;
        const req = num(d.pump_on_requests), ok = num(d.pump_on_ok);
        const errors = arr(d.pump_on_errors).map((x) => clip(x, 24)).concat(str(d.pump_off_error) ? [clip(d.pump_off_error, 24)] : []);
        const off = str(d.pump_off_result);
        return (
          <tr key={day} className="h-9 border-b last:border-0">
            <td className="capitalize">{fmtWeekday(day)}</td>
            <td>{bool(d.office) === true ? "yes" : bool(d.office) === false ? <span className="text-muted-foreground">no</span> : "—"}</td>
            <td className="text-right font-mono tabular">{req === null ? "—" : `${fmtN(ok)}/${fmtN(req)}`}</td>
            <td className="text-right font-mono tabular">{wallClock(d.first_on_at)}</td>
            <td className="text-right font-mono tabular">{wallClock(d.last_on_at)}</td>
            <td className="pl-6 text-muted-foreground">{off ? PUMP_OFF_LABEL[off] ?? "—" : "—"}</td>
            <td className={cn("max-w-[200px] truncate text-xs", errors.length ? "text-bad" : "text-muted-foreground")}>{errors.length ? errors.join(", ") : "—"}</td>
          </tr>);
      })}</tbody>
    </table>
  );
}

function BedroomNow({ data }: { data: Obj }) {
  const t = obj(data.temperature), il = obj(data.illuminance), m = obj(data.motion), light = obj(data.light);
  const power = obj(light?.power), bright = obj(light?.brightness);
  const known = (o: Obj | null) => Boolean(o) && str(o!.status) !== "unknown";
  const celsius = known(t) ? num(t!.celsius) : null;
  const lux = known(il) ? num(il!.lux) : null;
  const motion = known(m) ? bool(m!.detected) : null;
  const on = known(power) ? bool(power!.on) : null;
  const pct = known(bright) ? num(bright!.percent) : null;
  const items = [
    { label: "Temperature", value: celsius === null ? "—" : `${fmtN1(celsius)} °C`, sub: celsius === null && t ? (str(t.reason) === "no_source" ? "no sensor" : "no reading") : "" },
    { label: "Ambient light", value: lux === null ? "—" : `${fmtN(lux)} lx`, sub: "" },
    { label: "Motion", value: motion === null ? "—" : motion ? "detected" : "no motion", sub: "" },
    { label: "Lamp", value: on === null ? "—" : on ? `on${pct !== null ? ` · ${fmtN(pct)}%` : ""}` : "off", sub: "" },
  ];
  return (
    <div>
      {items.map((i) => (
        <div key={i.label} className="flex h-10 items-center justify-between gap-3 border-b text-[13px] last:border-0">
          <span className="text-subtle">{i.label}</span>
          <span className="min-w-0 truncate text-right">
            {i.sub ? <span className="mr-2 text-xs text-muted-foreground">{i.sub}</span> : null}
            <span className="font-mono tabular">{i.value}</span>
          </span>
        </div>
      ))}
    </div>
  );
}
