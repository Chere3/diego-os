// Brushing (Oral-B): sessions per day, average duration and times. No scores.
import { useMemo } from "react";
import { Bar, BarChart, CartesianGrid, Line, LineChart, ReferenceLine, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { axisProps, ChartContainer, ChartTooltip, GapSwatch, gapAreas, GRID, REF_STROKE, STEPS } from "@/components/ui/chart";
import { Empty, LiveCard, MiniStat, Section, Swatches } from "@/components/widgets";
import { useEventsAll, useLive } from "@/lib/api";
import { arr, clip, dayList, hmToMinutes, latestBy, num, obj, type Obj, str, timeAxis } from "@/lib/data";
import { daysAgo, fmtClock, fmtDateTime, fmtDay, fmtN, hhmm } from "@/lib/format";

const MODE_LABEL: Record<string, string> = { DAILY_CLEAN: "daily clean", SENSITIVE: "sensitive", WHITENING: "whitening", GUM_CARE: "gum care", INTENSE: "intense", TONGUE_CLEAN: "tongue" };

export function HealthOralB({ range, onAuthError }: { range: number; onAuthError: () => void }) {
  const since = daysAgo(range - 1), until = daysAgo(0);
  const ev = useEventsAll(`type=brushing_day&source=oralb&since=${since}&until=${until}`, onAuthError);
  const status = useLive<Obj>("oralb_status", onAuthError);
  const sessions = useLive<unknown>("oralb_sessions", onAuthError);

  const days = useMemo(() => {
    const by = latestBy(ev.data ?? [], (e) => e.local_date);
    return dayList(since, until).map((date) => {
      const d = by.get(date)?.data;
      const n = d ? num(d.sessions) : null, g = d ? num(d.guided_sessions) : null;
      return {
        date, sessions: n, guided: g, free: n !== null ? n - (g ?? 0) : null,
        avg: d ? num(d.avg_seconds) : null, first: d ? hmToMinutes(d.first_start_local) : null, last: d ? hmToMinutes(d.last_start_local) : null,
      };
    });
  }, [ev.data, since, until]);

  const measured = days.filter((d) => d.sessions !== null);
  const total = measured.reduce((a, d) => a + (d.sessions ?? 0), 0);
  const withAvg = days.filter((d) => d.avg !== null);
  const avg = withAvg.length ? withAvg.reduce((a, d) => a + (d.avg ?? 0), 0) / withAvg.length : null;
  const today = days[days.length - 1];
  const axis = timeAxis(days.flatMap((d) => [d.first, d.last]));
  const durTop = Math.max(180, Math.ceil(Math.max(0, ...withAvg.map((d) => d.avg ?? 0)) / 60) * 60);
  const durTicks = Array.from({ length: durTop / 60 + 1 }, (_, i) => i * 60);

  return (
    <>
      <Section title="Brushing" subtitle="Oral-B. A day with no record is hatched: it is not zero." />
      {ev.error ? <Empty>Could not load brushing</Empty> : !ev.data ? <div className="h-40 rounded-lg border bg-card" /> : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
            <MiniStat label="Today" value={today.sessions === null ? "—" : `${today.sessions} ${today.sessions === 1 ? "session" : "sessions"}`} sub={today.avg !== null ? `${today.avg} s on average` : "no duration"} />
            <MiniStat label="Sessions per day" value={measured.length ? (total / measured.length).toFixed(1) : "—"} sub={`${measured.length} ${measured.length === 1 ? "day" : "days"} with records`} />
            <MiniStat label="Average duration" value={avg === null ? "—" : `${fmtN(avg)} s`} sub="reference 120 s" />
            <MiniStat label="Guided" value={fmtN(measured.reduce((a, d) => a + (d.guided ?? 0), 0))} sub="guided sessions in the period" />
          </div>
          <div className="grid gap-4 xl:grid-cols-3 [&>*]:min-w-0">
            <Card className="xl:col-span-2">
              <CardHeader><CardTitle>Sessions per day</CardTitle><CardDescription>Unguided and guided, stacked</CardDescription></CardHeader>
              <CardContent>{measured.length ? <>
                <ChartContainer height={240}>
                  <BarChart data={days} margin={{ left: 0, right: 8, top: 4 }}>
                    <CartesianGrid {...GRID} />
                    {gapAreas(days, "date", (r) => r.sessions === null, "band")}
                    <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                    <YAxis {...axisProps} width={28} allowDecimals={false} />
                    <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => fmtN(v)} />} />
                    <Bar dataKey="free" name="Unguided" stackId="s" fill={STEPS[0]} stroke="hsl(var(--card))" strokeWidth={1} maxBarSize={16} isAnimationActive={false} />
                    <Bar dataKey="guided" name="Guided" stackId="s" fill={STEPS[2]} stroke="hsl(var(--card))" strokeWidth={1} maxBarSize={16} isAnimationActive={false} />
                  </BarChart>
                </ChartContainer>
                <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
                  <Swatches items={[{ label: "Unguided", color: STEPS[0] }, { label: "Guided", color: STEPS[2] }]} /><GapSwatch />
                </div>
              </> : <Empty>No records in this range</Empty>}</CardContent>
            </Card>
            <LiveCard title="Oral-B collector" live={status}>{(d) => <OralbStatus data={d} />}</LiveCard>

            <Card>
              <CardHeader><CardTitle>Average duration</CardTitle><CardDescription>Seconds per session · line at 120 s</CardDescription></CardHeader>
              <CardContent>{withAvg.length ? (
                <ChartContainer height={200}>
                  <BarChart data={days} margin={{ left: 0, right: 8, top: 4 }}>
                    <CartesianGrid {...GRID} />
                    {gapAreas(days, "date", (r) => r.avg === null, "band")}
                    <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                    <YAxis {...axisProps} width={32} domain={[0, durTop]} ticks={durTicks} />
                    <ReferenceLine y={120} stroke={REF_STROKE} strokeDasharray="4 4" />
                    <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => `${fmtN(v)} s`} />} />
                    <Bar dataKey="avg" name="Average" fill={STEPS[1]} radius={[2, 2, 0, 0]} maxBarSize={12} isAnimationActive={false} />
                  </BarChart>
                </ChartContainer>
              ) : <Empty>No durations</Empty>}</CardContent>
            </Card>
            <Card>
              <CardHeader><CardTitle>First and last brushing</CardTitle><CardDescription>Local start time</CardDescription></CardHeader>
              <CardContent>{axis.ticks.length ? <>
                <ChartContainer height={200}>
                  <LineChart data={days} margin={{ left: 0, right: 8, top: 4 }}>
                    <CartesianGrid {...GRID} />
                    {gapAreas(days, "date", (r) => r.first === null && r.last === null, "point")}
                    <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                    <YAxis reversed {...axisProps} width={52} ticks={axis.ticks} domain={axis.domain} tickFormatter={hhmm} />
                    <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => hhmm(v)} />} />
                    <Line dataKey="first" name="First" stroke="none" dot={{ r: 3, fill: STEPS[0], strokeWidth: 0 }} activeDot={{ r: 4, strokeWidth: 0 }} connectNulls={false} isAnimationActive={false} />
                    <Line dataKey="last" name="Last" stroke="none" dot={{ r: 3, fill: STEPS[2], strokeWidth: 0 }} activeDot={{ r: 4, strokeWidth: 0 }} connectNulls={false} isAnimationActive={false} />
                  </LineChart>
                </ChartContainer>
                <div className="mt-3"><Swatches items={[{ label: "First", color: STEPS[0] }, { label: "Last", color: STEPS[2] }]} /></div>
              </> : <Empty>No times</Empty>}</CardContent>
            </Card>
            <LiveCard title="Latest sessions" live={sessions}>{(d) => <OralbSessions data={d} />}</LiveCard>
          </div>
        </>
      )}
    </>
  );
}

function OralbStatus({ data }: { data: Obj }) {
  const sync = obj(data.last_sync);
  const ok = str(sync?.status) ?? str(data.status);
  const rows: [string, string][] = [
    ["Status", ok === "ok" ? "up to date" : ok ? clip(ok, 20) : "—"],
    ["Stored sessions", fmtN(num(data.session_count))],
    ["Last sync", fmtDateTime(str(sync?.completed_at) ?? str(sync?.started_at))],
    ["Last session", fmtDateTime(str(data.latest_session_at))],
  ];
  return (
    <dl className="divide-y text-[13px]">
      {rows.map(([k, v]) => (
        <div key={k} className="flex h-9 items-center justify-between gap-3">
          <dt className="truncate text-subtle">{k}</dt><dd className="shrink-0 font-mono text-xs tabular">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

function OralbSessions({ data }: { data: unknown }) {
  const list = (Array.isArray(data) ? data : arr(obj(data)?.sessions)).map(obj).filter((s): s is Obj => s !== null).slice(0, 8);
  if (!list.length) return <Empty>No recent sessions</Empty>;
  return (
    <ul className="divide-y text-[13px]">
      {list.map((s, i) => {
        const dur = num(obj(s.duration)?.value ?? s.duration_seconds ?? s.duration);
        const mode = str(obj(s.mode)?.value ?? s.mode);
        const start = str(s.start_at ?? s.started_at);
        return (
          <li key={i} className="flex h-9 min-w-0 items-center gap-3">
            <span className="shrink-0 font-mono text-xs text-muted-foreground tabular">{start ? `${fmtDay(start)} · ${fmtClock(start)}` : "—"}</span>
            <span className="min-w-0 flex-1 truncate text-subtle">{mode ? MODE_LABEL[mode] ?? clip(mode, 20).toLowerCase() : "unknown mode"}</span>
            <span className="shrink-0 font-mono text-xs tabular">{dur === null ? "—" : `${dur} s`}</span>
          </li>
        );
      })}
    </ul>
  );
}
