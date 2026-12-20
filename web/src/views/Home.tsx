// Home: Kasa desk and Smart Life. The view's moment: the desk's hourly map, in ink intensity.
// Unslop, by Damir Sokolovsky (@heydamir), CC BY 4.0.
import { type ReactNode, useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Line, LineChart, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { axisProps, ChartContainer, ChartTooltip, gapAreas, GapSwatch, GRID, INK, MUTED_FILL, STEPS } from "@/components/ui/chart";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Empty, ErrorBox, LiveCard, Loading, MiniStat, PageHeader, RangeTabs, RankedList, Section, Swatches } from "@/components/widgets";
import { type Energy, type EnergyRow, useApi, useEventsAll, useLive } from "@/lib/api";
import { arr, bool, clip, dayList, isLiveError, num, obj, type Obj, str } from "@/lib/data";
import { isEcho } from "@/lib/desk";
import { daysAgo, fmtDay, fmtN, fmtN1, fmtWeekday, fmtWh, localISO } from "@/lib/format";
import { cn } from "@/lib/utils";

export const OUTLETS = ["Mac", "Monitor", "Bocinas", "Celular", "Plug 6"] as const;
// One ink (the Mac, the outlet that draws the most); the rest in neutral steps. Outlet names come from the Kasa data.
export const OUTLET_COLOR: Record<string, string> = {
  Mac: INK, Monitor: STEPS[0], Bocinas: STEPS[1], Celular: STEPS[2], "Plug 6": STEPS[3],
};
export const ECHO_COLOR = MUTED_FILL;
const outletOrder = (name: string) => { const i = OUTLETS.indexOf(name as (typeof OUTLETS)[number]); return i < 0 ? 99 : i; };
// Outlet names are the Kasa device names (data, kept in Spanish); this only changes how they read on screen.
const OUTLET_DISPLAY: Record<string, string> = { Bocinas: "Speakers", Celular: "Phone" };
const outletLabel = (name: string) => (isEcho(name) ? "Echo (Alexa)" : OUTLET_DISPLAY[name] ?? name);
const colorOf = (name: string) => (isEcho(name) ? ECHO_COLOR : OUTLET_COLOR[name] ?? ECHO_COLOR);

const ROW_STATUS_LABEL: Record<string, string> = {
  ok: "complete", partial: "partial (counter not final)", gap: "gap: the collector did not measure", not_ingested: "not read yet", pending: "pending",
};
const AC_MODE_LABEL: Record<string, string> = { cold: "cool", hot: "heat", heat: "heat", auto: "auto", wind: "fan", fan: "fan", wet: "dry", dry: "dry" };
export const CATEGORY_LABEL: Record<string, string> = {
  kg: "switch", cz: "plug", pc: "power strip", kt: "AC", sp: "camera", ckmkzq: "gate", dj: "light", wnykq: "IR remote",
};

const switchLabel = (code: string) => (code === "switch" ? "on" : code.replace(/^switch_?/, "#"));
const Placeholder = ({ h }: { h: number }) => <div className="rounded-md bg-raised/60" style={{ height: h }} />;

// Presence (docs/diego-os/15-presence.md): casa | fuera | desconocido (home | away | unknown; wire values), from the
// Smart Life geofence. No coordinates. Diego only (family gets a 404: the chip does not show).
interface Presence { state: "casa" | "fuera" | "desconocido"; since: string | null; sampled_at: string | null }
function PresenceChip({ onAuthError }: { onAuthError: () => void }) {
  const { data } = useApi<Presence>("presence", onAuthError);
  if (!data || !["casa", "fuera", "desconocido"].includes(data.state)) return null;
  const label = data.state === "casa" ? "At home" : data.state === "fuera" ? "Away" : "Presence unknown";
  const since = data.since ? new Date(data.since) : null;
  const when = since && !Number.isNaN(since.getTime())
    ? ` · since ${since.toDateString() === new Date().toDateString() ? "" : `${fmtDay(localISO(since))} `}${since.toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit" })}`
    : "";
  return (
    <span className="inline-flex items-center gap-2 rounded-md border bg-raised px-3 py-1.5 text-xs" title="Smart Life geofence on your phone; updates every 5 min">
      <span className={cn("h-2 w-2 rounded-full", data.state === "casa" ? "bg-ok" : data.state === "fuera" ? "bg-warn" : "bg-muted-foreground")} />
      {label}{when}
    </span>
  );
}

export function Home({ onAuthError }: { onAuthError: () => void }) {
  const [range, setRange] = useState(30);
  const [slDay, setSlDay] = useState<"today" | "yesterday">("today");
  const since = daysAgo(range - 1), until = daysAgo(0);
  const daily = useApi<Energy>(`hogar/energy?since=${since}&until=${until}&resolution=day`, onAuthError);
  const hourly = useApi<Energy>(`hogar/energy?since=${daysAgo(6)}&until=${until}&resolution=hour`, onAuthError);
  const onHours = useEventsAll(`type=device_on_hours&source=kasa_energy&since=${since}&until=${until}`, onAuthError);
  const realtime = useLive<Obj>("kasa_realtime", onAuthError);
  const kasaDay = useLive<Obj>("kasa_day", onAuthError, until);
  const slStates = useLive<Obj>("smartlife_states", onAuthError);
  const slDayLive = useLive<Obj>("smartlife_day", onAuthError, slDay === "today" ? until : daysAgo(1));

  const dailyRows = useMemo(() => {
    const rows = daily.data?.rows ?? [];
    const first = rows.findIndex((r) => r.status !== "not_ingested");
    return first < 0 ? rows : rows.slice(first);
  }, [daily.data]);
  const dailySeries = useMemo(() => dailyRows.map((r) => {
    const ok = r.status === "ok";
    const row: Record<string, number | string | null> = { date: r.date ?? r.start.slice(0, 10), status: r.status, Echo: ok ? r.echo_wh : null };
    for (const o of OUTLETS) row[o] = ok ? (r.desk_wh?.[o] ?? null) : null;
    return row;
  }), [dailyRows]);
  const statusByDate = useMemo(() => new Map(dailySeries.map((d) => [String(d.date), String(d.status)])), [dailySeries]);

  const onSeries = useMemo(() => {
    const byDay = new Map<string, Obj>();
    for (const e of onHours.data ?? []) byDay.set(e.local_date, obj(e.data.hours_in_use) ?? {});
    const devices = new Set<string>();
    for (const h of byDay.values()) Object.keys(h).forEach((k) => devices.add(k));
    const firstDay = [...byDay.keys()].sort()[0] ?? until;
    const days = dayList(firstDay > since ? firstDay : since, until).map((date) => {
      const h = byDay.get(date);
      const row: Record<string, number | string | null> = { date };
      for (const d of devices) row[d] = h ? num(h[d]) : null;
      return row;
    });
    return { days, devices: [...devices].sort((a, b) => outletOrder(a) - outletOrder(b)) };
  }, [onHours.data, since, until]);

  const header = <PageHeader title="Home" subtitle="Desk (Kasa HS300) and Smart Life. The “Alexa” outlet is the Echo: shown separately, never in the desk total"
    actions={<div className="flex flex-wrap items-center gap-3"><PresenceChip onAuthError={onAuthError} /><RangeTabs value={range} onChange={setRange} /></div>} />;
  if (daily.error) return <>{header}<ErrorBox message={daily.error} /></>;
  if (!daily.data) return <>{header}<Loading /></>;

  const okRows = daily.data.rows.filter((r) => r.status === "ok" && r.desk_total_wh !== null);
  const totalWh = okRows.reduce((a, r) => a + (r.desk_total_wh ?? 0), 0);
  const echoRows = daily.data.rows.filter((r) => r.status === "ok" && r.echo_wh !== null);
  const echoAvg = echoRows.length ? echoRows.reduce((a, r) => a + (r.echo_wh ?? 0), 0) / echoRows.length : null;
  const lastOk = [...okRows].pop();
  const dayLabel = (l: string) => `${fmtDay(l)} · ${ROW_STATUS_LABEL[statusByDate.get(l) ?? ""] ?? "no data"}`;
  const outletAvg = OUTLETS.map((o) => {
    const v = okRows.map((r) => r.desk_wh?.[o]).filter((x): x is number => typeof x === "number");
    return { label: outletLabel(o), value: v.length ? v.reduce((a, b) => a + b, 0) / v.length : null };
  });
  const notOk = (r: Record<string, unknown>) => r.status !== "ok";

  return (
    <>
      {header}
      <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <MiniStat label="Desk per day" value={okRows.length ? fmtWh(totalWh / okRows.length) : "—"} sub={`${okRows.length} of ${dailyRows.length} days complete`} />
        <MiniStat label="Period total" value={fmtWh(okRows.length ? totalWh : null)} sub="complete days only" />
        <MiniStat label="Last complete day" value={fmtWh(lastOk?.desk_total_wh)} sub={lastOk ? fmtDay(lastOk.date ?? lastOk.start) : "—"} />
        <MiniStat label="Echo per day" value={fmtWh(echoAvg)} sub="separate from the desk" />
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="min-w-0 xl:col-span-2">
          <CardHeader><CardTitle>Desk by hour, last 7 days</CardTitle>
            <CardDescription>More ink = more Wh in that hour. Hatched = no data (gap, partial or pending), not zero</CardDescription></CardHeader>
          <CardContent>{hourly.error ? <Empty>Could not load the hourly detail</Empty> : !hourly.data ? <Placeholder h={280} /> : <HourHeatmap rows={hourly.data.rows} />}</CardContent>
        </Card>

        <Card className="min-w-0">
          <CardHeader><CardTitle>Hours on per device</CardTitle><CardDescription>From each outlet's power threshold, 0 to 24 h per day</CardDescription></CardHeader>
          <CardContent>
            {onHours.error ? <Empty>Could not load</Empty> : !onHours.data ? <Placeholder h={240} /> : onSeries.devices.length ? (
              <OnHoursRows days={onSeries.days} devices={onSeries.devices} />
            ) : <Empty>No hours-in-use records</Empty>}
          </CardContent>
        </Card>

        <Card className="min-w-0 xl:col-span-2">
          <CardHeader><CardTitle>Desk consumption per day</CardTitle>
            <CardDescription>Wh per outlet. Partial days, days with gaps and unread days are hatched: they are not zero</CardDescription></CardHeader>
          <CardContent>
            {okRows.length ? <>
              <ChartContainer height={208}>
                <BarChart data={dailySeries} margin={{ left: 0, right: 16, top: 4 }}>
                  <CartesianGrid {...GRID} />
                  {gapAreas(dailySeries, "date", notOk, "band")}
                  <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                  <YAxis {...axisProps} tickFormatter={(v) => fmtN(v)} width={48} />
                  <Tooltip content={<ChartTooltip labelFormatter={dayLabel} valueFormatter={(v) => fmtWh(v)} />} />
                  {OUTLETS.map((o) => <Bar key={o} dataKey={o} name={outletLabel(o)} stackId="d" fill={OUTLET_COLOR[o]} stroke="hsl(var(--card))" strokeWidth={1} maxBarSize={20} isAnimationActive={false} />)}
                </BarChart>
              </ChartContainer>
              <div className="mt-4 border-t pt-3">
                <div className="mb-1 flex items-baseline justify-between gap-3 text-xs text-muted-foreground">
                  <span>Echo (“Alexa” outlet), outside the total</span><span className="font-mono tabular">Wh</span>
                </div>
                {echoRows.length ? <ChartContainer height={64}>
                  <BarChart data={dailySeries} margin={{ left: 0, right: 16, top: 4 }}>
                    {gapAreas(dailySeries, "date", notOk, "band")}
                    <XAxis dataKey="date" hide />
                    <YAxis {...axisProps} width={48} tickCount={2} />
                    <Tooltip content={<ChartTooltip labelFormatter={dayLabel} valueFormatter={(v) => fmtWh(v)} />} />
                    <Bar dataKey="Echo" name="Echo" fill={ECHO_COLOR} radius={[2, 2, 0, 0]} maxBarSize={20} isAnimationActive={false} />
                  </BarChart>
                </ChartContainer> : <Empty>No complete Echo days</Empty>}
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
                <Swatches items={[...OUTLETS.map((o) => ({ label: outletLabel(o), color: OUTLET_COLOR[o] })), { label: "Echo", color: ECHO_COLOR }]} />
                <GapSwatch />
              </div>
            </> : <Empty>No complete days in this range yet</Empty>}
          </CardContent>
        </Card>

        <Card className="min-w-0">
          <CardHeader><CardTitle>Average per outlet</CardTitle><CardDescription>Wh per day, over {okRows.length} complete {okRows.length === 1 ? "day" : "days"}</CardDescription></CardHeader>
          <CardContent>
            {okRows.length ? <div className="space-y-5">
              <RankedList items={outletAvg} format={(v) => fmtWh(v)} lead="Mac" />
              <div className="border-t pt-4">
                <div className="mb-3 text-xs text-muted-foreground">Separate, never in the total</div>
                <RankedList items={[{ label: "Echo (Alexa)", value: echoAvg }]} format={(v) => fmtWh(v)} max={Math.max(0, ...outletAvg.map((o) => o.value ?? 0))} />
              </div>
            </div> : <Empty>No complete days</Empty>}
          </CardContent>
        </Card>
      </div>

      <Section title="Live" subtitle="Gateway readings; cached for a few minutes" />
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        <LiveCard title="Watts now per outlet" live={realtime}>{(d) => <LiveWatts data={d} />}</LiveCard>
        <LiveCard title="Desk today" description="Day in progress; counters are not final yet" live={kasaDay}>{(d) => <KasaToday data={d} />}</LiveCard>
        <LiveCard className="md:col-span-2 xl:col-span-1" title="Smart Life, status" live={slStates}>{(d) => <SmartLifeSummary data={d} />}</LiveCard>
        <LiveCard className="md:col-span-2 xl:col-span-3" title="Smart Life, devices" live={slStates}>{(d) => <SmartLifeDevices data={d} />}</LiveCard>
        <Card className="min-w-0 md:col-span-2 xl:col-span-3">
          <CardHeader className="flex-row items-start justify-between gap-4 space-y-0">
            <div className="min-w-0"><CardTitle>Smart Life, hours on</CardTitle>
              <CardDescription className="mt-1">Hours of each device's most-used switch while it was seen online. What was not observed is unknown, not off.</CardDescription></div>
            <Tabs value={slDay} onValueChange={(v) => setSlDay(v as "today" | "yesterday")}><TabsList>
              <TabsTrigger value="today">Today</TabsTrigger><TabsTrigger value="yesterday">Yesterday</TabsTrigger></TabsList></Tabs>
          </CardHeader>
          <CardContent>
            {slDayLive.error || (slDayLive.data && isLiveError(slDayLive.data.data)) ? <Empty>No live connection</Empty>
              : !slDayLive.data ? <Placeholder h={96} /> : <SmartLifeDay data={obj(slDayLive.data.data) ?? {}} />}
          </CardContent>
        </Card>
      </div>
      <p className="mt-6 text-xs text-muted-foreground">
        Presence at the desk: not knowable yet (the Mac's activity is missing), so it is not charted. That is not the same as “absent”.
      </p>
    </>
  );
}

// Day × hour map. Ink intensity by Wh; measured zero = empty cell with an edge; no data = hatched; hours not yet passed = nothing.
function HourHeatmap({ rows }: { rows: EnergyRow[] }) {
  const byDay = new Map<string, (EnergyRow | undefined)[]>();
  for (const r of rows) {
    const day = r.start.slice(0, 10), hour = Number(r.start.slice(11, 13));
    if (!byDay.has(day)) byDay.set(day, Array(24).fill(undefined));
    if (hour >= 0 && hour < 24) byDay.get(day)![hour] = r;
  }
  const values = rows.filter((r) => r.status === "ok" && r.desk_total_wh !== null).map((r) => r.desk_total_wh as number);
  if (!values.length) return <Empty>No measured hours in the last 7 days</Empty>;
  const max = Math.max(...values, 1);
  const now = new Date(), today = localISO(now), hourNow = now.getHours();
  // Gentle curve (exponent 0.8): low hours (standby) don't vanish next to the high ones.
  const alpha = (v: number) => (v <= 0 ? 0 : 0.1 + 0.9 * Math.pow(v / max, 0.8));
  const legend = [0.25, 0.5, 0.75, 1].map((f) => f * max);
  const cols = { gridTemplateColumns: "3.5rem repeat(24, minmax(0, 1fr))" };
  return (
    <div className="min-w-0">
      <div className="grid items-center gap-[2px]" style={cols}>
        <span />
        {Array.from({ length: 24 }).map((_, h) => (
          <span key={h} className="pb-1 font-mono text-[11px] leading-4 text-muted-foreground tabular">{h % 6 === 0 ? String(h).padStart(2, "0") : ""}</span>
        ))}
        {[...byDay.entries()].map(([day, hours]) => (
          <div key={day} className="contents">
            <span className="truncate pr-2 font-mono text-[11px] text-muted-foreground">{fmtWeekday(day)}</span>
            {hours.map((r, h) => {
              const future = day === today && h > hourNow;
              const v = r && r.status === "ok" ? r.desk_total_wh : null;
              const why = future ? "not yet" : r ? ROW_STATUS_LABEL[r.status] ?? "no data" : "no data";
              const title = `${fmtDay(day)} ${String(h).padStart(2, "0")}:00 · ${v === null ? why : fmtWh(v)}`;
              if (future) return <span key={h} title={title} className="h-6 sm:h-8" />;
              if (v === null) return <span key={h} title={title} className="gap-hatch h-6 rounded-[2px] border sm:h-8" />;
              return <span key={h} title={title} className={cn("h-6 rounded-[2px] sm:h-8", v <= 0 && "border")}
                style={v > 0 ? { background: `hsl(var(--ink) / ${alpha(v).toFixed(2)})` } : undefined} />;
            })}
          </div>
        ))}
      </div>
      <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-muted-foreground">
        <span className="flex items-center gap-2">
          <span className="h-2.5 w-3 rounded-[2px] border" /><span className="font-mono tabular">0</span>
          {legend.map((v) => <span key={v} className="flex items-center gap-2">
            <span className="h-2.5 w-3 rounded-[2px]" style={{ background: `hsl(var(--ink) / ${alpha(v).toFixed(2)})` }} />
          </span>)}
          <span className="font-mono tabular">{fmtWh(max)} per hour</span>
        </span>
        <GapSwatch />
      </div>
    </div>
  );
}

// One thin line per device, same 0 to 24 h scale; days without a record are hatched.
function OnHoursRows({ days, devices }: { days: Record<string, number | string | null>[]; devices: string[] }) {
  return (
    <div className="space-y-4">
      {devices.map((d) => {
        const vals = days.map((r) => r[d]).filter((v): v is number => typeof v === "number");
        const avg = vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : null;
        const lead = d === "Mac";
        return (
          <div key={d} className="min-w-0">
            <div className="flex items-baseline justify-between gap-3 text-[13px] leading-5">
              <span className={cn("min-w-0 truncate", lead ? "text-foreground" : "text-subtle")}>{clip(outletLabel(d), 24)}</span>
              <span className="shrink-0 font-mono text-xs text-muted-foreground tabular">{avg === null ? "—" : `${fmtN1(avg)} h per day`}</span>
            </div>
            <ChartContainer height={44}>
              <LineChart data={days} margin={{ left: 0, right: 2, top: 4, bottom: 2 }}>
                {gapAreas(days, "date", (r) => r[d] === null || r[d] === undefined, "point")}
                <XAxis dataKey="date" hide />
                <YAxis hide domain={[0, 24]} />
                <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => `${fmtN1(v)} h`} />} />
                <Line dataKey={d} name={outletLabel(d)} stroke={lead ? INK : isEcho(d) ? ECHO_COLOR : STEPS[0]} strokeWidth={1.5}
                  dot={false} activeDot={{ r: 3 }} connectNulls={false} isAnimationActive={false} />
              </LineChart>
            </ChartContainer>
          </div>
        );
      })}
      <div className="flex items-center justify-between gap-3 border-t pt-3">
        <span className="font-mono text-xs text-muted-foreground tabular">{fmtDay(String(days[0]?.date ?? ""))} – {fmtDay(String(days[days.length - 1]?.date ?? ""))}</span>
        <GapSwatch />
      </div>
    </div>
  );
}

function LiveWatts({ data }: { data: Obj }) {
  const outlets = arr(data.outlets).map(obj).filter((o): o is Obj => o !== null)
    .map((o) => ({ name: str(o.outlet) ?? "—", on: bool(o.on), w: num(o.power_w) }));
  if (!outlets.length) return <Empty>No readings</Empty>;
  const desk = outlets.filter((o) => !isEcho(o.name)).sort((a, b) => outletOrder(a.name) - outletOrder(b.name));
  const echo = outlets.filter((o) => isEcho(o.name));
  const deskW = desk.some((o) => o.w !== null) ? desk.reduce((a, o) => a + (o.w ?? 0), 0) : null;
  const max = Math.max(1, ...outlets.map((o) => o.w ?? 0));
  const row = (o: (typeof outlets)[number]) => (
    <div key={o.name} className="grid h-7 grid-cols-[6.5rem_1fr_4.5rem] items-center gap-3 text-[13px]">
      <span className="flex min-w-0 items-center gap-2"><span className="h-2 w-2 shrink-0 rounded-[2px]" style={{ background: colorOf(o.name) }} />
        <span className="truncate text-subtle">{clip(outletLabel(o.name), 16)}</span></span>
      <div className="h-1 overflow-hidden rounded-[2px] bg-raised">
        {o.w !== null && o.w > 0 ? <div className="h-full" style={{ width: `${(100 * o.w) / max}%`, background: colorOf(o.name) }} /> : null}
      </div>
      <span className="text-right font-mono text-xs text-foreground tabular">{o.on === false ? <span className="text-muted-foreground">off</span> : o.w === null ? "—" : `${fmtN1(o.w)} W`}</span>
    </div>
  );
  return (
    <div>
      <div className="mb-4 flex items-baseline gap-2"><span className="text-[28px] font-medium leading-8 tabular">{fmtN1(deskW)}</span><span className="text-sm text-muted-foreground">W at the desk</span></div>
      <div>{desk.map(row)}</div>
      {echo.length ? <div className="mt-2 border-t pt-2">{echo.map(row)}</div> : null}
    </div>
  );
}

function KasaToday({ data }: { data: Obj }) {
  const energy = obj(data.energy_wh) ?? {};
  const on = obj(data.on_hours) ?? {};
  const entries = Object.entries(energy).map(([k, v]) => [k, num(v)] as const).filter(([, v]) => v !== null);
  if (!entries.length && !Object.keys(on).length) return <Empty>No data for today yet</Empty>;
  const desk = entries.filter(([k]) => !isEcho(k)).reduce((a, [, v]) => a + (v ?? 0), 0);
  const echo = entries.find(([k]) => isEcho(k))?.[1] ?? null;
  const onRows = Object.entries(on).map(([k, v]) => [k, num(v)] as const).sort((a, b) => outletOrder(a[0]) - outletOrder(b[0]));
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        <div><div className="text-xs text-muted-foreground">Desk</div><div className="mt-1 text-xl font-medium leading-7 tabular">{fmtWh(entries.length ? desk : null)}</div></div>
        <div><div className="text-xs text-muted-foreground">Echo, separate</div><div className="mt-1 text-xl font-medium leading-7 tabular">{fmtWh(echo)}</div></div>
      </div>
      {onRows.length ? (
        <div className="border-t pt-3">
          <div className="mb-1 text-xs text-muted-foreground">Hours on today</div>
          {onRows.map(([k, v]) => (
            <div key={k} className="flex h-7 items-center justify-between gap-3 text-[13px]">
              <span className="min-w-0 truncate text-subtle">{clip(outletLabel(k), 20)}</span>
              <span className="shrink-0 font-mono text-xs text-foreground tabular">{v === null ? "—" : `${fmtN1(v)} h`}</span>
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}

interface SlDevice { name: string; category: string | null; online: boolean | null; status: Obj | null; }
function slDevices(data: Obj): SlDevice[] {
  return arr(data.devices).map(obj).filter((d): d is Obj => d !== null)
    .map((d) => ({ name: str(d.name) ?? "—", category: str(d.category), online: bool(d.online), status: obj(d.status) }));
}
function switchesOf(status: Obj | null) {
  return Object.entries(status ?? {}).filter(([k, v]) => /^switch(_\d+)?$/.test(k) && typeof v === "boolean") as [string, boolean][];
}

function SmartLifeSummary({ data }: { data: Obj }) {
  const devices = slDevices(data);
  if (!devices.length) return <Empty>No devices</Empty>;
  const online = devices.filter((d) => d.online === true).length;
  const offline = devices.filter((d) => d.online === false).length;
  const sw = devices.flatMap((d) => (d.online ? switchesOf(d.status).filter(([k]) => d.category !== "kt" || k === "switch") : []));
  const acs = devices.filter((d) => d.category === "kt" && d.status)
    .map((d) => ({ name: clip(d.name, 20), cur: num(d.status!.temp_current), set: num(d.status!.temp_set), on: bool(d.status!.switch) }))
    .filter((a) => a.cur !== null || a.set !== null);
  const temps = acs.flatMap((a) => [a.cur, a.set]).filter((v): v is number => v !== null);
  const lo = temps.length ? Math.floor(Math.min(...temps) - 2) : 0, hi = temps.length ? Math.ceil(Math.max(...temps) + 2) : 1;
  const pos = (v: number) => `${(100 * (v - lo)) / (hi - lo)}%`;
  const age = num(data.age_seconds);
  const stat = (label: string, value: ReactNode, of?: number) => (
    <div className="min-w-0"><div className="truncate text-xs text-muted-foreground">{label}</div>
      <div className="mt-1 text-xl font-medium leading-7 tabular">{value}{of !== undefined ? <span className="text-sm font-normal text-muted-foreground">/{of}</span> : null}</div></div>
  );
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-4">
        {stat("Online", online, devices.length)}
        {stat("Offline", offline)}
        {stat("On", sw.filter(([, v]) => v).length, sw.length)}
      </div>
      <div className="flex h-1 gap-[2px]" title={`${online} online · ${offline} offline`}>
        <div className="h-full rounded-[2px] bg-subtle/60" style={{ width: `${(100 * online) / devices.length}%` }} />
        {offline ? <div className="h-full rounded-[2px] bg-bad" style={{ width: `${(100 * offline) / devices.length}%` }} /> : null}
      </div>
      {acs.length ? (
        <div className="border-t pt-3">
          <div className="mb-2 text-xs text-muted-foreground">AC units: current and target temperature</div>
          <div className="space-y-3">
            {acs.map((a) => (
              <div key={a.name} className="min-w-0">
                <div className="flex items-baseline justify-between gap-3 text-[13px] leading-5">
                  <span className="min-w-0 truncate text-subtle">{a.name}</span>
                  <span className="shrink-0 font-mono text-xs text-foreground tabular">
                    {a.cur === null ? "—" : `${fmtN1(a.cur)}°`} <span className="text-muted-foreground">→</span> {a.set === null ? "—" : `${fmtN1(a.set)}°`}
                    <span className="text-muted-foreground"> · {a.on === true ? "on" : a.on === false ? "off" : "—"}</span>
                  </span>
                </div>
                <div className="relative mt-2 h-3">
                  <div className="absolute inset-x-0 top-1/2 h-px bg-border" />
                  {a.cur !== null && a.set !== null ? (
                    <div className="absolute top-1/2 h-px bg-subtle" style={{ left: pos(Math.min(a.cur, a.set)), width: `${(100 * Math.abs(a.set - a.cur)) / (hi - lo)}%` }} />
                  ) : null}
                  {a.set !== null ? <span className="absolute top-1/2 h-2.5 w-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full border-[1.5px] border-subtle bg-card" style={{ left: pos(a.set) }} /> : null}
                  {a.cur !== null ? <span className="absolute top-1/2 h-2.5 w-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full bg-ink" style={{ left: pos(a.cur) }} /> : null}
                </div>
              </div>
            ))}
          </div>
          <div className="mt-3 flex items-center justify-between gap-3">
            <Swatches items={[{ label: "Current", color: INK }, { label: "Target", color: "hsl(var(--subtle))", hollow: true }]} />
            <span className="font-mono text-xs text-muted-foreground tabular">{lo}°–{hi}°</span>
          </div>
        </div>
      ) : null}
      {age !== null ? <div className="font-mono text-xs text-muted-foreground">sample from {fmtN(age / 60)} min ago</div> : null}
    </div>
  );
}

function SmartLifeDevices({ data }: { data: Obj }) {
  const devices = slDevices(data);
  if (!devices.length) return <Empty>No devices</Empty>;
  return (
    <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
      {devices.map((d, i) => {
        const sw = switchesOf(d.status);
        const s = d.status ?? {};
        let detail: string;
        if (d.category === "kt") {
          const cur = num(s.temp_current), set = num(s.temp_set), mode = str(s.mode);
          detail = `${bool(s.switch) === true ? "on" : bool(s.switch) === false ? "off" : "—"}${cur !== null ? ` · ${cur}°` : ""}${set !== null ? ` → ${set}°` : ""}${mode ? ` · ${AC_MODE_LABEL[mode] ?? clip(mode, 10)}` : ""}`;
        } else if (sw.length) {
          detail = `${sw.filter(([, v]) => v).length}/${sw.length} on`;
          const w = num(s.cur_power);
          if (w !== null) detail += ` · ${fmtN1(w / 10)} W`;
        } else detail = CATEGORY_LABEL[d.category ?? ""] ?? "online only";
        return (
          <div key={`${d.name}-${i}`} className="flex min-w-0 items-center gap-3 rounded-md border px-3 py-2">
            <span className={cn("h-1.5 w-1.5 shrink-0 rounded-full", d.online === false ? "bg-bad" : d.online === true ? "bg-subtle/60" : "border border-muted-foreground")} />
            <div className="min-w-0 flex-1">
              <div className="truncate text-[13px] leading-5">{clip(d.name, 28)}</div>
              <div className={cn("truncate text-xs leading-4", d.online === false ? "text-bad" : "text-muted-foreground")}>{d.online === false ? "offline" : detail}</div>
            </div>
            {d.category ? <span className="shrink-0 font-mono text-[11px] text-muted-foreground">{CATEGORY_LABEL[d.category] ?? clip(d.category, 8)}</span> : null}
          </div>
        );
      })}
    </div>
  );
}

function SmartLifeDay({ data }: { data: Obj }) {
  if (data.status === "no_data") return <Empty>No history for that day yet</Empty>;
  const rows = arr(data.devices).map(obj).filter((d): d is Obj => d !== null).map((d) => {
    const on = obj(d.on_hours);
    const vals = on ? Object.entries(on).map(([k, v]) => [k, num(v)] as const).filter(([, v]) => v !== null) as [string, number][] : [];
    return { label: clip(str(d.name) ?? "—", 28), value: vals.length ? Math.max(...vals.map(([, v]) => v)) : null,
      sub: vals.length > 1 ? vals.map(([k, v]) => `${switchLabel(k)} ${fmtN1(v)} h`).join(" · ") : undefined };
  }).filter((r) => r.value !== null && r.value > 0).sort((a, b) => (b.value ?? 0) - (a.value ?? 0));
  const observed = num(data.observed_hours);
  if (!rows.length) return <Empty>No switch was on in the observed time{observed !== null ? ` (${fmtN1(observed)} h)` : ""}</Empty>;
  // Bars against the observed hours: a full bar = on the whole time it was seen.
  const max = observed ?? Math.max(...rows.map((r) => r.value ?? 0));
  const per = Math.ceil(rows.length / 3);
  const cols = [rows.slice(0, per), rows.slice(per, 2 * per), rows.slice(2 * per)].filter((c) => c.length);
  return (
    <div>
      <div className="grid gap-x-8 gap-y-3 md:grid-cols-2 xl:grid-cols-3">
        {cols.map((c, i) => <RankedList key={i} items={c} max={max} format={(v) => `${fmtN1(v)} h`} />)}
      </div>
      {observed !== null ? <div className="mt-4 font-mono text-xs text-muted-foreground">observed {fmtN1(observed)} h that day; full bar = on for all of the observed time</div> : null}
    </div>
  );
}
