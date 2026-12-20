// Places patterns: charts over what is already decrypted, with the same cut as the map (range, hours and days).
// One ink per chart; hatched gaps as "no data"; every chart has its table.
import { useState } from "react";
import { Bar, BarChart, CartesianGrid, ReferenceLine, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { axisProps, ChartContainer, ChartTooltip, gapAreas, GapSwatch, GRID, INK, REF_STROKE } from "@/components/ui/chart";
import { Button } from "@/components/ui/button";
import { Empty, RankedList, Section } from "@/components/widgets";
import { dtf, fmtN, fmtN1, pad } from "@/lib/format";
import type { Place } from "@/lib/places/model";
import type { Bucket, Grain, PlacesStats } from "@/lib/places/stats";
import { cn } from "@/lib/utils";

const DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const DAYS_SHORT = ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"];
const HEAT_STEPS = [0.14, 0.32, 0.5, 0.7, 0.9];
const MIN_CELL_S = 15 * 60;                               // under 15 min of data in that hour: treated as a gap

export const hours = (s: number) => {
  const h = s / 3600;
  return h >= 10 ? `${fmtN(h)} h` : `${fmtN1(h)} h`;
};
/** A "round" axis top and its ticks: 0 and 3 or 4 steps of 1, 2, 2.5 or 5 × 10^n. */
function niceTicks(max: number): number[] {
  if (!(max > 0)) return [0, 1];
  const raw = max / 4, mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((x) => x >= raw) ?? 10 * mag;
  const out = [0];
  while (out[out.length - 1] < max) out.push(Number((out[out.length - 1] + step).toPrecision(6)));
  return out;
}

export const kms = (m: number) => (m >= 10_000 ? `${fmtN(m / 1000)} km` : `${fmtN1(m / 1000)} km`);

function periodLabel(b: Bucket, grain: Grain, long = false): string {
  const d = new Date(b.start * 1000);
  if (grain === "month") return dtf({ month: long ? "long" : "short", year: "numeric" }).format(d);
  const day = dtf({ day: "numeric", month: "short", ...(long ? { year: "numeric" } : {}) }).format(d);
  if (grain === "week") {
    const monday = new Date(d.getFullYear(), d.getMonth(), d.getDate() - ((d.getDay() + 6) % 7));
    return `${long ? "Week of " : "wk "}${dtf({ day: "numeric", month: "short" }).format(monday)}`;
  }
  return long ? dtf({ weekday: "long", day: "numeric", month: "long" }).format(d) : day;
}

interface Row { key: string; label: string; long: string; away: number | null; km: number | null; homePct: number | null; places: number; days: number }

function rowsOf(stats: PlacesStats): Row[] {
  const perDay = stats.grain !== "day";
  return stats.buckets.map((b) => {
    const has = b.days > 0 && b.known > 0;
    const div = perDay ? Math.max(1, b.days) : 1;
    return {
      key: b.key, label: periodLabel(b, stats.grain), long: periodLabel(b, stats.grain, true),
      away: has && stats.home ? b.away / 3600 / div : null,
      km: has ? b.meters / 1000 / div : null,
      homePct: has && stats.home ? (100 * b.home) / b.known : null,
      places: b.places, days: b.days,
    };
  });
}

function PeriodChart({ rows, dataKey, name, unit, avg }: {
  rows: Row[]; dataKey: "away" | "km"; name: string; unit: string; avg: number | null;
}) {
  const fmt = (v: number) => `${v >= 10 ? fmtN(v) : fmtN1(v)} ${unit}`;
  const byKey = new Map(rows.map((r) => [r.key, r]));
  const ticks = niceTicks(Math.max(avg ?? 0, ...rows.map((r) => r[dataKey] ?? 0)));
  return (
    <>
    <ChartContainer height={200}>
      <BarChart data={rows} margin={{ left: 0, right: 20, top: 6, bottom: 0 }}>
        <CartesianGrid {...GRID} />
        {gapAreas(rows, "key", (r) => r[dataKey] === null, "band")}
        <XAxis dataKey="key" {...axisProps} minTickGap={28} tickFormatter={(k: string) => byKey.get(k)?.label ?? k} />
        <YAxis {...axisProps} width={40} ticks={ticks} domain={[0, ticks[ticks.length - 1]]} tickFormatter={(v: number) => (Number.isInteger(v) ? fmtN(v) : fmtN1(v))} />
        <Tooltip cursor={{ fill: "hsl(var(--raised))" }}
          content={<ChartTooltip labelFormatter={(k) => byKey.get(k)?.long ?? k} valueFormatter={(v) => fmt(v)} />} />
        {avg !== null ? (
          <ReferenceLine y={avg} stroke={REF_STROKE} strokeDasharray="6 4" strokeWidth={1.5} ifOverflow="extendDomain" />
        ) : null}
        <Bar dataKey={dataKey} name={name} fill={INK} radius={[4, 4, 0, 0]} maxBarSize={24} isAnimationActive={false} />
      </BarChart>
    </ChartContainer>
    {avg !== null ? (
      <div className="mt-2 flex items-center gap-2 text-xs text-muted-foreground">
        <svg width="18" height="2" aria-hidden="true"><line x1="0" y1="1" x2="18" y2="1" stroke={REF_STROKE} strokeWidth="1.5" strokeDasharray="6 4" /></svg>
        average <span className="font-mono text-foreground tabular">{fmt(avg)}</span> a day
        <span className="ml-auto"><GapSwatch /></span>
      </div>
    ) : null}
    </>
  );
}

function WeekHeat({ stats }: { stats: PlacesStats }) {
  const [hover, setHover] = useState<number | null>(null);
  const share = (i: number) => {
    const c = stats.grid[i];
    return c.known >= MIN_CELL_S ? c.away / c.known : null;
  };
  const step = (v: number) => HEAT_STEPS[Math.min(HEAT_STEPS.length - 1, Math.floor(v * HEAT_STEPS.length))];
  const order = [1, 2, 3, 4, 5, 6, 0];                    // Monday to Sunday, the way the week is lived
  const readout = (i: number) => {
    const v = share(i);
    const day = DAYS[Math.floor(i / 24)], h = i % 24;
    return `${day} ${pad(h)}:00 to ${pad(h + 1)}:00 · ${v === null ? "no data" : `away from home ${fmtN(100 * v)} % of the time`}`;
  };
  return (
    <div>
      <div className="grid grid-cols-[1.5rem_minmax(0,1fr)] gap-x-2">
        <div />
        <div className="mb-1 grid grid-cols-[repeat(24,minmax(0,1fr))] font-mono text-[10px] text-muted-foreground tabular">
          {Array.from({ length: 24 }, (_, h) => <span key={h} className="text-center">{h % 6 === 0 ? pad(h) : ""}</span>)}
        </div>
        {order.map((d) => (
          <div key={d} className="contents">
            <div className="flex items-center text-[11px] text-muted-foreground" aria-hidden="true">{DAYS_SHORT[d]}</div>
            <div className="mb-[2px] grid grid-cols-[repeat(24,minmax(0,1fr))] gap-[2px]">
              {Array.from({ length: 24 }, (_, h) => {
                const i = d * 24 + h, v = share(i);
                return (
                  <div key={h} role="img" aria-label={readout(i)} tabIndex={-1}
                    onPointerEnter={() => setHover(i)} onPointerLeave={() => setHover(null)}
                    className={cn("h-5 rounded-[3px] transition-[outline] sm:h-6", v === null && "gap-hatch", hover === i && "outline outline-1 outline-foreground")}
                    style={v === null ? undefined : { background: INK, opacity: step(v) }} />
                );
              })}
            </div>
          </div>
        ))}
      </div>
      <div className="mt-3 flex min-h-5 flex-wrap items-center justify-between gap-3 text-xs">
        <span className="text-foreground">{hover === null ? <span className="text-muted-foreground">Hover or tap an hour to see the detail</span> : readout(hover)}</span>
        <span className="flex items-center gap-2 text-muted-foreground">
          home
          <span className="flex gap-[2px]">{HEAT_STEPS.map((o) => <span key={o} className="h-2.5 w-4 rounded-[2px]" style={{ background: INK, opacity: o }} />)}</span>
          away
          <GapSwatch />
        </span>
      </div>
    </div>
  );
}

function Tables({ stats, rows }: { stats: PlacesStats; rows: Row[] }) {
  const per = stats.grain === "day" ? "" : " per day";
  return (
    <Card className="mt-4 overflow-x-auto">
      <table className="w-full text-sm">
        <caption className="px-4 pt-3 text-left text-xs text-muted-foreground">By {stats.grain}, most recent first{per ? ". Average per day with data" : ""}</caption>
        <thead><tr className="border-b text-left text-xs text-muted-foreground">
          <th className="px-4 py-2 font-normal">Period</th>
          <th className="px-4 py-2 text-right font-normal">Away from home{per}</th>
          <th className="px-4 py-2 text-right font-normal">At home</th>
          <th className="px-4 py-2 text-right font-normal">Distance{per}</th>
          <th className="px-4 py-2 text-right font-normal">Places</th>
          <th className="px-4 py-2 text-right font-normal">Days with data</th>
        </tr></thead>
        <tbody>
          {[...rows].reverse().map((r) => (
            <tr key={r.key} className="border-b last:border-0">
              <td className="whitespace-nowrap px-4 py-1.5">{r.long}</td>
              <td className="px-4 py-1.5 text-right tabular">{r.away === null ? "—" : `${fmtN1(r.away)} h`}</td>
              <td className="px-4 py-1.5 text-right tabular">{r.homePct === null ? "—" : `${fmtN(r.homePct)} %`}</td>
              <td className="px-4 py-1.5 text-right tabular">{r.km === null ? "—" : `${fmtN1(r.km)} km`}</td>
              <td className="px-4 py-1.5 text-right tabular">{r.days ? fmtN(r.places) : "—"}</td>
              <td className="px-4 py-1.5 text-right tabular">{fmtN(r.days)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <table className="mt-2 w-full border-t text-xs">
        <caption className="px-4 pt-3 text-left text-xs text-muted-foreground">By hour: % of the time away from home (— = no data)</caption>
        <thead><tr className="text-muted-foreground">
          <th className="px-2 py-1 text-left font-normal" />
          {Array.from({ length: 24 }, (_, h) => <th key={h} className="px-1 py-1 font-mono font-normal tabular">{pad(h)}</th>)}
        </tr></thead>
        <tbody>
          {[1, 2, 3, 4, 5, 6, 0].map((d) => (
            <tr key={d}>
              <th className="px-2 py-1 text-left font-normal text-muted-foreground">{DAYS[d].slice(0, 3)}</th>
              {Array.from({ length: 24 }, (_, h) => {
                const c = stats.grid[d * 24 + h];
                return <td key={h} className="px-1 py-1 text-center tabular">{c.known >= MIN_CELL_S ? fmtN((100 * c.away) / c.known) : "—"}</td>;
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  );
}

export function PlacesPatterns({ stats, placeName }: { stats: PlacesStats; placeName: (p: Place) => string }) {
  const [table, setTable] = useState(false);
  if (!stats.known) {
    return (<><Section title="Patterns" /><Empty>No time recorded yet in this range with these filters</Empty></>);
  }
  const rows = rowsOf(stats);
  const withData = rows.filter((r) => r.days > 0);
  const avgAway = stats.home && stats.daysWithData ? stats.awayS / 3600 / stats.daysWithData : null;
  const avgKm = stats.daysWithData ? stats.meters / 1000 / stats.daysWithData : null;
  const unitNote = stats.grain === "day" ? "Each bar is a day." : `Each bar is a ${stats.grain}: average per day with data.`;
  const total = stats.shares.reduce((a, s) => a + s.seconds, 0) || 1;
  const lead = stats.shares[0]?.key;
  return (
    <>
      <Section title="Patterns" subtitle="With the range and filters above. Hatched areas are periods with no data and do not count as zero">
        <Button size="sm" variant="ghost" aria-pressed={table} onClick={() => setTable(!table)}>{table ? "Hide tables" : "View as table"}</Button>
      </Section>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle>Away from home</CardTitle>
            <CardDescription>Hours a day away from home, trips included. {unitNote}</CardDescription>
          </CardHeader>
          <CardContent>
            {stats.home ? <PeriodChart rows={rows} dataKey="away" name="Away from home" unit="h" avg={avgAway} />
              : <Empty>Your home is not known yet. Name it "Home" in Frequent places.</Empty>}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle>Distance</CardTitle>
            <CardDescription>Kilometers traveled according to your points. {unitNote}</CardDescription>
          </CardHeader>
          <CardContent>
            {withData.some((r) => (r.km ?? 0) > 0) ? <PeriodChart rows={rows} dataKey="km" name="Distance" unit="km" avg={avgKm} />
              : <Empty>No trips with points in this range</Empty>}
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle>When you are away</CardTitle>
            <CardDescription>Each square is an hour of the week. Darker means more time away from home at that hour.</CardDescription>
          </CardHeader>
          <CardContent>
            {stats.home ? <WeekHeat stats={stats} /> : <Empty>Your home is not known yet. Name it "Home" in Frequent places.</Empty>}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle>Where your time goes</CardTitle>
            <CardDescription>Of the time with data: {hours(stats.known)} in total</CardDescription>
          </CardHeader>
          <CardContent>
            <RankedList lead={lead ? labelOf(stats.shares[0], placeName) : undefined}
              items={stats.shares.map((s) => ({ label: labelOf(s, placeName), value: (100 * s.seconds) / total, sub: hours(s.seconds) }))}
              format={(v) => `${fmtN(v)} %`} max={100} />
          </CardContent>
        </Card>
      </div>

      {stats.modes.length === 1 ? (
        <p className="mt-4 text-[13px] text-muted-foreground">
          All trips imported from Google in this range were {stats.modes[0].mode}: {fmtN(stats.modes[0].trips)}{" "}
          {stats.modes[0].trips === 1 ? "trip" : "trips"}, {hours(stats.modes[0].seconds)}{stats.modes[0].meters ? `, ${kms(stats.modes[0].meters)}` : ""}.
        </p>
      ) : stats.modes.length > 1 ? (
        <Card className="mt-4">
          <CardHeader className="pb-2">
            <CardTitle>How you get around</CardTitle>
            <CardDescription>Only trips imported from Google, which carry the mode of transport</CardDescription>
          </CardHeader>
          <CardContent>
            <RankedList lead={stats.modes[0].mode}
              items={stats.modes.map((m) => ({ label: m.mode, value: m.seconds / 3600,
                sub: `${fmtN(m.trips)} ${m.trips === 1 ? "trip" : "trips"}${m.meters ? ` · ${kms(m.meters)}` : ""}` }))}
              format={(v) => `${v >= 10 ? fmtN(v) : fmtN1(v)} h`} />
          </CardContent>
        </Card>
      ) : null}

      {table ? <Tables stats={stats} rows={rows} /> : null}
    </>
  );
}

function labelOf(s: PlacesStats["shares"][number], placeName: (p: Place) => string): string {
  if (s.key === "home") return s.place?.label?.name ?? "Home";
  return s.place ? placeName(s.place) : s.label;
}
