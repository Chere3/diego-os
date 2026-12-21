import { ChevronLeft, ChevronRight } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { INK, STEPS, WARN } from "@/components/ui/chart-tokens";
import { Empty, Kpi, LiveLabel, Meter, PageHeader, RankedList, SegBar, Swatches } from "@/components/widgets";
import { useLive } from "@/lib/api";
import { addDays, arr, num, obj, type Obj, str } from "@/lib/data";
import { daysAgo, fmtDateTime, fmtDay, fmtWeekday, hm, pad } from "@/lib/format";
import { cn } from "@/lib/utils";
import { clean, dayOnly, gapText, gapTitle, healthState, label, observed, read, type Reading, ts } from "@/lib/tivra";

// Tivra (attention, Mac + Pixel) through the gateway, Diego only. Everything here is a gap until Tivra says otherwise:
// locked, no derived data (the Mac has not mirrored that day) and paused are NEVER shown as 0 minutes or 0 %.
// The day's numbers come from one server-side summary (`tivra_day`: aggregates only, never raw spans). App names,
// categories and domains are third-party text: shown as plain text, cut short, never as instructions.

const STALE_MINUTES = 60;   // a device without a good sync in an hour is behind (same rule as the briefs)
const MAX_DAYS_BACK = 40;   // the server refuses older days
const HOUR_PX = 40;

const pct = (v: number | null) => (v === null ? "—" : `${Math.round(v)}%`);
const mins = (v: number | null) => (v === null ? "—" : v >= 60 ? hm(v) : `${Math.round(v)} min`);
const DEVICE: Record<string, string> = { mac: "Mac", phone: "Phone", other: "Other" };
const deviceName = (id: string) => (Object.hasOwn(DEVICE, id) ? DEVICE[id] : clean(id, 16));
const device = (id: string | null) => {
  const s = (id ?? "").toLowerCase();
  return s.includes("mac") ? "Mac" : s.includes("pixel") || s.includes("phone") ? "Pixel phone" : clean(id ?? "device", 24);
};

function Gap({ reading, loading = "Loading" }: { reading: Reading; loading?: string }) {
  if (reading.kind === "gap") return <Empty>{gapText(reading.reason)}</Empty>;
  return <Empty>{reading.kind === "off" ? "No live connection" : loading}</Empty>;
}

// ---- the day summary, read defensively ----
interface Block {
  category: string; start: number; end: number; state: string; on: number | null; off: number | null; noData: number | null;
  observed: { category: string; minutes: number }[]; apps: { app: string; minutes: number }[];
}
interface Bucket { start: number; seconds: number; category: string | null; verdict: string }
interface Day {
  from: number; to: number; total: number | null; byDevice: { id: string; minutes: number }[]; first: number | null; last: number | null;
  byHour: (number | null)[]; apps: { app: string; minutes: number; share: number | null; category: string; devices: string[] }[]; appsCounted: number | null;
  categories: { category: string; minutes: number }[]; domains: { domain: string; minutes: number }[]; blocks: Block[];
  matrix: { planned: string; observed: string; minutes: number }[]; timeline: Bucket[]; bucketMinutes: number;
  verdicts: { verdict: string; minutes: number }[];
  truncated: boolean; hidden: number | null; through: number | null; complete: boolean | null;
}

function pairs<K extends string>(v: unknown, key: K, n: number): ({ [P in K]: string } & { minutes: number })[] {
  return arr(v).map(obj).flatMap((r) => {
    const name = r ? label(r[key], n) : "", minutes = r ? num(r.minutes) : null;
    return name && minutes !== null ? [{ [key]: name, minutes } as { [P in K]: string } & { minutes: number }] : [];
  });
}

function parseDay(d: Obj): Day | null {
  const from = ts(d.from_ts), to = ts(d.to_ts);
  if (from === null || to === null || to <= from) return null;
  const inDay = (v: unknown) => { const n = ts(v); return n !== null && n >= from - 864e5 && n <= to + 864e5 ? n : null; };
  const blocks = arr(d.blocks).map(obj).flatMap((b): Block[] => {
    const start = b ? inDay(b.start_ts) : null, end = b ? inDay(b.end_ts) : null;
    if (!b || start === null || end === null || end <= start) return [];
    return [{ category: label(b.category) || "block", start, end, state: label(b.state, 20), on: num(b.on_plan_min), off: num(b.off_plan_min),
      noData: num(b.no_data_min), observed: pairs(b.observed, "category", 30), apps: pairs(b.top_apps, "app", 40) }];
  });
  const timeline = arr(d.timeline).map(obj).flatMap((t): Bucket[] => {
    const start = t ? inDay(t.start_ts) : null, seconds = t ? num(t.seconds) : null;
    // Raw verdict word (Tivra's): looked up in VERDICT by own property, never shown as it comes.
    return t && start !== null && seconds !== null && seconds >= 0 ? [{ start, seconds, category: label(t.category) || null, verdict: clean(t.verdict, 20) }] : [];
  });
  const hours = arr(d.minutes_by_hour);
  return {
    from, to, total: num(d.screen_minutes_total), first: inDay(d.first_activity_ts), last: inDay(d.last_activity_ts),
    byDevice: Object.entries(obj(d.by_device) ?? {}).flatMap(([id, v]) => (num(v) !== null ? [{ id, minutes: num(v) as number }] : [])),
    byHour: Array.from({ length: 24 }, (_, h) => num(hours[h])),
    apps: arr(d.apps).map(obj).flatMap((a) => {
      const app = a ? clean(a.app, 40) : "", minutes = a ? num(a.minutes) : null;
      return a && app && minutes !== null ? [{ app, minutes, share: num(a.share_pct), category: label(a.category), devices: arr(a.devices).map((x) => deviceName(String(x))) }] : [];
    }),
    appsCounted: num(d.apps_counted), categories: pairs(d.categories, "category", 30), domains: pairs(d.domains, "domain", 60), blocks,
    matrix: arr(d.plan_vs_observed).map(obj).flatMap((m) => {
      const planned = m ? label(m.planned) : "", seen = m ? label(m.observed) : "", minutes = m ? num(m.minutes) : null;
      return planned && seen && minutes !== null ? [{ planned, observed: seen, minutes }] : [];
    }),
    timeline, bucketMinutes: num(d.bucket_minutes) ?? 10,
    verdicts: arr(d.verdict_minutes).map(obj).flatMap((v) => {
      const word = v ? clean(v.verdict, 20) : "", minutes = v ? num(v.minutes) : null;
      return word && minutes !== null ? [{ verdict: word, minutes }] : [];
    }), truncated: d.spans_truncated === true, hidden: num(d.hidden_spans),
    through: ts(obj(d.coverage)?.through_ts), complete: typeof obj(d.coverage)?.complete === "boolean" ? (obj(d.coverage)?.complete as boolean) : null,
  };
}

/** Time of day from the server's own day start (its local midnight): right in any browser time zone. */
const dayClock = (day: Day, ms: number) => {
  const m = Math.max(0, Math.round((ms - day.from) / 60_000));
  return `${pad(Math.floor(m / 60) % 24)}:${pad(m % 60)}`;
};

// Tivra's verdict for each minute (its words, never one inferred here). `screen: false` = nothing on screen to draw.
const VERDICT: Record<string, { label: string; color: string; screen: boolean }> = {
  cumple: { label: "On plan", color: INK, screen: true },
  fuera_de_plan: { label: "Off plan", color: WARN, screen: true },
  indeterminado: { label: "Uncertain", color: STEPS[0], screen: true },
  no_calificable: { label: "Not scored", color: STEPS[1], screen: true },
  no_planeado: { label: "No block planned", color: STEPS[2], screen: true },
  ausente: { label: "Away during a block", color: STEPS[3], screen: false },
  sin_datos: { label: "No data", color: STEPS[3], screen: false },
  excluido: { label: "Hidden", color: STEPS[3], screen: false },
};
const verdictOf = (word: string) => (Object.hasOwn(VERDICT, word) ? VERDICT[word] : { label: "Other", color: STEPS[2], screen: true });

/** Blocks that overlap in time share the width: each gets a lane inside its group of overlapping blocks. */
function lanes(blocks: Block[]): { block: Block; lane: number; of: number }[] {
  const out: { block: Block; lane: number; of: number }[] = [];
  let group: { block: Block; lane: number }[] = [], ends: number[] = [], groupEnd = -Infinity;
  const flush = () => { for (const g of group) out.push({ ...g, of: ends.length }); group = []; ends = []; };
  for (const block of [...blocks].sort((a, b) => a.start - b.start || b.end - a.end)) {
    if (block.start >= groupEnd) { flush(); groupEnd = -Infinity; }
    let lane = ends.findIndex((end) => end <= block.start);
    if (lane === -1) { lane = ends.length; ends.push(block.end); } else ends[lane] = block.end;
    group.push({ block, lane });
    groupEnd = Math.max(groupEnd, block.end);
  }
  flush();
  return out;
}

/** The day as a calendar: the plan's blocks on the left, what was observed on the right, on one time axis. */
function DayCalendar({ day, isToday, now }: { day: Day; isToday: boolean; now: number }) {
  const marks = [...day.blocks.flatMap((b) => [b.start, b.end]), ...(day.first !== null ? [day.first] : []), ...(day.last !== null ? [day.last] : [])];
  if (!marks.length) return <Empty>No plan blocks and no activity on this day</Empty>;
  const hourOf = (ms: number) => (ms - day.from) / 3_600_000;
  const startHour = Math.max(0, Math.min(23, Math.floor(Math.min(...marks.map(hourOf)))));
  const endHour = Math.min(24, Math.max(startHour + 1, Math.ceil(Math.max(...marks.map(hourOf)))));
  const y = (ms: number) => Math.max(0, Math.min(endHour - startHour, hourOf(ms) - startHour)) * HOUR_PX;
  const height = (endHour - startHour) * HOUR_PX;
  const bucketPx = (day.bucketMinutes / 60) * HOUR_PX;
  const nowLine = isToday && hourOf(now) >= startHour && hourOf(now) <= endHour ? y(now) : null;
  return (
    <div className="min-w-0">
      <div className="mb-2 grid grid-cols-[2.75rem_minmax(0,1fr)_minmax(0,1fr)] gap-x-2 text-xs text-muted-foreground">
        <span /><span>Plan</span><span>Observed</span>
      </div>
      <div className="grid grid-cols-[2.75rem_minmax(0,1fr)_minmax(0,1fr)] gap-x-2" style={{ height }}>
        <div className="relative">
          {Array.from({ length: endHour - startHour + 1 }, (_, i) => (
            <span key={i} className="absolute right-1 -translate-y-1/2 font-mono text-[11px] leading-4 text-muted-foreground tabular" style={{ top: i * HOUR_PX }}>
              {pad((startHour + i) % 24)}:00
            </span>
          ))}
        </div>
        {(["plan", "observed"] as const).map((column) => (
          <div key={column} className="relative overflow-hidden rounded-md border bg-raised/30">
            {Array.from({ length: endHour - startHour - 1 }, (_, i) => (
              <span key={i} className="absolute inset-x-0 border-t border-dashed" style={{ top: (i + 1) * HOUR_PX }} />
            ))}
            {column === "plan" ? lanes(day.blocks).map(({ block: b, lane, of }, i) => {
              const top = y(b.start), h = Math.max(16, y(b.end) - top - 2);
              const title = `${b.category} · ${dayClock(day, b.start)}–${dayClock(day, b.end)}${b.on !== null ? ` · ${Math.round(b.on)} min on plan` : ""}${b.off !== null ? ` · ${Math.round(b.off)} off` : ""}${b.noData ? ` · ${Math.round(b.noData)} no data` : ""}`;
              return (
                <div key={`${b.start}-${i}`} title={title} className={cn("absolute overflow-hidden rounded-[4px] border bg-card px-2", h >= 26 ? "py-1" : "py-0")}
                  style={{ top: top + 1, height: h, left: `calc(${(100 * lane) / of}% + 0.25rem)`, width: `calc(${100 / of}% - 0.5rem)` }}>
                  <div className={cn("truncate first-letter:uppercase", h >= 26 ? "text-[13px] leading-4" : "text-[11px] leading-[14px]")}>{b.category}</div>
                  {h >= 34 ? <div className="truncate font-mono text-[11px] leading-4 text-muted-foreground tabular">{dayClock(day, b.start)}–{dayClock(day, b.end)}</div> : null}
                  {h >= 54 && (b.on !== null || b.off !== null) ? (
                    <div className="truncate text-[11px] leading-4 text-muted-foreground">{b.on !== null ? `${Math.round(b.on)} on` : ""}{b.on !== null && b.off !== null ? " · " : ""}{b.off !== null ? `${Math.round(b.off)} off` : ""}</div>
                  ) : null}
                  {h >= 74 && b.apps.length ? <div className="truncate text-[11px] leading-4 text-muted-foreground">{b.apps.map((a) => a.app).join(", ")}</div> : null}
                </div>
              );
            }) : day.timeline.map((t, i) => {
              const v = verdictOf(t.verdict);
              const share = Math.min(1, t.seconds / (day.bucketMinutes * 60));
              const title = `${dayClock(day, t.start)} · ${v.label}${t.category ? ` · ${t.category}` : ""} · ${Math.round(t.seconds / 60)} of ${day.bucketMinutes} min on screen`;
              const box = { top: y(t.start) + 0.5, height: Math.max(2, bucketPx - 1) };
              // Planned time with nothing on screen (away, no data, hidden): a hatched bar, never an empty row.
              if (!v.screen || t.seconds < 30) return <span key={`${t.start}-${i}`} title={title} className="gap-hatch absolute inset-x-1 rounded-[2px] border" style={box} />;
              return <span key={`${t.start}-${i}`} title={title} className="absolute left-1 rounded-[2px]"
                style={{ ...box, width: `calc(${Math.max(8, share * 100)}% - 0.5rem)`, background: v.color }} />;
            })}
            {nowLine !== null ? <span className="absolute inset-x-0 border-t border-foreground" style={{ top: nowLine }} /> : null}
          </div>
        ))}
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
        <Swatches items={["cumple", "fuera_de_plan", "indeterminado", "no_calificable", "no_planeado"].map((w) => ({ label: VERDICT[w].label, color: VERDICT[w].color }))} />
        <span className="flex items-center gap-2 text-xs text-subtle"><span className="gap-hatch h-2 w-3 rounded-[2px] border" />planned, nothing on screen</span>
        <span className="text-xs text-muted-foreground">Verdict per minute is Tivra's · bar width: share of each {day.bucketMinutes} minutes on screen</span>
      </div>
    </div>
  );
}

/** Planned category (rows) against what was observed (columns), in minutes. The diagonal is time on plan. */
function PlanMatrix({ day }: { day: Day }) {
  if (!day.matrix.length) return <Empty>Nothing to cross-check on this day</Empty>;
  const total = (key: "planned" | "observed") => {
    const sum = new Map<string, number>();
    for (const m of day.matrix) sum.set(m[key], (sum.get(m[key]) ?? 0) + m.minutes);
    return [...sum.entries()].sort((a, b) => b[1] - a[1]);
  };
  const rows = total("planned").sort((a, b) => Number(a[0] === "unplanned") - Number(b[0] === "unplanned"));
  // The six most observed categories, plus any planned one that was also observed (its cell is the time on plan).
  const seen = total("observed");
  const cols = seen.filter(([c], i) => i < 6 || rows.some(([planned]) => planned === c)).slice(0, 8);
  const cell = new Map(day.matrix.map((m) => [`${m.planned}\u0000${m.observed}`, m.minutes]));
  const max = Math.max(1, ...day.matrix.map((m) => m.minutes));
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-[13px]">
        <thead className="text-xs text-muted-foreground"><tr className="h-9">
          <th className="text-left font-normal">Planned ↓ · observed →</th>
          {cols.map(([c]) => <th key={c} className="whitespace-nowrap px-1 text-right font-normal first-letter:uppercase">{c}</th>)}
          <th className="pl-2 text-right font-normal">Total</th></tr></thead>
        <tbody className="divide-y">{rows.map(([planned, sum]) => (
          <tr key={planned} className="h-9">
            <td className={cn("whitespace-nowrap pr-2 first-letter:uppercase", planned === "unplanned" && "text-muted-foreground")}>{planned === "unplanned" ? "No block planned" : planned}</td>
            {cols.map(([c]) => {
              const v = cell.get(`${planned}\u0000${c}`);
              const same = planned === c;
              return (
                <td key={c} className="px-1 text-right">
                  {v === undefined ? <span className="text-muted-foreground">·</span> : (
                    <span className="inline-block min-w-12 whitespace-nowrap rounded-[3px] px-1.5 py-0.5 font-mono text-xs tabular" title={`${planned} planned, ${c} observed: ${mins(v)}${same ? " (on plan)" : ""}`}
                      style={{ background: `hsl(var(${same ? "--ink" : planned === "unplanned" ? "--muted-foreground" : "--warn"}) / ${(0.1 + 0.3 * (v / max)).toFixed(2)})` }}>{mins(v)}</span>
                  )}
                </td>
              );
            })}
            <td className="pl-2 text-right font-mono text-xs text-muted-foreground tabular">{mins(sum)}</td>
          </tr>
        ))}</tbody>
      </table>
      <div className="mt-3"><Swatches items={[{ label: "Same category as planned", color: INK }, { label: "Another category", color: WARN }, { label: "No block planned", color: STEPS[1] }]} /></div>
    </div>
  );
}

function HourBars({ day }: { day: Day }) {
  const max = Math.max(1, ...day.byHour.map((v) => v ?? 0));
  return (
    <div>
      <div className="flex h-24 items-end gap-[2px]" role="img" aria-label="Screen minutes per hour">
        {day.byHour.map((v, h) => (
          <span key={h} title={`${pad(h)}:00 · ${v === null ? "no data" : `${Math.round(v)} min`}`} className="flex-1 rounded-t-[2px]"
            style={{ height: `${v ? Math.max(3, (100 * v) / max) : 0}%`, background: STEPS[0], minHeight: v ? 2 : 0 }} />
        ))}
      </div>
      <div className="mt-1 flex justify-between font-mono text-[11px] text-muted-foreground tabular"><span>00</span><span>06</span><span>12</span><span>18</span><span>24</span></div>
    </div>
  );
}

export function Attention({ onAuthError }: { onAuthError: () => void }) {
  const today = daysAgo(0);
  const [picked, setPicked] = useState(today);
  const oldest = daysAgo(MAX_DAYS_BACK);
  const selected = picked > today || picked < oldest ? today : picked;
  const isToday = selected === today;
  const health = read(useLive<Obj>("tivra_health", onAuthError));
  const dayRead = read(useLive<Obj>("tivra_adherence_day", onAuthError, selected));
  const weekRead = read(useLive<Obj>("tivra_adherence_week", onAuthError));
  const summary = read(useLive<Obj>("tivra_day", onAuthError, selected));
  const now = Date.now();
  const state = healthState(health, now);
  const day = summary.kind === "data" ? parseDay(summary.data) : null;
  const dayGap: Reading = summary.kind === "data" && !day ? { kind: "off" } : summary;
  const reading = "Reading the day from Tivra (up to a minute the first time)";

  const healthData = health.kind === "data" ? health.data : null;
  const sources = arr(healthData?.sources).map(obj).filter((s): s is Obj => s !== null);
  const adherence = dayRead.kind === "data" ? observed(dayRead.data) : null;
  const coverage = dayRead.kind === "data" ? num(dayRead.data.coverage_pct) : null;
  const weekRows = weekRead.kind === "data"
    ? arr(weekRead.data.days).map(obj).filter((r): r is Obj => r !== null).map((r) => ({
        day: dayOnly(str(r.day) ?? str(r.date)), value: observed(r), confidence: clean(r.confidence, 20) || null,
      })).filter((r): r is { day: string; value: number | null; confidence: string | null } => r.day !== null)
    : [];
  const measured = weekRows.filter((r) => r.value !== null);
  const weekAvg = measured.length ? measured.reduce((a, r) => a + (r.value ?? 0), 0) / measured.length : null;
  const gapHint = (r: Reading, loading = "Loading") => (r.kind === "gap" ? gapTitle(r.reason).toLowerCase() : r.kind === "off" ? "No live connection" : loading);
  const topApp = day?.apps[0];
  const planned = (day?.verdicts ?? []).filter((v) => v.verdict !== "no_planeado" && v.minutes > 0);
  const unplanned = day?.verdicts.find((v) => v.verdict === "no_planeado")?.minutes ?? null;

  return (
    <>
      <PageHeader title="Attention" subtitle="Tivra on the Mac and the Pixel phone: where the time went and how it compares with the plan"
        actions={
          <div className="flex items-center gap-1">
            <Button variant="outline" size="icon" aria-label="Previous day" disabled={selected <= oldest} onClick={() => setPicked(addDays(selected, -1))}><ChevronLeft className="h-4 w-4" strokeWidth={1.5} /></Button>
            <span className="min-w-36 px-2 text-center text-sm first-letter:uppercase">{isToday ? "Today" : `${fmtWeekday(selected)}`}</span>
            <Button variant="outline" size="icon" aria-label="Next day" disabled={isToday} onClick={() => setPicked(addDays(selected, 1))}><ChevronRight className="h-4 w-4" strokeWidth={1.5} /></Button>
            {!isToday ? <Button variant="ghost" size="sm" onClick={() => setPicked(today)}>Today</Button> : null}
          </div>
        } />

      <div className="mb-4 grid grid-cols-2 gap-4 xl:grid-cols-4 [&>*]:min-w-0">
        <Kpi title={isToday ? "Screen time today" : `Screen time · ${fmtDay(selected)}`} value={day && day.total !== null ? hm(day.total) : "—"}
          hint={day ? <>
            {day.byDevice.length ? day.byDevice.map((d) => `${deviceName(d.id)} ${mins(d.minutes)}`).join(" · ") : "No activity recorded"}
            {day.first !== null && day.last !== null ? ` · ${dayClock(day, day.first)}–${dayClock(day, day.last)}` : ""}
            {day.truncated ? <span className="mt-1 block text-warn">Too many spans to read them all: this is a minimum</span> : null}
          </> : gapHint(dayGap, "Reading the day")} />
        <Kpi title="Most used app" value={topApp ? topApp.app : "—"}
          hint={topApp ? `${mins(topApp.minutes)}${topApp.share !== null ? ` · ${Math.round(topApp.share)}% of app time` : ""} · ${topApp.category}` : day ? "No activity recorded" : gapHint(dayGap, "Reading the day")} />
        <Kpi title={isToday ? "Adherence today" : "Adherence"} value={adherence !== null ? pct(adherence) : "—"}
          hint={dayRead.kind === "data" ? (adherence !== null ? `${pct(coverage)} of the day covered` : "No coverage on this day") : gapHint(dayRead)} />
        <Kpi title="Adherence · 7 days" value={weekAvg !== null ? pct(weekAvg) : "—"}
          hint={weekRead.kind === "data" ? `${measured.length} of ${weekRows.length} days with coverage` : gapHint(weekRead)} />
      </div>

      <div className="grid gap-4 xl:grid-cols-3 [&>*]:min-w-0">
        <Card className="xl:col-span-2">
          <CardHeader className="flex-row items-start justify-between gap-3 space-y-0">
            <div className="min-w-0"><CardTitle>The day against the plan</CardTitle><CardDescription className="mt-1">Planned blocks next to what was on screen, in {day?.bucketMinutes ?? 10}-minute steps</CardDescription></div>
            {summary.kind === "data" ? <LiveLabel at={summary.live.fetched_at} /> : null}
          </CardHeader>
          <CardContent>{day ? <DayCalendar day={day} isToday={isToday} now={now} /> : <Gap reading={dayGap} loading={reading} />}</CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Top apps</CardTitle><CardDescription>{day && day.appsCounted !== null ? `${day.apps.length} of ${day.appsCounted} apps, by time on screen` : "By time on screen"}</CardDescription></CardHeader>
          <CardContent>
            {day ? (day.apps.length ? (
              <RankedList lead={day.apps[0].app} format={(v) => mins(v)}
                items={day.apps.slice(0, 12).map((a) => ({ label: a.app, value: a.minutes, sub: `${a.category}${a.devices.length ? ` · ${a.devices.join(" + ")}` : ""}` }))} />
            ) : <Empty>No activity recorded</Empty>) : <Gap reading={dayGap} loading={reading} />}
          </CardContent>
        </Card>

        <Card className="xl:col-span-2">
          <CardHeader><CardTitle>Planned against observed</CardTitle><CardDescription>Minutes of each observed category inside each planned category; the last row is time outside every block</CardDescription></CardHeader>
          <CardContent>{day ? <PlanMatrix day={day} /> : <Gap reading={dayGap} loading={reading} />}</CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Categories</CardTitle><CardDescription>Time per category; apps running at once both count</CardDescription></CardHeader>
          <CardContent>
            {day ? (day.categories.length ? <RankedList format={(v) => mins(v)} items={day.categories.slice(0, 10).map((c) => ({ label: c.category, value: c.minutes }))} /> : <Empty>No activity recorded</Empty>)
              : <Gap reading={dayGap} loading={reading} />}
          </CardContent>
        </Card>

        <Card className="xl:col-span-3">
          <CardHeader><CardTitle>How the planned time went</CardTitle><CardDescription>Minutes inside plan blocks by Tivra's verdict{planned.length && unplanned !== null ? ` · ${mins(unplanned)} more with no block planned` : ""}</CardDescription></CardHeader>
          <CardContent>
            {day ? (planned.length ? <SegBar unit=" min" parts={planned.map((v) => ({ label: verdictOf(v.verdict).label, value: v.minutes, color: verdictOf(v.verdict).color }))} />
              : <Empty>No planned minutes on this day</Empty>) : <Gap reading={dayGap} loading={reading} />}
          </CardContent>
        </Card>

        <Card className="xl:col-span-2">
          <CardHeader><CardTitle>Plan blocks</CardTitle><CardDescription>Each block with what was mostly on screen during it</CardDescription></CardHeader>
          <CardContent className="overflow-x-auto">
            {day ? (day.blocks.length ? (
              <table className="w-full text-[13px]">
                <thead className="text-xs text-muted-foreground"><tr className="h-9">
                  <th className="text-left font-normal">Block</th><th className="text-left font-normal">Time</th>
                  <th className="text-right font-normal">On plan</th><th className="text-right font-normal">Off plan</th><th className="text-right font-normal">No data</th>
                  <th className="pl-4 text-left font-normal">Mostly</th><th className="pl-4 text-left font-normal">Top apps</th></tr></thead>
                <tbody className="divide-y">{day.blocks.map((b, i) => {
                  const cell = (v: number | null) => (v === null ? <span className="text-muted-foreground">—</span> : `${Math.round(v)} min`);
                  const mostly = b.observed[0];
                  return (
                    <tr key={`${b.start}-${i}`} className="h-9 align-middle">
                      <td className="pr-2 first-letter:uppercase">{b.category}{b.state && b.state !== "normal" ? <span className="text-muted-foreground"> · {b.state}</span> : null}</td>
                      <td className="whitespace-nowrap font-mono text-xs text-muted-foreground tabular">{dayClock(day, b.start)}–{dayClock(day, b.end)}</td>
                      <td className="pl-2 text-right font-mono text-xs tabular">{cell(b.on)}</td>
                      <td className="pl-2 text-right font-mono text-xs tabular">{cell(b.off)}</td>
                      <td className="pl-2 text-right font-mono text-xs tabular">{cell(b.noData)}</td>
                      <td className="whitespace-nowrap pl-4 text-xs">{mostly ? <span className={mostly.category === b.category ? "" : "text-warn"}>{mostly.category} · {mins(mostly.minutes)}</span> : <span className="text-muted-foreground">nothing on screen</span>}</td>
                      <td className="max-w-64 truncate pl-4 text-xs text-muted-foreground">{b.apps.length ? b.apps.map((a) => `${a.app} ${mins(a.minutes)}`).join(" · ") : "—"}</td>
                    </tr>
                  );
                })}</tbody>
              </table>
            ) : <Empty>No plan blocks on this day</Empty>) : <Gap reading={dayGap} loading={reading} />}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Screen time by hour</CardTitle><CardDescription>Minutes on any device; overlapping time counts once</CardDescription></CardHeader>
          <CardContent>{day ? <HourBars day={day} /> : <Gap reading={dayGap} loading={reading} />}</CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Domains</CardTitle><CardDescription>Host only; titles and URLs never leave Tivra{day && day.hidden ? ` · ${day.hidden} hidden ${day.hidden === 1 ? "span" : "spans"} not shown` : ""}</CardDescription></CardHeader>
          <CardContent>
            {day ? (day.domains.length ? <RankedList format={(v) => mins(v)} items={day.domains.map((d) => ({ label: d.domain, value: d.minutes }))} /> : <Empty>No domains recorded</Empty>)
              : <Gap reading={dayGap} loading={reading} />}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex-row items-start justify-between gap-3 space-y-0">
            <div className="min-w-0"><CardTitle>Adherence · 7 days</CardTitle><CardDescription className="mt-1">Share of the planned time spent on plan; days without coverage are gaps</CardDescription></div>
            {weekRead.kind === "data" ? <LiveLabel at={weekRead.live.fetched_at} /> : null}
          </CardHeader>
          <CardContent>
            {weekRead.kind === "data" && weekRows.length ? (
              <div className="grid gap-4">{weekRows.map((r, i) => (
                <button key={`${r.day}-${i}`} type="button" className="text-left" onClick={() => setPicked(r.day)} title="Show this day">
                  <Meter value={r.value} max={100} label={<span className={cn("first-letter:uppercase", r.day === selected && "font-medium")}>{fmtWeekday(r.day)}</span>}
                    right={r.value !== null ? `${pct(r.value)}${r.confidence ? ` · ${r.confidence}` : ""}` : "no coverage"} />
                </button>
              ))}</div>
            ) : <Gap reading={weekRead} />}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Tivra</CardTitle><CardDescription>{state.title} · {state.hint}</CardDescription></CardHeader>
          <CardContent>
            {sources.length ? (
              <>
                <p className="mb-2 text-xs text-muted-foreground">{sources.filter((s) => s.state === "ok").length} of {sources.length} sources working</p>
                <ul className="divide-y">{sources.map((s, i) => {
                  const lastOk = ts(s.last_ok_ts);
                  const working = s.state === "ok";
                  const behind = working && (lastOk === null || (now - lastOk) / 60_000 > STALE_MINUTES);
                  const name = `${device(str(s.device_id))} · ${label(s.source, 28).replace(/\./g, " ") || "source"}`;
                  return (
                    <li key={`${str(s.device_id) ?? ""}-${str(s.source) ?? i}`} className="flex items-center justify-between gap-3 py-2 text-[13px]">
                      <span className="min-w-0 truncate">{name}</span>
                      <span className="flex shrink-0 items-center gap-2 font-mono text-xs text-muted-foreground tabular">
                        <span className={cn("h-1.5 w-1.5 rounded-full", working && !behind ? "bg-ok" : "bg-warn")} />
                        {!working ? label(s.state, 20) || "not working" : lastOk === null ? "never synced" : `${behind ? "behind · " : ""}${fmtDateTime(new Date(lastOk).toISOString())}`}
                      </span>
                    </li>
                  );
                })}</ul>
              </>
            ) : health.kind === "data" ? <Empty>No devices reported</Empty> : <Gap reading={health} />}
          </CardContent>
        </Card>
      </div>
    </>
  );
}
