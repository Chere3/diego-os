// Career & social: Career Ops, LinkedIn, WhatsApp bot and Hermes. The view's moment: LinkedIn impressions against
// the daily target; the rest goes in smaller forms (lists with thin bars, compact strips, tables).
// Unslop, by Damir Sokolovsky (@heydamir), CC BY 4.0.
import { useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, Line, LineChart, ReferenceLine, Tooltip, XAxis, YAxis } from "recharts";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { axisProps, BAD, ChartContainer, ChartTooltip, gapAreas, GapSwatch, GRID, INK, REF_STROKE, STEPS } from "@/components/ui/chart";
import { Empty, ErrorBox, LiveCard, Loading, MiniStat, PageHeader, RangeTabs, RankedList, Section, SegBar, Swatches } from "@/components/widgets";
import { useEventsAll, useLive } from "@/lib/api";
import { addDays, clip, dayList, latestBy, num, obj, type Obj, parseMaybe, str, weekStart } from "@/lib/data";
import { daysAgo, fmtDay, fmtN, fmtN1 } from "@/lib/format";
import { cn } from "@/lib/utils";

const STATUS_ORDER = ["evaluated", "applied", "responded", "interview", "offer", "hired", "rejected", "discarded", "skip"] as const;
const STATUS_LABEL: Record<string, string> = {
  evaluated: "Evaluated", applied: "Applied", responded: "Responded", interview: "Interview", offer: "Offer", hired: "Hired",
  rejected: "Rejected", discarded: "Discarded", skip: "Skipped",
};
// For the weekly series they are grouped in 4. The ink goes on "Applied": what actually left your hands.
const GROUPS = [
  { key: "applied", label: "Applied", color: INK, of: ["applied"] },
  { key: "in_process", label: "Response or further", color: STEPS[0], of: ["responded", "interview", "offer", "hired"] },
  { key: "evaluated", label: "Evaluated only", color: STEPS[1], of: ["evaluated"] },
  { key: "closed", label: "Closed or skipped", color: STEPS[3], of: ["rejected", "discarded", "skip"] },
] as const;
const groupOf = (status: string) => GROUPS.find((g) => (g.of as readonly string[]).includes(status))?.key ?? "evaluated";

const OUTPUT = [
  { key: "comments", label: "Comments", color: INK },
  { key: "replies", label: "Thread replies", color: STEPS[0] },
  { key: "posts", label: "Posts", color: STEPS[1] },
  { key: "dms", label: "DMs and invites", color: STEPS[2] },
  { key: "catchup", label: "Catch-up", color: STEPS[3] },
] as const;

const TH = "font-normal";
const Placeholder = ({ h = 220 }: { h?: number }) => <div className="rounded-md bg-raised/60" style={{ height: h }} />;

export function Career({ onAuthError }: { onAuthError: () => void }) {
  const [range, setRange] = useState(30);
  const since = daysAgo(range - 1), until = daysAgo(0);
  const apps = useEventsAll("type=application&source=career_ops", onAuthError);
  const changes = useEventsAll(`type=status_change&source=career_ops&since=${daysAgo(89)}`, onAuthError, 2);
  const linkedin = useEventsAll(`type=linkedin_day&source=linkedin&since=${since}&until=${until}`, onAuthError);
  const wa = useEventsAll(`type=whatsapp_bot_day&source=whatsapp_bot&since=${since}&until=${until}`, onAuthError);
  const jobs = useLive<Obj>("hermes_jobs", onAuthError);
  const hermes = useLive<Obj>("hermes_status", onAuthError);

  const career = useMemo(() => {
    const latest = [...latestBy(apps.data ?? [], (e) => String(e.data.number ?? e.id)).values()].map((e) => e.data);
    const byStatus = new Map<string, number>();
    for (const a of latest) { const s = str(a.status) ?? "?"; byStatus.set(s, (byStatus.get(s) ?? 0) + 1); }
    const statusRows = STATUS_ORDER.map((s) => ({ label: STATUS_LABEL[s], value: byStatus.get(s) ?? 0 }));
    // Weeks: the last 16, by evaluation date.
    const firstWeek = weekStart(addDays(until, -7 * 15));
    const weeks = new Map<string, Record<string, number | string>>();
    for (let w = firstWeek; w <= until; w = addDays(w, 7)) weeks.set(w, { week: w, ...Object.fromEntries(GROUPS.map((g) => [g.key, 0])) });
    for (const a of latest) {
      const d = str(a.eval_date);
      if (!d) continue;
      const row = weeks.get(weekStart(d.slice(0, 10)));
      if (row) { const g = groupOf(str(a.status) ?? ""); row[g] = Number(row[g]) + 1; }
    }
    const bins = Array.from({ length: 10 }, (_, i) => ({ bin: `${(i / 2).toFixed(1)}–${((i + 1) / 2).toFixed(1)}`, n: 0 }));
    let scored = 0, sum = 0;
    for (const a of latest) {
      const s = num(a.score);
      if (s === null) continue;
      scored += 1; sum += s;
      bins[Math.min(9, Math.max(0, Math.floor(s * 2)))].n += 1;
    }
    const applied = latest.filter((a) => str(a.applied_date) || ["applied", "responded", "interview", "offer", "hired", "rejected"].includes(str(a.status) ?? "")).length;
    return { total: latest.length, statusRows, weeks: [...weeks.values()], bins, avgScore: scored ? sum / scored : null, scored, applied, byStatus };
  }, [apps.data, until]);

  const liDays = useMemo(() => {
    const by = latestBy(linkedin.data ?? [], (e) => str(e.data.date) ?? e.local_date);
    return dayList(since, until).map((date) => {
      const d = by.get(date)?.data;
      const out = obj(d?.output);
      const o = (k: string) => (out ? num(out[k]) : null);
      const sum = (...v: (number | null)[]) => (v.every((x) => x === null) ? null : v.reduce<number>((a, x) => a + (x ?? 0), 0));
      return {
        date, partial: d ? d.partial_day === true : false,
        impressions: d ? num(d.impressions) : null, interactions: d ? num(d.interactions) : null, followers: d ? num(d.followers) : null,
        inbound: d ? num(d.messages_inbound) : null, target: num(obj(d?.targets)?.impressions),
        comments: o("comments_sent"), replies: o("thread_replies"), posts: o("posts_published"), dms: sum(o("dms_sent"), o("invites_sent")), catchup: o("catchup_actions"),
      };
    });
  }, [linkedin.data, since, until]);

  const waDays = useMemo(() => {
    const by = latestBy(wa.data ?? [], (e) => e.local_date);
    return dayList(since, until).map((date) => {
      const d = by.get(date)?.data;
      return { date, complete: d ? d.complete !== false : true, d: d ?? null, auto: d ? num(d.sent_auto) : null, approved: d ? num(d.sent_approved) : null, request: d ? num(d.sent_on_request) : null };
    });
  }, [wa.data, since, until]);

  const header = <PageHeader title="Career & social" subtitle="Career Ops, LinkedIn, the WhatsApp bot and Hermes jobs. Companies and names are third-party data"
    actions={<RangeTabs value={range} onChange={setRange} />} />;
  if (apps.error) return <>{header}<ErrorBox message={apps.error} /></>;
  if (!apps.data) return <>{header}<Loading /></>;

  const liSum = (k: "impressions" | "interactions" | "inbound") => { const v = liDays.map((d) => d[k]).filter((x): x is number => x !== null); return v.length ? v.reduce((a, b) => a + b, 0) : null; };
  const target = [...liDays].reverse().find((d) => d.target !== null)?.target ?? null;
  const waSum = (k: string) => { const v = waDays.map((d) => (d.d ? num(d.d[k]) : null)).filter((x): x is number => x !== null); return v.length ? v.reduce((a, b) => a + b, 0) : null; };
  const decisions = (k: string) => { const v = waDays.map((d) => num(obj(d.d?.decisions)?.[k])).filter((x): x is number => x !== null); return v.length ? v.reduce((a, b) => a + b, 0) : null; };
  const recentChanges = [...(changes.data ?? [])].sort((a, b) => (a.ts < b.ts ? 1 : -1));
  const followersMeasured = liDays.filter((d) => d.followers !== null);
  const firstF = followersMeasured[0]?.followers ?? null, lastF = followersMeasured[followersMeasured.length - 1]?.followers ?? null;
  const daysOver = target !== null ? liDays.filter((d) => d.impressions !== null && d.impressions >= target).length : null;
  const measuredDays = liDays.filter((d) => d.impressions !== null).length;
  const outputTotals = OUTPUT.map((o) => {
    const v = liDays.map((d) => d[o.key]).filter((x): x is number => x !== null);
    return { ...o, total: v.length ? v.reduce((a, b) => a + b, 0) : null };
  });
  const avgBin = career.avgScore === null ? null : career.bins[Math.min(9, Math.max(0, Math.floor(career.avgScore * 2)))].bin;

  return (
    <>
      {header}
      <Section title="Career Ops" subtitle="Each application in its most recent status" />
      <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <MiniStat label="Openings evaluated" value={fmtN(career.total)} sub="in total" />
        <MiniStat label="Applied" value={fmtN(career.applied)} sub={`${career.byStatus.get("interview") ?? 0} in interview`} />
        <MiniStat label="Average score" value={fmtN1(career.avgScore)} sub="fit (0–5), by Career Ops" />
        <MiniStat label="Status changes" value={fmtN(changes.data?.length ?? null)} sub="last 90 days" />
      </div>
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        <Card className="min-w-0">
          <CardHeader><CardTitle>By status</CardTitle><CardDescription>Openings in each status</CardDescription></CardHeader>
          <CardContent><RankedList items={career.statusRows} format={(v) => fmtN(v)} lead="Applied" /></CardContent>
        </Card>
        <Card className="min-w-0">
          <CardHeader><CardTitle>Evaluations per week</CardTitle><CardDescription>16 weeks, by evaluation date and current status</CardDescription></CardHeader>
          <CardContent>
            <ChartContainer height={232}>
              <BarChart data={career.weeks} margin={{ left: -20, right: 4, top: 4 }}>
                <CartesianGrid {...GRID} />
                <XAxis dataKey="week" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                <YAxis {...axisProps} allowDecimals={false} />
                <Tooltip content={<ChartTooltip labelFormatter={(l) => `Week of ${fmtDay(l)}`} valueFormatter={(v) => fmtN(v)} />} />
                {GROUPS.map((g) => <Bar key={g.key} dataKey={g.key} name={g.label} stackId="w" fill={g.color} stroke="hsl(var(--card))" strokeWidth={1} maxBarSize={16} isAnimationActive={false} />)}
              </BarChart>
            </ChartContainer>
            <div className="mt-3"><Swatches items={GROUPS.map((g) => ({ label: g.label, color: g.color }))} /></div>
          </CardContent>
        </Card>
        <Card className="min-w-0 md:col-span-2 xl:col-span-1">
          <CardHeader><CardTitle>Score distribution</CardTitle><CardDescription>Openings by fit range; in ink, the range of the average</CardDescription></CardHeader>
          <CardContent>
            {career.scored ? <BinList bins={career.bins} lead={avgBin} /> : <Empty>No scores</Empty>}
          </CardContent>
        </Card>
        {recentChanges.length ? (
          <Card className="min-w-0 md:col-span-2 xl:col-span-3">
            <CardHeader><CardTitle>Recent changes</CardTitle></CardHeader>
            <CardContent className="overflow-x-auto">
              <table className="w-full min-w-[480px] text-[13px]">
                <thead className="text-xs text-muted-foreground"><tr className="h-9 border-b">
                  <th className={cn(TH, "w-28 text-left")}>Day</th><th className={cn(TH, "text-left")}>Company</th><th className={cn(TH, "text-left")}>Change</th></tr></thead>
                <tbody>{recentChanges.slice(0, 8).map((e) => (
                  <tr key={e.id} className="h-9 border-b last:border-0">
                    <td className="font-mono text-xs text-muted-foreground tabular">{fmtDay(e.local_date)}</td>
                    <td className="max-w-[240px] truncate">{clip(e.data.company, 120) || "—"}</td>
                    <td className="text-subtle">{STATUS_LABEL[str(e.data.from_status) ?? ""] ?? (clip(e.data.from_status, 16) || "—")} <span className="text-muted-foreground">→</span> <span className="text-foreground">{STATUS_LABEL[str(e.data.to_status) ?? ""] ?? clip(e.data.to_status, 16)}</span></td>
                  </tr>))}</tbody>
              </table>
            </CardContent>
          </Card>
        ) : null}
      </div>

      <Section title="LinkedIn" subtitle="What was not measured that day is hatched; it is not zero" />
      {linkedin.error ? <ErrorBox message={linkedin.error} /> : !linkedin.data ? <Placeholder /> : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
            <MiniStat label="Impressions" value={fmtN(liSum("impressions"))} sub={`${measuredDays} ${measuredDays === 1 ? "day" : "days"} measured`} />
            <MiniStat label="Interactions" value={fmtN(liSum("interactions"))} sub={`${liDays.filter((d) => d.interactions !== null).length} days measured`} />
            <MiniStat label="Followers" value={fmtN(lastF)} sub="last measurement" />
            <MiniStat label="Messages received" value={fmtN(liSum("inbound"))} sub="in the period" />
          </div>
          <div className="grid gap-4 xl:grid-cols-3">
            <Card className="min-w-0 xl:col-span-2">
              <CardHeader><CardTitle>Impressions per day</CardTitle>
                <CardDescription>{target !== null ? `Daily target of ${fmtN(target)}; reached on ${daysOver} of ${measuredDays} measured ${measuredDays === 1 ? "day" : "days"}` : "No target recorded"}</CardDescription></CardHeader>
              <CardContent>
                <ChartContainer height={320}>
                  <BarChart data={liDays} margin={{ left: -8, right: 56, top: 8 }}>
                    <CartesianGrid {...GRID} />
                    {gapAreas(liDays, "date", (r) => r.impressions === null, "band")}
                    <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                    <YAxis {...axisProps} tickFormatter={(v) => fmtN(v)} width={48} />
                    <Tooltip content={<ChartTooltip labelFormatter={(l) => `${fmtDay(l)}${liDays.find((d) => d.date === l)?.partial ? " · partial day" : ""}`} valueFormatter={(v) => fmtN(v)} />} />
                    <Bar dataKey="impressions" name="Impressions" radius={[2, 2, 0, 0]} maxBarSize={20} isAnimationActive={false}>
                      {liDays.map((d) => <Cell key={d.date} fill={INK} fillOpacity={d.partial ? 0.45 : 1} />)}
                    </Bar>
                    {target !== null ? <ReferenceLine y={target} stroke={REF_STROKE} strokeDasharray="4 4" strokeWidth={1} ifOverflow="extendDomain"
                      label={{ value: `target ${fmtN(target)}`, position: "right", fontSize: 11, fill: "hsl(var(--muted-foreground))", fontFamily: "Geist Mono, ui-monospace, monospace" }} /> : null}
                  </BarChart>
                </ChartContainer>
                <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
                  <Swatches items={[{ label: "Impressions", color: INK }, { label: "Partial day", color: "hsl(var(--ink) / 0.45)" }]} />
                  {target !== null ? <span className="flex items-center gap-2 text-xs text-subtle"><span className="w-3 border-t border-dashed border-muted-foreground" />daily target</span> : null}
                  <GapSwatch />
                </div>
              </CardContent>
            </Card>

            <div className="grid min-w-0 gap-4 md:grid-cols-2 xl:grid-cols-1">
              <Card className="min-w-0">
                <CardHeader><CardTitle>Followers</CardTitle><CardDescription>Only the days the profile was measured</CardDescription></CardHeader>
                <CardContent>
                  {followersMeasured.length ? <>
                    <div className="flex items-baseline gap-2">
                      <span className="text-xl font-medium leading-7 tabular">{fmtN(lastF)}</span>
                      {firstF !== null && lastF !== null && followersMeasured.length > 1 ? <span className="font-mono text-xs text-muted-foreground tabular">
                        {lastF - firstF >= 0 ? "+" : "−"}{fmtN(Math.abs(lastF - firstF))} vs {fmtDay(followersMeasured[0].date)}</span> : null}
                    </div>
                    <ChartContainer height={88} className="mt-2">
                      <LineChart data={liDays} margin={{ left: 0, right: 4, top: 6, bottom: 2 }}>
                        {gapAreas(liDays, "date", (r) => r.followers === null, "point")}
                        <XAxis dataKey="date" hide />
                        <YAxis hide domain={["dataMin - 2", "dataMax + 2"]} />
                        <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => fmtN(v)} />} />
                        <Line dataKey="followers" name="Followers" stroke={STEPS[0]} strokeWidth={1.5} dot={false} activeDot={{ r: 3 }} connectNulls={false} isAnimationActive={false} />
                      </LineChart>
                    </ChartContainer>
                  </> : <Empty>No profile measurements</Empty>}
                </CardContent>
              </Card>
              <Card className="min-w-0">
                <CardHeader><CardTitle>Interactions per day</CardTitle><CardDescription>{fmtN(liSum("interactions"))} in the period</CardDescription></CardHeader>
                <CardContent>
                  <ChartContainer height={96}>
                    <BarChart data={liDays} margin={{ left: -28, right: 4, top: 4 }}>
                      {gapAreas(liDays, "date", (r) => r.interactions === null, "band")}
                      <XAxis dataKey="date" hide />
                      <YAxis {...axisProps} allowDecimals={false} tickCount={3} />
                      <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => fmtN(v)} />} />
                      <Bar dataKey="interactions" name="Interactions" fill={STEPS[0]} radius={[2, 2, 0, 0]} maxBarSize={12} isAnimationActive={false} />
                    </BarChart>
                  </ChartContainer>
                  <div className="mt-2 flex justify-between font-mono text-xs text-muted-foreground tabular"><span>{fmtDay(since)}</span><span>{fmtDay(until)}</span></div>
                </CardContent>
              </Card>
            </div>

            <Card className="min-w-0 xl:col-span-3">
              <CardHeader><CardTitle>What you did</CardTitle><CardDescription>Actions per day, with the period total in the legend</CardDescription></CardHeader>
              <CardContent>
                <ChartContainer height={144}>
                  <BarChart data={liDays} margin={{ left: -20, right: 16, top: 4 }}>
                    <CartesianGrid {...GRID} />
                    {gapAreas(liDays, "date", (r) => OUTPUT.every((o) => r[o.key] === null), "band")}
                    <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                    <YAxis {...axisProps} allowDecimals={false} tickCount={4} />
                    <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => fmtN(v)} />} />
                    {OUTPUT.map((o) => <Bar key={o.key} dataKey={o.key} name={o.label} stackId="o" fill={o.color} stroke="hsl(var(--card))" strokeWidth={1} maxBarSize={16} isAnimationActive={false} />)}
                  </BarChart>
                </ChartContainer>
                <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
                  <Swatches items={outputTotals.map((o) => ({ label: `${o.label} ${fmtN(o.total)}`, color: o.color }))} />
                  <GapSwatch />
                </div>
              </CardContent>
            </Card>
          </div>
        </>
      )}

      <Section title="WhatsApp bot" subtitle="Counts only; never the content of the conversations" />
      {wa.error ? <ErrorBox message={wa.error} /> : !wa.data ? <Placeholder /> : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          <Card className="min-w-0 md:col-span-2 xl:col-span-3">
            <CardHeader><CardTitle>Messages sent per day</CardTitle><CardDescription>Automatic, approved by you, or on request</CardDescription></CardHeader>
            <CardContent>
              <ChartContainer height={176}>
                <BarChart data={waDays} margin={{ left: -20, right: 16, top: 4 }}>
                  <CartesianGrid {...GRID} />
                  {gapAreas(waDays, "date", (r) => r.d === null, "band")}
                  <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                  <YAxis {...axisProps} allowDecimals={false} tickCount={4} />
                  <Tooltip content={<ChartTooltip labelFormatter={(l) => `${fmtDay(l)}${waDays.find((d) => d.date === l && d.d && !d.complete) ? " · incomplete day" : ""}`} valueFormatter={(v) => fmtN(v)} />} />
                  <Bar dataKey="auto" name="Automatic" stackId="s" fill={INK} stroke="hsl(var(--card))" strokeWidth={1} maxBarSize={16} isAnimationActive={false} />
                  <Bar dataKey="approved" name="Approved" stackId="s" fill={STEPS[0]} stroke="hsl(var(--card))" strokeWidth={1} maxBarSize={16} isAnimationActive={false} />
                  <Bar dataKey="request" name="On request" stackId="s" fill={STEPS[2]} stroke="hsl(var(--card))" strokeWidth={1} maxBarSize={16} isAnimationActive={false} />
                </BarChart>
              </ChartContainer>
              <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
                <Swatches items={[{ label: "Automatic", color: INK }, { label: "Approved", color: STEPS[0] }, { label: "On request", color: STEPS[2] }]} />
                <GapSwatch />
              </div>
            </CardContent>
          </Card>
          <Card className="min-w-0 md:col-span-2 md:order-last xl:order-none xl:col-span-1">
            <CardHeader><CardTitle>Period totals</CardTitle></CardHeader>
            <CardContent>
              {[["Automatic", "sent_auto"], ["Approved", "sent_approved"], ["On request", "sent_on_request"], ["Conversations", "conversations"], ["Drafts created", "drafts_created"], ["Skipped", "skips"]].map(([l, k]) => (
                <div key={k} className="flex h-9 items-center justify-between gap-3 border-b text-[13px] last:border-0">
                  <span className="text-subtle">{l}</span><span className="font-mono tabular">{fmtN(waSum(k))}</span>
                </div>
              ))}
            </CardContent>
          </Card>
          <Card className="min-w-0">
            <CardHeader><CardTitle>Drafts</CardTitle><CardDescription>{fmtN(waSum("drafts_created"))} created in the period</CardDescription></CardHeader>
            <CardContent><SegBar parts={[
              { label: "Approved", value: waSum("drafts_approved"), color: INK },
              { label: "Edited", value: waSum("drafts_edited"), color: STEPS[0] },
              { label: "Rejected", value: waSum("drafts_rejected"), color: STEPS[2] },
              { label: "Superseded", value: waSum("drafts_superseded"), color: STEPS[1] },
            ]} /></CardContent>
          </Card>
          <Card className="min-w-0">
            <CardHeader><CardTitle>Bot decisions</CardTitle><CardDescription>{fmtN(waSum("skips"))} skipped</CardDescription></CardHeader>
            <CardContent><SegBar parts={[
              { label: "Reply", value: decisions("reply"), color: INK },
              { label: "Hold", value: decisions("hold"), color: STEPS[0] },
              { label: "Ignore", value: decisions("ignore"), color: STEPS[2] },
              { label: "Error", value: decisions("error"), color: BAD },
            ]} /></CardContent>
          </Card>
        </div>
      )}

      <Section title="Hermes" subtitle="Cron jobs and health, live" />
      <div className="grid gap-4 xl:grid-cols-3 xl:items-start">
        <LiveCard title="Hermes health" live={hermes}>{(d) => <HermesStatus data={d} />}</LiveCard>
        <LiveCard className="xl:col-span-2" title="Cron jobs" live={jobs}>{(d) => <HermesJobs data={d} />}</LiveCard>
      </div>
    </>
  );
}

// Histogram as a list: one thin row per range, in score order.
function BinList({ bins, lead }: { bins: { bin: string; n: number }[]; lead: string | null }) {
  const max = Math.max(1, ...bins.map((b) => b.n));
  return (
    <div>
      {bins.map((b) => (
        <div key={b.bin} className="grid h-7 grid-cols-[4.5rem_1fr_2.5rem] items-center gap-3">
          <span className={cn("font-mono text-xs tabular", b.bin === lead ? "text-foreground" : "text-muted-foreground")}>{b.bin}</span>
          <div className="h-1 overflow-hidden rounded-[2px] bg-raised">
            {b.n > 0 ? <div className="h-full" style={{ width: `${(100 * b.n) / max}%`, background: b.bin === lead ? "hsl(var(--ink))" : "hsl(var(--chart-2))" }} /> : null}
          </div>
          <span className="text-right font-mono text-[13px] tabular">{fmtN(b.n)}</span>
        </div>
      ))}
    </div>
  );
}

// Hermes returns a text table; its column names and "sí"/"si"/"no" values are its wire format (kept in Spanish).
interface Job { name: string; active: boolean | null; schedule: string; lastRun: string; status: string; next: string; error: string; }
export function parseJobs(text: unknown): Job[] {
  if (typeof text !== "string") return [];
  const lines = text.split("\n").map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) return [];
  const head = lines[0].split("|").map((h) => h.trim());
  const idx = (name: string) => head.indexOf(name);
  return lines.slice(1).map((line) => {
    const cells = line.split(" | ").map((c) => c.trim());
    const at = (name: string) => (idx(name) >= 0 ? cells[idx(name)] ?? "" : "");
    const errorAt = idx("error");
    const active = at("activo");
    return {
      name: at("nombre"), active: active === "sí" || active === "si" ? true : active === "no" ? false : null,
      schedule: at("horario"), lastRun: at("ultima_corrida"), status: at("estado") || "—", next: at("siguiente"),
      error: errorAt >= 0 ? cells.slice(errorAt).join(" | ") : "",
    };
  }).filter((j) => j.name);
}
const jobVariant = (status: string) => (status === "ok" ? "ok" : /fail|error/i.test(status) ? "bad" : "warn");

function HermesJobs({ data }: { data: Obj }) {
  const [all, setAll] = useState(false);
  const jobs = parseJobs(data.result);
  if (!jobs.length) return <Empty>No jobs</Empty>;
  const active = jobs.filter((j) => j.active === true);
  const counts = new Map<string, number>();
  for (const j of active) counts.set(j.status, (counts.get(j.status) ?? 0) + 1);
  const shown = (all ? jobs : active).slice().sort((a, b) => (jobVariant(a.status) === "ok" ? 1 : 0) - (jobVariant(b.status) === "ok" ? 1 : 0));
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px]">
        <span>{active.length} active</span><span className="text-muted-foreground">{jobs.length - active.length} inactive</span>
        <span className="h-4 w-px bg-border" />
        {[...counts.entries()].map(([status, n]) => <Badge key={status} variant={jobVariant(status)}><span className="dot h-1.5 w-1.5 rounded-full" />{clip(status, 20)} <span className="font-mono tabular">{n}</span></Badge>)}
      </div>
      <div className="max-h-[420px] overflow-auto">
        <table className="w-full min-w-[560px] text-[13px]">
          <thead className="sticky top-0 bg-card text-xs text-muted-foreground"><tr className="h-9 border-b">
            <th className={cn(TH, "text-left")}>Job</th><th className={cn(TH, "text-left")}>Schedule</th>
            <th className={cn(TH, "text-left")}>Last run</th><th className={cn(TH, "text-left")}>Status</th></tr></thead>
          <tbody>{shown.map((j, i) => (
            <tr key={`${j.name}-${i}`} className={cn("h-9 border-b last:border-0", j.active === false && "text-muted-foreground")}>
              <td className="max-w-[280px] py-2 pr-3"><div className="truncate">{clip(j.name, 160)}</div>
                {j.error && j.error !== "-" ? <div className="truncate text-xs text-bad">{clip(j.error, 200)}</div> : null}</td>
              <td className="whitespace-nowrap pr-3 font-mono text-xs text-subtle">{clip(j.schedule, 20)}</td>
              <td className="whitespace-nowrap pr-3 font-mono text-xs text-subtle tabular">{clip(j.lastRun, 20)}</td>
              <td>{jobVariant(j.status) === "ok" ? <span className="text-xs text-muted-foreground">{clip(j.status, 20)}</span>
                : <Badge variant={jobVariant(j.status)}><span className="dot h-1.5 w-1.5 rounded-full" />{clip(j.status, 20)}</Badge>}</td>
            </tr>))}</tbody>
        </table>
      </div>
      <div className="flex justify-center"><Button variant="ghost" size="sm" onClick={() => setAll((v) => !v)}>{all ? "Active only" : "Show inactive too"}</Button></div>
    </div>
  );
}

const HEALTH_LABEL: Record<string, string> = { api_server_8642: "Hermes API (8642)", webhook_8644: "Webhook (8644)" };
const RESULT_LABEL: Record<string, string> = { accepted: "accepted", ok: "up to date", delayed: "late", stale: "late", failed: "failed" };
// recibos_alexa, incidentes_abiertos, diego_money.datos and the "manana" key are Hermes JSON fields (kept in Spanish).

function HermesStatus({ data }: { data: Obj }) {
  const d = obj(parseMaybe(data.result)) ?? data;
  const health = obj(d.health) ?? {};
  const recibos = obj(d.recibos_alexa) ?? {};
  const money = obj(obj(d.diego_money)?.datos);
  const incidents = Array.isArray(d.incidentes_abiertos) ? d.incidentes_abiertos.length : null;
  const rows: { label: string; value: string; ok: boolean | null }[] = [
    ...Object.entries(health).map(([k, v]) => {
      const http = num(obj(v)?.http);
      return { label: HEALTH_LABEL[k] ?? k.replace(/_/g, " "), value: http === null ? "—" : `HTTP ${http}`, ok: http === null ? null : http === 200 };
    }),
    ...Object.entries(recibos).map(([k, v]) => {
      const r = obj(v);
      const st = str(r?.status);
      return { label: `Alexa brief, ${k === "manana" ? "morning" : k}`, value: `${st ? RESULT_LABEL[st] ?? clip(st, 16) : "—"}${str(r?.date) ? ` · ${fmtDay(str(r?.date))}` : ""}`, ok: st === null ? null : st === "accepted" };
    }),
  ];
  if (money) rows.push({ label: "Diego Money data", value: `${RESULT_LABEL[str(money.status) ?? ""] ?? clip(str(money.status) ?? "—", 16)}${num(money.age_days) !== null ? ` · ${num(money.age_days)} ${num(money.age_days) === 1 ? "day" : "days"}` : ""}`, ok: str(money.status) === "ok" ? true : str(money.status) ? false : null });
  if (!rows.length && incidents === null) return <Empty>Unrecognized format</Empty>;
  return (
    <div className="space-y-4">
      <div className="flex items-baseline gap-2"><span className="text-[28px] font-medium leading-8 tabular">{incidents ?? "—"}</span><span className="text-sm text-muted-foreground">open cron incidents</span></div>
      <div>{rows.map((r) => (
        <div key={r.label} className="flex h-9 items-center justify-between gap-3 border-b text-[13px] last:border-0">
          <span className="min-w-0 truncate text-subtle">{r.label}</span>
          <span className={cn("flex shrink-0 items-center gap-2 font-mono text-xs tabular", r.ok === false ? "text-warn" : "text-muted-foreground")}>
            <span className={cn("h-1.5 w-1.5 rounded-full", r.ok === null ? "bg-muted-foreground/60" : r.ok ? "bg-ok" : "bg-warn")} />{r.value}</span>
        </div>))}</div>
    </div>
  );
}
