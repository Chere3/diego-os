// Learning. Main chart: Tenaz reviews per day and rating; "Again" gets the ink because it is the one being
// watched, the other ratings go in neutral steps. The rest: a list, a strip of compact charts and a table.
import { type ReactNode, useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Line, LineChart, ReferenceLine, Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis } from "recharts";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { axisProps, BAD, ChartContainer, ChartTooltip, GapSwatch, gapAreas, GRID, INK, REF_STROKE, STEPS } from "@/components/ui/chart";
import { Empty, ErrorBox, Loading, MiniStat, PageHeader, RangeTabs, RankedList, Section, SegBar, StatusBadge, Swatches } from "@/components/widgets";
import { type Source, type TenazDay, type Uag, type UagActivity, useApi, useEventsAll } from "@/lib/api";
import { bool, clip, dayList, latestBy, num, obj, str } from "@/lib/data";
import { daysAgo, fmtDateTime, fmtDay, fmtN, fmtN1, fmtPct } from "@/lib/format";

// Stack order, bottom to top. Ink on "Again"; the rest, from more to less presence.
const RATINGS = [
  { key: "again", label: "Again", color: INK },
  { key: "hard", label: "Hard", color: STEPS[0] },
  { key: "good", label: "Good", color: STEPS[1] },
  { key: "easy", label: "Easy", color: STEPS[2] },
] as const;
// "Relearning" is the card-state equivalent of "Again": the ink goes there.
const CARD_STATES = [
  { key: "new", label: "New", color: STEPS[2] },
  { key: "learning", label: "Learning", color: STEPS[1] },
  { key: "review", label: "Review", color: STEPS[0] },
  { key: "relearning", label: "Relearning", color: INK },
] as const;
const UAG_STATUS = [
  { key: "graded", label: "Graded", color: STEPS[2] },
  { key: "awaiting", label: "Submitted, not graded", color: STEPS[0] },
  { key: "pending", label: "Pending", color: INK },
  { key: "overdue", label: "Overdue", color: BAD },
] as const;
const UAG_STATUS_LABEL: Record<string, string> = { pending: "pending", overdue: "overdue", submitted: "submitted", graded: "graded", excused: "excused" };

const TIP = "max-w-[260px] rounded-md border bg-card px-3 py-2 text-xs shadow-[0_8px_24px_rgba(0,0,0,0.12)]";

function Loader({ h = 220 }: { h?: number }) {
  return <div className="rounded-lg bg-raised/60" style={{ height: h }} />;
}

// One compact chart in the daily strip: label, latest figure and the small chart.
function Strip({ title, figure, note, children }: { title: string; figure: ReactNode; note?: ReactNode; children: ReactNode }) {
  return (
    <div className="min-w-0 p-5">
      <div className="flex items-baseline justify-between gap-3">
        <span className="truncate text-sm font-medium">{title}</span>
        <span className="shrink-0 font-mono text-[13px] tabular">{figure}</span>
      </div>
      {note ? <div className="mt-1 text-xs leading-4 text-muted-foreground">{note}</div> : null}
      <div className="mt-4">{children}</div>
    </div>
  );
}

export function Learning({ onAuthError }: { onAuthError: () => void }) {
  const [range, setRange] = useState(30);
  const since = daysAgo(range - 1), until = daysAgo(0);
  const sources = useApi<{ sources: Source[] }>("sources", onAuthError);
  const daily = useApi<{ days: TenazDay[] }>(`aprendizaje/tenaz-daily?since=${since}&until=${until}`, onAuthError);
  const snaps = useEventsAll(`type=tenaz_snapshot&source=tenaz&since=${since}&until=${until}`, onAuthError);
  const uag = useApi<Uag>("aprendizaje/uag", onAuthError);

  const snapDays = useMemo(() => {
    const by = latestBy(snaps.data ?? [], (e) => e.local_date);
    return dayList(since, until).map((date) => {
      const d = by.get(date)?.data;
      return { date, mastered: d ? num(d.mastered_words) : null, vitality: d ? num(d.vitality) : null, scales: d ? num(d.scales) : null };
    });
  }, [snaps.data, since, until]);
  const latestSnap = useMemo(() => [...(snaps.data ?? [])].sort((a, b) => (a.ts < b.ts ? 1 : -1))[0]?.data ?? null, [snaps.data]);

  const header = <PageHeader title="Learning" subtitle="Tenaz (FSRS reviews) and UAG (Canvas). A day without reviews is hatched: it is not zero."
    actions={<RangeTabs value={range} onChange={setRange} />} />;
  if (daily.error) return <>{header}<ErrorBox message={daily.error} /></>;
  if (!daily.data || !sources.data) return <>{header}<Loading /></>;

  const tenaz = sources.data.sources.find((s) => s.source === "tenaz");
  const days = daily.data.days;
  const withReviews = days.filter((d) => d.reviews !== null);
  const totalReviews = withReviews.reduce((a, d) => a + (d.reviews ?? 0), 0);
  const totalMinutes = days.reduce((a, d) => a + (d.minutes ?? 0), 0);
  const partialMinutes = days.filter((d) => d.minutes === null && d.reviews !== null).length;
  const rated = withReviews.reduce((a, d) => a + (d.again ?? 0) + (d.hard ?? 0) + (d.good ?? 0) + (d.easy ?? 0), 0);
  const again = withReviews.reduce((a, d) => a + (d.again ?? 0), 0);
  const ratingTotals = RATINGS.map((r) => ({ label: r.label, value: withReviews.reduce((a, d) => a + (d[r.key] ?? 0), 0) }));
  const stage = obj(latestSnap?.stage);
  const cards = obj(latestSnap?.cards_by_state);
  const cardParts = CARD_STATES.map((s) => ({ label: s.label, color: s.color, value: num(cards?.[s.key]) }));
  const cardTotal = cardParts.reduce((a, s) => a + (s.value ?? 0), 0);
  const lastWith = <K extends "mastered" | "vitality">(k: K) => [...snapDays].reverse().find((d) => d[k] !== null)?.[k] ?? null;
  const lastMinutes = [...days].reverse().find((d) => d.minutes !== null);

  return (
    <>
      {header}
      <div className="mb-4 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h2 className="text-base font-medium leading-6">Tenaz</h2>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          {tenaz ? <StatusBadge status={tenaz.status} /> : null}
          <span className="font-mono text-xs text-muted-foreground tabular">last run {fmtDateTime(tenaz?.last_success_at)}</span>
        </div>
      </div>
      <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <MiniStat label="Reviews" value={fmtN(totalReviews)} sub={`${withReviews.length} of ${days.length} days with reviews`} />
        <MiniStat label="Minutes" value={fmtN(totalMinutes || null)} sub={partialMinutes ? `${partialMinutes} ${partialMinutes === 1 ? "day" : "days"} without a complete measurement` : "days with a complete measurement"} />
        <MiniStat label="“Again”" value={rated ? fmtPct((100 * again) / rated) : "—"} sub="of rated reviews" />
        <MiniStat label="Stage" value={str(stage?.name) ? clip(stage!.name, 16) : "—"} sub={num(stage?.index) !== null ? `level ${num(stage?.index)} · band ${fmtN(num(latestSnap?.verified_band))}` : undefined} />
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="min-w-0 xl:col-span-2">
          <CardHeader className="flex-row flex-wrap items-start justify-between gap-3 space-y-0">
            <div className="min-w-0">
              <CardTitle>Reviews per day and rating</CardTitle>
              <CardDescription className="mt-1">FSRS rating from 1 to 4, from “again” to “easy”</CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <Swatches items={RATINGS.map((r) => ({ label: r.label, color: r.color }))} />
              <GapSwatch label="no reviews" />
            </div>
          </CardHeader>
          <CardContent>
            {withReviews.length ? <ChartContainer height={360}>
              <BarChart data={days} margin={{ left: -16, right: 8, top: 8 }} barCategoryGap="20%">
                <CartesianGrid {...GRID} />
                {gapAreas(days as unknown as Record<string, unknown>[], "date", (r) => r.reviews === null, "band")}
                <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={20} />
                <YAxis {...axisProps} allowDecimals={false} />
                <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => fmtN(v)} />} />
                {RATINGS.map((r, i) => <Bar key={r.key} dataKey={r.key} name={r.label} stackId="r" fill={r.color} maxBarSize={24}
                  radius={i === RATINGS.length - 1 ? [2, 2, 0, 0] : 0} />)}
              </BarChart>
            </ChartContainer> : <Empty>No reviews in this range</Empty>}
          </CardContent>
        </Card>

        <div className="grid min-w-0 content-start gap-4">
          <Card className="min-w-0">
            <CardHeader>
              <CardTitle>Ratings in the range</CardTitle>
              <CardDescription>Sum of days with reviews · {fmtN(rated)} rated</CardDescription>
            </CardHeader>
            <CardContent>
              {rated ? <RankedList items={ratingTotals} lead="Again" max={rated}
                format={(v) => `${fmtN(v)} · ${fmtPct((100 * v) / rated)}`} /> : <Empty>No rated reviews</Empty>}
            </CardContent>
          </Card>

          <Card className="min-w-0">
            <CardHeader>
              <CardTitle>Cards by state</CardTitle>
              <CardDescription>Latest snapshot{num(latestSnap?.scales) !== null ? ` · ${fmtN(num(latestSnap?.scales))} scales` : ""}</CardDescription>
            </CardHeader>
            <CardContent>
              {!snaps.data && !snaps.error ? <Loader h={160} /> : cardTotal ? (
                <div className="space-y-4">
                  <div className="flex items-baseline gap-2">
                    <span className="text-[28px] font-medium leading-8 tabular">{fmtN(cardTotal)}</span>
                    <span className="text-sm text-muted-foreground">cards</span>
                  </div>
                  <SegBar parts={cardParts} />
                  {bool(latestSnap?.recovery_mode) ? <Badge variant="outline"><span className="dot h-1.5 w-1.5 rounded-full" />Recovery mode on</Badge> : null}
                </div>
              ) : <Empty>No Tenaz snapshots</Empty>}
            </CardContent>
          </Card>
        </div>
      </div>

      <Card className="mt-4 min-w-0">
        <div className="grid divide-y md:grid-cols-3 md:divide-x md:divide-y-0">
          <Strip title="Review minutes" figure={lastMinutes ? `${fmtN1(lastMinutes.minutes)} min · ${fmtDay(lastMinutes.date)}` : "—"}
            note="Only days with every duration measured; the cursor shows the measured minimum">
            {days.some((d) => d.minutes !== null) ? <ChartContainer height={140}>
              <BarChart data={days} margin={{ left: -20, right: 16 }}>
                <CartesianGrid {...GRID} />
                {gapAreas(days as unknown as Record<string, unknown>[], "date", (r) => r.minutes === null, "band")}
                <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                <YAxis {...axisProps} allowDecimals={false} />
                <Tooltip content={({ active, payload, label }) => {
                  if (!active || !payload?.length) return null;
                  const d = payload[0].payload as TenazDay;
                  return (
                    <div className={TIP}>
                      <div className="mb-1 text-foreground">{fmtDay(String(label))}</div>
                      <div className="font-mono text-muted-foreground tabular">{d.minutes !== null ? `${fmtN1(d.minutes)} min` : d.reviews === null ? "no reviews"
                        : num(d.minutes_timed) !== null ? `≥ ${fmtN1(num(d.minutes_timed))} min (${fmtN(num(d.timed_reviews))} of ${fmtN(d.reviews)} measured)` : "no duration"}</div>
                    </div>);
                }} />
                <Bar dataKey="minutes" name="Minutes" fill={STEPS[0]} radius={[2, 2, 0, 0]} maxBarSize={16} />
              </BarChart>
            </ChartContainer> : <Empty>No minutes recorded</Empty>}
          </Strip>

          <Strip title="Mastered words" figure={fmtN(lastWith("mastered"))} note="Daily Tenaz snapshot">
            {snaps.error ? <Empty>Could not load</Empty> : !snaps.data ? <Loader h={140} /> : snapDays.some((d) => d.mastered !== null) ? (
              <ChartContainer height={140}>
                <LineChart data={snapDays} margin={{ left: -20, right: 20, top: 4 }}>
                  <CartesianGrid {...GRID} />
                  {gapAreas(snapDays, "date", (r) => r.mastered === null, "point")}
                  <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                  <YAxis {...axisProps} allowDecimals={false} tickCount={4} />
                  <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => fmtN(v)} />} />
                  <Line dataKey="mastered" name="Mastered" stroke={STEPS[0]} strokeWidth={1.5} dot={{ r: 2, strokeWidth: 0, fill: STEPS[0] }} connectNulls={false} />
                </LineChart>
              </ChartContainer>) : <Empty>No Tenaz snapshots</Empty>}
          </Strip>

          <Strip title="Vitality" figure={fmtN(lastWith("vitality"))} note="Tenaz's own measure; a trend, not a goal">
            {snaps.error ? <Empty>Could not load</Empty> : !snaps.data ? <Loader h={140} /> : snapDays.some((d) => d.vitality !== null) ? (
              <ChartContainer height={140}>
                <LineChart data={snapDays} margin={{ left: -20, right: 20, top: 4 }}>
                  <CartesianGrid {...GRID} />
                  {gapAreas(snapDays, "date", (r) => r.vitality === null, "point")}
                  <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
                  <YAxis {...axisProps} domain={["dataMin - 5", "dataMax + 5"]} />
                  <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => fmtN(v)} />} />
                  <Line dataKey="vitality" name="Vitality" stroke={STEPS[0]} strokeWidth={1.5} dot={{ r: 2, strokeWidth: 0, fill: STEPS[0] }} connectNulls={false} />
                </LineChart>
              </ChartContainer>) : <Empty>No Tenaz snapshots</Empty>}
          </Strip>
        </div>
        <div className="border-t px-5 py-3"><GapSwatch /></div>
      </Card>

      {uag.error ? <><Section title="UAG" subtitle="Canvas activities. Titles and courses are Canvas text." /><ErrorBox message={uag.error} /></>
        : !uag.data ? <><Section title="UAG" subtitle="Canvas activities. Titles and courses are Canvas text." /><Loader h={160} /></>
          : <UagSection data={uag.data} />}
    </>
  );
}

function UagSection({ data }: { data: Uag }) {
  const s = data.summary;
  // In the per-course summary, "submitted" includes the graded ones: to stack without counting twice, only the ones
  // waiting for a grade (awaiting = submitted − graded).
  const courses = (s?.courses ?? []).map((c) => ({ ...c, awaiting: Math.max(0, (c.submitted ?? 0) - (c.graded ?? 0)) }));
  const open = data.activities.filter((a) => a.status === "pending" || a.status === "overdue")
    .sort((a, b) => (a.status === b.status ? String(a.due_at ?? "9").localeCompare(String(b.due_at ?? "9")) : a.status === "overdue" ? -1 : 1));
  const grades = data.activities.map((a) => {
    const score = num(a.grade?.score), pts = num(a.grade?.points_possible) ?? num(a.points_possible);
    const day = a.due_local_date ?? a.submission?.submitted_at?.slice(0, 10) ?? null;
    if (score === null || !pts || !day || a.grade?.excused) return null;
    return { t: new Date(`${day}T12:00:00`).getTime(), pct: (100 * score) / pts, title: clip(a.title, 40), course: clip(a.course_label, 24), score, pts };
  }).filter((g): g is NonNullable<typeof g> => g !== null).sort((a, b) => a.t - b.t);
  const sync = data.last_sync;
  const syncMeta = sync ? (
    <span className="font-mono text-xs text-muted-foreground tabular">
      synced {fmtDay(sync.day)} · {num(sync.token_expires_in_days) !== null ? `token expires in ${num(sync.token_expires_in_days)} ${num(sync.token_expires_in_days) === 1 ? "day" : "days"}` : `${fmtN(num(sync.grades_hidden))} hidden ${num(sync.grades_hidden) === 1 ? "grade" : "grades"}`}
    </span>
  ) : <span className="font-mono text-xs text-muted-foreground">not synced</span>;
  const section = <Section title="UAG" subtitle="Canvas activities. Titles and courses are Canvas text.">{syncMeta}</Section>;
  if (!s) return <>{section}<Empty>UAG has not synced yet</Empty></>;
  return (
    <>
      {section}
      <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <MiniStat label="Pending" value={fmtN(s.pending)} sub={`${s.quizzes} ${s.quizzes === 1 ? "quiz" : "quizzes"} in total`} />
        <MiniStat label="Overdue" value={fmtN(s.overdue)} sub={`${s.missing} marked missing`} />
        <MiniStat label="Submitted" value={fmtN(s.submitted)} sub={`${s.late} late`} />
        <MiniStat label="Graded" value={fmtN(s.graded)} sub={`${s.excused} excused`} />
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="min-w-0">
          <CardHeader><CardTitle>Status by course</CardTitle><CardDescription>Submitted, not graded: submitted minus graded</CardDescription></CardHeader>
          <CardContent>
            {courses.length ? (
              <div className="space-y-4">
                <ul className="space-y-4">
                  {courses.map((c, i) => {
                    const parts = UAG_STATUS.map((u) => ({ ...u, value: Number(c[u.key] ?? 0) }));
                    const total = parts.reduce((a, p) => a + p.value, 0);
                    return (
                      <li key={`${c.course_label}-${i}`} className="min-w-0">
                        <div className="mb-1 flex items-baseline justify-between gap-3 text-[13px] leading-5">
                          <span className="min-w-0 truncate text-subtle">{clip(c.course_label, 60)}</span>
                          <span className="shrink-0 font-mono text-xs text-muted-foreground tabular">{fmtN(c.graded)} of {fmtN(c.total)}</span>
                        </div>
                        <div className="flex h-1.5 gap-[2px] overflow-hidden rounded-[2px] bg-raised" role="img"
                          aria-label={parts.map((p) => `${p.label} ${p.value}`).join(", ")}>
                          {total ? parts.filter((p) => p.value > 0).map((p) => (
                            <div key={p.key} title={`${p.label}: ${p.value}`} className="h-full" style={{ width: `${(100 * p.value) / total}%`, background: p.color }} />
                          )) : null}
                        </div>
                      </li>
                    );
                  })}
                </ul>
                <Swatches items={UAG_STATUS.map((u) => ({ label: u.label, color: u.color }))} />
              </div>
            ) : <Empty>No courses</Empty>}
          </CardContent>
        </Card>

        <Card className="min-w-0 xl:col-span-2">
          <CardHeader><CardTitle>Grades</CardTitle><CardDescription>Percent of possible points, by due date. Hidden grades do not appear (they are not zero).</CardDescription></CardHeader>
          <CardContent>
            {grades.length ? <ChartContainer height={220}>
              <ScatterChart margin={{ left: -12, right: 12, top: 8 }}>
                <CartesianGrid {...GRID} />
                <XAxis dataKey="t" type="number" scale="time" domain={["dataMin", "dataMax"]} tickFormatter={(v) => fmtDay(new Date(v).toISOString())} {...axisProps} minTickGap={24} />
                <YAxis dataKey="pct" {...axisProps} domain={[0, 100]} tickFormatter={(v) => `${v}%`} />
                <ZAxis range={[40, 40]} />
                <ReferenceLine y={100} stroke={REF_STROKE} strokeDasharray="4 4" strokeOpacity={0.6} />
                <Tooltip cursor={false} content={({ active, payload }) => active && payload?.length ? (
                  <div className={TIP}>
                    <div className="truncate text-foreground">{String(payload[0].payload.title)}</div>
                    <div className="truncate text-muted-foreground">{String(payload[0].payload.course)}</div>
                    <div className="mt-1 font-mono tabular">{fmtN1(Number(payload[0].payload.score))} / {fmtN1(Number(payload[0].payload.pts))} · {fmtPct(Number(payload[0].payload.pct))}</div>
                  </div>) : null} />
                <Scatter data={grades} fill={INK} stroke="hsl(var(--card))" strokeWidth={1.5} />
              </ScatterChart>
            </ChartContainer> : <Empty>No published grades</Empty>}
          </CardContent>
        </Card>
      </div>

      <Card className="mt-4 min-w-0">
        <CardHeader className="flex-row items-baseline justify-between gap-3 space-y-0">
          <div className="min-w-0"><CardTitle>To hand in</CardTitle><CardDescription className="mt-1">Overdue first, then by due date</CardDescription></div>
          <span className="shrink-0 font-mono text-xs text-muted-foreground tabular">{fmtN(open.length)}</span>
        </CardHeader>
        <CardContent>
          {open.length ? <ActivityTable rows={open.slice(0, 12)} /> : <Empty>Nothing pending</Empty>}
        </CardContent>
      </Card>
    </>
  );
}

function ActivityTable({ rows }: { rows: UagActivity[] }) {
  return (
    <table className="w-full table-fixed text-[13px]">
      <thead className="text-xs text-muted-foreground"><tr className="h-9 border-b">
        <th className="text-left font-normal">Activity</th>
        <th className="hidden w-[24%] text-left font-normal md:table-cell">Course</th>
        <th className="w-32 text-right font-normal sm:w-40">Due</th>
        <th className="hidden w-16 text-right font-normal sm:table-cell">Points</th>
        <th className="w-24 pl-4 text-left font-normal">Status</th>
      </tr></thead>
      <tbody className="divide-y">{rows.map((a, i) => (
        <tr key={`${a.course_label}-${a.title}-${i}`} className="h-9">
          <td className="truncate pr-4">
            {clip(a.title, 160)}
            {a.is_quiz ? <span className="ml-2 font-mono text-xs text-muted-foreground">quiz</span> : null}
            <span className="ml-2 text-xs text-muted-foreground md:hidden">{clip(a.course_label, 40)}</span>
          </td>
          <td className="hidden truncate pr-4 text-muted-foreground md:table-cell">{clip(a.course_label, 120)}</td>
          <td className="truncate text-right font-mono text-xs tabular">{a.due_at ? fmtDateTime(a.due_at) : "no date"}</td>
          <td className="hidden text-right font-mono text-xs tabular sm:table-cell">{fmtN1(a.points_possible)}</td>
          <td className="pl-4"><Badge variant={a.status === "overdue" ? "bad" : "warn"}><span className="dot h-1.5 w-1.5 rounded-full" />{UAG_STATUS_LABEL[a.status] ?? clip(a.status, 12)}</Badge></td>
        </tr>))}</tbody>
    </table>
  );
}
