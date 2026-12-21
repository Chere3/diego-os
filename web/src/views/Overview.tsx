import { lazy, Suspense } from "react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { GapSwatch, INK, STEPS } from "@/components/ui/chart-tokens";
import { Empty, ErrorBox, Kpi, LiveCard, LiveLabel, Loading, MonthlyCardView, PageHeader, RankedList, Swatches } from "@/components/widgets";
import { type DayRow, type DebtHistory, type FinanceMonthly, type HealthDaily, type MonthlyCard, type Source, type TenazDay, useApi, useEventsAll, useLive } from "@/lib/api";
import { arr, bool, clip, num, obj, type Obj, str } from "@/lib/data";
import { deskWattsNow } from "@/lib/desk";
import { useKey } from "@/lib/agents";
import { read } from "@/lib/tivra";
import { AttentionCard } from "@/views/OverviewAttention";
import { AgentsCard } from "@/views/OverviewAgents";
import { OVERVIEW_LIVE, overviewQueries, loadOverviewCharts } from "@/views/overviewPaths";
import { daysAgo, dtf, EXERCISE_LABEL, fmtDateTime, fmtDay, fmtMoney, fmtMoneyOrDash, fmtN, fmtN1, hm, monthName, SOURCE_LABEL, STATUS_LABEL, toMinutes } from "@/lib/format";
import { cn } from "@/lib/utils";

// Recharts isn't in the main file: the figures paint first and the charts arrive later (boot.ts already requested them).
const StepsChart = lazy(() => loadOverviewCharts().then((m) => ({ default: m.StepsChart })));
const WakeChart = lazy(() => loadOverviewCharts().then((m) => ({ default: m.WakeChart })));

// The Overview title is the date: "Thursday, December 17".
function todayTitle() {
  return dtf({ weekday: "long", month: "long", day: "numeric" }).format(new Date());
}

// 7-day moving average over measured days only (a day without data does not count as zero); needs at least 4.
function rolling7(days: DayRow[]): (number | null)[] {
  return days.map((_, i) => {
    const w = days.slice(Math.max(0, i - 6), i + 1).map((d) => d.steps).filter((v): v is number => v !== null);
    return w.length >= 4 ? Math.round(w.reduce((a, b) => a + b, 0) / w.length) : null;
  });
}

const statusDot = (s: string) =>
  s === "ok" ? "bg-subtle" : s === "failed" ? "bg-bad" : s === "disabled" ? "border border-muted-foreground" : "bg-warn";
const statusText = (s: string) => (s === "failed" ? "text-bad" : s === "disabled" ? "text-muted-foreground" : "text-warn");

export function Overview({ onAuthError }: { onAuthError: () => void }) {
  const q = overviewQueries(); // the same paths boot.ts already fetched early
  const health = useApi<HealthDaily>(q.health, onAuthError);
  const sources = useApi<{ sources: Source[] }>(q.sources, onAuthError);
  const finance = useApi<FinanceMonthly>(q.finance, onAuthError);
  const cards = useApi<{ months: string[] }>(q.cards, onAuthError);
  const latest = cards.data?.months[0];
  const card = useApi<MonthlyCard>(latest ? `monthly-card/${latest}` : null, onAuthError);
  const watts = useLive<Obj>(OVERVIEW_LIVE.watts, onAuthError);
  const gateway = useLive<Obj>(OVERVIEW_LIVE.gateway, onAuthError);
  const brushing = useEventsAll(q.brushing, onAuthError, 1);
  const debt = useApi<DebtHistory>(q.debt, onAuthError);
  const tenaz = useApi<{ days: TenazDay[] }>(q.tenaz, onAuthError);
  // Tivra (cheap keys only). Owner only: the family door answers 404 and the card is simply not drawn.
  const attHealth = read(useLive<Obj>("tivra_health", onAuthError));
  const attDay = read(useLive<Obj>("tivra_adherence_day", onAuthError, daysAgo(0)));
  const attWeek = read(useLive<Obj>("tivra_adherence_week", onAuthError));

  // Drawn only once Tivra answered (data or a named gap): a 404/503 for this viewer, or still loading, shows nothing.
  const showAttention = attHealth.kind === "data" || attHealth.kind === "gap";
  // Agents (usage_status + projects_attention), owner only like Tivra: drawn once the usage snapshot answered, data or
  // the collector's own error word. The family door answers 404 and gets nothing.
  const agentsStatus = useKey("usage_status", onAuthError);
  const agentsAttention = useKey("projects_attention", onAuthError);
  const showAgents = agentsStatus.kind === "data" || agentsStatus.kind === "error";
  const sourcesSpan = showAttention && showAgents ? 3 : showAttention || showAgents ? 2 : 3;

  const title = todayTitle();
  const err = health.error || sources.error || finance.error;
  if (err) return <><PageHeader title={title} /><ErrorBox message={err} /></>;
  if (!health.data || !sources.data || !finance.data) return <><PageHeader title={title} /><Loading /></>;

  const all = health.data.days;
  const avg7 = rolling7(all);
  const days = all.slice(-30);
  const stepsRows = days.map((d, i) => ({ date: d.date, steps: d.steps, avg7: avg7[all.length - days.length + i] }));
  const lastWith = <K extends keyof DayRow>(k: K) => [...days].reverse().find((d) => d[k] !== null && d[k] !== 0);
  const today = days[days.length - 1];
  const stepsDay = today.steps !== null ? today : lastWith("steps");
  const sleepDay = lastWith("sleep_minutes");
  const rhrDay = lastWith("resting_hr");
  const mean = (k: "steps" | "sleep_minutes" | "resting_hr") => {
    const v = days.map((d) => d[k]).filter((x): x is number => x !== null);
    return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null;
  };
  const avgSteps = mean("steps"), avgSleep = mean("sleep_minutes"), avgRhr = mean("resting_hr");
  const [prevMonth, thisMonth] = finance.data.months;
  const dm = sources.data.sources.find((s) => s.source === "diego_money");
  const moneyStale = dm?.last_event_ts && (Date.now() - new Date(dm.last_event_ts).getTime()) / 864e5 > 7;
  const topCats = Object.entries(thisMonth?.by_category ?? {}).slice(0, 4);
  const recentWorkouts = health.data.workouts.slice(0, 4);
  const wakeSeries = days.map((d) => ({ date: d.date, wake: toMinutes(d.wake) }));
  const deskW = watts.data && !watts.error ? deskWattsNow(obj(watts.data.data)) : null;
  const brushToday = (brushing.data ?? []).find((e) => e.local_date === daysAgo(0))?.data ?? null;
  const debtDay = [...(debt.data?.days ?? [])].reverse().find((d) => d.has_snapshot);
  const tenazDays = tenaz.data?.days ?? [];
  const tenazToday = tenazDays[tenazDays.length - 1];
  const tenazWeek = tenazDays.filter((d) => d.reviews !== null);
  const notOk = sources.data.sources.filter((s) => s.status !== "ok");

  return (
    <>
      <PageHeader
        title={title}
        subtitle={<>
          {sources.data.sources.length - notOk.length} of {sources.data.sources.length} sources up to date
          {notOk.map((s) => (
            <span key={s.source}> · {SOURCE_LABEL[s.source] ?? s.source} <span className={statusText(s.status)}>{(STATUS_LABEL[s.status] ?? s.status).toLowerCase()}</span></span>
          ))}
        </>}
      />

      <div className="mb-4 grid grid-cols-2 gap-4 xl:grid-cols-4 [&>*]:min-w-0">
        <Kpi title="Steps" value={fmtN(stepsDay?.steps)}
          hint={stepsDay ? `${stepsDay === today ? "Today" : fmtDay(stepsDay.date)} · 30-day average ${fmtN(avgSteps)}` : "No data"} />
        <Kpi title="Sleep" value={hm(sleepDay?.sleep_minutes)}
          hint={sleepDay ? `${fmtDay(sleepDay.date)} · ${sleepDay.bed ?? "—"} → ${sleepDay.wake ?? "—"} · average ${hm(avgSleep === null ? null : Math.round(avgSleep))}` : "No data"} />
        <Kpi title="Resting HR" value={fmtN(rhrDay?.resting_hr)} unit="bpm"
          hint={rhrDay ? `${fmtDay(rhrDay.date)} · 30-day average ${fmtN1(avgRhr)}` : "No data"} />
        <Kpi title="Spending this month" value={thisMonth ? fmtMoney(thisMonth.expenses_minor) : "—"}
          hint={<>
            {prevMonth ? `vs ${fmtMoney(prevMonth.expenses_minor)} last month · ${thisMonth?.transactions ?? 0} ${thisMonth?.transactions === 1 ? "transaction" : "transactions"}` : null}
            {moneyStale ? <span className="mt-1 block text-warn">Last transaction {fmtDay(dm?.last_event_ts)} · import in Diego Money</span> : null}
          </>} />

        <Kpi title="Desk now" value={fmtN1(deskW)} unit="W"
          hint={watts.error ? "No live connection" : watts.data ? <LiveLabel at={watts.data.fetched_at} /> : "Loading"} />
        <Kpi title="Brushing today" value={brushToday ? fmtN(num(brushToday.sessions)) : "—"} unit={brushToday ? (num(brushToday.sessions) === 1 ? "session" : "sessions") : undefined}
          hint={brushToday ? `${num(brushToday.avg_seconds) !== null ? `${num(brushToday.avg_seconds)} s on average · ` : ""}last ${str(brushToday.last_start_local) ?? "—"}` : "Nothing logged yet today"} />
        <Kpi title="Total debt" value={fmtMoneyOrDash(debtDay?.total_debt_minor)}
          hint={debtDay ? `${fmtDay(debtDay.date)} · cards by balance + loans${debtDay.complete === false ? " · incomplete" : ""}` : "No balance snapshot"} />
        <Kpi title="Tenaz today" value={fmtN(tenazToday?.reviews)} unit={tenazToday?.reviews !== null && tenazToday ? (tenazToday.reviews === 1 ? "review" : "reviews") : undefined}
          hint={(() => {
            const n = tenazWeek.reduce((a, d) => a + (d.reviews ?? 0), 0);
            return `${n} ${n === 1 ? "review" : "reviews"} in 7 days · ${tenazWeek.length} active ${tenazWeek.length === 1 ? "day" : "days"}`;
          })()} />
      </div>

      <div className="grid gap-4 xl:grid-cols-3 [&>*]:min-w-0">
        <Card className="xl:col-span-2">
          <CardHeader><CardTitle>Steps · 30 days</CardTitle><CardDescription>Bars: each day · line: 7-day average over measured days</CardDescription></CardHeader>
          <CardContent>
            <Suspense fallback={<div style={{ height: 320 }} />}><StepsChart rows={stepsRows} /></Suspense>
            <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
              <Swatches items={[{ label: "Daily steps", color: STEPS[2] }, { label: "7-day average", color: INK }]} />
              <span className="flex items-center gap-2 text-xs text-subtle"><span className="w-3 border-t border-dashed border-muted-foreground" />goal 8,000</span>
              <GapSwatch />
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Monthly card</CardTitle><CardDescription>{latest ? monthName(latest) : "No cards yet"}</CardDescription></CardHeader>
          <CardContent>{card.data ? <MonthlyCardView text={card.data.text} hideTitle /> : <Empty>The first one arrives on the 1st at 19:00</Empty>}</CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Wake-up time · 30 days</CardTitle><CardDescription>Main sleep only; naps do not count</CardDescription></CardHeader>
          <CardContent>
            {wakeSeries.some((d) => d.wake !== null) ? <>
              <Suspense fallback={<div style={{ height: 160 }} />}><WakeChart rows={wakeSeries} /></Suspense>
              <div className="mt-3"><GapSwatch /></div>
            </> : <Empty>No nights logged</Empty>}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Recent exercise</CardTitle><CardDescription>Latest sessions in the 30 days</CardDescription></CardHeader>
          <CardContent>
            {recentWorkouts.length ? (
              <ul className="divide-y">
                {recentWorkouts.map((w, i) => (
                  <li key={`${w.date}-${i}`} className="flex h-9 items-center gap-3 text-[13px]">
                    <span className="min-w-0 flex-1 truncate">{EXERCISE_LABEL[w.kind] ?? clip(w.name ?? w.kind, 32)}</span>
                    <span className="font-mono text-xs text-muted-foreground tabular">{fmtDay(w.date)}</span>
                    <span className="w-16 text-right font-mono text-xs tabular">{w.minutes ?? "—"} min</span>
                  </li>
                ))}
              </ul>
            ) : <Empty>No sessions in 30 days</Empty>}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Where the money goes</CardTitle>
            <CardDescription>{thisMonth ? `${monthName(thisMonth.month)} · ` : ""}Diego Money categories; transfers between your accounts do not count</CardDescription></CardHeader>
          <CardContent>
            {topCats.length ? (
              <RankedList items={topCats.map(([cat, v]) => ({ label: clip(cat, 40), value: v }))} format={(v) => fmtMoney(v)} max={thisMonth?.expenses_minor || undefined} />
            ) : <Empty>No spending logged this month</Empty>}
          </CardContent>
        </Card>

        <LiveCard className="xl:col-span-3" title="Live services" description="Read-only gateway; the number is how many tools each service answers" live={gateway}>
          {(d) => <GatewayLine data={d} />}
        </LiveCard>

        {showAttention ? <AttentionCard health={attHealth} dayRead={attDay} weekRead={attWeek} today={daysAgo(0)} /> : null}
        {showAgents ? <AgentsCard status={agentsStatus} attention={agentsAttention} wide={showAttention} className={showAttention ? "xl:col-span-2" : undefined} /> : null}

        <Card className={sourcesSpan === 3 ? "xl:col-span-3" : "xl:col-span-2"}>
          <CardHeader><CardTitle>Sources</CardTitle><CardDescription>Only flags something when it stops arriving</CardDescription></CardHeader>
          <CardContent className={cn("grid gap-x-8 sm:grid-cols-2", sourcesSpan === 3 ? "xl:grid-cols-3" : "xl:grid-cols-2")}>
            {sources.data.sources.map((s) => (
              <div key={s.source} className="min-w-0 border-b py-2">
                <div className="flex items-center gap-2 text-[13px] leading-5">
                  <span className={cn("h-1.5 w-1.5 shrink-0 rounded-full", statusDot(s.status))} />
                  <span className="min-w-0 flex-1 truncate">{SOURCE_LABEL[s.source] ?? s.source}</span>
                  {s.status !== "ok" ? <span className={cn("shrink-0 text-xs", statusText(s.status))}>{STATUS_LABEL[s.status] ?? s.status}</span> : null}
                </div>
                <div className="truncate pl-3.5 font-mono text-xs leading-4 text-muted-foreground">
                  data {fmtDay(s.last_event_ts)} · run {fmtDateTime(s.last_success_at)}
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </>
  );
}

// One line: how many answer, and each service with its tool count. Only failures get color.
function GatewayLine({ data }: { data: Obj }) {
  const remotes = arr(data.remotes).map(obj).filter((r): r is Obj => r !== null)
    .map((r) => ({ name: str(r.namespace) ?? "—", on: bool(r.enabled) !== false, ok: bool(r.reachable), tools: arr(r.verified_tools).length }));
  const local = Object.entries(obj(data.local) ?? {}).map(([k, v]) => ({ name: k, on: bool(obj(v)?.enabled) !== false, ok: bool(obj(v)?.enabled), tools: arr(obj(v)?.tools).length }));
  const all = [...remotes, ...local];
  if (!all.length) return <Empty>No services</Empty>;
  const sealed = bool(obj(data.audit)?.sealed);
  return (
    <div className="flex flex-wrap items-baseline gap-x-6 gap-y-2 text-[13px] leading-5">
      <span><span className="font-medium tabular">{all.filter((s) => s.ok).length}</span><span className="text-subtle"> of {all.length} answering</span></span>
      <span className="flex min-w-0 flex-wrap gap-x-4 gap-y-1">
        {all.map((s) => (
          <span key={s.name} className="flex items-baseline gap-1.5">
            {!s.on || !s.ok ? <span className={cn("h-1.5 w-1.5 self-center rounded-full", !s.on ? "border border-muted-foreground" : "bg-bad")} /> : null}
            <span className="text-subtle">{clip(s.name, 16)}</span>
            <span className={cn("font-mono text-xs tabular", !s.on ? "text-muted-foreground" : s.ok ? "text-muted-foreground" : "text-bad")}>
              {!s.on ? "off" : s.ok ? s.tools : "no answer"}
            </span>
          </span>
        ))}
      </span>
      {sealed !== null ? <span className="text-xs text-muted-foreground">Audit log {sealed ? "sealed" : "not sealed"}</span> : null}
    </div>
  );
}
