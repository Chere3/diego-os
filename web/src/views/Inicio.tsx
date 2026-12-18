import { Bed, Dumbbell, Footprints, HeartPulse, Wallet } from "lucide-react";
import { Area, AreaChart, Bar, BarChart, Line, LineChart, ReferenceLine, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, chartColor } from "@/components/ui/chart";
import { Empty, ErrorBox, Kpi, Loading, MonthlyCardView, PageHeader, Ring, StatusBadge } from "@/components/widgets";
import { type FinanceMonthly, type HealthDaily, type MonthlyCard, type Source, useApi } from "@/lib/api";
import { daysAgo, EXERCISE_ES, fmtDateTime, fmtDay, fmtMoney, fmtN, hhmm, hm, hourTicks, monthName, SOURCE_ES, toMinutes } from "@/lib/format";

function greeting() {
  const h = new Date().getHours();
  return h < 12 ? "Buenos días" : h < 19 ? "Buenas tardes" : "Buenas noches";
}

export function Inicio({ onAuthError }: { onAuthError: () => void }) {
  const health = useApi<HealthDaily>(`salud/daily?since=${daysAgo(29)}&until=${daysAgo(0)}`, onAuthError);
  const sources = useApi<{ sources: Source[] }>("sources", onAuthError);
  const finance = useApi<FinanceMonthly>("finanzas/monthly?months=2", onAuthError);
  const cards = useApi<{ months: string[] }>("monthly-cards", onAuthError);
  const latest = cards.data?.months[0];
  const card = useApi<MonthlyCard>(latest ? `monthly-card/${latest}` : null, onAuthError);

  const err = health.error || sources.error || finance.error;
  if (err) return <ErrorBox message={err} />;
  if (!health.data || !sources.data || !finance.data) return <><PageHeader title={greeting()} /><Loading /></>;

  const days = health.data.days;
  const lastWith = <K extends keyof (typeof days)[number]>(k: K) => [...days].reverse().find((d) => d[k] !== null && d[k] !== 0);
  const today = days[days.length - 1];
  const stepsDay = today.steps !== null ? today : lastWith("steps");
  const sleepDay = lastWith("sleep_minutes");
  const rhrDay = lastWith("resting_hr");
  const withSteps = days.filter((d) => d.steps !== null);
  const avgSteps = withSteps.length ? withSteps.reduce((a, d) => a + (d.steps ?? 0), 0) / withSteps.length : null;
  const [prevMonth, thisMonth] = finance.data.months;
  const dm = sources.data.sources.find((s) => s.source === "diego_money");
  const moneyStale = dm?.last_event_ts && (Date.now() - new Date(dm.last_event_ts).getTime()) / 864e5 > 7;
  const topCats = Object.entries(thisMonth?.by_category ?? {}).slice(0, 4);
  const recentWorkouts = health.data.workouts.slice(0, 4);
  const wakeSeries = days.map((d) => ({ date: d.date, wake: toMinutes(d.wake) }));

  return (
    <>
      <PageHeader
        title={`${greeting()}, Diego`}
        subtitle={new Date().toLocaleDateString("es-MX", { weekday: "long", day: "numeric", month: "long" })}
        actions={<div className="flex flex-wrap gap-2">{sources.data.sources.map((s) => (
          <span key={s.source} className="flex items-center gap-2 rounded-full border px-3 py-1 text-xs">
            {SOURCE_ES[s.source] ?? s.source} <StatusBadge status={s.status} />
          </span>
        ))}</div>}
      />

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <Kpi title="Pasos" icon={Footprints} tone="1" value={fmtN(stepsDay?.steps)}
          hint={stepsDay ? `${stepsDay === today ? "Hoy" : fmtDay(stepsDay.date)} · meta 8,000` : "Sin dato"}>
          <div className="mt-3 flex items-center gap-3">
            <Ring value={stepsDay?.steps ?? null} goal={8000} size={48} tone="1" />
            <div className="text-xs text-muted-foreground">Promedio 30 días<br /><span className="text-sm font-medium text-foreground tabular">{fmtN(avgSteps)}</span></div>
          </div>
        </Kpi>
        <Kpi title="Sueño" icon={Bed} tone="3" value={hm(sleepDay?.sleep_minutes)}
          hint={sleepDay ? `${fmtDay(sleepDay.date)} · ${sleepDay.bed ?? "—"} → ${sleepDay.wake ?? "—"}` : "Sin dato"}>
          <ChartContainer height={48} className="mt-3">
            <BarChart data={days.slice(-14)}><Bar dataKey="sleep_minutes" fill={chartColor(3)} radius={[3, 3, 0, 0]} /></BarChart>
          </ChartContainer>
        </Kpi>
        <Kpi title="FC en reposo" icon={HeartPulse} tone="2" value={fmtN(rhrDay?.resting_hr)} unit="lpm"
          hint={rhrDay ? `${fmtDay(rhrDay.date)} · últimos 30 días` : "Sin dato"}>
          <ChartContainer height={48} className="mt-3">
            <LineChart data={days}><YAxis hide domain={["dataMin - 2", "dataMax + 2"]} />
              <Line dataKey="resting_hr" stroke={chartColor(2)} strokeWidth={2} dot={false} connectNulls={false} /></LineChart>
          </ChartContainer>
        </Kpi>
        <Kpi title="Gasto del mes" icon={Wallet} tone="4" value={thisMonth ? fmtMoney(thisMonth.expenses_minor) : "—"}
          hint={prevMonth ? `Mes anterior ${fmtMoney(prevMonth.expenses_minor)} · ${thisMonth?.transactions ?? 0} movimientos` : undefined}>
          {moneyStale ? <div className="mt-3 rounded-lg bg-warn/10 px-2.5 py-1.5 text-xs text-warn">Último movimiento {fmtDay(dm?.last_event_ts)} · importa en Diego Money</div> : null}
        </Kpi>

        <Card className="md:col-span-2 xl:col-span-3">
          <CardHeader><CardTitle>Pasos · 30 días</CardTitle><CardDescription>Línea punteada: 8,000. Los días sin dato no se dibujan.</CardDescription></CardHeader>
          <CardContent>
            <ChartContainer height={230}>
              <AreaChart data={days} margin={{ left: -12, right: 8 }}>
                <defs><linearGradient id="gSteps" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={chartColor(1)} stopOpacity={0.35} /><stop offset="100%" stopColor={chartColor(1)} stopOpacity={0} />
                </linearGradient></defs>
                <XAxis dataKey="date" tickFormatter={fmtDay} tickLine={false} axisLine={false} minTickGap={24} />
                <YAxis tickLine={false} axisLine={false} tickFormatter={(v) => `${Math.round(v / 1000)}k`} />
                <ReferenceLine y={8000} stroke="hsl(var(--muted-foreground))" strokeDasharray="4 4" />
                <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => fmtN(v)} />} />
                <Area dataKey="steps" name="Pasos" type="monotone" stroke={chartColor(1)} strokeWidth={2} fill="url(#gSteps)" connectNulls={false} />
              </AreaChart>
            </ChartContainer>
          </CardContent>
        </Card>

        <Card className="xl:row-span-2">
          <CardHeader><CardTitle>Tarjeta mensual</CardTitle><CardDescription>{latest ? monthName(latest) : "Aún no hay tarjetas"}</CardDescription></CardHeader>
          <CardContent>{card.data ? <MonthlyCardView text={card.data.text} hideTitle /> : <Empty>La primera llega el día 1 a las 19:00.</Empty>}</CardContent>
        </Card>

        <Card className="md:col-span-2 xl:col-span-2">
          <CardHeader><CardTitle>Hora de despertar · 30 días</CardTitle><CardDescription>Solo sueño principal; las siestas no cuentan.</CardDescription></CardHeader>
          <CardContent>
            <ChartContainer height={170}>
              <LineChart data={wakeSeries} margin={{ left: -12, right: 8 }}>
                <XAxis dataKey="date" tickFormatter={fmtDay} tickLine={false} axisLine={false} minTickGap={24} />
                <YAxis reversed tickLine={false} axisLine={false} ticks={hourTicks(wakeSeries.map((d) => d.wake))}
                  domain={[(min: number) => Math.floor(min / 60) * 60, (max: number) => Math.ceil(max / 60) * 60]} tickFormatter={hhmm} />
                <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => hhmm(v)} />} />
                <Line dataKey="wake" name="Despertar" stroke={chartColor(3)} strokeWidth={0} dot={{ r: 3.5, fill: chartColor(3) }} activeDot={{ r: 5 }} connectNulls={false} />
              </LineChart>
            </ChartContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Ejercicio reciente</CardTitle></CardHeader>
          <CardContent className="space-y-2">
            {recentWorkouts.length ? recentWorkouts.map((w, i) => (
              <div key={`${w.date}-${i}`} className="flex items-center gap-3 rounded-xl bg-muted/50 px-3 py-2">
                <Dumbbell className="h-4 w-4 text-chart-2" />
                <div className="min-w-0 flex-1"><div className="truncate text-sm">{EXERCISE_ES[w.kind] ?? w.name ?? w.kind}</div>
                  <div className="text-xs text-muted-foreground">{fmtDay(w.date)}</div></div>
                <div className="text-sm tabular">{w.minutes ?? "—"} min</div>
              </div>
            )) : <Empty>Sin sesiones en 30 días</Empty>}
          </CardContent>
        </Card>

        <Card className="md:col-span-2 xl:col-span-2">
          <CardHeader><CardTitle>En qué se va el dinero · {thisMonth ? monthName(thisMonth.month) : ""}</CardTitle>
            <CardDescription>Según las categorías de Diego Money; transferencias entre tus cuentas no cuentan.</CardDescription></CardHeader>
          <CardContent className="space-y-3">
            {topCats.length ? topCats.map(([cat, v], i) => (
              <div key={cat}>
                <div className="mb-1 flex justify-between text-sm"><span className="truncate">{cat}</span><span className="tabular text-muted-foreground">{fmtMoney(v)}</span></div>
                <div className="h-2 overflow-hidden rounded-full bg-muted">
                  <div className="h-full rounded-full" style={{ width: `${(100 * v) / (thisMonth!.expenses_minor || 1)}%`, background: chartColor(((i % 5) + 1) as 1) }} />
                </div>
              </div>
            )) : <Empty>Sin gastos registrados este mes</Empty>}
          </CardContent>
        </Card>

        <Card className="md:col-span-2 xl:col-span-2">
          <CardHeader><CardTitle>Fuentes</CardTitle><CardDescription>Solo avisa si algo deja de llegar.</CardDescription></CardHeader>
          <CardContent className="divide-y">
            {sources.data.sources.map((s) => (
              <div key={s.source} className="flex items-center justify-between gap-3 py-2.5 text-sm">
                <div><div className="font-medium">{SOURCE_ES[s.source] ?? s.source}</div>
                  <div className="text-xs text-muted-foreground">Último dato {fmtDay(s.last_event_ts)} · corrida {fmtDateTime(s.last_success_at)}</div></div>
                <StatusBadge status={s.status} />
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </>
  );
}
