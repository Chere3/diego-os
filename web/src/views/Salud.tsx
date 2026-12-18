import { useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Line, LineChart, ReferenceArea, ReferenceLine, Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis } from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, chartColor } from "@/components/ui/chart";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Empty, ErrorBox, Loading, MonthlyCardView, PageHeader } from "@/components/widgets";
import { type DayRow, type HealthDaily, type MonthlyCard, useApi } from "@/lib/api";
import { daysAgo, EXERCISE_ES, fmtDay, fmtN, hhmm, hm, hourTicks, monthName, toMinutes } from "@/lib/format";

const RANGES = [14, 30, 90, 180];

function avg(days: DayRow[], k: keyof DayRow) {
  const v = days.map((d) => d[k]).filter((x): x is number => typeof x === "number");
  return v.length ? { mean: v.reduce((a, b) => a + b, 0) / v.length, n: v.length } : { mean: null, n: 0 };
}

// AZM por semana (lunes a domingo): promedio de los días con dato × 7, igual que la tarjeta mensual.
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

function Stat({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="rounded-2xl border bg-card p-4">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="mt-1 text-xl font-semibold tabular">{value}</div>
      {sub ? <div className="text-xs text-muted-foreground">{sub}</div> : null}
    </div>
  );
}

export function Salud({ onAuthError }: { onAuthError: () => void }) {
  const [range, setRange] = useState(30);
  const health = useApi<HealthDaily>(`salud/daily?since=${daysAgo(range - 1)}&until=${daysAgo(0)}`, onAuthError);
  const cards = useApi<{ months: string[] }>("monthly-cards", onAuthError);
  const [cardMonth, setCardMonth] = useState<string | null>(null);
  const month = cardMonth ?? cards.data?.months[0] ?? null;
  const card = useApi<MonthlyCard>(month ? `monthly-card/${month}` : null, onAuthError);
  const days = health.data?.days ?? [];
  const weeks = useMemo(() => weekly(days), [days]);
  const wake = days.map((d) => ({ date: d.date, t: toMinutes(d.wake) })).filter((d) => d.t !== null);

  const header = (
    <PageHeader title="Salud" subtitle="Datos y tendencia; sin puntajes ni alertas por valores."
      actions={<Tabs value={String(range)} onValueChange={(v) => setRange(Number(v))}><TabsList>
        {RANGES.map((r) => <TabsTrigger key={r} value={String(r)}>{r} días</TabsTrigger>)}</TabsList></Tabs>} />
  );
  if (health.error) return <>{header}<ErrorBox message={health.error} /></>;
  if (!health.data) return <>{header}<Loading /></>;

  const steps = avg(days, "steps"), sleep = avg(days, "sleep_minutes"), rhr = avg(days, "resting_hr"), azm = avg(days, "azm");
  const strength = days.reduce((a, d) => a + d.strength, 0);
  const tick = { tickLine: false, axisLine: false } as const;

  return (
    <>
      {header}
      <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-5">
        <Stat label="Pasos / día" value={fmtN(steps.mean)} sub={`${steps.n} días con dato`} />
        <Stat label="Sueño / noche" value={hm(sleep.mean === null ? null : Math.round(sleep.mean))} sub={`${sleep.n} noches`} />
        <Stat label="Cardio (AZM / semana)" value={fmtN(azm.mean === null ? null : azm.mean * 7)} sub="meta 150–300" />
        <Stat label="Fuerza" value={`${strength} ${strength === 1 ? "sesión" : "sesiones"}`} sub={`${(strength / range * 7).toFixed(1)} / semana · meta ≥2`} />
        <Stat label="FC en reposo" value={rhr.mean === null ? "—" : `${rhr.mean.toFixed(1)} lpm`} sub={`${rhr.n} días`} />
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader><CardTitle>Pasos</CardTitle><CardDescription>Línea: 8,000. Sin barra = sin dato (no es cero).</CardDescription></CardHeader>
          <CardContent><ChartContainer height={220}>
            <BarChart data={days} margin={{ left: -12, right: 8 }}>
              <CartesianGrid vertical={false} />
              <XAxis dataKey="date" tickFormatter={fmtDay} {...tick} minTickGap={20} />
              <YAxis {...tick} tickFormatter={(v) => `${Math.round(v / 1000)}k`} />
              <ReferenceLine y={8000} stroke="hsl(var(--muted-foreground))" strokeDasharray="4 4" />
              <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => fmtN(v)} />} />
              <Bar dataKey="steps" name="Pasos" fill={chartColor(1)} radius={[4, 4, 0, 0]} />
            </BarChart>
          </ChartContainer></CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Sueño principal</CardTitle><CardDescription>Horas dormidas por noche (día en que despertaste).</CardDescription></CardHeader>
          <CardContent><ChartContainer height={220}>
            <BarChart data={days} margin={{ left: -12, right: 8 }}>
              <CartesianGrid vertical={false} />
              <XAxis dataKey="date" tickFormatter={fmtDay} {...tick} minTickGap={20} />
              <YAxis {...tick} tickFormatter={(v) => `${Math.round(v / 60)}h`} />
              <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => hm(v)} />} />
              <Bar dataKey="sleep_minutes" name="Dormido" fill={chartColor(3)} radius={[4, 4, 0, 0]} />
            </BarChart>
          </ChartContainer></CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Hora de despertar</CardTitle><CardDescription>Cada punto es una noche. Más juntos = más regular (meta: variación ≤30 min).</CardDescription></CardHeader>
          <CardContent>{wake.length ? <ChartContainer height={220}>
            <ScatterChart margin={{ left: -12, right: 8 }}>
              <CartesianGrid vertical={false} />
              <XAxis dataKey="date" type="category" allowDuplicatedCategory={false} tickFormatter={fmtDay} {...tick} minTickGap={20} />
              <YAxis dataKey="t" reversed ticks={hourTicks(wake.map((d) => d.t))} tickFormatter={hhmm} {...tick}
                domain={[(min: number) => Math.floor(min / 60) * 60, (max: number) => Math.ceil(max / 60) * 60]} />
              <ZAxis range={[40, 40]} />
              <Tooltip content={({ active, payload }) => active && payload?.length ? (
                <div className="rounded-xl border bg-card px-3 py-2 text-xs shadow-lg">{fmtDay(String(payload[0].payload.date))} · {hhmm(Number(payload[0].payload.t))}</div>) : null} />
              <Scatter data={wake} fill={chartColor(3)} />
            </ScatterChart>
          </ChartContainer> : <Empty>Sin noches registradas</Empty>}</CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Cardio · Active Zone Minutes por semana</CardTitle><CardDescription>Banda: 150–300. Arriba de 300 también suma.</CardDescription></CardHeader>
          <CardContent><ChartContainer height={220}>
            <BarChart data={weeks} margin={{ left: -12, right: 8 }}>
              <CartesianGrid vertical={false} />
              <ReferenceArea y1={150} y2={300} fill={chartColor(2)} fillOpacity={0.08} />
              <XAxis dataKey="week" tickFormatter={fmtDay} {...tick} />
              <YAxis {...tick} />
              <Tooltip content={<ChartTooltip labelFormatter={(l) => `Semana del ${fmtDay(l)}`} valueFormatter={(v) => `${fmtN(v)} min`} />} />
              <Bar dataKey="azm" name="AZM" fill={chartColor(2)} radius={[4, 4, 0, 0]} />
            </BarChart>
          </ChartContainer></CardContent>
        </Card>

        <Card className="xl:col-span-2">
          <CardHeader><CardTitle>FC en reposo</CardTitle><CardDescription>Tendencia; los huecos son días sin dato.</CardDescription></CardHeader>
          <CardContent><ChartContainer height={200}>
            <LineChart data={days} margin={{ left: -12, right: 8 }}>
              <CartesianGrid vertical={false} />
              <XAxis dataKey="date" tickFormatter={fmtDay} {...tick} minTickGap={20} />
              <YAxis {...tick} domain={["dataMin - 2", "dataMax + 2"]} />
              <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => `${fmtN(v)} lpm`} />} />
              <Line dataKey="resting_hr" name="FC reposo" stroke={chartColor(2)} strokeWidth={2.5} dot={false} connectNulls={false} />
            </LineChart>
          </ChartContainer></CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Ejercicio</CardTitle><CardDescription>{health.data.workouts.length} sesiones en el periodo</CardDescription></CardHeader>
          <CardContent className="max-h-[420px] overflow-auto">
            {health.data.workouts.length ? (
              <table className="w-full text-sm">
                <thead className="sticky top-0 bg-card text-xs text-muted-foreground"><tr>
                  <th className="py-2 text-left font-medium">Día</th><th className="text-left font-medium">Tipo</th>
                  <th className="text-right font-medium">Min</th><th className="text-right font-medium">FC prom.</th></tr></thead>
                <tbody className="divide-y">{health.data.workouts.map((w, i) => (
                  <tr key={`${w.date}-${i}`}><td className="py-2">{fmtDay(w.date)}</td><td>{EXERCISE_ES[w.kind] ?? w.name ?? w.kind}</td>
                    <td className="text-right tabular">{fmtN(w.minutes)}</td><td className="text-right tabular">{fmtN(w.avg_hr)}</td></tr>))}</tbody>
              </table>
            ) : <Empty>Sin sesiones en este periodo</Empty>}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <div><CardTitle>Tarjetas mensuales</CardTitle><CardDescription className="mt-1">{month ? monthName(month) : "Aún no hay"}</CardDescription></div>
            {cards.data?.months.length ? <Tabs value={month ?? ""} onValueChange={setCardMonth}><TabsList>
              {cards.data.months.slice(0, 4).map((m) => <TabsTrigger key={m} value={m}>{m.slice(5)}/{m.slice(2, 4)}</TabsTrigger>)}
            </TabsList></Tabs> : null}
          </CardHeader>
          <CardContent>{card.data ? <MonthlyCardView text={card.data.text} hideTitle /> : <Empty>La primera llega el día 1 a las 19:00.</Empty>}</CardContent>
        </Card>
      </div>
    </>
  );
}
