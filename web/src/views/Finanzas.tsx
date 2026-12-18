import { ArrowDownRight, ArrowUpRight, CalendarClock, PiggyBank } from "lucide-react";
import { useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, Tooltip, XAxis, YAxis } from "recharts";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, chartColor } from "@/components/ui/chart";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Empty, ErrorBox, Kpi, Loading, PageHeader } from "@/components/widgets";
import { type Events, type FinanceMonthly, useApi } from "@/lib/api";
import { fmtDay, fmtMoney, monthName, monthShort } from "@/lib/format";

const PALETTE = [1, 2, 3, 4, 5].map((n) => chartColor(n as 1));

export function Finanzas({ onAuthError }: { onAuthError: () => void }) {
  const monthly = useApi<FinanceMonthly>("finanzas/monthly?months=6", onAuthError);
  const recent = useApi<Events>("events?domain=finanzas&limit=50", onAuthError);
  const [picked, setPicked] = useState<string | null>(null);
  const [showAll, setShowAll] = useState(false);

  const header = <PageHeader title="Finanzas" subtitle="Leído de Diego Money con su propia clasificación. Montos en MXN." />;
  if (monthly.error || recent.error) return <>{header}<ErrorBox message={(monthly.error || recent.error)!} /></>;
  if (!monthly.data || !recent.data) return <>{header}<Loading /></>;

  const months = monthly.data.months;
  const current = months[months.length - 1];
  const previous = months[months.length - 2];
  const selected = months.find((m) => m.month === picked) ?? [...months].reverse().find((m) => m.expenses_minor > 0) ?? current;
  const bars = months.map((m) => ({ month: m.month, Gasto: m.expenses_minor / 100, Ingreso: m.income_minor / 100 }));
  const cats = Object.entries(selected.by_category);
  const top = cats.slice(0, 6);
  const other = cats.slice(6).reduce((a, [, v]) => a + v, 0);
  const pie = [...top, ...(other ? [["Otras", other] as [string, number]] : [])].map(([name, v]) => ({ name, value: v / 100 }));
  const daysSinceLast = monthly.data.last_transaction_date
    ? Math.floor((Date.now() - new Date(`${monthly.data.last_transaction_date}T12:00:00`).getTime()) / 864e5) : null;

  return (
    <>
      {header}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <Kpi title={`Gasto · ${monthName(current.month)}`} icon={ArrowDownRight} tone="4" value={fmtMoney(current.expenses_minor)}
          hint={previous ? `Mes anterior ${fmtMoney(previous.expenses_minor)}` : undefined} />
        <Kpi title="Ingreso del mes" icon={ArrowUpRight} tone="2" value={fmtMoney(current.income_minor)}
          hint={previous ? `Mes anterior ${fmtMoney(previous.income_minor)}` : undefined} />
        <Kpi title="Ahorro / inversión neto" icon={PiggyBank} tone="3" value={fmtMoney(current.savings_investment_minor)}
          hint="Negativo = retiraste más de lo que metiste" />
        <Kpi title="Último movimiento" icon={CalendarClock} tone={daysSinceLast !== null && daysSinceLast > 7 ? "4" : "1"}
          value={fmtDay(monthly.data.last_transaction_date)}
          hint={daysSinceLast !== null && daysSinceLast > 7 ? `Hace ${daysSinceLast} días · importa en Diego Money` : "Importación manual"} />

        <Card className="md:col-span-2 xl:col-span-2">
          <CardHeader><CardTitle>Gasto e ingreso · 6 meses</CardTitle><CardDescription>Transferencias entre tus cuentas no cuentan.</CardDescription></CardHeader>
          <CardContent><ChartContainer height={260}>
            <BarChart data={bars} margin={{ left: 0, right: 8 }} barGap={4}>
              <CartesianGrid vertical={false} />
              <XAxis dataKey="month" tickFormatter={monthShort} tickLine={false} axisLine={false} />
              <YAxis tickLine={false} axisLine={false} tickFormatter={(v) => `$${Math.round(v / 1000)}k`} />
              <Tooltip content={<ChartTooltip labelFormatter={monthName} valueFormatter={(v) => fmtMoney(v * 100)} />} />
              <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
              <Bar dataKey="Gasto" fill={chartColor(4)} radius={[6, 6, 0, 0]} />
              <Bar dataKey="Ingreso" fill={chartColor(2)} radius={[6, 6, 0, 0]} />
            </BarChart>
          </ChartContainer></CardContent>
        </Card>

        <Card className="md:col-span-2 xl:col-span-2">
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <div><CardTitle>Por categoría</CardTitle><CardDescription className="mt-1">{monthName(selected.month)} · {fmtMoney(selected.expenses_minor)}</CardDescription></div>
            <Tabs value={selected.month} onValueChange={setPicked}><TabsList>
              {months.slice(-4).map((m) => <TabsTrigger key={m.month} value={m.month}>{monthShort(m.month)}</TabsTrigger>)}
            </TabsList></Tabs>
          </CardHeader>
          <CardContent>
            {pie.length ? (
              <div className="grid items-center gap-4 sm:grid-cols-[180px_1fr]">
                <ChartContainer height={180}>
                  <PieChart>
                    <Pie data={pie} dataKey="value" nameKey="name" innerRadius={52} outerRadius={82} paddingAngle={2} stroke="none">
                      {pie.map((_, i) => <Cell key={i} fill={PALETTE[i % PALETTE.length]} fillOpacity={i < 5 ? 1 : 0.45} />)}
                    </Pie>
                    <Tooltip content={<ChartTooltip valueFormatter={(v) => fmtMoney(v * 100)} />} />
                  </PieChart>
                </ChartContainer>
                <ul className="space-y-2 text-sm">
                  {pie.map((c, i) => (
                    <li key={c.name} className="flex items-center gap-2">
                      <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: PALETTE[i % PALETTE.length], opacity: i < 5 ? 1 : 0.45 }} />
                      <span className="truncate">{c.name}</span>
                      <span className="ml-auto tabular text-muted-foreground">{fmtMoney(c.value * 100)}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : <Empty>Sin gastos ese mes</Empty>}
          </CardContent>
        </Card>

        <Card className="md:col-span-2 xl:col-span-4">
          <CardHeader><CardTitle>Movimientos recientes</CardTitle></CardHeader>
          <CardContent className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-sm">
              <thead className="text-xs text-muted-foreground"><tr>
                <th className="py-2 text-left font-medium">Día</th><th className="text-left font-medium">Descripción</th>
                <th className="text-left font-medium">Categoría</th><th className="text-left font-medium">Cuenta</th>
                <th className="text-right font-medium">Monto</th></tr></thead>
              <tbody className="divide-y">
                {recent.data.events.slice(0, showAll ? undefined : 15).map((e) => {
                  const amount = Number(e.data.amount_minor);
                  const kind = String(e.data.category_type ?? "");
                  return (
                    <tr key={e.id} className="hover:bg-muted/40">
                      <td className="py-2.5 text-muted-foreground">{fmtDay(e.local_date)}</td>
                      <td className="max-w-[280px] truncate">{String(e.data.description ?? "—")}</td>
                      <td><span className="rounded-full bg-muted px-2 py-0.5 text-xs">{String(e.data.category ?? "Sin categoría")}</span>
                        {kind === "transfer" ? <span className="ml-1 text-xs text-muted-foreground">transferencia</span> : null}</td>
                      <td className="text-muted-foreground">{String(e.data.account ?? "—")}</td>
                      <td className={`text-right tabular ${amount > 0 ? "text-ok" : ""}`}>{fmtMoney(amount)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {recent.data.events.length > 15 ? (
              <div className="mt-3 flex justify-center">
                <Button variant="outline" size="sm" onClick={() => setShowAll((v) => !v)}>
                  {showAll ? "Ver menos" : `Ver ${recent.data.events.length - 15} más`}
                </Button>
              </div>
            ) : null}
          </CardContent>
        </Card>
      </div>
    </>
  );
}
