import { useState } from "react";
import { Bar, CartesianGrid, ComposedChart, Line, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, chartColor } from "@/components/ui/chart";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ErrorBox, Loading, PageHeader } from "@/components/widgets";
import { type Cross, useApi } from "@/lib/api";
import { daysAgo, fmtDay, fmtN, fmtWeekday, hm } from "@/lib/format";

export function Cruce({ onAuthError }: { onAuthError: () => void }) {
  const [range, setRange] = useState(30);
  const data = useApi<Cross>(`cross/sleep-vs-tenaz?since=${daysAgo(range - 1)}&until=${daysAgo(0)}`, onAuthError);
  const header = (
    <PageHeader title="Sueño × Tenaz" subtitle="Cómo dormiste la noche anterior junto a tu actividad en Tenaz ese día."
      actions={<Tabs value={String(range)} onValueChange={(v) => setRange(Number(v))}><TabsList>
        {[14, 30, 90].map((r) => <TabsTrigger key={r} value={String(r)}>{r} días</TabsTrigger>)}</TabsList></Tabs>} />
  );
  if (data.error) return <>{header}<ErrorBox message={data.error} /></>;
  if (!data.data) return <>{header}<Loading /></>;
  const { days, tenaz_connected } = data.data;
  const total = (t: Record<string, number> | null) => (t ? Object.values(t).reduce((a, b) => a + b, 0) : null);
  const series = days.map((d) => ({ date: d.date, sleep: d.sleep ? d.sleep.minutes_asleep / 60 : null, tenaz: tenaz_connected ? total(d.tenaz) : null }));

  return (
    <>
      {header}
      {!tenaz_connected ? (
        <div className="mb-4 rounded-2xl border border-chart-1/30 bg-chart-1/10 px-4 py-3 text-sm">
          Tenaz aún no está conectado: por ahora solo se ve el sueño. La línea de Tenaz aparece sola cuando llegue su primera exportación.
        </div>
      ) : null}
      <Card className="mb-4">
        <CardHeader><CardTitle>Horas dormidas y actividad en Tenaz</CardTitle><CardDescription>Barras: sueño principal · línea: eventos de Tenaz del día</CardDescription></CardHeader>
        <CardContent><ChartContainer height={280}>
          <ComposedChart data={series} margin={{ left: -12, right: 8 }}>
            <CartesianGrid vertical={false} />
            <XAxis dataKey="date" tickFormatter={fmtDay} tickLine={false} axisLine={false} minTickGap={20} />
            <YAxis yAxisId="h" tickLine={false} axisLine={false} tickFormatter={(v) => `${v}h`} />
            <YAxis yAxisId="t" orientation="right" tickLine={false} axisLine={false} hide={!tenaz_connected} />
            <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v, n) => (n === "Sueño" ? hm(Math.round(v * 60)) : fmtN(v))} />} />
            <Bar yAxisId="h" dataKey="sleep" name="Sueño" fill={chartColor(3)} radius={[4, 4, 0, 0]} />
            {tenaz_connected ? <Line yAxisId="t" dataKey="tenaz" name="Tenaz" stroke={chartColor(1)} strokeWidth={2.5} dot={false} connectNulls={false} /> : null}
          </ComposedChart>
        </ChartContainer></CardContent>
      </Card>
      <Card>
        <CardContent className="overflow-x-auto pt-5">
          <table className="w-full min-w-[520px] text-sm">
            <thead className="text-xs text-muted-foreground"><tr>
              <th className="py-2 text-left font-medium">Día</th><th className="text-right font-medium">Dormido</th>
              <th className="text-right font-medium">Acostarse</th><th className="text-right font-medium">Despertar</th>
              <th className="text-right font-medium">Tenaz</th></tr></thead>
            <tbody className="divide-y">{[...days].reverse().map((d) => (
              <tr key={d.date}>
                <td className="py-2.5 capitalize">{fmtWeekday(d.date)}</td>
                <td className="text-right tabular">{d.sleep ? hm(d.sleep.minutes_asleep) : <span className="text-muted-foreground">sin dato</span>}</td>
                <td className="text-right tabular text-muted-foreground">{d.sleep?.bed_local?.slice(11, 16) ?? "—"}</td>
                <td className="text-right tabular text-muted-foreground">{d.sleep?.wake_local?.slice(11, 16) ?? "—"}</td>
                <td className="text-right tabular">{tenaz_connected ? fmtN(total(d.tenaz)) : "—"}</td>
              </tr>))}</tbody>
          </table>
        </CardContent>
      </Card>
    </>
  );
}
