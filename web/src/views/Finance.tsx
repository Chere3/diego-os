// Finance. Main chart: spending and income per month (Diego Money's own record, it does not depend on the live
// gateway, and it answers the month's question: did I spend more than came in?). The rest is smaller and shaped differently.
import { useState } from "react";
import { Bar, BarChart, CartesianGrid, Tooltip, XAxis, YAxis } from "recharts";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { axisProps, ChartContainer, ChartTooltip, GapSwatch, gapAreas, GRID, INK, STEPS } from "@/components/ui/chart";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Empty, ErrorBox, Kpi, Loading, PageHeader, RankedList, Swatches } from "@/components/widgets";
import { type Events, type FinanceMonthly, useApi } from "@/lib/api";
import { fmtDay, fmtMoney, monthName, monthShort, moneyTick } from "@/lib/format";
import { FinanceMore } from "@/views/FinanceMore";

export function Finance({ onAuthError }: { onAuthError: () => void }) {
  const monthly = useApi<FinanceMonthly>("finanzas/monthly?months=6", onAuthError);
  const recent = useApi<Events>("events?source=diego_money&type=transaction&limit=50", onAuthError);
  const [picked, setPicked] = useState<string | null>(null);
  const [showAll, setShowAll] = useState(false);

  const header = <PageHeader title="Finance" subtitle="Read from Diego Money with its own categories. Amounts in MXN." />;
  if (monthly.error || recent.error) return <>{header}<ErrorBox message={(monthly.error || recent.error)!} /></>;
  if (!monthly.data || !recent.data) return <>{header}<Loading /></>;

  const months = monthly.data.months;
  const current = months[months.length - 1];
  const previous = months[months.length - 2];
  const selected = months.find((m) => m.month === picked) ?? [...months].reverse().find((m) => m.expenses_minor > 0) ?? current;
  // A month without a single transaction (no spending, no income) is a month not imported yet: no data, not zero.
  const bars = months.map((m) => {
    const empty = m.expenses_minor === 0 && m.income_minor === 0;
    return { month: m.month, Spending: empty ? null : m.expenses_minor / 100, Income: empty ? null : m.income_minor / 100 };
  });
  const hasGap = bars.some((b) => b.Spending === null);
  const cats = Object.entries(selected.by_category);
  const top = cats.slice(0, 6);
  const other = cats.slice(6).reduce((a, [, v]) => a + v, 0);
  const ranked = [...top, ...(other ? [["Other", other] as [string, number]] : [])].map(([label, v]) => ({ label, value: v / 100 }));
  const catTotal = ranked.reduce((a, c) => a + c.value, 0);
  const daysSinceLast = monthly.data.last_transaction_date
    ? Math.floor((Date.now() - new Date(`${monthly.data.last_transaction_date}T12:00:00`).getTime()) / 864e5) : null;
  const rows = recent.data.events.slice(0, showAll ? undefined : 15);

  return (
    <>
      {header}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <Kpi title={`Spending · ${monthName(current.month)}`} value={fmtMoney(current.expenses_minor)}
          hint={previous ? `Previous month: ${fmtMoney(previous.expenses_minor)}` : undefined} />
        <Kpi title={`Income · ${monthName(current.month)}`} value={fmtMoney(current.income_minor)}
          hint={previous ? `Previous month: ${fmtMoney(previous.income_minor)}` : undefined} />
        <Kpi title="Net savings and investment" value={fmtMoney(current.savings_investment_minor)}
          hint="Negative: you took out more than you put in" />
        <Kpi title="Last transaction" value={fmtDay(monthly.data.last_transaction_date)}
          hint={daysSinceLast !== null && daysSinceLast > 7 ? `${daysSinceLast} days ago · imported in Diego Money` : "Manual import"} />
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card className="min-w-0 xl:col-span-2">
          <CardHeader className="flex-row flex-wrap items-start justify-between gap-3 space-y-0">
            <div className="min-w-0">
              <CardTitle>Spending and income per month</CardTitle>
              <CardDescription className="mt-1">Last 6 months. Transfers between your accounts do not count.</CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <Swatches items={[{ label: "Spending", color: INK }, { label: "Income", color: STEPS[1] }]} />
              {hasGap ? <GapSwatch /> : null}
            </div>
          </CardHeader>
          <CardContent>
            <ChartContainer height={320}>
              <BarChart data={bars} margin={{ left: 0, right: 8, top: 8 }} barGap={2} barCategoryGap="28%">
                <CartesianGrid {...GRID} />
                {gapAreas(bars, "month", (r) => r.Spending === null, "band")}
                <XAxis dataKey="month" tickFormatter={monthShort} {...axisProps} />
                <YAxis {...axisProps} tickFormatter={moneyTick} width={56} />
                <Tooltip content={<ChartTooltip labelFormatter={monthName} valueFormatter={(v) => fmtMoney(v * 100)} />} />
                <Bar dataKey="Spending" fill={INK} radius={[2, 2, 0, 0]} maxBarSize={32} />
                <Bar dataKey="Income" fill={STEPS[1]} radius={[2, 2, 0, 0]} maxBarSize={32} />
              </BarChart>
            </ChartContainer>
          </CardContent>
        </Card>

        <Card className="min-w-0">
          <CardHeader>
            <CardTitle>By category</CardTitle>
            <CardDescription>{monthName(selected.month)} · {fmtMoney(selected.expenses_minor)}</CardDescription>
            <Tabs value={selected.month} onValueChange={setPicked} className="mt-3"><TabsList>
              {months.slice(-4).map((m) => <TabsTrigger key={m.month} value={m.month}>{monthShort(m.month)}</TabsTrigger>)}
            </TabsList></Tabs>
          </CardHeader>
          <CardContent>
            {ranked.length ? (
              <RankedList items={ranked} lead={ranked[0]?.label}
                format={(v) => `${fmtMoney(v * 100)} · ${catTotal ? Math.round((100 * v) / catTotal) : 0}%`} />
            ) : <Empty>No spending that month</Empty>}
          </CardContent>
        </Card>
      </div>

      <Card className="mt-4 min-w-0">
        <CardHeader className="flex-row items-baseline justify-between gap-3 space-y-0">
          <CardTitle>Recent transactions</CardTitle>
          <span className="font-mono text-xs text-muted-foreground tabular">{rows.length} of {recent.data.events.length}</span>
        </CardHeader>
        <CardContent>
          <table className="w-full table-fixed text-[13px]">
            <thead className="text-xs text-muted-foreground"><tr className="h-9 border-b">
              <th className="w-16 text-left font-normal">Day</th>
              <th className="text-left font-normal">Description</th>
              <th className="hidden w-[24%] text-left font-normal md:table-cell">Category</th>
              <th className="hidden w-[14%] text-left font-normal sm:table-cell">Account</th>
              <th className="w-24 text-right font-normal sm:w-28">Amount</th>
            </tr></thead>
            <tbody className="divide-y">
              {rows.map((e) => {
                const amount = Number(e.data.amount_minor);
                const transfer = String(e.data.category_type ?? "") === "transfer";
                const category = String(e.data.category ?? "Uncategorized");
                return (
                  <tr key={e.id} className="h-9 transition-colors hover:bg-raised/60">
                    <td className="font-mono text-xs text-muted-foreground tabular">{fmtDay(e.local_date)}</td>
                    <td className="truncate pr-4">
                      {String(e.data.description ?? "—")}
                      <span className="ml-2 text-xs text-muted-foreground md:hidden">{category}</span>
                    </td>
                    <td className="hidden truncate pr-4 text-subtle md:table-cell">
                      {category}{transfer ? <span className="ml-2 text-xs text-muted-foreground">transfer</span> : null}
                    </td>
                    <td className="hidden truncate pr-4 text-muted-foreground sm:table-cell">{String(e.data.account ?? "—")}</td>
                    <td className="text-right font-mono tabular">{amount > 0 ? "+" : ""}{fmtMoney(amount)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {recent.data.events.length > 15 ? (
            <div className="mt-4 flex justify-center">
              <Button variant="outline" size="sm" onClick={() => setShowAll((v) => !v)}>
                {showAll ? "Show less" : `Show ${recent.data.events.length - 15} more`}
              </Button>
            </div>
          ) : null}
        </CardContent>
      </Card>
      <FinanceMore onAuthError={onAuthError} />
    </>
  );
}
