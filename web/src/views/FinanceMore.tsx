// Newer Finance sections: daily debt, net worth, cards, budgets, savings and cash flow (live).
// Everything here is secondary to the spending and income chart: lists with thin bars, short tables and compact charts.
import * as React from "react";
import { Bar, CartesianGrid, ComposedChart, Line, LineChart, ReferenceLine, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { axisProps, BAD, ChartContainer, ChartTooltip, GapSwatch, gapAreas, GRID, INK, REF_STROKE, STEPS } from "@/components/ui/chart";
import { Empty, LiveCard, MiniStat, RankedList, Ring, Section, Swatches } from "@/components/widgets";
import { type DebtHistory, type EventRow, useApi, useEventsAll, useLive } from "@/lib/api";
import { arr, clip, num, obj, type Obj, str } from "@/lib/data";
import { daysAgo, fmtDay, fmtMoney, fmtMoneyOrDash, fmtN, fmtPct, monthName, monthShort, moneyTick } from "@/lib/format";
import { cn } from "@/lib/utils";

const pesos = (minor: number | null | undefined) => (minor === null || minor === undefined ? null : minor / 100);
const money = (v: number) => fmtMoney(v * 100);

// Loading: a still block.
function Loader({ h = 220 }: { h?: number }) {
  return <div className="rounded-lg bg-raised/60" style={{ height: h }} />;
}

// Thin usage bar against a cap. Neutral; going past 100 % shows in red (it carries meaning, not decoration).
// No known cap: hatched (we don't know, it is not zero).
function UseBar({ value, max }: { value: number | null; max: number | null }) {
  // A cap of 0 is a measured zero (not a gap): any spending already passes it.
  const pct = value === null || max === null ? null : max === 0 ? (value > 0 ? Infinity : 0) : (100 * value) / max;
  return (
    <div className="h-1 overflow-hidden rounded-[2px] bg-raised">
      {pct === null ? <div className="gap-hatch h-full" />
        : <div className="h-full" style={{ width: `${Math.min(Math.max(pct, 0), 100)}%`, background: pct > 100 ? BAD : STEPS[0] }} />}
    </div>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <div className="truncate text-xs text-muted-foreground">{label}</div>
      <div className="truncate font-mono text-[13px] tabular">{children}</div>
    </div>
  );
}

export function FinanceMore({ onAuthError }: { onAuthError: () => void }) {
  const debt = useApi<DebtHistory>(`finanzas/debt?since=${daysAgo(89)}&until=${daysAgo(0)}`, onAuthError);
  const budgets = useEventsAll(`type=budget_status&source=diego_money_balances&since=${daysAgo(6)}`, onAuthError, 2);
  const statements = useEventsAll(`type=card_statement&source=diego_money_balances&since=${daysAgo(6)}`, onAuthError, 2);
  const netWorth = useLive<Obj>("money_net_worth", onAuthError);
  const cards = useLive<Obj>("money_card_usage", onAuthError);
  const savings = useLive<Obj>("money_savings", onAuthError);
  const cashflow = useLive<Obj>("money_cashflow", onAuthError);
  const spending = useLive<Obj>("money_spending", onAuthError);

  return (
    <>
      <Section title="Debt" subtitle="Daily balance snapshot. Cards have two readings that do not match by design: the account balance and the “used” amount from the cards module. They are not reconciled." />
      {debt.error ? <Card className="p-5 text-sm text-muted-foreground">Could not load debt: {debt.error}</Card> : !debt.data ? <Loader /> : <DebtSection data={debt.data} />}

      <Section title="Net worth and cards" subtitle="Live from Diego Money" />
      <div className="grid gap-4 xl:grid-cols-3">
        <LiveCard className="xl:col-span-2" title="Net worth per month" description="Assets above, debts below; the line is the net. Archived accounts left out" live={netWorth}>
          {(d) => <NetWorth data={d} />}
        </LiveCard>
        <div className="grid min-w-0 content-start gap-4">
          <LiveCard title="Savings this month" live={savings}>{(d) => <Savings data={d} />}</LiveCard>
          <LiveCard title="Cash flow this month" description="Against the previous month" live={cashflow}>{(d) => <Cashflow data={d} />}</LiveCard>
        </div>
        <LiveCard title="Spending by category · this month" description="Diego Money categories" live={spending}>{(d) => <Spending data={d} />}</LiveCard>
        <LiveCard className="xl:col-span-2" title="Card usage in the cycle" description="Cumulative used amount per day in each card's current period (cards module)" live={cards}>
          {(d) => <CardUsage data={d} />}
        </LiveCard>
      </div>

      <Section title="Budgets and statements" subtitle="Latest daily snapshot from Diego Money" />
      <div className="grid gap-4 xl:grid-cols-5">
        <Card className="min-w-0 xl:col-span-2">
          <CardHeader><CardTitle>Budgets for the period</CardTitle><CardDescription>Spent against allocated. In red, the ones already over</CardDescription></CardHeader>
          <CardContent>{budgets.error ? <Empty>Could not load</Empty> : !budgets.data ? <Loader /> : <Budgets rows={budgets.data} />}</CardContent>
        </Card>
        <Card className="min-w-0 xl:col-span-3">
          <CardHeader><CardTitle>Statements</CardTitle><CardDescription>From the cards module: limit usage, payment and closing date</CardDescription></CardHeader>
          <CardContent>{statements.error ? <Empty>Could not load</Empty> : !statements.data ? <Loader /> : <Statements rows={statements.data} />}</CardContent>
        </Card>
      </div>
    </>
  );
}

function DebtSection({ data }: { data: DebtHistory }) {
  const first = data.days.findIndex((d) => d.has_snapshot);
  const days = first < 0 ? [] : data.days.slice(first);
  const series = days.map((d) => ({
    date: d.date, complete: d.complete,
    total: pesos(d.total_debt_minor), cards: pesos(d.credit_card_debt_minor), module: pesos(d.card_module_used_minor), loans: pesos(d.loan_debt_minor),
  }));
  const last = [...days].reverse().find((d) => d.has_snapshot);
  if (!last) return <Empty>No daily balance snapshots yet</Empty>;
  const accounts = (last.accounts ?? []).filter((a) => a.debt_minor !== null && a.debt_minor > 0)
    .map((a) => ({ label: clip(a.account ?? "Unnamed account", 24), value: a.debt_minor! / 100, type: a.type }))
    .sort((a, b) => b.value - a.value);
  const loans = accounts.filter((a) => a.type === "loan");
  const cardsDebt = accounts.filter((a) => a.type !== "loan");
  const top = Math.max(0, ...accounts.map((a) => a.value));
  const missing = (last.accounts_without_balance ?? []).map((m) => ({ label: clip(m.account ?? "Unnamed account", 24), value: null }));
  const isGap = (r: Record<string, unknown>) => r.total === null && r.cards === null && r.module === null && r.loans === null;
  const hasGap = series.some(isGap);
  const label = (l: string) => `${fmtDay(l)}${series.find((s) => s.date === l)?.complete === false ? " · incomplete" : ""}`;
  const dot = (color: string) => (p: { cx?: number; cy?: number; payload?: { complete: boolean | null }; index?: number }) =>
    p.cx === undefined || p.cy === undefined || p.cy === null ? <g key={p.index} /> :
      <circle key={p.index} cx={p.cx} cy={p.cy} r={3.5} stroke={color} strokeWidth={1.5} fill={p.payload?.complete === false ? "hsl(var(--card))" : color} />;
  const group = (title: string, items: { label: string; value: number | null }[]) => items.length ? (
    <div>
      <div className="mb-2 text-xs text-muted-foreground">{title}</div>
      <RankedList items={items} max={top} format={money} />
    </div>
  ) : null;
  return (
    <>
      <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <MiniStat label="Total debt" value={fmtMoneyOrDash(last.total_debt_minor)} sub={`${fmtDay(last.date)}${last.complete === false ? " · incomplete" : ""}`} />
        <MiniStat label="Cards · by balance" value={fmtMoneyOrDash(last.credit_card_debt_minor)} sub="negative account balances" />
        <MiniStat label="Cards · used (module)" value={fmtMoneyOrDash(last.card_module_used_minor)} sub="another reading; not added in" />
        <MiniStat label="Loans" value={fmtMoneyOrDash(last.loan_debt_minor)} sub={(() => { const n = days.filter((d) => d.has_snapshot).length; return `${n} ${n === 1 ? "day" : "days"} with a snapshot`; })()} />
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="min-w-0 xl:col-span-2">
          <CardHeader>
            <CardTitle>Debt per day</CardTitle>
            <CardDescription>Hollow dot: incomplete day, some accounts have no balance (unknown debt, not zero)</CardDescription>
          </CardHeader>
          <CardContent>
            <ChartContainer height={272}>
              <LineChart data={series} margin={{ left: 4, right: 20, top: 8 }}>
                <CartesianGrid {...GRID} />
                {gapAreas(series, "date", isGap, "point")}
                <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={20} />
                <YAxis {...axisProps} tickFormatter={moneyTick} width={56} />
                <Tooltip content={<ChartTooltip labelFormatter={label} valueFormatter={money} />} />
                <Line dataKey="loans" name="Loans" stroke={STEPS[2]} strokeWidth={1.5} dot={{ r: 2, strokeWidth: 0, fill: STEPS[2] }} connectNulls={false} isAnimationActive={false} />
                <Line dataKey="module" name="Cards · used (module)" stroke={STEPS[1]} strokeWidth={1.5} strokeDasharray="4 3" dot={{ r: 2, strokeWidth: 0, fill: STEPS[1] }} connectNulls={false} isAnimationActive={false} />
                <Line dataKey="cards" name="Cards · by balance" stroke={STEPS[0]} strokeWidth={1.5} dot={{ r: 2, strokeWidth: 0, fill: STEPS[0] }} connectNulls={false} isAnimationActive={false} />
                <Line dataKey="total" name="Total (cards by balance + loans)" stroke={INK} strokeWidth={2} dot={dot(INK)} connectNulls={false} isAnimationActive={false} />
              </LineChart>
            </ChartContainer>
            <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
              <Swatches items={[{ label: "Total (cards by balance + loans)", color: INK }, { label: "Cards · by balance", color: STEPS[0] },
                { label: "Cards · used (module), another reading", color: STEPS[1], hollow: true }, { label: "Loans", color: STEPS[2] }]} />
              {hasGap ? <GapSwatch label="no snapshot" /> : null}
            </div>
          </CardContent>
        </Card>
        <Card className="min-w-0">
          <CardHeader><CardTitle>Debt by account</CardTitle><CardDescription>{fmtDay(last.date)} · from balances</CardDescription></CardHeader>
          <CardContent className="space-y-5">
            {accounts.length ? <>{group("Loans", loans)}{group("Cards", cardsDebt)}</> : <Empty>No debt with a known balance</Empty>}
            {missing.length ? group("No balance that day: unknown, not zero", missing) : null}
          </CardContent>
        </Card>
      </div>
    </>
  );
}

// Net worth: the net line gets the ink; account groups get neutral steps (assets above, debts below).
const NW_GROUPS = [
  { key: "cash", label: "Cash and savings", types: ["checking", "savings"], color: STEPS[0] },
  { key: "retire", label: "Retirement", types: ["retirement"], color: STEPS[1] },
  { key: "other", label: "Other", types: ["others"], color: STEPS[3] },
  { key: "cards", label: "Cards", types: ["credit_card"], color: STEPS[1] },
  { key: "loans", label: "Loans", types: ["loan"], color: STEPS[2] },
] as const;

function NetWorth({ data }: { data: Obj }) {
  const evolution = obj(data.evolution);
  const meta = obj(evolution?.accounts) ?? {};
  const rows = arr(evolution?.data).map(obj).filter((r): r is Obj => r !== null);
  const groupOf = (id: string) => {
    const m = obj(meta[id]);
    if (!m || m.archived_at) return null;
    const t = str(m.type) ?? "others";
    return NW_GROUPS.find((g) => (g.types as readonly string[]).includes(t))?.key ?? "other";
  };
  const series = rows.map((r) => {
    const out: Record<string, number | string | null> = { month: str(r.month) ?? "" };
    let net: number | null = null;
    for (const g of NW_GROUPS) out[g.key] = null;
    for (const [id, v] of Object.entries(r)) {
      if (id === "month") continue;
      const g = groupOf(id), val = num(v);
      if (!g || val === null) continue;
      out[g] = (Number(out[g] ?? 0)) + val / 100;
      net = (net ?? 0) + val / 100;
    }
    out.net = net;
    return out;
  }).filter((r) => r.month);
  const current = obj(data.current);
  const now = num(current?.current), prev = num(current?.previous);
  if (!series.length) return <Empty>No history available</Empty>;
  const hasGap = series.some((r) => r.net === null);
  return (
    <div>
      <div className="mb-4 flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <span className="text-[28px] font-medium leading-8 tabular">{fmtMoneyOrDash(now)}</span>
        {now !== null && prev !== null ? <span className="font-mono text-xs text-muted-foreground tabular">{now - prev >= 0 ? "+" : "−"}{fmtMoney(Math.abs(now - prev))} vs previous month</span> : null}
      </div>
      <ChartContainer height={268}>
        <ComposedChart data={series} stackOffset="sign" margin={{ left: 4, right: 8, top: 8 }}>
          <CartesianGrid {...GRID} />
          {gapAreas(series, "month", (r) => r.net === null, "band")}
          <XAxis dataKey="month" tickFormatter={monthShort} {...axisProps} />
          <YAxis {...axisProps} tickFormatter={moneyTick} width={56} />
          <ReferenceLine y={0} stroke={REF_STROKE} strokeOpacity={0.6} />
          <Tooltip content={<ChartTooltip labelFormatter={monthName} valueFormatter={money} />} />
          {NW_GROUPS.map((g) => <Bar key={g.key} dataKey={g.key} name={g.label} stackId="nw" fill={g.color} fillOpacity={g.key === "cards" || g.key === "loans" ? 0.55 : 1}
            stroke="hsl(var(--card))" strokeWidth={1} maxBarSize={22} />)}
          <Line dataKey="net" name="Net" stroke={INK} strokeWidth={2} dot={{ r: 2.5, strokeWidth: 0, fill: INK }} connectNulls={false} />
        </ComposedChart>
      </ChartContainer>
      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
        <Swatches items={[{ label: "Net", color: INK }, ...NW_GROUPS.map((g) => ({ label: g.label, color: g.key === "cards" || g.key === "loans" ? `${g.color.slice(0, -1)} / 0.55)` : g.color }))]} />
        {hasGap ? <GapSwatch /> : null}
      </div>
    </div>
  );
}

function CardUsage({ data }: { data: Obj }) {
  const cards = arr(data.credit_cards).map(obj).filter((c): c is Obj => c !== null)
    .map((c) => ({ name: clip(str(c.name) ?? "Card", 22), limit: num(c.limit), used: num(c.used), available: num(c.available),
      from: str(c.period_from), to: str(c.period_to), daily: arr(c.daily).map(obj).filter((d): d is Obj => d !== null) }))
    .sort((a, b) => a.name.localeCompare(b.name));
  const lines = (() => {
    const byDate = new Map<string, Record<string, number | string | null>>();
    cards.forEach((c, i) => {
      for (const d of c.daily) {
        const date = str(d.date);
        if (!date) continue;
        if (!byDate.has(date)) byDate.set(date, { date });
        byDate.get(date)![`c${i}`] = pesos(num(d.used));
      }
    });
    return [...byDate.values()].sort((a, b) => String(a.date).localeCompare(String(b.date)));
  })();
  if (!cards.length) return <Empty>No cards</Empty>;
  // The ink goes to the card with the highest limit usage; the rest in neutral steps.
  const ratio = (c: (typeof cards)[number]) => (c.used !== null && c.limit ? c.used / c.limit : -1);
  const lead = cards.reduce((b, c, i) => (ratio(c) > ratio(cards[b]) ? i : b), 0);
  const colorOf = (i: number) => (i === lead ? INK : STEPS[[0, 1, 2, 3][(i < lead ? i : i - 1) % 4]]);
  const isGap = (r: Record<string, unknown>) => cards.every((_, i) => r[`c${i}`] === null || r[`c${i}`] === undefined);
  return (
    <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)]">
      <ul className="space-y-4">
        {cards.map((c, i) => (
          <li key={i} className="min-w-0">
            <div className="mb-1 flex items-baseline justify-between gap-3 text-[13px] leading-5">
              <span className="flex min-w-0 items-center gap-2"><span className="h-2 w-2 shrink-0 rounded-[2px]" style={{ background: colorOf(i) }} /><span className="truncate">{c.name}</span></span>
              <span className="shrink-0 font-mono text-xs text-muted-foreground tabular">{c.limit ? fmtPct((100 * (c.used ?? 0)) / c.limit) : "—"}</span>
            </div>
            <UseBar value={c.used} max={c.limit || null} />
            <div className="mt-1 truncate font-mono text-[11px] leading-4 text-muted-foreground tabular">{fmtMoneyOrDash(c.used)} of {fmtMoneyOrDash(c.limit)} · cycle {fmtDay(c.from)}–{fmtDay(c.to)}</div>
          </li>
        ))}
      </ul>
      {lines.length ? <ChartContainer height={220}>
        <LineChart data={lines} margin={{ left: 4, right: 20, top: 8 }}>
          <CartesianGrid {...GRID} />
          {gapAreas(lines, "date", isGap, "point")}
          <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={20} />
          <YAxis {...axisProps} tickFormatter={moneyTick} width={52} />
          <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={money} />} />
          {cards.map((c, i) => <Line key={i} dataKey={`c${i}`} name={c.name} stroke={colorOf(i)} strokeWidth={i === lead ? 2 : 1.5} dot={false} connectNulls={false} />)}
        </LineChart>
      </ChartContainer> : <Empty>No transactions in the cycle</Empty>}
    </div>
  );
}

function Savings({ data }: { data: Obj }) {
  const saved = num(data.saved), target = num(data.target), days = num(data.days_left);
  const goals = arr(data.goals).length;
  return (
    <div className="space-y-2">
      <div className="text-[28px] font-medium leading-8 tabular">{fmtMoneyOrDash(saved)}</div>
      {target ? <Ring value={saved} goal={target} /> : null}
      <div className="text-xs text-muted-foreground">
        {target ? `of ${fmtMoney(target)} · ${goals} ${goals === 1 ? "goal" : "goals"}` : "Saved this month · no active monthly goals"}
        {days !== null ? ` · ${days} ${days === 1 ? "day" : "days"} left` : ""}
      </div>
    </div>
  );
}

function Cashflow({ data }: { data: Obj }) {
  const summary = obj(data.summary);
  const cur = obj(summary?.current), prev = obj(summary?.previous);
  if (!cur) return <Empty>Unrecognized format</Empty>;
  const rows: [string, string][] = [["Income", "income"], ["Spending", "expense"], ["Net", "net"], ["Investment", "investments"], ["Savings", "savings"]];
  const rate = num(cur.savings_rate);
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-baseline gap-x-2">
        <span className="text-[28px] font-medium leading-8 tabular">{fmtPct(rate, 1)}</span>
        <span className="text-xs text-muted-foreground">savings rate (Diego Money)</span>
      </div>
      <table className="w-full text-[13px]">
        <thead className="text-xs text-muted-foreground"><tr className="h-8 border-b"><th className="text-left font-normal" /><th className="text-right font-normal">This month</th><th className="text-right font-normal">Previous</th></tr></thead>
        <tbody className="divide-y">{rows.filter(([, k]) => num(cur[k]) !== null).map(([l, k]) => (
          <tr key={k} className="h-8">
            <td className="text-subtle">{l}</td>
            <td className="text-right font-mono tabular">{fmtMoneyOrDash(num(cur[k]))}</td>
            <td className="text-right font-mono text-muted-foreground tabular">{fmtMoneyOrDash(num(prev?.[k]))}</td>
          </tr>
        ))}</tbody>
      </table>
    </div>
  );
}

function latestDay(rows: EventRow[]) {
  const day = rows.reduce((a, e) => (e.local_date > a ? e.local_date : a), "");
  return { day, rows: rows.filter((e) => e.local_date === day) };
}

function Budgets({ rows }: { rows: EventRow[] }) {
  const { day, rows: latest } = latestDay(rows);
  const items = latest.map((e) => ({
    name: clip(str(e.data.budget) ?? "Budget", 28), allocated: pesos(num(e.data.allocated_minor)), spent: pesos(num(e.data.spent_minor)),
    remaining: pesos(num(e.data.remaining_minor)), catchAll: e.data.is_catch_all === true, end: str(e.data.period_end),
  })).filter((b) => b.allocated !== null || b.spent !== null).sort((a, b) => (b.spent ?? 0) - (a.spent ?? 0));
  if (!items.length) return <Empty>No budgets in the last week</Empty>;
  const isOver = (b: (typeof items)[number]) => b.remaining !== null && b.remaining < 0;
  const over = items.filter(isOver);
  return (
    <div>
      <div className="mb-4 font-mono text-xs text-muted-foreground tabular">{fmtDay(day)} · {over.length ? `${over.length} of ${items.length} over` : "none over"}</div>
      <ul className="space-y-4">
        {items.map((b, i) => (
          <li key={`${b.name}-${i}`} className="min-w-0">
            <div className="mb-1 flex items-baseline justify-between gap-3 text-[13px] leading-5">
              <span className={cn("min-w-0 truncate", isOver(b) ? "text-bad" : "text-subtle")}>{b.name}</span>
              <span className="shrink-0 font-mono text-xs tabular">
                <span className={isOver(b) ? "text-bad" : "text-foreground"}>{b.spent === null ? "—" : money(b.spent)}</span>
                <span className="text-muted-foreground"> of {b.allocated === null ? "—" : money(b.allocated)}</span>
              </span>
            </div>
            <UseBar value={b.spent} max={b.allocated} />
            {isOver(b) ? <div className="mt-1 font-mono text-[11px] leading-4 text-bad tabular">{money(Math.abs(b.remaining!))} over the allocation</div> : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Statements({ rows }: { rows: EventRow[] }) {
  const { day, rows: latest } = latestDay(rows);
  const items = latest.map((e) => ({
    name: clip(str(e.data.account) ?? "Card", 24), limit: num(e.data.limit_minor), used: num(e.data.used_minor), available: num(e.data.available_minor),
    due: str(e.data.payment_due_date), statement: num(e.data.statement_amount_minor), pending: num(e.data.pending_to_pay_minor), closing: str(e.data.next_closing_date),
  })).sort((a, b) => String(a.due ?? "9").localeCompare(String(b.due ?? "9")));
  if (!items.length) return <Empty>No statements in the last week</Empty>;
  return (
    <div>
      <div className="mb-2 font-mono text-xs text-muted-foreground tabular">{fmtDay(day)} · {fmtN(items.length)} {items.length === 1 ? "card" : "cards"}</div>
      <ul className="divide-y">
        {items.map((c, i) => (
          <li key={i} className="min-w-0 py-4 first:pt-2 last:pb-0">
            <div className="mb-1 flex items-baseline justify-between gap-3 text-[13px] leading-5">
              <span className="min-w-0 truncate">{c.name}</span>
              <span className="shrink-0 font-mono text-xs text-muted-foreground tabular">
                {c.limit ? `${fmtPct((100 * (c.used ?? 0)) / c.limit)} of ${fmtMoney(c.limit)}` : "no limit"}
              </span>
            </div>
            <UseBar value={c.used} max={c.limit || null} />
            <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-4">
              <Field label="Pay by">{fmtDay(c.due)}</Field>
              <Field label="Statement">{fmtMoneyOrDash(c.statement)}</Field>
              <Field label="Left to pay">{fmtMoneyOrDash(c.pending)}</Field>
              <Field label="Next closing">{fmtDay(c.closing)}</Field>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Spending({ data }: { data: Obj }) {
  const cats = arr(data.categories).map(obj).filter((c): c is Obj => c !== null).map((c) => {
    const cat = obj(c.category);
    return { label: clip(str(cat?.name) ?? str(c.category) ?? str(c.name) ?? "Uncategorized", 28), value: pesos(num(c.amount)) };
  }).filter((c): c is { label: string; value: number } => c.value !== null && c.value > 0).sort((a, b) => b.value - a.value);
  if (!cats.length) return <Empty>No spending this month</Empty>;
  const top = cats.slice(0, 8);
  const rest = cats.slice(8).reduce((a, c) => a + c.value, 0);
  return <RankedList items={rest ? [...top, { label: "Other", value: rest }] : top} format={money} />;
}
