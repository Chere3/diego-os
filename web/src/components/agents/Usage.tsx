import { useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Tooltip, XAxis, YAxis } from "recharts";
import { axisProps, ChartContainer, ChartTooltip, GRID, INK, STEPS } from "@/components/ui/chart";
import { Empty, Kpi, Swatches } from "@/components/widgets";
import { arrObj, POOL_NOTE, providerName, type Read, share, text, tok, usd, usdAxis } from "@/lib/agents";
import { arr, num, obj, type Obj, str } from "@/lib/data";
import { dtf, fmtDay } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Chip, DataTable, Panel, Segmented } from "./Panel";

// ---------------------------------------------------------------------------------------------------------------
// Headline figures. Each is a dash until its own key answers: absent is not zero.

const sum = (xs: (number | null)[]) => (xs.some((x) => x !== null) ? xs.reduce<number>((a, x) => a + (x ?? 0), 0) : null);

export function Headline({ status, forecast, surface }: { status: Read; forecast: Read; surface: Read }) {
  const today = status.kind === "data" ? Object.entries(obj(status.data.today_cost) ?? {}).flatMap(([k, v]) => (num(v) !== null ? [[k, num(v) as number] as const] : [])) : null;
  const week = status.kind === "data"
    ? sum(Object.values(obj(status.data.last_7_days_by_source) ?? {}).flatMap((rows) => arrObj(rows).map((r) => num(r.cost)))) : null;
  const pools = forecast.kind === "data" ? Object.values(obj(forecast.data.pools) ?? {}).map(obj).filter((p): p is Obj => p !== null) : null;
  const mtd = pools ? sum(pools.map((p) => num(p.month_to_date))) : null;
  const projected = pools ? sum(pools.map((p) => num(p.projected_month))) : null;
  const totals = surface.kind === "data" ? obj(surface.data.totals) : null;
  const hit = totals ? num(totals.cache_hit) : null;
  const saved = totals ? num(totals.cache_saved) : null;
  return (
    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <Kpi title="Today" value={today ? usd(sum(today.map(([, v]) => v))) : "—"}
        hint={today && today.length ? today.map(([k, v]) => `${k} ${usd(v)}`).join(" · ") : status.kind === "data" ? "No usage recorded yet today" : undefined} />
      <Kpi title="Last 7 days" value={usd(week)} hint="All pools together" />
      <Kpi title="Month to date" value={usd(mtd)} hint={projected !== null ? `On track for ${usd(projected)} this month` : undefined} />
      <Kpi title="Cache hit, 30 days" value={hit !== null ? share(hit, 1) : "—"} hint={saved !== null ? `Saved ${usd(saved)} versus uncached input` : undefined} />
    </div>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Daily usage: stacked bars per day by provider or model, cost or tokens.

interface DayRow { day: string; total: number; tokens: number | null; by: Record<string, number>; tokensBy: Record<string, number> | null }
const OTHER = "Other";
const seriesColor = (i: number, name: string) => (name === OTHER ? STEPS[3] : i === 0 ? INK : STEPS[Math.min(i - 1, 2)]);

function parseDaily(d: Obj): { rows: DayRow[]; keys: string[] } {
  const keys = arr(d.keys).filter((k): k is string => typeof k === "string");
  const rows = arrObj(d.days).flatMap((r): DayRow[] => {
    const day = str(r.day), total = num(r.cost);
    if (!day || total === null) return [];
    const by: Record<string, number> = {};
    for (const [k, v] of Object.entries(obj(r.by) ?? {})) if (num(v) !== null) by[k] = num(v) as number;
    const tb = obj(r.tokens_by);
    const tokensBy: Record<string, number> | null = tb ? {} : null;
    if (tb && tokensBy) for (const [k, v] of Object.entries(tb)) if (num(v) !== null) tokensBy[k] = num(v) as number;
    return [{ day, total, tokens: num(r.tokens), by, tokensBy }];
  });
  return { rows, keys };
}

export function DailyChart({ byProvider, byModel }: { byProvider: Read; byModel: Read }) {
  const [split, setSplit] = useState<"provider" | "model">("provider");
  const [metric, setMetric] = useState<"cost" | "tokens">("cost");
  const read = split === "provider" ? byProvider : byModel;
  const parsed = useMemo(() => (read.kind === "data" ? parseDaily(read.data) : null), [read]);
  // The top four series keep their own bar color; the rest (and the feed's own "other") fold into "Other".
  const model = useMemo(() => {
    if (!parsed) return null;
    const named = parsed.keys.filter((k) => k !== "other");
    const top = named.slice(0, 4);
    const series = [...top, ...(parsed.rows.some((r) => Object.keys(r.by).some((k) => !top.includes(k) && r.by[k] > 0)
      || (r.tokensBy && Object.keys(r.tokensBy).some((k) => !top.includes(k) && r.tokensBy![k] > 0))) ? [OTHER] : [])];
    const rows = parsed.rows.map((r) => {
      const cells: Record<string, number> = {};
      for (const s of top) cells[s] = r.by[s] ?? 0;
      const other = Object.entries(r.by).reduce((a, [k, v]) => a + (top.includes(k) ? 0 : v), 0);
      if (series.includes(OTHER)) cells[OTHER] = Math.round(other * 100) / 100;
      const tcells: Record<string, number> = {};
      if (r.tokensBy) {
        for (const s of top) tcells[`t:${s}`] = r.tokensBy[s] ?? 0;
        if (series.includes(OTHER)) tcells[`t:${OTHER}`] = Object.entries(r.tokensBy).reduce((a, [k, v]) => a + (top.includes(k) ? 0 : v), 0);
      }
      return { day: r.day, ...cells, ...tcells, tokens: r.tokens, cost: r.total };
    });
    return { series, rows, splitTokens: parsed.rows.some((r) => r.tokensBy !== null) };
  }, [parsed]);

  const total = model ? model.rows.reduce((a, r) => a + r.cost, 0) : null;
  const tokensTotal = model && model.rows.some((r) => r.tokens !== null) ? model.rows.reduce((a, r) => a + (r.tokens ?? 0), 0) : null;
  const days = model?.rows.length ?? 0;
  const peak = model ? model.rows.reduce((a, r) => (r.cost > a.cost ? r : a), model.rows[0]) : null;
  const summary = metric === "cost"
    ? `${days} days, ${usd(total)} API-equivalent in total${peak ? `, busiest day ${fmtDay(peak.day)} at ${usd(peak.cost)}` : ""}`
    : `${days} days, ${tok(tokensTotal)} tokens in total`;

  return (
    <Panel title="Daily usage" read={read}
      description={model && days ? `Last ${days} days · ${metric === "cost" ? `${usd(total)} API-equivalent, ${usd(total !== null && days ? total / days : null)} a day` : `${tok(tokensTotal)} tokens`}` : "Last 30 days"}
      right={<div className="flex flex-wrap justify-end gap-2">
        <Segmented label="Metric" value={metric} onChange={setMetric} options={[{ value: "cost", label: "Cost" }, { value: "tokens", label: "Tokens" }]} />
        <Segmented label="Split by" value={split} onChange={setSplit} options={[{ value: "provider", label: "Provider" }, { value: "model", label: "Model" }]} />
      </div>}>
      {() => {
        if (!model || !model.rows.length) return <Empty>No usage in this range</Empty>;
        const useTokens = metric === "tokens";
        // Tokens split by provider/model when the feed carries tokens_by; otherwise one bar per day.
        const series = useTokens && !model.splitTokens ? ["Tokens"] : model.series;
        const keyOf = (s: string) => (useTokens ? (model.splitTokens ? `t:${s}` : "Tokens") : s);
        const rows = useTokens && !model.splitTokens ? model.rows.map((r) => ({ ...r, Tokens: r.tokens })) : model.rows;
        return (
          <div>
            <div role="img" aria-label={`Stacked daily bars. ${summary}. The table below the chart has the same numbers.`}>
              <ChartContainer height={280}>
                <BarChart data={rows} margin={{ left: 0, right: 8, top: 8 }}>
                  <CartesianGrid {...GRID} />
                  <XAxis dataKey="day" tickFormatter={fmtDay} {...axisProps} minTickGap={28} />
                  <YAxis {...axisProps} width={useTokens ? 44 : 48} tickFormatter={(v: number) => (useTokens ? tok(v) : usdAxis(v))} />
                  <Tooltip cursor={{ fill: "hsl(var(--raised) / 0.7)" }}
                    content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => (useTokens ? `${tok(v)} tokens` : usd(v))} />} />
                  {series.map((s, i) => (
                    <Bar key={s} dataKey={keyOf(s)} name={s} stackId="day" fill={useTokens && !model.splitTokens ? STEPS[0] : seriesColor(i, s)} maxBarSize={22} isAnimationActive={false} />
                  ))}
                </BarChart>
              </ChartContainer>
            </div>
            <div className="mt-2 flex flex-wrap items-center justify-between gap-x-6 gap-y-1">
              {useTokens && !model.splitTokens ? <span className="text-xs text-muted-foreground">Tokens are not split by {split} in this feed: total per day.</span>
                : <Swatches items={series.map((s, i) => ({ label: s, color: seriesColor(i, s) }))} />}
              <span className="text-xs text-muted-foreground">Days with no usage are real zeros.</span>
            </div>
            <DataTable summary="Show as a table"
              head={["Day", "API-equivalent", "Tokens", ...(useTokens && !model.splitTokens ? [] : model.series)]}
              rows={model.rows.map((r) => [fmtDay(r.day), usd(r.cost), tok(r.tokens), ...(useTokens && !model.splitTokens ? [] : model.series.map((s) => {
                const cell = (r as unknown as Record<string, number | undefined>)[keyOf(s)];
                return useTokens ? tok(cell) : usd(cell ?? null);
              }))])} />
          </div>
        );
      }}
    </Panel>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Month forecast per pool.

function parsePool(id: string, v: unknown) {
  const p = obj(v);
  return p ? { id: text(id, 24), mtd: num(p.month_to_date), projected: num(p.projected_month), plan: str(p.plan) ? text(p.plan, 24) : null,
    planPrice: num(p.plan_price), valueVsPlan: num(p.value_vs_plan) } : null;
}

export function Forecast({ read }: { read: Read }) {
  return (
    <Panel title="Month forecast" read={read}
      description={read.kind === "data" && str(read.data.month) ? `${fmtMonth(str(read.data.month) as string)} · run rate to month end` : "Run rate to month end"}>
      {(d) => {
        const pools = Object.entries(obj(d.pools) ?? {}).flatMap(([id, v]) => { const p = parsePool(id, v); return p ? [p] : []; })
          .sort((a, b) => (b.mtd ?? 0) - (a.mtd ?? 0));
        if (!pools.length) return <Empty>No usage this month yet</Empty>;
        return (
          <ul className="space-y-5">
            {pools.map((p) => {
              const top = Math.max(p.projected ?? 0, p.mtd ?? 0);
              const idle = (p.mtd ?? 0) === 0 && (p.projected ?? 0) === 0;
              return (
                <li key={p.id} className="min-w-0">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span className="text-[13px] font-medium">{providerName(p.id)}</span>
                    {p.plan ? <Chip>{p.plan.charAt(0).toUpperCase() + p.plan.slice(1)}</Chip> : null}
                  </div>
                  {idle ? <div className="mt-1 text-xs text-muted-foreground">No priced usage this month</div> : <>
                    <div className="mt-1 flex items-baseline gap-2">
                      <span className="text-[22px] font-medium leading-7 tabular">{usd(p.mtd)}</span>
                      <span className="text-xs text-muted-foreground">so far</span>
                      <span className="ml-auto font-mono text-xs tabular text-subtle">→ {usd(p.projected)}</span>
                    </div>
                    <div className="relative mt-2 h-1.5 rounded-[3px] bg-raised" role="img" aria-label={`${providerName(p.id)}: ${usd(p.mtd)} so far, projected ${usd(p.projected)}`}>
                      {top > 0 ? <>
                        <div className="absolute inset-y-0 left-0 rounded-[3px] opacity-45" style={{ width: `${((p.projected ?? 0) / top) * 100}%`, backgroundImage: `repeating-linear-gradient(135deg, ${INK} 0 2px, transparent 2px 5px)` }} />
                        <div className="absolute inset-y-0 left-0 rounded-[3px]" style={{ width: `${((p.mtd ?? 0) / top) * 100}%`, background: INK }} />
                      </> : null}
                    </div>
                    <div className="mt-1.5 text-xs leading-4 text-muted-foreground">
                      {p.valueVsPlan !== null && p.planPrice !== null
                        ? <><span className={cn("font-medium text-foreground tabular")}>{p.valueVsPlan.toFixed(p.valueVsPlan >= 10 ? 0 : 1)}×</span> the {usd(p.planPrice)} {p.plan ? `${p.plan.charAt(0).toUpperCase()}${p.plan.slice(1)} ` : ""}plan</>
                        : p.plan ? "No price on file for this plan" : Object.hasOwn(POOL_NOTE, p.id) ? "No subscription plan on record" : ""}
                    </div>
                  </>}
                </li>
              );
            })}
          </ul>
        );
      }}
    </Panel>
  );
}
const fmtMonth = (m: string) => { const [y, mo] = m.split("-").map(Number); return Number.isFinite(y) && Number.isFinite(mo) ? dtf({ month: "long", year: "numeric" }).format(new Date(y, mo - 1, 15)) : m; };

// ---------------------------------------------------------------------------------------------------------------
// Heatmap: weekday × hour, Monday..Sunday × 0..23, in the collector's local time.

const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const pad2 = (n: number) => String(n).padStart(2, "0");

export function Heatmap({ read }: { read: Read }) {
  return (
    <Panel title="When it runs" read={read} className="xl:col-span-2"
      description="API-equivalent value by weekday and hour over the last 30 days, in the collector's local time">
      {(d) => {
        const grid = arr(d.grid).map((row) => arr(row).map(num));
        if (grid.length !== 7 || grid.some((r) => r.length !== 24)) return <Empty>The heatmap came back in a shape this view does not know</Empty>;
        const cells = grid.flatMap((r, di) => r.map((v, h) => ({ v, di, h })));
        const max = Math.max(0, ...cells.map((c) => c.v ?? 0));
        const peak = cells.reduce((a, c) => ((c.v ?? 0) > (a.v ?? 0) ? c : a), cells[0]);
        const peakText = max > 0 ? `Busiest slot: ${WEEKDAYS[peak.di]} ${pad2(peak.h)}:00, ${usd(peak.v)}` : "No usage in this range";
        return (
          <div>
            <div role="img" aria-label={`Heatmap of usage by weekday and hour. ${peakText}. The table below has every cell.`}>
              <div className="grid items-center gap-[2px]" style={{ gridTemplateColumns: "2rem repeat(24, minmax(0, 1fr))" }} aria-hidden="true">
                <span />
                {Array.from({ length: 24 }, (_, h) => (
                  <span key={h} className="text-center font-mono text-[10px] leading-4 text-muted-foreground">{h % 3 === 0 ? pad2(h) : ""}</span>
                ))}
                {grid.map((row, di) => (
                  <div key={di} className="contents">
                    <span className="font-mono text-[11px] leading-5 text-muted-foreground">{WEEKDAYS[di]}</span>
                    {row.map((v, h) => (
                      <span key={h} title={`${WEEKDAYS[di]} ${pad2(h)}:00 · ${v === null ? "no data" : usd(v)}`}
                        className={cn("h-5 rounded-[3px] sm:h-6", v === null ? "gap-hatch border" : "bg-raised")}
                        style={v !== null && v > 0 ? { background: `hsl(var(--ink) / ${(0.08 + 0.92 * Math.sqrt(v / max)).toFixed(2)})` } : undefined} />
                    ))}
                  </div>
                ))}
              </div>
            </div>
            <div className="mt-3 flex flex-wrap items-center justify-between gap-x-6 gap-y-1 text-xs text-muted-foreground">
              <span className="flex items-center gap-2">
                less
                <span className="h-2 w-24 rounded-[2px]" style={{ background: "linear-gradient(90deg, hsl(var(--ink) / 0.08), hsl(var(--ink)))" }} aria-hidden="true" />
                more
              </span>
              <span>{peakText}</span>
            </div>
            <DataTable summary="Show as a table" head={["Day", ...Array.from({ length: 24 }, (_, h) => pad2(h))]}
              rows={grid.map((row, di) => [WEEKDAYS[di], ...row.map((v) => (v === null ? "—" : v >= 10 ? Math.round(v) : v.toFixed(1)))])} />
          </div>
        );
      }}
    </Panel>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// The last 72 hours, one bar per hour, stacked by provider. Hours with no usage are real zeros (flat).

const HOUR = 3600;
const dayName = dtf({ weekday: "short" });
const hourStamp = dtf({ weekday: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });

export function Hourly({ read }: { read: Read }) {
  return (
    <Panel title="Last 72 hours" read={read} description="One bar per hour, by provider">
      {(d) => {
        const hours = Math.max(1, Math.min(num(d.hours) ?? 72, 168));
        const series = arrObj(d.series).flatMap((r) => { const t = num(r.t); return t !== null ? [{ t, r }] : []; });
        if (!series.length) return <Empty>No usage in the last {hours} hours</Empty>;
        const providers = [...new Set(series.flatMap(({ r }) => Object.keys(r).filter((k) => k !== "t" && num(r[k]) !== null)))];
        const totals = new Map(providers.map((p) => [p, series.reduce((a, { r }) => a + (num(r[p]) ?? 0), 0)]));
        providers.sort((a, b) => (totals.get(b) ?? 0) - (totals.get(a) ?? 0));
        const last = Math.floor(Date.now() / 1000 / HOUR) * HOUR;
        const slots = Array.from({ length: hours }, (_, i) => last - (hours - 1 - i) * HOUR);
        const byT = new Map(series.map(({ t, r }) => [Math.floor(t / HOUR) * HOUR, r]));
        const bars = slots.map((t) => {
          const r = byT.get(t);
          const parts = providers.map((p) => ({ p, v: r ? num(r[p]) ?? 0 : 0 }));
          return { t, parts, total: parts.reduce((a, x) => a + x.v, 0) };
        });
        const max = Math.max(0.01, ...bars.map((b) => b.total));
        const peak = bars.reduce((a, b) => (b.total > a.total ? b : a), bars[0]);
        const all = bars.reduce((a, b) => a + b.total, 0);
        const summary = `Last ${hours} hours: ${usd(all)} in total; busiest hour ${hourStamp.format(new Date(peak.t * 1000))} at ${usd(peak.total)}`;
        return (
          <div>
            <div className="flex h-44 items-end gap-px" role="img" aria-label={summary}>
              {bars.map((b) => (
                <div key={b.t} className="flex h-full min-w-0 flex-1 flex-col-reverse" title={`${hourStamp.format(new Date(b.t * 1000))} · ${usd(b.total)}`}>
                  {b.parts.map((x, i) => (x.v > 0 ? <div key={x.p} style={{ height: `${(x.v / max) * 100}%`, background: seriesColor(i, x.p), minHeight: 1 }} /> : null))}
                  {b.total === 0 ? <div className="h-px bg-border" /> : null}
                </div>
              ))}
            </div>
            <div className="relative mt-1 h-4" aria-hidden="true">
              {bars.map((b, i) => (new Date(b.t * 1000).getHours() === 0
                ? <span key={b.t} className="absolute font-mono text-[10px] leading-4 text-muted-foreground" style={{ left: `${(i / bars.length) * 100}%` }}>{dayName.format(new Date(b.t * 1000))}</span> : null))}
            </div>
            <div className="mt-2 flex flex-wrap items-center justify-between gap-x-4 gap-y-1">
              <Swatches items={providers.map((p, i) => ({ label: providerName(p), color: seriesColor(i, p) }))} />
              <span className="text-xs text-muted-foreground tabular">Busiest hour {usd(peak.total)}</span>
            </div>
          </div>
        );
      }}
    </Panel>
  );
}
