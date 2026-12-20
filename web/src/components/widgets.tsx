// Shared dashboard pieces. Unslop direction: quiet chrome (graphite, thin edges, three text inks) and
// color only where it means something. Unslop, by Damir Sokolovsky (@heydamir), CC BY 4.0.
import type { LucideIcon } from "lucide-react";
import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { Live } from "@/lib/api";
import { isLiveError } from "@/lib/data";
import { fmtClock, fmtN, STATUS_LABEL } from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * Figure card: label, big number and its comparison. No colored icons, no blobs, no sparklines:
 * `children` only for an object that is exactly what the number counts. `icon` and `tone` are accepted for
 * compatibility and ignored.
 */
export function Kpi({ title, value, unit, hint, children, className }: {
  title: string; icon?: LucideIcon; value: React.ReactNode; unit?: string; hint?: React.ReactNode;
  children?: React.ReactNode; className?: string; tone?: "1" | "2" | "3" | "4" | "5";
}) {
  return (
    <Card className={cn("min-w-0 p-5", className)}>
      <div className="truncate text-[13px] leading-5 text-muted-foreground">{title}</div>
      <div className="mt-2 flex items-baseline gap-1.5">
        <span className="truncate text-[28px] font-medium leading-8 tabular">{value}</span>
        {unit ? <span className="text-sm text-muted-foreground">{unit}</span> : null}
      </div>
      {hint ? <div className="mt-1 text-xs leading-4 text-muted-foreground">{hint}</div> : null}
      {children}
    </Card>
  );
}

// Progress toward a goal (a metric against its goal, not a score). Thin bar; the ink is the progress.
export function Ring({ value, goal }: { value: number | null; goal: number; size?: number; tone?: string }) {
  const pct = value === null ? null : Math.min(value / goal, 1);
  return (
    <div className="h-1 w-full overflow-hidden rounded-[2px] bg-raised">
      {pct !== null ? <div className="h-full bg-ink" style={{ width: `${pct * 100}%` }} /> : <div className="gap-hatch h-full" />}
    </div>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const variant = status === "ok" ? "ok" : status === "failed" ? "bad" : status === "disabled" ? "outline" : "warn";
  return (
    <Badge variant={variant}>
      <span className="dot h-1.5 w-1.5 rounded-full" />
      {STATUS_LABEL[status] ?? status}
    </Badge>
  );
}

// Empty state: the same hatching as the gaps (no data), with the reason in text.
export function Empty({ children }: { children: React.ReactNode }) {
  return (
    <div className="gap-hatch grid min-h-24 place-items-center rounded-md border px-4 py-8 text-center text-[13px] text-muted-foreground">
      <span className="rounded-sm bg-card px-2 py-0.5">{children}</span>
    </div>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-[28px] font-medium leading-9">{title}</h1>
        {subtitle ? <p className="mt-1 max-w-[64ch] text-sm text-subtle">{subtitle}</p> : null}
      </div>
      {actions}
    </div>
  );
}

// Loading: still blocks (nothing blinks).
export function Loading() {
  return (
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
      {Array.from({ length: 8 }).map((_, i) => <div key={i} className={cn("rounded-lg border bg-card", i < 4 ? "h-28" : "h-64 xl:col-span-2")} />)}
    </div>
  );
}

export function ErrorBox({ message }: { message: string }) {
  return <Card className="p-5 text-sm text-bad">Could not load: {message}</Card>;
}

// Prefix of the month's action line in the monthly card text (server-generated). The Spanish one stays accepted
// for cards generated before the English switch.
const ACTION_PREFIX = /^(Una acción para el mes|One action for the month):\s*/;

// Monthly card text → readable list, with the month's action set apart.
export function MonthlyCardView({ text, hideTitle = false }: { text: string; hideTitle?: boolean }) {
  const lines = text.split("\n").filter(Boolean);
  const [title, ...rest] = lines;
  const bullets = rest.filter((l) => l.startsWith("• "));
  const action = rest.find((l) => ACTION_PREFIX.test(l));
  const note = rest.find((l) => l.startsWith("("));
  return (
    <div className="space-y-4">
      {hideTitle ? null : <div className="text-sm font-medium">{title}</div>}
      <ul className="space-y-2 text-[13px] leading-5 text-subtle">
        {bullets.map((b) => <li key={b}>{b.slice(2)}</li>)}
      </ul>
      {action ? (
        <div className="rounded-md border bg-raised px-3 py-3 text-[13px] leading-5">
          <div className="text-xs text-muted-foreground">One action for the month</div>
          <div className="mt-1 text-foreground">{action.replace(ACTION_PREFIX, "")}</div>
        </div>
      ) : null}
      {note ? <div className="text-xs text-muted-foreground">{note}</div> : null}
    </div>
  );
}

// If a card gets an unexpected shape, it switches itself off without taking down the page.
export class SafeBoundary extends React.Component<{ fallback: React.ReactNode; children: React.ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidCatch() { /* no logging: the data is third-party */ }
  render() { return this.state.failed ? this.props.fallback : this.props.children; }
}

export function Section({ title, subtitle, children }: { title: string; subtitle?: React.ReactNode; children?: React.ReactNode }) {
  return (
    <div className="mb-4 mt-12 flex flex-wrap items-end justify-between gap-3 first:mt-0">
      <div className="min-w-0">
        <h2 className="text-base font-medium leading-6">{title}</h2>
        {subtitle ? <p className="text-[13px] leading-5 text-muted-foreground">{subtitle}</p> : null}
      </div>
      {children}
    </div>
  );
}

export function MiniStat({ label, value, sub }: { label: string; value: React.ReactNode; sub?: React.ReactNode }) {
  return (
    <div className="min-w-0 rounded-lg border bg-card px-4 py-4">
      <div className="truncate text-[13px] leading-5 text-muted-foreground">{label}</div>
      <div className="mt-1 truncate text-xl font-medium leading-7 tabular">{value}</div>
      {sub ? <div className="truncate text-xs leading-4 text-muted-foreground">{sub}</div> : null}
    </div>
  );
}

export function RangeTabs({ value, onChange, options = [14, 30, 90] }: { value: number; onChange: (v: number) => void; options?: number[] }) {
  return (
    <Tabs value={String(value)} onValueChange={(v) => onChange(Number(v))}><TabsList>
      {options.map((r) => <TabsTrigger key={r} value={String(r)}>{r} days</TabsTrigger>)}
    </TabsList></Tabs>
  );
}

// Usage bar against a limit (not a score). Going past 100% shows in red and in text.
export function Meter({ value, max, label, right }: { value: number | null; max: number | null; label: React.ReactNode; right?: React.ReactNode }) {
  const pct = value !== null && max ? (100 * value) / max : null;
  const over = pct !== null && pct > 100;
  return (
    <div className="min-w-0">
      <div className="mb-2 flex items-baseline justify-between gap-3 text-sm">
        <span className="min-w-0 truncate">{label}</span>
        <span className="shrink-0 font-mono text-xs text-muted-foreground tabular">{right}</span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-[3px] bg-raised">
        {pct !== null ? <div className={cn("h-full", over ? "bg-bad" : "bg-ink")} style={{ width: `${Math.min(pct, 100)}%` }} />
          : <div className="gap-hatch h-full" />}
      </div>
    </div>
  );
}

// Simple legend: color square + text in secondary ink.
export function Swatches({ items }: { items: { label: string; color: string; hollow?: boolean }[] }) {
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-subtle">
      {items.map((i) => (
        <span key={i.label} className="flex items-center gap-2">
          <span className="h-2 w-2 rounded-[2px]" style={i.hollow ? { boxShadow: `inset 0 0 0 1.5px ${i.color}` } : { background: i.color }} />{i.label}
        </span>
      ))}
    </div>
  );
}

export function LiveLabel({ at }: { at: string }) {
  return (
    <span className="flex shrink-0 items-center gap-2 font-mono text-[11px] leading-4 text-muted-foreground tabular">
      <span className="h-1.5 w-1.5 rounded-full bg-ok" />live {fmtClock(at)}
    </span>
  );
}

const offline = <Empty>No live connection</Empty>;

// Card for a live reading from the gateway: any error (503, 429, odd shape) = quiet empty state.
export function LiveCard<T>({ title, description, live, className, children }: {
  title: React.ReactNode; description?: React.ReactNode; className?: string;
  live: { data: Live<T> | null; error: string | null };
  children: (data: T, live: Live<T>) => React.ReactNode;
}) {
  const payload = live.data?.data;
  const failed = Boolean(live.error) || (live.data !== null && (payload === null || payload === undefined || isLiveError(payload)));
  return (
    <Card className={cn("min-w-0", className)}>
      <CardHeader className="flex-row items-start justify-between gap-3 space-y-0">
        <div className="min-w-0"><CardTitle>{title}</CardTitle>{description ? <CardDescription className="mt-1">{description}</CardDescription> : null}</div>
        {live.data && !failed ? <LiveLabel at={live.data.fetched_at} /> : null}
      </CardHeader>
      <CardContent>
        {failed ? offline : !live.data ? <div className="h-24 rounded-md bg-raised/60" /> : (
          <SafeBoundary fallback={offline}>{children(payload as T, live.data)}</SafeBoundary>
        )}
      </CardContent>
    </Card>
  );
}

// Segmented bar (a whole in parts): proportional width, 2px gaps, list with numbers.
export function SegBar({ parts, unit = "" }: { parts: { label: string; value: number | null; color: string }[]; unit?: string }) {
  const known = parts.filter((p): p is { label: string; value: number; color: string } => p.value !== null);
  const total = known.reduce((a, p) => a + p.value, 0);
  if (!total) return <Empty>No data in this range</Empty>;
  return (
    <div className="space-y-4">
      <div className="flex h-2 gap-[2px]" role="img" aria-label={known.map((p) => `${p.label} ${p.value}`).join(", ")}>
        {known.filter((p) => p.value > 0).map((p) => (
          <div key={p.label} title={`${p.label}: ${fmtN(p.value)}${unit}`} className="h-full rounded-[2px]" style={{ width: `${(100 * p.value) / total}%`, background: p.color }} />
        ))}
      </div>
      <ul className="grid grid-cols-2 gap-x-6 gap-y-2 text-[13px]">
        {parts.map((p) => (
          <li key={p.label} className="flex min-w-0 items-center gap-2">
            <span className="h-2 w-2 shrink-0 rounded-[2px]" style={{ background: p.color }} />
            <span className="truncate text-subtle">{p.label}</span>
            <span className="ml-auto font-mono text-foreground tabular">{p.value === null ? "no data" : `${fmtN(p.value)}${unit}`}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

// Ranked list with thin bars: for secondary things (instead of another chart of the same size).
export function RankedList({ items, format = (v) => String(v), max, lead }: {
  items: { label: string; value: number | null; sub?: React.ReactNode }[];
  format?: (v: number) => string; max?: number; lead?: string;
}) {
  const top = max ?? Math.max(0, ...items.map((i) => i.value ?? 0));
  return (
    <ul className="space-y-3">
      {items.map((i) => (
        <li key={i.label} className="min-w-0">
          <div className="flex items-baseline justify-between gap-3 text-[13px] leading-5">
            <span className="min-w-0 truncate text-subtle">{i.label}</span>
            <span className={cn("shrink-0 font-mono tabular", i.value === null ? "text-muted-foreground" : "text-foreground")}>{i.value === null ? "no data" : format(i.value)}</span>
          </div>
          <div className="mt-1 h-1 overflow-hidden rounded-[2px] bg-raised">
            {i.value === null ? <div className="gap-hatch h-full" /> : (
              <div className="h-full" style={{ width: `${top ? Math.max(0, (100 * i.value) / top) : 0}%`, background: i.label === lead ? "hsl(var(--ink))" : "hsl(var(--chart-2))" }} />
            )}
          </div>
          {i.sub ? <div className="mt-1 text-xs text-muted-foreground">{i.sub}</div> : null}
        </li>
      ))}
    </ul>
  );
}
