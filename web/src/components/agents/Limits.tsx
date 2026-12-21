import { AlertTriangle, ArrowDownRight, ArrowUpRight } from "lucide-react";
import { Card } from "@/components/ui/card";
import { BAD, INK, STEPS, WARN } from "@/components/ui/chart-tokens";
import { Empty } from "@/components/widgets";
import { ago, parseProviders, type Provider, providerName, type Read, span, statusGap, useNow, type Win, whenText } from "@/lib/agents";
import { cn } from "@/lib/utils";
import { Chip, ReadGap } from "./Panel";

// Limit windows per provider (CodexBar-style): used %, an even-pace tick, reset countdown, pace and projection.
// A provider that cannot be read shows its status word as a gap. It never shows a 0% gauge.

const SEVERITY_COLOR = { normal: INK, warning: WARN, critical: BAD, unknown: STEPS[1] } as const;
const SEVERITY_WORD = { warning: "Warning", critical: "Critical" } as const;
const windowTitle = (w: Win) => (w.id === "session" ? "Session (5 h)" : w.label);
const sign = (v: number) => (v < 0 ? "−" : "+");

function PaceBadge({ pace }: { pace: number }) {
  if (Math.abs(pace) < 1) return <span className="text-muted-foreground">On an even pace</span>;
  const over = pace > 0;
  const Icon = over ? ArrowUpRight : ArrowDownRight;
  return (
    <span className={cn("inline-flex items-center gap-1 tabular", over ? "text-warn" : "text-subtle")}
      title={over ? "Burning faster than an even pace across the window" : "Burning slower than an even pace across the window"}>
      <Icon className="h-3.5 w-3.5" strokeWidth={1.75} aria-hidden="true" />
      {sign(pace)}{Math.abs(pace).toFixed(1)} pts {over ? "over" : "under"} pace
    </span>
  );
}

export function WindowGauge({ w, now }: { w: Win; now: number }) {
  const passed = w.resetsAt !== null && w.resetsAt <= now;     // the reading predates a reset: the number is not current
  const color = SEVERITY_COLOR[w.severity];
  const fill = Math.min(100, Math.max(0, w.used));
  const projectedTo = w.projected !== null && w.projected > w.used ? Math.min(100, w.projected) : null;
  const remaining = w.resetsAt !== null && !passed ? (w.resetsAt - now) / 1000 : null;
  const exhaust = w.exhaustsAt !== null && w.exhaustsAt > now && (w.resetsAt === null || w.exhaustsAt < w.resetsAt) ? w.exhaustsAt : null;
  const sevWord = w.severity === "warning" || w.severity === "critical" ? SEVERITY_WORD[w.severity] : null;
  const label = `${windowTitle(w)}: ${w.used.toFixed(1)}% used${remaining !== null ? `, resets in ${span(remaining)}` : ""}${w.pace !== null ? `, ${Math.abs(w.pace).toFixed(1)} points ${w.pace > 0 ? "over" : "under"} an even pace` : ""}${sevWord ? `, ${sevWord.toLowerCase()}` : ""}`;
  return (
    <div className="min-w-0">
      <div className="flex items-baseline justify-between gap-3">
        <span className="min-w-0 truncate text-[13px] leading-5">{windowTitle(w)}</span>
        {passed ? <span className="shrink-0 text-xs text-muted-foreground">reading is old</span> : (
          <span className="flex shrink-0 items-baseline gap-2">
            {sevWord ? (
              <span className={cn("inline-flex items-center gap-1 text-xs", w.severity === "critical" ? "text-bad" : "text-warn")}>
                <AlertTriangle className="h-3 w-3 self-center" strokeWidth={1.75} aria-hidden="true" />{sevWord}
              </span>
            ) : null}
            <span className="text-xl font-medium leading-7 tabular">{Math.round(w.used)}%</span>
          </span>
        )}
      </div>
      <div className="relative mt-1.5 h-2 rounded-[3px] bg-raised" role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(Math.min(w.used, 100))}>
        {passed ? <div className="gap-hatch h-full rounded-[3px]" /> : <>
          <div className="absolute inset-y-0 left-0 rounded-[3px]" style={{ width: `${fill}%`, background: color }} />
          {projectedTo !== null ? (
            <div className="absolute inset-y-0 rounded-r-[3px]" title={`Projected to reach ${Math.round(w.projected ?? 0)}% by the reset`}
              style={{ left: `${fill}%`, width: `${projectedTo - fill}%`, backgroundImage: `repeating-linear-gradient(135deg, ${color} 0 2px, transparent 2px 5px)`, opacity: 0.55 }} />
          ) : null}
          {w.elapsed !== null ? (
            <span className="absolute -inset-y-[3px] w-[2px] -translate-x-1/2 rounded-full bg-foreground" style={{ left: `${Math.min(100, Math.max(0, w.elapsed))}%` }}
              title={`Even pace: ${Math.round(w.elapsed)}% of the window has passed`} />
          ) : null}
        </>}
      </div>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-xs leading-4 text-muted-foreground">
        <span className="tabular">
          {passed ? "Window has reset; waiting for a fresh reading"
            : remaining !== null && w.resetsAt !== null ? <>Resets in {span(remaining)} <span className="text-muted-foreground/80">· {whenText(w.resetsAt)}</span></>
            : "Reset time unknown"}
        </span>
        {!passed && w.pace !== null ? <PaceBadge pace={w.pace} /> : null}
      </div>
      {!passed && (w.projected !== null || exhaust !== null) ? (
        <div className="mt-1 space-y-0.5 text-xs leading-4">
          {w.projected !== null ? (
            <div className={cn("tabular", w.projected >= 100 ? "text-bad" : w.projected >= 90 ? "text-warn" : "text-muted-foreground")}>
              On track for {Math.round(w.projected)}% at the reset{w.projected >= 100 ? ", over the limit" : ""}
            </div>
          ) : null}
          {exhaust !== null ? (
            <div className="flex items-center gap-1 text-bad tabular">
              <AlertTriangle className="h-3 w-3" strokeWidth={1.75} aria-hidden="true" />
              Exhausts about {whenText(exhaust)}{w.resetsAt !== null ? `, ${span((w.resetsAt - exhaust) / 1000)} before the reset` : ""}
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

const planText = (p: string) => p.charAt(0).toUpperCase() + p.slice(1);

export function ProviderCard({ p, now }: { p: Provider; now: number }) {
  const gap = p.status === "ok" ? null : statusGap(p.id, p.status);
  const viaT3 = p.source === "t3_event";
  const noWindows = p.status === "ok" && p.windows.length === 0;
  return (
    <Card className="min-w-0 p-5">
      <div className="mb-4 flex flex-wrap items-center gap-x-2 gap-y-1">
        <h3 className="text-sm font-medium leading-5">{providerName(p.id)}</h3>
        {p.plan ? <Chip title="Plan">{planText(p.plan)}</Chip> : null}
        {viaT3 ? <Chip title="Read from T3 Code's own rate-limit events, not from the provider's usage endpoint">via T3 Code</Chip> : null}
        {p.limitReached ? <Chip tone="bad">Limit reached</Chip> : null}
        <span className="ml-auto font-mono text-[11px] leading-4 text-muted-foreground tabular">
          {p.fetchedAt !== null ? `${viaT3 ? "last event" : "checked"} ${ago(p.fetchedAt, now)}` : "check time unknown"}
        </span>
      </div>
      {gap ? (
        <div className="gap-hatch rounded-md border px-4 py-5 text-center">
          <div className="inline-block rounded-sm bg-card px-2 py-0.5">
            <div className="text-[13px] font-medium">{gap.title}</div>
            <div className="mt-0.5 text-xs text-muted-foreground">{gap.hint}</div>
          </div>
        </div>
      ) : noWindows ? <Empty>The provider reported no limit windows</Empty> : (
        <div className="space-y-5">{p.windows.map((w) => <WindowGauge key={w.id} w={w} now={now} />)}</div>
      )}
      {p.extra?.enabled ? (
        <div className="mt-4 border-t pt-3 text-xs text-muted-foreground tabular">
          Extra usage: {p.extra.used !== null ? p.extra.used.toFixed(2) : "—"}{p.extra.limit !== null ? ` of ${p.extra.limit.toFixed(2)}` : ""} {p.extra.currency}{p.extra.reached ? " · limit reached" : ""}
        </div>
      ) : null}
      {p.credits && (p.credits.has || p.credits.unlimited) ? (
        <div className="mt-4 border-t pt-3 text-xs text-muted-foreground">{p.credits.unlimited ? "Unlimited credits" : "Has extra credits"}</div>
      ) : null}
    </Card>
  );
}

export function Limits({ status }: { status: Read }) {
  const now = useNow(30_000);
  if (status.kind !== "data") return <Card className="p-5"><ReadGap read={status} height="h-40" /></Card>;
  const providers = parseProviders(status.data);
  if (!providers.length) return <Empty>No provider limits in the snapshot</Empty>;
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {providers.map((p) => <ProviderCard key={p.id} p={p} now={now} />)}
    </div>
  );
}
