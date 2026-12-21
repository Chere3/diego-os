import { AlertTriangle } from "lucide-react";
import type { ReactNode } from "react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, LiveLabel, SafeBoundary } from "@/components/widgets";
import { ago, errorText, freshness, type Read, useNow } from "@/lib/agents";
import type { Obj } from "@/lib/data";
import { cn } from "@/lib/utils";

/** The quiet state of a reading that has no data: loading block, owner-only, offline, or the collector's own word. */
export function ReadGap({ read, height = "h-24" }: { read: Exclude<Read, { kind: "data" }>; height?: string }) {
  if (read.kind === "loading") return <div className={cn("rounded-md bg-raised/60", height)} />;
  if (read.kind === "owner") return <Empty>Only available to the owner</Empty>;
  if (read.kind === "off") return <Empty>No live connection</Empty>;
  return <Empty>{errorText(read.word)}</Empty>;
}

/** A card fed by one live key. Any non-data state is a gap with its reason; an odd shape switches the card off alone. */
export function Panel({ title, description, read, className, right, bodyClassName, children }: {
  title: ReactNode; description?: ReactNode; read: Read; className?: string; right?: ReactNode; bodyClassName?: string;
  children: (data: Obj, at: string) => ReactNode;
}) {
  return (
    <Card className={cn("min-w-0", className)}>
      <CardHeader className="flex-row items-start justify-between gap-3 space-y-0">
        <div className="min-w-0"><CardTitle>{title}</CardTitle>{description ? <CardDescription className="mt-1">{description}</CardDescription> : null}</div>
        {right ?? (read.kind === "data" ? <LiveLabel at={read.at} /> : null)}
      </CardHeader>
      <CardContent className={bodyClassName}>
        {read.kind === "data"
          ? <SafeBoundary fallback={<Empty>This panel could not read the data</Empty>}>{children(read.data, read.at)}</SafeBoundary>
          : <ReadGap read={read} />}
      </CardContent>
    </Card>
  );
}

/** Collector freshness for a page header, and a banner when the snapshot is stale. */
export function Freshness({ data }: { data: Obj | null }) {
  const now = useNow(30_000);
  const f = freshness(data);
  if (!f) return <span className="font-mono text-[11px] leading-4 text-muted-foreground">collector: unknown</span>;
  return (
    <span className="flex shrink-0 items-center gap-2 font-mono text-[11px] leading-4 text-muted-foreground tabular">
      <span className={cn("h-1.5 w-1.5 rounded-full", f.stale ? "bg-warn" : "bg-ok")} />
      collector {f.generatedAt === null ? "time unknown" : `updated ${ago(f.generatedAt, now)}`}{f.stale ? " · stale" : ""}
    </span>
  );
}

export function StaleBanner({ data, what }: { data: Obj | null; what: string }) {
  const now = useNow(30_000);
  const f = freshness(data);
  if (!f || !f.stale) return null;
  return (
    <div role="status" className="mb-6 flex items-start gap-3 rounded-md border border-warn/50 bg-warn/10 px-4 py-3 text-[13px] leading-5">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warn" strokeWidth={1.75} aria-hidden="true" />
      <div>
        <span className="font-medium text-warn">Stale data.</span>{" "}
        <span className="text-subtle">
          The collector last refreshed {what} {f.generatedAt === null ? "at an unknown time" : ago(f.generatedAt, now)}, and it should run every 5 minutes.
          Everything below is the last snapshot it wrote, not the current state.
        </span>
      </div>
    </div>
  );
}

/** Small outlined label: state is in the words, color is only a hint. */
export function Chip({ children, tone = "default", title, className }: {
  children: ReactNode; tone?: "default" | "ok" | "warn" | "bad" | "ink"; title?: string; className?: string;
}) {
  return (
    <span title={title} className={cn("inline-flex items-center gap-1 whitespace-nowrap rounded-sm border px-1.5 py-px text-[11px] leading-4 tabular",
      tone === "default" && "text-subtle", tone === "ok" && "border-ok/40 text-ok", tone === "warn" && "border-warn/50 text-warn",
      tone === "bad" && "border-bad/50 text-bad", tone === "ink" && "border-ink/40 text-ink", className)}>{children}</span>
  );
}

/** Table fallback for a chart: collapsed, keyboard-operable, same numbers. */
export function DataTable({ summary, head, rows }: { summary: string; head: string[]; rows: ReactNode[][] }) {
  return (
    <details className="group mt-3 text-xs">
      <summary className="cursor-pointer select-none rounded-sm text-muted-foreground hover:text-foreground">{summary}</summary>
      <div className="mt-2 max-h-72 overflow-auto rounded-md border">
        <table className="w-full text-[12px]">
          <thead className="sticky top-0 bg-card text-muted-foreground"><tr className="h-8">
            {head.map((h, i) => <th key={h} scope="col" className={cn("px-3 font-normal", i === 0 ? "text-left" : "text-right")}>{h}</th>)}
          </tr></thead>
          <tbody className="divide-y">{rows.map((r, i) => (
            <tr key={i} className="h-7">{r.map((c, j) => <td key={j} className={cn("px-3 font-mono tabular", j === 0 ? "text-left" : "text-right")}>{c}</td>)}</tr>
          ))}</tbody>
        </table>
      </div>
    </details>
  );
}

/** Segmented choice (buttons with aria-pressed): used for sort and metric toggles. */
export function Segmented<T extends string>({ label, value, onChange, options }: {
  label: string; value: T; onChange: (v: T) => void; options: { value: T; label: string }[];
}) {
  return (
    <div role="group" aria-label={label} className="inline-flex h-8 items-center gap-1 rounded-md border bg-raised/60 p-[3px] text-muted-foreground">
      {options.map((o) => (
        <button key={o.value} type="button" aria-pressed={value === o.value} onClick={() => onChange(o.value)}
          className={cn("inline-flex h-[24px] items-center rounded-[5px] px-2.5 text-xs font-medium transition-colors duration-150 hover:text-foreground",
            value === o.value && "bg-card text-foreground shadow-[0_0_0_1px_hsl(var(--border)),inset_0_1px_0_rgba(255,255,255,0.06)]")}>
          {o.label}
        </button>
      ))}
    </div>
  );
}

/** A filter chip you can toggle. */
export function Toggle({ pressed, onClick, children }: { pressed: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button type="button" aria-pressed={pressed} onClick={onClick}
      className={cn("inline-flex h-8 items-center gap-1.5 rounded-md border px-3 text-xs transition-colors duration-150",
        pressed ? "border-ink/50 bg-ink/10 text-foreground" : "bg-raised/60 text-muted-foreground hover:text-foreground")}>
      <span className={cn("h-1.5 w-1.5 rounded-full", pressed ? "bg-ink" : "border border-muted-foreground")} aria-hidden="true" />{children}
    </button>
  );
}
