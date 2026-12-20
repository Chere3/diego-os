// Chart container, tooltip and rules (unslop: one ink per chart, the rest in neutral steps).
import * as React from "react";
import { ReferenceArea, ResponsiveContainer, type TooltipProps } from "recharts";
import { cn } from "@/lib/utils";
import { GAP_FILL } from "./chart-tokens";

export * from "./chart-tokens";

export function ChartContainer({ className, children, height = 220 }: { className?: string; children: React.ReactElement; height?: number }) {
  return (
    <div className={cn("w-full", className)} style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">{children}</ResponsiveContainer>
    </div>
  );
}

type Fmt = (value: number, name: string) => string;

export function ChartTooltip({ active, payload, label, labelFormatter, valueFormatter }: TooltipProps<number, string> & {
  labelFormatter?: (label: string) => string; valueFormatter?: Fmt;
}) {
  if (!active || !payload?.length) return null;
  const rows = payload.filter((p) => !String(p.dataKey).startsWith("__"));
  if (!rows.length) return null;
  return (
    <div className="min-w-[160px] rounded-md border bg-card px-3 py-2 text-xs shadow-[0_8px_24px_rgba(0,0,0,0.12)]">
      <div className="mb-1 text-foreground">{labelFormatter ? labelFormatter(String(label)) : label}</div>
      {rows.map((p) => (
        <div key={String(p.dataKey)} className="flex items-center gap-2 leading-5 text-muted-foreground">
          <span className="h-2 w-2 rounded-[2px]" style={{ background: p.color }} />
          <span>{p.name}</span>
          <span className="ml-auto pl-4 font-mono text-foreground tabular">
            {p.value === null || p.value === undefined ? "no data" : valueFormatter ? valueFormatter(Number(p.value), String(p.name)) : p.value}
          </span>
        </div>
      ))}
    </div>
  );
}

/**
 * Hatched areas for each stretch without data. Use as direct children of the chart: `{gapAreas(rows, "date", isMissing)}`.
 * - band (bars): covers the full slot of each day without data.
 * - point (lines/areas): runs from the last point with data to the next one, which is where the line breaks.
 * isMissing decides what is "no data" (null/undefined), never a measured 0. With two Y axes, pass yAxisId.
 */
export function gapAreas<T extends object>(rows: readonly T[], xKey: keyof T & string, isMissing: (r: T) => boolean,
  mode: "band" | "point" = "band", yAxisId?: string | number): React.ReactElement[] {
  const out: React.ReactElement[] = [];
  let i = 0;
  while (i < rows.length) {
    if (!isMissing(rows[i])) { i++; continue; }
    let j = i;
    while (j + 1 < rows.length && isMissing(rows[j + 1])) j++;
    const a = mode === "point" ? rows[Math.max(0, i - 1)] : rows[i];
    const b = mode === "point" ? rows[Math.min(rows.length - 1, j + 1)] : rows[j];
    if (!(mode === "point" && a === b)) {
      out.push(<ReferenceArea key={`gap-${i}`} x1={a[xKey] as unknown as string} x2={b[xKey] as unknown as string} fill={GAP_FILL} fillOpacity={1}
        stroke="none" ifOverflow="hidden" isFront={false} {...(yAxisId !== undefined ? { yAxisId } : {})} />);
    }
    i = j + 1;
  }
  return out;
}
