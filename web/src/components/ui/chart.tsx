// Contenedor y tooltip para Recharts al estilo de shadcn/ui charts.
import type * as React from "react";
import { ResponsiveContainer, type TooltipProps } from "recharts";
import { cn } from "@/lib/utils";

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
  return (
    <div className="rounded-xl border bg-card/95 px-3 py-2 text-xs shadow-lg backdrop-blur">
      <div className="mb-1 font-medium">{labelFormatter ? labelFormatter(String(label)) : label}</div>
      {payload.map((p) => (
        <div key={String(p.dataKey)} className="flex items-center gap-2 text-muted-foreground">
          <span className="h-2 w-2 rounded-full" style={{ background: p.color }} />
          <span>{p.name}</span>
          <span className="ml-auto pl-3 font-medium text-foreground tabular">
            {p.value === null || p.value === undefined ? "sin dato" : valueFormatter ? valueFormatter(Number(p.value), String(p.name)) : p.value}
          </span>
        </div>
      ))}
    </div>
  );
}

export const chartColor = (n: 1 | 2 | 3 | 4 | 5) => `hsl(var(--chart-${n}))`;
