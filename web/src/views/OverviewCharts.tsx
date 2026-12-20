// The two Overview charts, in their own file: Overview paints its figures without waiting for Recharts (~420 kB),
// which boot.ts already started fetching, and the charts drop into place (fixed height, no jumps) as soon as it arrives.
import { Bar, CartesianGrid, ComposedChart, Line, LineChart, ReferenceLine, Tooltip, XAxis, YAxis } from "recharts";
import { axisProps, ChartContainer, ChartTooltip, gapAreas, GRID, INK, REF_STROKE, STEPS } from "@/components/ui/chart";
import { fmtDay, fmtN, hhmm, hourTicks } from "@/lib/format";

export type StepsRow = { date: string; steps: number | null; avg7: number | null };
export type WakeRow = { date: string; wake: number | null };

export function StepsChart({ rows }: { rows: StepsRow[] }) {
  return (
    <ChartContainer height={320}>
      <ComposedChart data={rows} margin={{ left: 0, right: 16, top: 8 }}>
        <CartesianGrid {...GRID} />
        {gapAreas(rows, "date", (r) => r.steps === null, "band")}
        <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
        <YAxis {...axisProps} width={36} tickFormatter={(v) => `${Math.round(v / 1000)}k`} />
        <ReferenceLine y={8000} stroke={REF_STROKE} strokeDasharray="4 4" />
        <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => fmtN(v)} />} />
        <Bar dataKey="steps" name="Steps" fill={STEPS[2]} radius={[2, 2, 0, 0]} maxBarSize={18} isAnimationActive={false} />
        <Line dataKey="avg7" name="7-day average" type="monotone" stroke={INK} strokeWidth={2} dot={false} activeDot={{ r: 3, strokeWidth: 0 }}
          connectNulls={false} isAnimationActive={false} />
      </ComposedChart>
    </ChartContainer>
  );
}

export function WakeChart({ rows }: { rows: WakeRow[] }) {
  return (
    <ChartContainer height={160}>
      <LineChart data={rows} margin={{ left: 0, right: 20, top: 4 }}>
        <CartesianGrid {...GRID} />
        {gapAreas(rows, "date", (r) => r.wake === null, "point")}
        <XAxis dataKey="date" tickFormatter={fmtDay} {...axisProps} minTickGap={24} />
        <YAxis reversed {...axisProps} width={52} ticks={hourTicks(rows.map((d) => d.wake))}
          domain={[(min: number) => Math.floor(min / 60) * 60, (max: number) => Math.ceil(max / 60) * 60]} tickFormatter={hhmm} />
        <Tooltip content={<ChartTooltip labelFormatter={fmtDay} valueFormatter={(v) => hhmm(v)} />} />
        <Line dataKey="wake" name="Wake-up" stroke="none" dot={{ r: 3, fill: STEPS[0], strokeWidth: 0 }} activeDot={{ r: 4, strokeWidth: 0 }}
          connectNulls={false} isAnimationActive={false} />
      </LineChart>
    </ChartContainer>
  );
}
