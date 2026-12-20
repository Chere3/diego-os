// Chart colors, axes and the "no data" pattern, without Recharts: the shell (App) and whatever paints before the
// charts use them without loading the library (unslop: one ink per chart, the rest in neutral steps).
// Color roles. INK = what matters in that chart (one thing only). STEPS = the rest, from most to least presence.
export const INK = "hsl(var(--chart-1))";
export const STEPS = ["hsl(var(--chart-2))", "hsl(var(--chart-3))", "hsl(var(--chart-4))", "hsl(var(--chart-5))"] as const;
export const OK = "hsl(var(--ok))";
export const BAD = "hsl(var(--bad))";
export const WARN = "hsl(var(--warn))";
/** @deprecated use INK / STEPS: 1 = ink, 2..5 = neutral steps. */
export const chartColor = (n: 1 | 2 | 3 | 4 | 5) => `hsl(var(--chart-${n}))`;

// Quiet axes and reference line (dashed, faint ink, never a series color).
export const axisProps = { tickLine: false, axisLine: false, tickMargin: 8 } as const;
export const REF_STROKE = "hsl(var(--muted-foreground))";
export const MUTED_FILL = "hsl(var(--muted-foreground) / 0.45)";
export const GRID = { vertical: false, strokeDasharray: "2 4" } as const;
// Legend: color square; text in secondary ink.
export const legendProps = {
  iconType: "square" as const, iconSize: 8, wrapperStyle: { fontSize: 12, paddingTop: 8 },
  formatter: (value: string) => <span style={{ color: "hsl(var(--subtle))" }}>{value}</span>,
};

// ---- Signature: data gaps are hatched ("no data"), never shown as zero or as a continuous line. ----

export const GAP_FILL = "url(#dos-gap)";

// A single hidden <svg> with the pattern; charts reference it by url(#dos-gap). Mounted once in App.
export function GapPatternDefs() {
  return (
    <svg width="0" height="0" aria-hidden="true" style={{ position: "absolute" }}>
      <defs>
        <pattern id="dos-gap" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <line x1="0" y1="0" x2="0" y2="5" stroke="hsl(var(--gap))" strokeWidth="1" strokeOpacity="0.45" />
        </pattern>
      </defs>
    </svg>
  );
}

/** Legend swatch for the gap. */
export function GapSwatch({ label = "no data" }: { label?: string }) {
  return (
    <span className="inline-flex items-center gap-2 text-xs text-muted-foreground">
      <span className="gap-hatch h-2.5 w-3 rounded-[2px] border border-border" />{label}
    </span>
  );
}
