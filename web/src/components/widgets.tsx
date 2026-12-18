import type { LucideIcon } from "lucide-react";
import type * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { STATUS_ES } from "@/lib/format";
import { cn } from "@/lib/utils";

export function Kpi({ title, icon: Icon, value, unit, hint, children, className, tone = "1" }: {
  title: string; icon: LucideIcon; value: React.ReactNode; unit?: string; hint?: React.ReactNode;
  children?: React.ReactNode; className?: string; tone?: "1" | "2" | "3" | "4" | "5";
}) {
  return (
    <Card className={cn("relative overflow-hidden", className)}>
      <div className={`pointer-events-none absolute -right-10 -top-10 h-32 w-32 rounded-full bg-chart-${tone}/10 blur-2xl`} />
      <CardHeader className="flex-row items-center justify-between space-y-0">
        <CardTitle>{title}</CardTitle>
        <span className={`grid h-8 w-8 place-items-center rounded-xl bg-chart-${tone}/15 text-chart-${tone}`}><Icon className="h-4 w-4" /></span>
      </CardHeader>
      <CardContent>
        <div className="flex items-baseline gap-1.5">
          <span className="text-3xl font-semibold tracking-tight tabular">{value}</span>
          {unit ? <span className="text-sm text-muted-foreground">{unit}</span> : null}
        </div>
        {hint ? <div className="mt-1 text-xs text-muted-foreground">{hint}</div> : null}
        {children}
      </CardContent>
    </Card>
  );
}

// Anillo de progreso hacia una meta (no es un puntaje: es una sola métrica contra su meta).
export function Ring({ value, goal, size = 64, tone = "1" }: { value: number | null; goal: number; size?: number; tone?: string }) {
  const r = (size - 8) / 2, c = 2 * Math.PI * r;
  const pct = value === null ? 0 : Math.min(value / goal, 1);
  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="shrink-0 -rotate-90">
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="hsl(var(--muted))" strokeWidth={7} />
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={`hsl(var(--chart-${tone}))`} strokeWidth={7}
        strokeLinecap="round" strokeDasharray={`${c * pct} ${c}`} />
    </svg>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const variant = status === "ok" ? "ok" : status === "failed" ? "bad" : status === "disabled" ? "outline" : "warn";
  return (
    <Badge variant={variant}>
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {STATUS_ES[status] ?? status}
    </Badge>
  );
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <div className="grid place-items-center rounded-xl border border-dashed py-10 text-center text-sm text-muted-foreground">{children}</div>;
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {subtitle ? <p className="mt-1 text-sm text-muted-foreground">{subtitle}</p> : null}
      </div>
      {actions}
    </div>
  );
}

export function Loading() {
  return (
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
      {Array.from({ length: 8 }).map((_, i) => <div key={i} className="h-36 animate-pulse rounded-2xl bg-muted/60" />)}
    </div>
  );
}

export function ErrorBox({ message }: { message: string }) {
  return <Card className="border-bad/30 p-5 text-sm text-bad">No se pudo cargar: {message}</Card>;
}

// Texto de la tarjeta mensual → lista legible, con la acción destacada.
export function MonthlyCardView({ text, hideTitle = false }: { text: string; hideTitle?: boolean }) {
  const lines = text.split("\n").filter(Boolean);
  const [title, ...rest] = lines;
  const bullets = rest.filter((l) => l.startsWith("• "));
  const action = rest.find((l) => l.startsWith("Una acción para el mes:"));
  const note = rest.find((l) => l.startsWith("("));
  return (
    <div className="space-y-3">
      {hideTitle ? null : <div className="text-sm font-medium">{title}</div>}
      <ul className="space-y-1.5 text-sm text-muted-foreground">
        {bullets.map((b) => <li key={b} className="leading-snug">{b.slice(2)}</li>)}
      </ul>
      {action ? (
        <div className="rounded-xl border border-chart-2/30 bg-chart-2/10 p-3 text-sm">
          <div className="text-xs font-medium uppercase tracking-wide text-chart-2">Una acción para el mes</div>
          <div className="mt-1">{action.replace("Una acción para el mes: ", "")}</div>
        </div>
      ) : null}
      {note ? <div className="text-xs text-muted-foreground">{note}</div> : null}
    </div>
  );
}
