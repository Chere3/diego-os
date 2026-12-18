import { BookOpen, Laptop, PlugZap } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ErrorBox, Loading, PageHeader, StatusBadge } from "@/components/widgets";
import { type Events, type Source, useApi } from "@/lib/api";
import { fmtDateTime, fmtDay } from "@/lib/format";

export function Aprendizaje({ onAuthError }: { onAuthError: () => void }) {
  const sources = useApi<{ sources: Source[] }>("sources", onAuthError);
  const events = useApi<Events>("events?domain=aprendizaje&limit=500", onAuthError);
  const header = <PageHeader title="Aprendizaje" subtitle="Tenaz: repaso, exámenes y bandas." />;
  if (sources.error || events.error) return <>{header}<ErrorBox message={(sources.error || events.error)!} /></>;
  if (!sources.data || !events.data) return <>{header}<Loading /></>;
  const tenaz = sources.data.sources.find((s) => s.source === "tenaz");

  if (!events.data.events.length) {
    return (
      <>
        {header}
        <Card className="overflow-hidden">
          <div className="grid gap-6 p-8 md:grid-cols-[1fr_260px] md:items-center">
            <div>
              <div className="mb-3 flex items-center gap-2">{tenaz ? <StatusBadge status={tenaz.status} /> : null}</div>
              <h2 className="text-xl font-semibold tracking-tight">Tenaz todavía no está conectado</h2>
              <p className="mt-2 max-w-prose text-sm text-muted-foreground">
                En cuanto la Mac empiece a mandar su exportación horaria (solo lectura, sin texto de tus respuestas ni de tus tarjetas),
                aquí verás tu repaso por día, los exámenes y la evolución de bandas, y la vista Sueño × Tenaz se completa sola.
              </p>
              <ol className="mt-4 space-y-2 text-sm">
                <li className="flex gap-2"><Laptop className="mt-0.5 h-4 w-4 text-chart-1" />Corre el prompt de exportación en el repo de Tenaz.</li>
                <li className="flex gap-2"><PlugZap className="mt-0.5 h-4 w-4 text-chart-1" />Pasa la llave pública SSH del exportador para habilitar su única entrada (G7).</li>
              </ol>
            </div>
            <div className="grid aspect-square place-items-center rounded-3xl bg-gradient-to-br from-chart-1/20 via-chart-3/10 to-transparent">
              <BookOpen className="h-16 w-16 text-chart-1" />
            </div>
          </div>
        </Card>
      </>
    );
  }

  const byType = new Map<string, number>();
  for (const e of events.data.events) byType.set(e.type, (byType.get(e.type) ?? 0) + 1);
  return (
    <>
      {header}
      <div className="grid gap-4 md:grid-cols-3">
        <Card><CardHeader><CardTitle>Estado</CardTitle><CardDescription>Última corrida {fmtDateTime(tenaz?.last_success_at)}</CardDescription></CardHeader>
          <CardContent>{tenaz ? <StatusBadge status={tenaz.status} /> : null}<div className="mt-2 text-xs text-muted-foreground">Último dato {fmtDay(tenaz?.last_event_ts)}</div></CardContent></Card>
        <Card className="md:col-span-2"><CardHeader><CardTitle>Eventos recientes por tipo</CardTitle></CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 sm:grid-cols-3">
            {[...byType.entries()].map(([t, n]) => (
              <div key={t} className="rounded-xl bg-muted/50 p-3"><div className="text-xs text-muted-foreground">{t}</div><div className="text-lg font-semibold tabular">{n}</div></div>
            ))}
          </CardContent></Card>
      </div>
    </>
  );
}
