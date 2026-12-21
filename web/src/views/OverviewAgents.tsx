import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty } from "@/components/widgets";
import { WindowGauge } from "@/components/agents/Limits";
import { Chip } from "@/components/agents/Panel";
import { arrObj, parseProviders, type Read, statusGap, text, usd, useNow } from "@/lib/agents";
import { num, obj, str } from "@/lib/data";
import { cn } from "@/lib/utils";

// Overview card for Agents (Diego only): the Claude session and weekly windows, and the top three things that need
// him in his projects. Drawn only once the usage snapshot answered (data, or the collector's own error word): for the
// family door the keys answer 404 and the Overview does not draw it at all.

const SEV = { high: ["High", "text-bad"], medium: ["Medium", "text-warn"], low: ["Low", "text-muted-foreground"] } as const;

export function AgentsCard({ status, attention, wide, className }: { status: Read; attention: Read; wide?: boolean; className?: string }) {
  const now = useNow(30_000);
  const claude = status.kind === "data" ? parseProviders(status.data).find((p) => p.id === "claude") ?? null : null;
  const windows = claude ? claude.windows.filter((w) => w.id === "session" || w.id === "weekly") : [];
  const gap = claude && claude.status !== "ok" ? statusGap("claude", claude.status) : null;
  const today = status.kind === "data" ? Object.values(obj(status.data.today_cost) ?? {}).map(num).filter((v): v is number => v !== null) : [];
  const items = attention.kind === "data" ? arrObj(attention.data.items).slice(0, 3) : [];
  const total = attention.kind === "data" ? num(attention.data.count) : null;
  return (
    <Card className={cn("min-w-0", className)}>
      <CardHeader>
        <CardTitle>Agents</CardTitle>
        <CardDescription>
          {status.kind === "data" ? <>Claude quota{claude?.plan ? ` · ${claude.plan.charAt(0).toUpperCase()}${claude.plan.slice(1)}` : ""}{today.length ? ` · ${usd(today.reduce((a, v) => a + v, 0))} API-equivalent today` : ""}</>
            : "Claude quota and what needs you"}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className={cn("grid gap-x-8 gap-y-6", wide && "md:grid-cols-2")}>
          <div className="min-w-0">
            {status.kind !== "data" ? <Empty>{status.kind === "error" ? "No usage snapshot yet" : "Loading"}</Empty>
              : gap ? <Empty>{gap.title}: {gap.hint}</Empty>
              : windows.length ? <div className="space-y-4">{windows.map((w) => <WindowGauge key={w.id} w={w} now={now} />)}</div>
              : <Empty>No Claude limit windows reported</Empty>}
          </div>
          <div className="min-w-0">
            <div className="mb-1 text-xs font-medium text-muted-foreground">Needs you{total !== null ? ` · ${total}` : ""}</div>
            {attention.kind !== "data" ? <p className="text-[13px] text-muted-foreground">{attention.kind === "loading" ? "Loading" : "Not available right now."}</p>
              : items.length ? (
                <ul className="divide-y">{items.map((i, n) => {
                  const sev = SEV[(str(i.severity) as keyof typeof SEV) in SEV ? (str(i.severity) as keyof typeof SEV) : "low"];
                  return (
                    <li key={n} className="py-2 text-[13px] leading-5">
                      <div className="flex items-center gap-2"><span className={cn("text-xs font-medium", sev[1])}>{sev[0]}</span>{str(i.project) ? <Chip className="max-w-full truncate font-mono">{text(i.project, 32)}</Chip> : null}</div>
                      <div className="text-subtle">{text(i.text, 110)}</div>
                    </li>
                  );
                })}</ul>
              ) : <p className="text-[13px] text-muted-foreground">Nothing needs you right now.</p>}
          </div>
        </div>
        <div className="mt-4 flex flex-wrap gap-x-5 gap-y-1 text-xs">
          <a href="#/agents" className="text-subtle underline-offset-2 hover:underline">Open Agents</a>
          <a href="#/projects" className="text-subtle underline-offset-2 hover:underline">Open Projects</a>
        </div>
      </CardContent>
    </Card>
  );
}
