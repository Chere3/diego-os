import { Info } from "lucide-react";
import { Freshness, StaleBanner } from "@/components/agents/Panel";
import { Limits } from "@/components/agents/Limits";
import { Sources } from "@/components/agents/Sources";
import { Breakdown, Models, Sessions } from "@/components/agents/Tables";
import { DailyChart, Forecast, Headline, Heatmap, Hourly } from "@/components/agents/Usage";
import { PageHeader, Section } from "@/components/widgets";
import { useKey } from "@/lib/agents";
import { str } from "@/lib/data";

// Agentic usage: the limit windows of each provider, who is using the quota, and the analytics over Claude Code, Codex,
// Antigravity and Hermes. Owner only (the family door answers 404 for every `usage_*` key). Every reading is its own
// live key; a key that fails is a labeled gap in its own card and never takes the page down.

const FALLBACK_NOTE = "API-equivalent: what these tokens would cost at API list prices. Subscriptions are flat; this is not a bill.";

const sentence = (s: string) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : s);

export function Agents({ onAuthError }: { onAuthError: () => void }) {
  const status = useKey("usage_status", onAuthError);
  const daily = useKey("usage_daily", onAuthError);
  const dailyModels = useKey("usage_daily_models", onAuthError);
  const forecast = useKey("usage_forecast", onAuthError);
  const heatmap = useKey("usage_heatmap", onAuthError);
  const hourly = useKey("usage_hourly", onAuthError);
  const models = useKey("usage_models", onAuthError);
  const byProject = useKey("usage_by_project", onAuthError);
  const bySurface = useKey("usage_by_surface", onAuthError);
  const sessions = useKey("usage_sessions", onAuthError);

  const note = (status.kind === "data" ? str(status.data.pricing) : null) ?? (forecast.kind === "data" ? str(forecast.data.note) : null) ?? FALLBACK_NOTE;
  const head = status.kind === "data" ? status.data : null;
  return (
    <>
      <PageHeader title="Agents" subtitle="Quota windows and usage across Claude Code, Codex, Antigravity and Hermes." actions={<Freshness data={head} />} />
      <StaleBanner data={head} what="usage" />
      <p className="-mt-4 mb-8 flex max-w-[80ch] items-start gap-2 text-[13px] leading-5 text-muted-foreground">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
        <span><span className="text-subtle">Every cost on this page is API-equivalent value.</span> {sentence(note.replace(/^API-equivalent:\s*/i, ""))}</span>
      </p>

      <Headline status={status} forecast={forecast} surface={bySurface} />

      <Section title="Limits" subtitle="Used share of each quota window. The tick marks where an even pace would be; hatching is the projection to the reset." />
      <Limits status={status} />

      <div className="mt-8 grid gap-4">
        <Sources status={status} />
      </div>

      <Section title="Usage over time" />
      <div className="grid gap-4 xl:grid-cols-3">
        <div className="min-w-0 xl:col-span-2"><DailyChart byProvider={daily} byModel={dailyModels} /></div>
        <Forecast read={forecast} />
        <Heatmap read={heatmap} />
        <Hourly read={hourly} />
      </div>

      <Section title="Breakdowns" />
      <div className="grid gap-4">
        <Models read={models} />
        <div className="grid gap-4 lg:grid-cols-2">
          <Breakdown kind="project" read={byProject} title="By project" description="Last 30 days, API-equivalent. Where the work happened, by working folder." />
          <Breakdown kind="surface" read={bySurface} title="By surface" description="Last 30 days, API-equivalent. Where the usage came from: T3 Code, CLI, cron, WhatsApp and so on." />
        </div>
        <Sessions read={sessions} />
      </div>
    </>
  );
}
