import { GitBranch } from "lucide-react";
import type { ReactNode } from "react";
import { useNow, ago, arrObj, errorText, type Read, secToMs, span, text, tok } from "@/lib/agents";
import { num, obj, type Obj, str } from "@/lib/data";
import { cn } from "@/lib/utils";
import { INK, WARN, BAD } from "@/components/ui/chart-tokens";
import { Empty } from "@/components/widgets";
import { Chip, Panel } from "@/components/agents/Panel";

// T3 Code threads (the agents' workbench): what is running, what is waiting for you, what failed, and the scheduled
// tasks. Thread titles are untrusted text: plain text, cut short, never markup.

const ACTIVE = new Set(["running", "queued", "starting"]);

interface Thread {
  id: string; title: string; project: string; model: string | null; branch: string | null; status: string; parent: boolean;
  updated: number | null; used: number | null; max: number | null; failed30: number | null; runs30: number | null;
}

function parseThreads(d: Obj): Thread[] {
  return arrObj(d.threads).flatMap((t): Thread[] => {
    const id = str(t.id);
    if (!id || t.archived === true) return [];
    const ctx = obj(t.context);
    return [{
      id: text(id, 16), title: text(t.title, 90) || "Untitled thread", project: text(t.project, 40) || "unknown", model: str(t.model) ? text(t.model, 32) : null,
      branch: str(t.branch) ? text(t.branch, 50) : null, status: text(t.status, 20) || "idle", parent: t.parent === true,
      updated: secToMs(t.updated), used: ctx ? num(ctx.used) : null, max: ctx ? num(ctx.max) : null, failed30: num(t.runs_failed_30d), runs30: num(t.runs_30d),
    }];
  });
}

function Context({ used, max }: { used: number; max: number }) {
  if (!max) return null;
  const pct = Math.min(100, (used / max) * 100);
  const color = pct >= 90 ? BAD : pct >= 75 ? WARN : INK;
  return (
    <div className="w-52 shrink-0" title={`Context window: ${used.toLocaleString("en-US")} of ${max.toLocaleString("en-US")} tokens`}>
      <div className="flex justify-between font-mono text-[11px] leading-4 text-muted-foreground tabular"><span>context</span><span>{tok(used)} / {tok(max)} · {Math.round(pct)}%</span></div>
      <div className="mt-0.5 h-1 rounded-[2px] bg-raised" role="meter" aria-label={`Context use ${Math.round(pct)}%`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(pct)}>
        <div className="h-full rounded-[2px]" style={{ width: `${pct}%`, background: color }} />
      </div>
    </div>
  );
}

function Row({ t, now, tone }: { t: Thread; now: number; tone?: "ink" | "bad" }) {
  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-1.5 py-2.5">
      <div className="min-w-0 flex-1 basis-60">
        <div className="flex items-center gap-2 text-[13px] leading-5">
          <span className={cn("h-1.5 w-1.5 shrink-0 rounded-full", tone === "ink" ? "bg-ink" : tone === "bad" ? "bg-bad" : "bg-muted-foreground/50")} aria-hidden="true" />
          <span className="truncate" title={t.title}>{t.title}</span>
          {t.parent ? <Chip title="Started by another agent thread">subagent</Chip> : null}
        </div>
        <div className="mt-0.5 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 pl-3.5 text-xs leading-4 text-muted-foreground">
          <span className="font-mono">{t.project}</span>
          {t.model ? <span className="font-mono">{t.model}</span> : null}
          {t.branch ? <span className="inline-flex min-w-0 items-center gap-1 font-mono"><GitBranch className="h-3 w-3 shrink-0" strokeWidth={1.75} aria-hidden="true" /><span className="truncate">{t.branch}</span></span> : null}
          {t.updated !== null ? <span className="tabular">updated {ago(t.updated, now)}</span> : null}
          {t.failed30 ? <span className="text-bad tabular">{t.failed30} failed {t.failed30 === 1 ? "run" : "runs"} in 30 d</span> : null}
        </div>
      </div>
      {t.used !== null && t.max !== null ? <Context used={t.used} max={t.max} /> : null}
    </li>
  );
}

function Group({ title, count, children }: { title: string; count: number; children: ReactNode }) {
  return (
    <section className="mt-5 first:mt-0">
      <h4 className="mb-1 flex items-center gap-2 text-xs font-medium text-muted-foreground">{title}<span className="font-mono tabular">{count}</span></h4>
      {children}
    </section>
  );
}

const taskTone = (s: string | null) => (s === "failed" || s === "error" ? "bad" : s === "succeeded" || s === "completed" ? "ok" : "default") as "bad" | "ok" | "default";

export function Threads({ read }: { read: Read }) {
  const now = useNow(30_000);
  return (
    <Panel title="T3 Code threads" read={read}
      description={read.kind === "data" && num(read.data.threads_total) !== null ? `${num(read.data.running) ?? "—"} running · ${num(read.data.threads_total)} threads in 30 days` : "The agents' workbench"}>
      {(d) => {
        const status = str(d.status);
        if (status && status !== "ok") return <Empty>{errorText(status)}</Empty>;
        const threads = parseThreads(d);
        const waiting = arrObj(d.waiting_for_you).map((w) => {
          const id = str(w.thread) ?? "";
          const match = threads.find((t) => id !== "" && (t.id === id || id.startsWith(t.id)));
          return { title: match?.title ?? null, project: text(w.project, 40) || "unknown", kind: text(w.kind, 24) || "request", since: secToMs(w.since) };
        });
        const running = threads.filter((t) => ACTIVE.has(t.status));
        const failed = threads.filter((t) => t.status === "failed");
        const rest = threads.filter((t) => !ACTIVE.has(t.status) && t.status !== "failed");
        const recent = [...rest.filter((t) => !t.parent), ...rest.filter((t) => t.parent)].slice(0, 6);
        const scheduled = arrObj(d.scheduled).flatMap((s) => (str(s.title) ? [{
          title: text(s.title, 80), kind: str(s.kind) ? text(s.kind, 16) : null, enabled: s.enabled !== false, project: str(s.project) ? text(s.project, 40) : null,
          last: secToMs(s.last_run), next: secToMs(s.next_run), lastStatus: str(s.last_status) ? text(s.last_status, 20) : null, runs: num(s.runs),
        }] : []));
        return (
          <div>
            <Group title="Waiting for you" count={waiting.length}>
              {waiting.length ? (
                <ul className="divide-y rounded-md border border-warn/50 bg-warn/5 px-3">{waiting.map((w, i) => (
                  <li key={i} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5 text-[13px] leading-5">
                    <Chip tone="warn">{w.kind}</Chip>
                    <span className="min-w-0 flex-1 truncate">{w.title ?? "A thread"} <span className="font-mono text-xs text-muted-foreground">{w.project}</span></span>
                    {w.since !== null ? <span className="text-xs text-muted-foreground tabular">waiting {span((now - w.since) / 1000)}</span> : null}
                  </li>
                ))}</ul>
              ) : <p className="text-[13px] text-muted-foreground">Nothing is waiting for an answer from you.</p>}
            </Group>
            <Group title="Running" count={running.length}>
              {running.length ? <ul className="divide-y">{running.map((t, i) => <Row key={`${t.id}-${i}`} t={t} now={now} tone="ink" />)}</ul>
                : <p className="text-[13px] text-muted-foreground">No agent is running.</p>}
            </Group>
            {failed.length ? <Group title="Failed" count={failed.length}><ul className="divide-y">{failed.map((t, i) => <Row key={`${t.id}-${i}`} t={t} now={now} tone="bad" />)}</ul></Group> : null}
            {recent.length ? <Group title="Recent" count={rest.length}><ul className="divide-y">{recent.map((t, i) => <Row key={`${t.id}-${i}`} t={t} now={now} />)}</ul></Group> : null}
            <Group title="Scheduled tasks" count={scheduled.length}>
              {scheduled.length ? (
                <ul className="divide-y">{scheduled.map((s, i) => (
                  <li key={i} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2 text-[13px] leading-5">
                    <span className="min-w-0 flex-1 basis-56 truncate" title={s.title}>{s.title}</span>
                    {s.kind ? <Chip>{s.kind}</Chip> : null}
                    {!s.enabled ? <Chip tone="warn">paused</Chip> : null}
                    <span className="text-xs text-muted-foreground tabular">
                      {s.last !== null ? <>ran {ago(s.last, now)}{s.lastStatus ? <> · <span className={cn(taskTone(s.lastStatus) === "bad" && "text-bad")}>{s.lastStatus}</span></> : null}</> : "never ran"}
                      {s.next !== null && s.next > now ? ` · next in ${span((s.next - now) / 1000)}` : ""}
                    </span>
                  </li>
                ))}</ul>
              ) : <p className="text-[13px] text-muted-foreground">No scheduled tasks.</p>}
            </Group>
          </div>
        );
      }}
    </Panel>
  );
}
