import { AlertTriangle, ArrowDown, ArrowUp, Bot, Check, GitBranch, GitPullRequest, Info, X } from "lucide-react";
import { useMemo, useState } from "react";
import { Chip, Panel, Segmented, Toggle } from "@/components/agents/Panel";
import { Card } from "@/components/ui/card";
import { INK, STEPS } from "@/components/ui/chart-tokens";
import { Empty } from "@/components/widgets";
import { arrObj, type Read, span, text, usd } from "@/lib/agents";
import { num, obj, type Obj, str } from "@/lib/data";
import { daysAgo, fmtDay } from "@/lib/format";
import { cn } from "@/lib/utils";

// Attention list and the project cards. A card shows only what the collector sent: no PRs field means "not on
// GitHub", not "0 PRs"; no cost means no attributed agent usage, shown as a dash.

// ---- attention ----
const SEVERITY = {
  high: { label: "High", cls: "text-bad", icon: AlertTriangle },
  medium: { label: "Medium", cls: "text-warn", icon: AlertTriangle },
  low: { label: "Low", cls: "text-muted-foreground", icon: Info },
} as const;
const sevOf = (s: string | null) => (s === "high" || s === "medium" || s === "low" ? SEVERITY[s] : SEVERITY.low);

export function AttentionList({ read }: { read: Read }) {
  return (
    <Panel title="Needs you" read={read} description={read.kind === "data" ? attentionSummary(read.data) : "Most urgent first"}>
      {(d) => {
        const items = arrObj(d.items).flatMap((i) => {
          const body = str(i.text);
          return body ? [{ sev: sevOf(str(i.severity)), kind: text(i.kind, 30).replace(/_/g, " ").replace(/\bci\b/i, "CI").replace(/\bpr\b/i, "PR"), project: str(i.project) ? text(i.project, 40) : null, text: text(body, 200) }] : [];
        });
        if (!items.length) return <Empty>Nothing needs you right now</Empty>;
        return (
          <ul className="divide-y">
            {items.map((i, n) => (
              <li key={n} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5 text-[13px] leading-5">
                <span className={cn("inline-flex w-[4.5rem] shrink-0 items-center gap-1.5 text-xs font-medium", i.sev.cls)}>
                  <i.sev.icon className="h-3.5 w-3.5" strokeWidth={1.75} aria-hidden="true" />{i.sev.label}
                </span>
                {i.project ? <Chip className="font-mono">{i.project}</Chip> : null}
                <span className="min-w-0 flex-1 basis-64 text-subtle">{i.text}</span>
                <span className="shrink-0 text-xs text-muted-foreground first-letter:uppercase">{i.kind}</span>
              </li>
            ))}
          </ul>
        );
      }}
    </Panel>
  );
}
const attentionSummary = (d: Obj) => {
  const items = arrObj(d.items);
  const by = (s: string) => items.filter((i) => i.severity === s).length;
  return items.length ? `${items.length} ${items.length === 1 ? "item" : "items"} · ${by("high")} high, ${by("medium")} medium, ${by("low")} low` : "Most urgent first";
};

// ---- project cards ----
export interface Project {
  name: string; kind: string; owned: boolean; branch: string | null; dirty: boolean | null; changed: number | null; untracked: number | null;
  ahead: number | null; behind: number | null; worktrees: number | null; lastCommitDays: number | null; commits30: number | null;
  github: string | null; openPrs: number | null; issues: number | null; ci: string | null; threads: number | null; threads7: number | null;
  running: number | null; cost7: number | null; cost30: number | null; costByDay: Record<string, number> | null;
}

function dayCosts(v: unknown): Record<string, number> | null {
  const o = obj(v);
  if (!o) return null;
  const out: Record<string, number> = {};
  for (const [k, c] of Object.entries(o)) if (/^\d{4}-\d{2}-\d{2}$/.test(k) && num(c) !== null) out[k] = num(c) as number;
  return out;
}

export function parseProjects(d: Obj): Project[] {
  return arrObj(d.projects).flatMap((p): Project[] => {
    const name = str(p.name);
    if (!name) return [];
    const bool = (v: unknown) => (typeof v === "boolean" ? v : null);
    return [{
      name: text(name, 48), kind: str(p.kind) ?? "repo", owned: p.owned !== false, branch: str(p.branch) ? text(p.branch, 60) : null, dirty: bool(p.dirty),
      changed: num(p.changed), untracked: num(p.untracked), ahead: num(p.ahead), behind: num(p.behind), worktrees: num(p.worktrees),
      lastCommitDays: num(p.last_commit_days), commits30: num(p.commits_30d), github: str(p.github) ? text(p.github, 80) : null, openPrs: num(p.open_prs),
      issues: num(p.issues_open), ci: str(p.ci) ? text(p.ci, 20) : null, threads: num(p.threads), threads7: num(p.threads_7d), running: num(p.running),
      cost7: num(p.agent_cost_7d), cost30: num(p.agent_cost_30d), costByDay: dayCosts(p.agent_cost_by_day),
    }];
  });
}

const ageText = (days: number) => (days * 86400 < 60 ? "just now" : `${span(days * 86400)} ago`);

function CiChip({ ci, hasGithub }: { ci: string | null; hasGithub: boolean }) {
  if (!hasGithub) return null;
  if (ci === "success") return <Chip tone="ok" title="CI on the default branch"><Check className="h-3 w-3" strokeWidth={2} aria-hidden="true" />CI passing</Chip>;
  if (ci === "failure") return <Chip tone="bad" title="CI on the default branch"><X className="h-3 w-3" strokeWidth={2} aria-hidden="true" />CI failing</Chip>;
  if (ci) return <Chip tone="warn" title="CI on the default branch">CI {ci.replace(/_/g, " ")}</Chip>;
  return <Chip className="text-muted-foreground" title="No workflow runs found on the default branch">no CI</Chip>;
}

/** 30 daily bars of agent usage; a day the collector has no entry for is no usage (an empty slot). The last 7 are in ink. */
function Spark({ byDay, cost7, cost30 }: { byDay: Record<string, number>; cost7: number | null; cost30: number | null }) {
  const days = Array.from({ length: 30 }, (_, i) => daysAgo(29 - i));
  const max = Math.max(0.01, ...days.map((d) => byDay[d] ?? 0));
  const total = days.reduce((a, d) => a + (byDay[d] ?? 0), 0);
  return (
    <div className="mt-1.5 flex h-6 items-end gap-px" role="img" aria-label={`Agent usage per day, last 30 days: ${usd(total)} in total${cost7 !== null ? `, ${usd(cost7)} in the last 7` : ""}${cost30 !== null ? ` (${usd(cost30)} reported over 30)` : ""}`}>
      {days.map((d, i) => {
        const v = byDay[d];
        return <span key={d} title={`${fmtDay(d)} · ${v === undefined ? "no usage" : usd(v)}`} className="flex h-full min-w-0 flex-1 items-end">
          {v === undefined ? <span className="h-px w-full bg-border" /> : <span className="w-full rounded-t-[1px]" style={{ height: `${Math.max(6, (v / max) * 100)}%`, background: i >= 23 ? INK : STEPS[2] }} />}
        </span>;
      })}
    </div>
  );
}

function ProjectCard({ p, max30 }: { p: Project; max30: number }) {
  const repo = p.kind === "repo";
  const dirtyBits = [p.changed ? `${p.changed} changed` : null, p.untracked ? `${p.untracked} untracked` : null].filter(Boolean).join(", ");
  return (
    <Card className={cn("flex min-w-0 flex-col gap-3 p-4", !p.owned && "border-dashed bg-card/60 opacity-75")}>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="truncate text-sm font-medium leading-5" title={p.name}>{p.name}</h3>
          {p.branch ? <div className="mt-0.5 flex items-center gap-1 font-mono text-xs leading-4 text-muted-foreground"><GitBranch className="h-3 w-3 shrink-0" strokeWidth={1.75} aria-hidden="true" /><span className="truncate" title={p.branch}>{p.branch}</span></div>
            : <div className="mt-0.5 text-xs leading-4 text-muted-foreground">{repo ? "No branch reported" : "Workspace, no git"}</div>}
        </div>
        <div className="flex shrink-0 flex-col items-end gap-1">
          {!p.owned ? <Chip title="A clone of somebody else's repo: not your work, so it raises no attention items">third-party</Chip> : null}
          {!repo ? <Chip>workspace</Chip> : null}
        </div>
      </div>

      {repo || p.dirty !== null ? (
        <div className="flex flex-wrap items-center gap-1.5">
          {p.dirty === true ? <Chip tone="warn" title="Uncommitted changes">dirty{dirtyBits ? ` · ${dirtyBits}` : ""}</Chip> : p.dirty === false ? <Chip>clean</Chip> : null}
          {p.ahead ? <Chip title="Commits not pushed to the upstream"><ArrowUp className="h-3 w-3" strokeWidth={2} aria-hidden="true" />{p.ahead} ahead</Chip> : null}
          {p.behind ? <Chip tone={p.behind >= 20 ? "warn" : "default"} title="Commits the upstream has that this clone does not"><ArrowDown className="h-3 w-3" strokeWidth={2} aria-hidden="true" />{p.behind} behind</Chip> : null}
          {p.lastCommitDays !== null ? <span className="text-xs text-muted-foreground tabular" title="Last commit">commit {ageText(p.lastCommitDays)}</span>
            : repo ? <span className="text-xs text-muted-foreground">no commits yet</span> : null}
        </div>
      ) : null}

      {p.github ? (
        <div className="flex flex-wrap items-center gap-1.5">
          <Chip tone={p.openPrs ? "ink" : "default"} title={`${p.github}`}><GitPullRequest className="h-3 w-3" strokeWidth={1.75} aria-hidden="true" />
            {p.openPrs === null ? "PRs unknown" : p.openPrs === 0 ? "no open PRs" : `${p.openPrs} open ${p.openPrs === 1 ? "PR" : "PRs"}`}</Chip>
          <CiChip ci={p.ci} hasGithub />
          {p.issues ? <span className="text-xs text-muted-foreground tabular">{p.issues} {p.issues === 1 ? "issue" : "issues"}</span> : null}
        </div>
      ) : null}

      {p.running !== null || p.threads7 !== null ? (
        <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
          {p.running ? <Chip tone="ink"><Bot className="h-3 w-3" strokeWidth={1.75} aria-hidden="true" />{p.running} running</Chip> : null}
          {p.threads7 !== null ? <span className="tabular">{p.threads7} {p.threads7 === 1 ? "thread" : "threads"} this week</span> : null}
          {p.commits30 ? <span className="tabular">· {p.commits30} commits in 30 d</span> : null}
        </div>
      ) : null}

      <div className="mt-auto pt-1">
        <div className="flex items-baseline justify-between gap-2 text-xs text-muted-foreground">
          <span title="API-equivalent value of agent usage attributed to this project">Agent usage</span>
          <span className="font-mono tabular"><span className="text-foreground">{usd(p.cost7)}</span> 7 d · {usd(p.cost30)} 30 d</span>
        </div>
        {p.costByDay !== null && p.costByDay && Object.keys(p.costByDay).length ? <Spark byDay={p.costByDay} cost7={p.cost7} cost30={p.cost30} /> : (
          <div className="relative mt-1.5 h-1 rounded-[2px] bg-raised" role="img"
            aria-label={p.cost30 === null ? "No agent usage attributed" : `Agent usage: ${usd(p.cost7)} in 7 days, ${usd(p.cost30)} in 30 days`}>
            {p.cost30 !== null && max30 > 0 ? <>
              <div className="absolute inset-y-0 left-0 rounded-[2px]" style={{ width: `${Math.max(1, (p.cost30 / max30) * 100)}%`, background: STEPS[2] }} />
              {p.cost7 !== null ? <div className="absolute inset-y-0 left-0 rounded-[2px]" style={{ width: `${Math.max(1, (Math.min(p.cost7, p.cost30) / max30) * 100)}%`, background: INK }} /> : null}
            </> : <div className="gap-hatch h-full" />}
          </div>
        )}
      </div>
    </Card>
  );
}

type Sort = "busiest" | "recent" | "cost" | "name";

export function ProjectCards({ read }: { read: Read }) {
  const [sort, setSort] = useState<Sort>("busiest");
  const [dirty, setDirty] = useState(false);
  const [prs, setPrs] = useState(false);
  const [mine, setMine] = useState(false);
  const [running, setRunning] = useState(false);
  const all = useMemo(() => (read.kind === "data" ? parseProjects(read.data) : []), [read]);
  const shown = useMemo(() => {
    const list = all.filter((p) => (!dirty || p.dirty === true) && (!prs || (p.openPrs ?? 0) > 0) && (!mine || p.owned) && (!running || (p.running ?? 0) > 0));
    const nullsLast = (a: number | null, b: number | null, dir: 1 | -1) => (a === null ? 1 : b === null ? -1 : (a - b) * dir);
    if (sort === "recent") return [...list].sort((a, b) => nullsLast(a.lastCommitDays, b.lastCommitDays, 1));
    if (sort === "cost") return [...list].sort((a, b) => nullsLast(a.cost30, b.cost30, -1));
    if (sort === "name") return [...list].sort((a, b) => a.name.localeCompare(b.name));
    return list;                    // the collector already sorts by activity: agent spend, running threads, recency
  }, [all, sort, dirty, prs, mine, running]);
  const max30 = Math.max(0, ...all.map((p) => p.cost30 ?? 0));
  return (
    <Panel title="Projects" read={read}
      description={all.length ? `${shown.length} of ${all.length} · local repos and workspaces, with their GitHub and T3 Code state` : "Local repos and workspaces"}>
      {() => (
        <div>
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <Segmented label="Sort by" value={sort} onChange={setSort}
              options={[{ value: "busiest", label: "Busiest" }, { value: "recent", label: "Last commit" }, { value: "cost", label: "Agent cost" }, { value: "name", label: "Name" }]} />
            <span className="mx-1 hidden h-5 w-px bg-border sm:block" aria-hidden="true" />
            <Toggle pressed={dirty} onClick={() => setDirty((v) => !v)}>Dirty</Toggle>
            <Toggle pressed={prs} onClick={() => setPrs((v) => !v)}>Has PRs</Toggle>
            <Toggle pressed={running} onClick={() => setRunning((v) => !v)}>Running agents</Toggle>
            <Toggle pressed={mine} onClick={() => setMine((v) => !v)}>Hide third-party</Toggle>
          </div>
          {shown.length ? (
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
              {shown.map((p) => <ProjectCard key={p.name} p={p} max30={max30} />)}
            </div>
          ) : <Empty>{all.length ? "No project matches these filters" : "No projects in the snapshot"}</Empty>}
          <p className="mt-3 text-xs text-muted-foreground">The sparkline is agent usage per day over 30 days (the last 7 in blue); without per-day data, a bar compares 30 days with the busiest project. Dashed cards are third-party clones.</p>
        </div>
      )}
    </Panel>
  );
}
