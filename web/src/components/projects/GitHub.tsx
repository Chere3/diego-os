import { Check, GitPullRequest, X } from "lucide-react";
import { Chip, Panel } from "@/components/agents/Panel";
import { Empty } from "@/components/widgets";
import { ago, arrObj, errorText, type Read, secToMs, text, useNow } from "@/lib/agents";
import { arr, num, obj, type Obj, str } from "@/lib/data";
import { cn } from "@/lib/utils";

// GitHub through the collector: PRs awaiting your review, open PRs with their check summaries, and CI on each default
// branch. Titles, logins and branch names (other people's included) are untrusted: plain text, cut short, never markup.
// No outbound links: the UI never points at third parties (see tests/test_api.py). Titles are plain text.

const STATUS_NOTE: Record<string, string> = {
  rate_limited: "GitHub is rate limiting the collector; this fills in again on its own.",
  error: "GitHub could not be read.",
  no_token: "The collector has no GitHub token.",
  unauthorized: "GitHub rejected the collector's token.",
};

function Title({ n, title }: { n: number | null; slug?: string | null; title: string }) {
  return (
    <span className="min-w-0 truncate" title={title}>
      <span className="font-mono text-xs text-muted-foreground">#{n ?? "?"}</span> <span>{title || "Untitled"}</span>
    </span>
  );
}

interface Checks { success: number; failure: number; pending: number; other: number }
function ChecksChips({ c }: { c: Checks | null }) {
  if (!c) return <span className="text-xs text-muted-foreground">checks not read</span>;
  if (!c.success && !c.failure && !c.pending && !c.other) return <span className="text-xs text-muted-foreground">no checks</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {c.failure ? <Chip tone="bad"><X className="h-3 w-3" strokeWidth={2} aria-hidden="true" />{c.failure} failing</Chip> : null}
      {c.pending ? <Chip tone="warn">{c.pending} pending</Chip> : null}
      {c.success ? <Chip tone="ok"><Check className="h-3 w-3" strokeWidth={2} aria-hidden="true" />{c.success} passing</Chip> : null}
      {c.other ? <Chip>{c.other} other</Chip> : null}
    </span>
  );
}
const parseChecks = (v: unknown): Checks | null => {
  const o = obj(v);
  return o ? { success: num(o.success) ?? 0, failure: num(o.failure) ?? 0, pending: num(o.pending) ?? 0, other: num(o.other) ?? 0 } : null;
};

const RUN = (word: string) => (word === "success" ? { label: "passing", cls: "bg-ok", glyph: "" } : word === "failure" ? { label: "failing", cls: "bg-bad", glyph: "×" }
  : word === "cancelled" || word === "skipped" ? { label: word, cls: "bg-muted-foreground/40", glyph: "–" }
  : { label: word.replace(/_/g, " "), cls: "bg-warn", glyph: "…" });

function RunStrip({ recent }: { recent: string[] }) {
  const runs = recent.slice(0, 10).reverse();          // newest first from the collector; read left (old) to right (new)
  if (!runs.length) return null;
  const counts = new Map<string, number>();
  for (const r of runs) counts.set(RUN(r).label, (counts.get(RUN(r).label) ?? 0) + 1);
  const summary = [...counts].map(([k, v]) => `${v} ${k}`).join(", ");
  return (
    <span className="inline-flex items-center gap-[3px]" role="img" aria-label={`Last ${runs.length} runs, oldest first: ${summary}`}>
      {runs.map((r, i) => {
        const k = RUN(r);
        return <span key={i} title={`${k.label}${i === runs.length - 1 ? " (latest)" : ""}`} className={cn("grid h-3 w-3 place-items-center rounded-[2px] text-[9px] font-bold leading-none text-card", k.cls)}>{k.glyph}</span>;
      })}
    </span>
  );
}

export function GitHub({ read }: { read: Read }) {
  const now = useNow(60_000);
  return (
    <Panel title="GitHub" read={read}
      description={read.kind === "data" && str(read.data.login) ? `Signed in as ${text(read.data.login, 40)}` : "Pull requests and CI"}>
      {(d: Obj) => {
        const status = str(d.status);
        if (status && status !== "ok" && status !== "partial") return <Empty>{Object.hasOwn(STATUS_NOTE, status) ? STATUS_NOTE[status] : errorText(status)}</Empty>;
        const awaiting = arrObj(d.awaiting_your_review).map((r) => ({
          repo: str(r.repo) ? text(r.repo, 80) : null, number: num(r.number), title: text(r.title, 100), author: str(r.author) ? text(r.author, 40) : null, updated: secToMs(r.updated),
        }));
        const repos = arrObj(d.repos).flatMap((r) => (str(r.slug) ? [{
          slug: text(r.slug, 100), project: text(r.project, 40), archived: r.archived === true, isPrivate: r.private === true, branch: text(r.default_branch, 40),
          prs: arrObj(r.prs).map((p) => ({ number: num(p.number), title: text(p.title, 100), author: str(p.author) ? text(p.author, 40) : null, draft: p.draft === true,
            mine: p.mine === true, review: p.review_requested === true, updated: secToMs(p.updated), checks: parseChecks(p.checks) })),
          ci: obj(r.ci), 
        }] : []));
        const prs = repos.flatMap((r) => r.prs.map((p) => ({ ...p, slug: r.slug })));
        const withCi = repos.filter((r) => r.ci !== null);
        return (
          <div className="space-y-6">
            {status === "partial" ? <p className="text-xs text-warn">Some repositories could not be read this time; the rest are shown.</p> : null}
            <section>
              <h4 className="mb-1 flex items-center gap-2 text-xs font-medium text-muted-foreground">Awaiting your review<span className="font-mono tabular">{awaiting.length}</span></h4>
              {awaiting.length ? (
                <ul className="divide-y">{awaiting.map((r, i) => (
                  <li key={i} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2 text-[13px] leading-5">
                    <GitPullRequest className="h-3.5 w-3.5 shrink-0 text-warn" strokeWidth={1.75} aria-hidden="true" />
                    <Title n={r.number} slug={r.repo} title={r.title} />
                    <span className="font-mono text-xs text-muted-foreground">{r.repo}</span>
                    <span className="ml-auto text-xs text-muted-foreground tabular">{r.author ? `by ${r.author}` : ""}{r.updated !== null ? ` · ${ago(r.updated, now)}` : ""}</span>
                  </li>
                ))}</ul>
              ) : <p className="text-[13px] text-muted-foreground">No review is waiting for you.</p>}
            </section>
            <section>
              <h4 className="mb-1 flex items-center gap-2 text-xs font-medium text-muted-foreground">Open pull requests<span className="font-mono tabular">{prs.length}</span></h4>
              {prs.length ? (
                <ul className="divide-y">{prs.map((p, i) => (
                  <li key={i} className="py-2 text-[13px] leading-5">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <Title n={p.number} slug={p.slug} title={p.title} />
                      {p.draft ? <Chip>draft</Chip> : null}
                      {p.mine ? <Chip tone="ink">yours</Chip> : null}
                      {p.review ? <Chip tone="warn">review requested</Chip> : null}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                      <span className="font-mono">{p.slug}</span>{p.author ? <span>by {p.author}</span> : null}
                      {p.updated !== null ? <span className="tabular">updated {ago(p.updated, now)}</span> : null}
                      <ChecksChips c={p.checks} />
                    </div>
                  </li>
                ))}</ul>
              ) : <p className="text-[13px] text-muted-foreground">No open pull requests.</p>}
            </section>
            <section>
              <h4 className="mb-1 flex items-center gap-2 text-xs font-medium text-muted-foreground">CI on the default branch<span className="font-mono tabular">{withCi.length}</span></h4>
              {withCi.length ? (
                <ul className="divide-y">{withCi.map((r) => {
                  const ci = r.ci as Obj;
                  const word = str(ci.conclusion) ?? str(ci.status) ?? "unknown";
                  const k = RUN(word);
                  const at = secToMs(ci.at);
                  return (
                    <li key={r.slug} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2 text-[13px] leading-5">
                      <span className="min-w-0 flex-1 basis-48 truncate font-mono text-xs" title={r.slug}>{r.slug}</span>
                      {r.archived ? <Chip title="The repo is archived: CI will not run again">archived</Chip> : null}
                      <Chip tone={word === "success" ? "ok" : word === "failure" ? "bad" : "default"}>
                        {word === "success" ? <Check className="h-3 w-3" strokeWidth={2} aria-hidden="true" /> : word === "failure" ? <X className="h-3 w-3" strokeWidth={2} aria-hidden="true" /> : null}
                        {text(k.label, 20)}
                      </Chip>
                      <RunStrip recent={arr(ci.recent).filter((x): x is string => typeof x === "string").map((x) => text(x, 20))} />
                      <span className="text-xs text-muted-foreground tabular">{str(ci.name) ? text(ci.name, 40) : ""}{at !== null ? ` · ${ago(at, now)}` : ""}</span>
                    </li>
                  );
                })}</ul>
              ) : <p className="text-[13px] text-muted-foreground">No workflow runs found.</p>}
            </section>
          </div>
        );
      }}
    </Panel>
  );
}
