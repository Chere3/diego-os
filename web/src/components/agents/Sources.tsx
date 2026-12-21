import { INK, STEPS } from "@/components/ui/chart-tokens";
import { Empty } from "@/components/widgets";
import { arrObj, POOL_NOTE, providerName, type Read, share, surfaceName, text, tok, usd } from "@/lib/agents";
import { num, obj, type Obj, str } from "@/lib/data";
import { Panel } from "./Panel";

// Who is using each quota: the last 7 days per subscription pool, split by `provider/surface`. This is what answers
// "what is eating my weekly quota" (Hermes shares the Claude and Codex pools with Claude Code and T3 Code).

const rankColor = (i: number) => (i === 0 ? INK : STEPS[Math.min(i - 1, 3)]);

interface Source { name: string; cost: number | null; tokens: number | null; share: number | null }

function parsePools(d: Obj): { pool: string; rows: Source[]; total: number; byTokens: boolean }[] {
  const by = obj(d.last_7_days_by_source) ?? {};
  return Object.entries(by).flatMap(([pool, v]) => {
    const rows = arrObj(v).flatMap((r): Source[] => {
      const name = str(r.source);
      return name ? [{ name: text(name, 40), cost: num(r.cost), tokens: num(r.tokens), share: num(r.share) }] : [];
    });
    if (!rows.length) return [];
    const costTotal = rows.reduce((a, r) => a + (r.cost ?? 0), 0);
    const byTokens = costTotal <= 0;     // nothing priced (e.g. free models): rank by tokens instead of showing 0% shares
    const base = byTokens ? rows.reduce((a, r) => a + (r.tokens ?? 0), 0) : costTotal;
    const shaped = rows.map((r) => ({ ...r, share: base > 0 ? ((byTokens ? r.tokens : r.cost) ?? 0) / base : r.share }));
    return [{ pool: text(pool, 24), rows: shaped, total: costTotal, byTokens }];
  }).sort((a, b) => b.total - a.total);
}

function Pool({ pool, rows, total, byTokens }: ReturnType<typeof parsePools>[number]) {
  return (
    <section className="min-w-0" aria-label={`${providerName(pool)} pool`}>
      <div className="flex items-baseline justify-between gap-3">
        <h4 className="text-[13px] font-medium leading-5">{providerName(pool)} pool</h4>
        <span className="font-mono text-sm tabular">{byTokens ? "no priced usage" : usd(total)}</span>
      </div>
      <p className="text-xs leading-4 text-muted-foreground">{Object.hasOwn(POOL_NOTE, pool) ? POOL_NOTE[pool] : "Shared quota"}</p>
      <div className="mt-3 flex h-2.5 gap-[2px]" role="img"
        aria-label={`${providerName(pool)} pool by source: ${rows.map((r) => `${r.name} ${share(r.share)}`).join(", ")}`}>
        {rows.filter((r) => (r.share ?? 0) > 0).map((r, i) => (
          <div key={r.name} title={`${r.name}: ${share(r.share, 1)}`} className="h-full min-w-[2px] rounded-[2px]" style={{ width: `${(r.share ?? 0) * 100}%`, background: rankColor(i) }} />
        ))}
      </div>
      <ul className="mt-3 space-y-1.5">
        {rows.map((r, i) => (
          <li key={r.name} className="flex min-w-0 items-center gap-2 text-[13px] leading-5">
            <span className="h-2 w-2 shrink-0 rounded-[2px]" style={{ background: rankColor(i) }} aria-hidden="true" />
            <span className="min-w-0 truncate font-mono text-xs text-subtle" title={r.name.split("/")[1] ? `${providerName(r.name.split("/")[0])} · ${surfaceName(r.name.split("/")[1])}` : r.name}>{r.name}</span>
            <span className="ml-auto shrink-0 font-mono text-xs tabular">{byTokens ? `${tok(r.tokens)} tokens` : usd(r.cost)}</span>
            <span className="w-11 shrink-0 text-right font-mono text-xs text-muted-foreground tabular">{share(r.share)}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function Sources({ status }: { status: Read }) {
  return (
    <Panel title="Who is using the quota" read={status}
      description="Last 7 days of API-equivalent value, by where it came from. Hermes draws on the same Claude and Codex pools as your own sessions.">
      {(d) => {
        const pools = parsePools(d);
        if (!pools.length) return <Empty>No usage in the last 7 days</Empty>;
        return <div className="grid gap-x-10 gap-y-8 md:grid-cols-2 2xl:grid-cols-3">{pools.map((p) => <Pool key={p.pool} {...p} />)}</div>;
      }}
    </Panel>
  );
}
