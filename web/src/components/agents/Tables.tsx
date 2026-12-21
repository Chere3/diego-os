import { useState } from "react";
import { INK, STEPS } from "@/components/ui/chart-tokens";
import { Empty, RankedList, Swatches } from "@/components/widgets";
import { arrObj, count, providerName, type Read, secToMs, share, span, stampText, surfaceName, text, tok, usd } from "@/lib/agents";
import { num, obj, type Obj, str } from "@/lib/data";
import { Panel } from "./Panel";

// Models, breakdowns by project and by surface, and the top sessions. Costs are API-equivalent value.

const INITIAL = 8;

function MoreButton({ shown, total, onClick }: { shown: number; total: number; onClick: () => void }) {
  if (total <= INITIAL) return null;
  return (
    <button type="button" onClick={onClick} className="mt-3 rounded-sm text-xs text-subtle underline-offset-2 hover:underline">
      {shown < total ? `Show all ${total}` : `Show the top ${INITIAL}`}
    </button>
  );
}

// ---- models ----
interface ModelRow {
  provider: string; model: string; tokens: number | null; input: number | null; write: number | null; read: number | null; output: number | null;
  cost: number | null; saved: number | null; hit: number | null; messages: number | null;
}
const MIX = [
  { key: "output", label: "Output", color: INK },
  { key: "input", label: "Fresh input", color: STEPS[0] },
  { key: "write", label: "Cache write", color: STEPS[1] },
  { key: "read", label: "Cache read", color: STEPS[3] },
] as const;

function Mix({ r }: { r: ModelRow }) {
  const parts = MIX.map((m) => ({ ...m, v: r[m.key] }));
  const total = parts.reduce((a, p) => a + (p.v ?? 0), 0);
  if (!total) return <span className="text-muted-foreground">—</span>;
  const label = parts.map((p) => `${p.label} ${share((p.v ?? 0) / total, 1)}`).join(", ");
  return (
    <div className="flex h-2 w-28 gap-px" role="img" aria-label={`Token mix: ${label}`} title={label}>
      {parts.filter((p) => (p.v ?? 0) > 0).map((p) => <div key={p.key} className="h-full min-w-px" style={{ width: `${((p.v ?? 0) / total) * 100}%`, background: p.color }} />)}
    </div>
  );
}

export function Models({ read }: { read: Read }) {
  const [all, setAll] = useState(false);
  return (
    <Panel title="Models" read={read} bodyClassName="overflow-x-auto"
      description="Last 30 days. Cache hit is the share of input tokens served from the prompt cache.">
      {(d) => {
        const rows = arrObj(d.models).flatMap((m): ModelRow[] => {
          const model = str(m.model);
          return model ? [{ provider: text(str(m.provider) ?? "", 24), model: text(model, 40), tokens: num(m.tokens), input: num(m.input), write: num(m.cache_write),
            read: num(m.cache_read), output: num(m.output), cost: num(m.cost), saved: num(m.cache_saved), hit: num(m.cache_hit), messages: num(m.messages) }] : [];
        });
        if (!rows.length) return <Empty>No model usage in this range</Empty>;
        const shown = all ? rows : rows.slice(0, INITIAL);
        return (
          <>
            <table className="w-full min-w-[640px] text-[13px]">
              <thead className="text-xs text-muted-foreground"><tr className="h-9">
                <th scope="col" className="text-left font-normal">Model</th>
                <th scope="col" className="px-2 text-right font-normal">Tokens</th>
                <th scope="col" className="px-3 text-left font-normal">Token mix</th>
                <th scope="col" className="px-2 text-right font-normal">Cache hit</th>
                <th scope="col" className="px-2 text-right font-normal">Cache saved</th>
                <th scope="col" className="pl-2 text-right font-normal">Cost</th>
              </tr></thead>
              <tbody className="divide-y">{shown.map((r, i) => (
                <tr key={`${r.provider}-${r.model}-${i}`} className="h-10 align-middle">
                  <td className="pr-2"><span className="font-mono text-xs">{r.model}</span> <span className="text-xs text-muted-foreground">{r.provider ? providerName(r.provider) : ""}</span></td>
                  <td className="px-2 text-right font-mono text-xs tabular">{tok(r.tokens)}</td>
                  <td className="px-3"><Mix r={r} /></td>
                  <td className="px-2 text-right font-mono text-xs tabular">{share(r.hit, 1)}</td>
                  <td className="px-2 text-right font-mono text-xs tabular">{usd(r.saved)}</td>
                  <td className="pl-2 text-right font-mono text-xs font-medium tabular">{usd(r.cost)}</td>
                </tr>
              ))}</tbody>
            </table>
            <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
              <Swatches items={MIX.map((m) => ({ label: m.label, color: m.color }))} />
              <MoreButton shown={shown.length} total={rows.length} onClick={() => setAll((v) => !v)} />
            </div>
          </>
        );
      }}
    </Panel>
  );
}

// ---- breakdowns ----
export function Breakdown({ title, description, read, kind }: { title: string; description: string; read: Read; kind: "project" | "surface" }) {
  const [all, setAll] = useState(false);
  return (
    <Panel title={title} description={description} read={read}>
      {(d) => {
        const total = num(obj(d.totals)?.cost);
        const rows = arrObj(d.rows).flatMap((r) => {
          const key = str(r.key);
          return key ? [{ key, name: kind === "surface" ? surfaceName(key) : text(key, 40), cost: num(r.cost), hit: num(r.cache_hit), sessions: num(r.sessions), messages: num(r.messages) }] : [];
        });
        if (!rows.length) return <Empty>Nothing in this range</Empty>;
        const shown = all ? rows : rows.slice(0, INITIAL + 2);
        return (
          <>
            <RankedList lead={rows[0].name} format={usd}
              items={shown.map((r) => ({
                label: r.name, value: r.cost,
                sub: [total && r.cost !== null ? share(r.cost / total) + " of the total" : null, r.hit !== null ? `cache hit ${share(r.hit)}` : null,
                  r.sessions ? `${count(r.sessions)} sessions` : r.messages ? `${count(r.messages)} messages` : null].filter(Boolean).join(" · "),
              }))} />
            {rows.length > INITIAL + 2 ? (
              <button type="button" onClick={() => setAll((v) => !v)} className="mt-3 rounded-sm text-xs text-subtle underline-offset-2 hover:underline">
                {all ? "Show fewer" : `Show all ${rows.length}`}
              </button>
            ) : null}
          </>
        );
      }}
    </Panel>
  );
}

// ---- sessions ----
export function Sessions({ read }: { read: Read }) {
  const [all, setAll] = useState(false);
  return (
    <Panel title="Top sessions" read={read} bodyClassName="overflow-x-auto"
      description="The costliest sessions of the last 7 days. Ids are short hashes; they are not session names.">
      {(d: Obj) => {
        const rows = arrObj(d.sessions).flatMap((s) => {
          const id = str(s.id);
          return id ? [{ id: text(id, 12), project: text(s.project, 32), surface: str(s.surface), provider: str(s.provider), model: text(s.model, 32),
            start: secToMs(s.start), end: secToMs(s.end), messages: num(s.messages), tokens: num(s.tokens), cost: num(s.cost) }] : [];
        });
        if (!rows.length) return <Empty>No sessions in the last 7 days</Empty>;
        const shown = all ? rows : rows.slice(0, INITIAL);
        return (
          <>
            <table className="w-full min-w-[720px] text-[13px]">
              <thead className="text-xs text-muted-foreground"><tr className="h-9">
                <th scope="col" className="text-left font-normal">Session</th>
                <th scope="col" className="px-2 text-left font-normal">Project</th>
                <th scope="col" className="px-2 text-left font-normal">Surface</th>
                <th scope="col" className="px-2 text-left font-normal">Model</th>
                <th scope="col" className="px-2 text-left font-normal">Started</th>
                <th scope="col" className="px-2 text-right font-normal">Messages</th>
                <th scope="col" className="px-2 text-right font-normal">Tokens</th>
                <th scope="col" className="pl-2 text-right font-normal">Cost</th>
              </tr></thead>
              <tbody className="divide-y">{shown.map((r, i) => (
                <tr key={`${r.id}-${i}`} className="h-9 align-middle">
                  <td className="pr-2 font-mono text-xs">{r.id}</td>
                  <td className="px-2 text-xs">{r.project || "—"}</td>
                  <td className="whitespace-nowrap px-2 text-xs text-subtle">{r.surface ? surfaceName(r.surface) : "—"}</td>
                  <td className="whitespace-nowrap px-2 font-mono text-xs text-muted-foreground">{r.model || "—"}</td>
                  <td className="whitespace-nowrap px-2 font-mono text-xs text-muted-foreground tabular">
                    {r.start !== null ? stampText(r.start) : "—"}{r.start !== null && r.end !== null && r.end > r.start ? ` · ${span((r.end - r.start) / 1000)}` : ""}
                  </td>
                  <td className="px-2 text-right font-mono text-xs tabular">{count(r.messages)}</td>
                  <td className="px-2 text-right font-mono text-xs tabular">{tok(r.tokens)}</td>
                  <td className="pl-2 text-right font-mono text-xs font-medium tabular">{usd(r.cost)}</td>
                </tr>
              ))}</tbody>
            </table>
            <MoreButton shown={shown.length} total={rows.length} onClick={() => setAll((v) => !v)} />
          </>
        );
      }}
    </Panel>
  );
}
