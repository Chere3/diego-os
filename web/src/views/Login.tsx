import { KeyRound } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Brand } from "@/components/Brand";
import { Card } from "@/components/ui/card";
import { api, AuthError, setToken } from "@/lib/api";

export function Login({ onDone }: { onDone: () => void }) {
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setError(null);
    setToken(value.trim());
    try { await api("sources"); setValue(""); onDone(); } catch (err) {
      setToken(null);
      setError(err instanceof AuthError ? "Invalid token" : `Could not connect (${(err as Error).message})`);
    } finally { setBusy(false); }
  };
  return (
    <div className="grid min-h-screen place-items-center bg-background p-4">
      <Card className="w-full max-w-sm p-6">
        <div className="mb-6">
          <Brand />
          <div className="mt-1 text-[13px] text-muted-foreground">Read-only personal record</div>
        </div>
        <form onSubmit={submit} className="space-y-4">
          <div className="space-y-2">
            <label className="block text-[13px] text-subtle" htmlFor="token">API token</label>
            <div className="flex h-9 items-center gap-2 rounded-md border bg-raised px-3 focus-within:ring-2 focus-within:ring-ring">
              <KeyRound className="h-4 w-4 text-muted-foreground" strokeWidth={1.5} />
              <input id="token" type="password" autoComplete="off" value={value} onChange={(e) => setValue(e.target.value)}
                className="h-full w-full bg-transparent text-sm outline-none" autoFocus />
            </div>
            <div className="text-xs text-muted-foreground">No token? Open the link Diego sent you.</div>
          </div>
          {error ? <div className="text-[13px] text-bad">{error}</div> : null}
          <Button type="submit" className="w-full" disabled={!value || busy}>{busy ? "Checking…" : "Sign in"}</Button>
          <p className="text-center text-xs text-muted-foreground">Saved only in this browser</p>
        </form>
      </Card>
    </div>
  );
}
