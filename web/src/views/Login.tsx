import { KeyRound } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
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
      setError(err instanceof AuthError ? "Token inválido." : `No se pudo conectar (${(err as Error).message}).`);
    } finally { setBusy(false); }
  };
  return (
    <div className="grid min-h-screen place-items-center p-4">
      <Card className="w-full max-w-sm p-6">
        <div className="mb-5 flex items-center gap-3">
          <div className="grid h-10 w-10 place-items-center rounded-2xl bg-gradient-to-br from-chart-1 to-chart-3 font-bold text-background">D</div>
          <div><div className="font-semibold">Diego OS</div><div className="text-xs text-muted-foreground">Solo lectura · tailnet</div></div>
        </div>
        <form onSubmit={submit} className="space-y-3">
          <label className="text-xs text-muted-foreground" htmlFor="token">Token de la API · 1Password → Diego OS → api_token</label>
          <div className="flex items-center gap-2 rounded-xl border bg-background px-3">
            <KeyRound className="h-4 w-4 text-muted-foreground" />
            <input id="token" type="password" autoComplete="off" value={value} onChange={(e) => setValue(e.target.value)}
              className="h-10 w-full bg-transparent text-sm outline-none" autoFocus />
          </div>
          {error ? <div className="text-xs text-bad">{error}</div> : null}
          <Button type="submit" className="w-full" disabled={!value || busy}>{busy ? "Verificando…" : "Entrar"}</Button>
          <p className="text-center text-xs text-muted-foreground">Se guarda solo en este navegador.</p>
        </form>
      </Card>
    </div>
  );
}
