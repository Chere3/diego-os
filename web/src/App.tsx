import { Activity, BookOpen, Home, LogOut, Moon, MoonStar, Sun, Wallet } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { getToken, setToken } from "@/lib/api";
import { cn } from "@/lib/utils";
import { Aprendizaje } from "@/views/Aprendizaje";
import { Cruce } from "@/views/Cruce";
import { Finanzas } from "@/views/Finanzas";
import { Inicio } from "@/views/Inicio";
import { Login } from "@/views/Login";
import { Salud } from "@/views/Salud";

const NAV = [
  { id: "inicio", label: "Inicio", icon: Home },
  { id: "salud", label: "Salud", icon: Activity },
  { id: "finanzas", label: "Finanzas", icon: Wallet },
  { id: "aprendizaje", label: "Aprendizaje", icon: BookOpen },
  { id: "cruce", label: "Sueño × Tenaz", icon: MoonStar },
] as const;
type ViewId = (typeof NAV)[number]["id"];

function currentView(): ViewId {
  const id = location.hash.replace(/^#\/?/, "").split("?")[0];
  return (NAV.find((n) => n.id === id)?.id ?? "inicio") as ViewId;
}

export function App() {
  const [authed, setAuthed] = useState(() => Boolean(getToken()));
  const [view, setView] = useState<ViewId>(currentView);
  const [dark, setDark] = useState(() => document.documentElement.classList.contains("dark"));

  useEffect(() => {
    const onHash = () => setView(currentView());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  const onAuthError = useCallback(() => { setToken(null); setAuthed(false); }, []);
  const toggleTheme = () => {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle("dark", next);
    try { localStorage.setItem("diego-os-theme", next ? "dark" : "light"); } catch { /* */ }
  };

  if (!authed) return <Login onDone={() => setAuthed(true)} />;

  const View = { inicio: Inicio, salud: Salud, finanzas: Finanzas, aprendizaje: Aprendizaje, cruce: Cruce }[view];
  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[232px_1fr]">
      <aside className="sticky top-0 z-20 flex items-center gap-2 border-b bg-background/80 px-4 py-3 backdrop-blur lg:h-screen lg:flex-col lg:items-stretch lg:border-b-0 lg:border-r lg:px-3 lg:py-5">
        <div className="mr-2 flex items-center gap-2 px-2 lg:mb-6">
          <div className="grid h-8 w-8 place-items-center rounded-xl bg-gradient-to-br from-chart-1 to-chart-3 text-sm font-bold text-background">D</div>
          <span className="hidden font-semibold tracking-tight sm:inline">Diego OS</span>
        </div>
        <nav className="flex flex-1 gap-1 overflow-x-auto lg:flex-col lg:overflow-visible">
          {NAV.map(({ id, label, icon: Icon }) => (
            <a key={id} href={`#/${id}`}
              className={cn("flex items-center gap-3 whitespace-nowrap rounded-xl px-3 py-2 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground",
                view === id && "bg-accent text-foreground")}>
              <Icon className="h-4 w-4 shrink-0" /><span className="hidden md:inline">{label}</span>
            </a>
          ))}
        </nav>
        <div className="flex gap-1 lg:flex-col">
          <Button variant="ghost" size="sm" className="justify-start text-muted-foreground" onClick={toggleTheme}>
            {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}<span className="hidden lg:inline">{dark ? "Tema claro" : "Tema oscuro"}</span>
          </Button>
          <Button variant="ghost" size="sm" className="justify-start text-muted-foreground" onClick={onAuthError}>
            <LogOut className="h-4 w-4" /><span className="hidden lg:inline">Salir</span>
          </Button>
        </div>
      </aside>
      <main className="mx-auto w-full max-w-7xl px-4 py-6 sm:px-6 lg:px-10 lg:py-10">
        <View onAuthError={onAuthError} />
      </main>
    </div>
  );
}
