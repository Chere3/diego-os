import { Activity, AlarmClock, BookOpen, Bot, Briefcase, FolderGit2, Home, LogOut, MapPin, Monitor, Moon, Plug, Sun, Wallet } from "lucide-react";
import { Component, type ComponentType, lazy, type ReactNode, Suspense, useCallback, useEffect, useState } from "react";
import { Brand } from "@/components/Brand";
import { GapPatternDefs } from "@/components/ui/chart-tokens";
import { getToken, setToken } from "@/lib/api";
import { cn } from "@/lib/utils";
import { Overview } from "@/views/Overview";
import { Login } from "@/views/Login";

// Overview (the default view) ships in the main file; every other view in its own, fetched when opened or
// earlier: in idle time after the first paint, or when the pointer nears its link. Places (map, crypto) only that way.
type ViewProps = { onAuthError: () => void };
function lazyView(load: () => Promise<ComponentType<ViewProps>>) {
  let pending: Promise<{ default: ComponentType<ViewProps> }> | null = null;
  // If it fails (network, or a new version no longer has that file), the next attempt fetches it again.
  const preload = () => (pending ??= load().then((c) => ({ default: c }), (e) => { pending = null; throw e; }));
  return Object.assign(lazy(preload), { preload });
}
const LAZY = {
  health: lazyView(() => import("@/views/Health").then((m) => m.Health)),
  finance: lazyView(() => import("@/views/Finance").then((m) => m.Finance)),
  home: lazyView(() => import("@/views/Home").then((m) => m.Home)),
  routine: lazyView(() => import("@/views/Routine").then((m) => m.Routine)),
  places: lazyView(() => import("@/views/Places").then((m) => m.Places)),
  learning: lazyView(() => import("@/views/Learning").then((m) => m.Learning)),
  career: lazyView(() => import("@/views/Career").then((m) => m.Career)),
  "sleep-tenaz": lazyView(() => import("@/views/SleepTenaz").then((m) => m.SleepTenaz)),
  attention: lazyView(() => import("@/views/Attention").then((m) => m.Attention)),
  agents: lazyView(() => import("@/views/Agents").then((m) => m.Agents)),
  projects: lazyView(() => import("@/views/Projects").then((m) => m.Projects)),
};
const preloadView = (id: string): Promise<unknown> =>
  (LAZY[id as keyof typeof LAZY]?.preload() ?? Promise.resolve()).catch(() => { /* retried when opened */ });
// In idle time and one at a time, the light views; Places is heavy and is fetched only if Diego heads for it.
function preloadWhenIdle(): () => void {
  const ids = (Object.keys(LAZY) as (keyof typeof LAZY)[]).filter((id) => id !== "places");
  let stopped = false;
  const ric = (window as { requestIdleCallback?: (cb: () => void, o: { timeout: number }) => number }).requestIdleCallback;
  const idle = (cb: () => void) => (ric ? ric.call(window, cb, { timeout: 5000 }) : window.setTimeout(cb, 2000));
  const next = () => { const id = ids.shift(); if (id && !stopped) void preloadView(id).then(() => idle(next)); };
  const start = window.setTimeout(() => idle(next), 3000); // after Overview requested and painted its data
  return () => { stopped = true; window.clearTimeout(start); };
}

// A view file that doesn't arrive (no network, or a new version no longer has it) doesn't take down the dashboard.
class ViewBoundary extends Component<{ children: ReactNode; view: string }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidUpdate(prev: { view: string }) { if (prev.view !== this.props.view && this.state.failed) this.setState({ failed: false }); }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="rounded-md border p-6 text-sm text-subtle">
        Could not load this view. <button type="button" className="underline" onClick={() => location.reload()}>Reload</button>
      </div>
    );
  }
}

// The sidebar in blocks of five or fewer; the first one has no heading.
const GROUPS = [
  { label: null, items: [{ id: "overview", label: "Overview", icon: Home }] },
  { label: "Life", items: [
    { id: "health", label: "Health", icon: Activity },
    { id: "routine", label: "Routine", icon: AlarmClock },
    { id: "finance", label: "Finance", icon: Wallet },
    { id: "home", label: "Home", icon: Plug },
    { id: "places", label: "Places", icon: MapPin },
  ] },
  { label: "Work", items: [
    { id: "agents", label: "Agents", icon: Bot },
    { id: "projects", label: "Projects", icon: FolderGit2 },
    { id: "attention", label: "Attention", icon: Monitor },
  ] },
  { label: "Growth", items: [
    { id: "learning", label: "Learning", icon: BookOpen },
    { id: "career", label: "Career & social", icon: Briefcase },
  ] },
] as const;
// Views without a sidebar entry of their own: a tab of another one, with the same hash as before.
const HEALTH_TABS = [{ id: "health", label: "Health" }, { id: "sleep-tenaz", label: "Sleep × Tenaz" }] as const;
type ViewId = (typeof GROUPS)[number]["items"][number]["id"] | "sleep-tenaz";
const VIEW_IDS: readonly string[] = [...GROUPS.flatMap((g) => g.items.map((i) => i.id)), "sleep-tenaz"];

// Old Spanish hashes (bookmarks, the Mac app's start URL, docs) still open the right view.
const LEGACY: Record<string, ViewId> = {
  inicio: "overview", salud: "health", finanzas: "finance", hogar: "home", rutina: "routine",
  lugares: "places", aprendizaje: "learning", carrera: "career", cruce: "sleep-tenaz", atencion: "attention",
};

function currentView(): ViewId {
  const [id, ...rest] = location.hash.replace(/^#\/?/, "").split("?");
  const alias = Object.prototype.hasOwnProperty.call(LEGACY, id) ? LEGACY[id] : undefined;
  if (alias) {
    // Swap the hash in place (no new history entry, no hashchange event).
    const query = rest.length ? `?${rest.join("?")}` : "";
    history.replaceState(history.state, "", `${location.pathname}${location.search}#/${alias}${query}`);
    return alias;
  }
  return (VIEW_IDS.includes(id) ? id : "overview") as ViewId;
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
  useEffect(() => (authed ? preloadWhenIdle() : undefined), [authed]);
  const onAuthError = useCallback(() => { setToken(null); setAuthed(false); }, []);
  const toggleTheme = () => {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle("dark", next);
    try { localStorage.setItem("diego-os-theme", next ? "dark" : "light"); } catch { /* */ }
  };

  if (!authed) return <Login onDone={() => setAuthed(true)} />;

  const View: ComponentType<ViewProps> = view === "overview" ? Overview : LAZY[view];
  const navId = view === "sleep-tenaz" ? "health" : view;
  const row = "flex h-9 items-center gap-3 whitespace-nowrap rounded-md px-3 text-sm transition-colors duration-150";
  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[240px_1fr]">
      <GapPatternDefs />
      <aside className="sticky top-0 z-20 border-b bg-sidebar lg:flex lg:h-screen lg:flex-col lg:border-b-0 lg:border-r lg:px-3 lg:py-5">
        <div className="flex h-14 items-center justify-between px-4 lg:mb-6 lg:h-auto lg:px-3">
          <Brand />
          <div className="flex gap-1 lg:hidden">
            <button type="button" onClick={toggleTheme} aria-label={dark ? "Light theme" : "Dark theme"} className="grid h-8 w-8 place-items-center rounded-md text-muted-foreground hover:bg-raised hover:text-foreground">
              {dark ? <Sun className="h-4 w-4" strokeWidth={1.5} /> : <Moon className="h-4 w-4" strokeWidth={1.5} />}
            </button>
            <button type="button" onClick={onAuthError} aria-label="Sign out" className="grid h-8 w-8 place-items-center rounded-md text-muted-foreground hover:bg-raised hover:text-foreground">
              <LogOut className="h-4 w-4" strokeWidth={1.5} />
            </button>
          </div>
        </div>
        <nav className="flex gap-0.5 overflow-x-auto px-2 pb-2 lg:min-h-0 lg:flex-1 lg:flex-col lg:gap-4 lg:overflow-y-auto lg:p-0">
          {GROUPS.map((group) => (
            <div key={group.label ?? "top"} role="group" aria-label={group.label ?? undefined}
              className="flex shrink-0 gap-0.5 border-l pl-0.5 first:border-l-0 first:pl-0 lg:flex-col lg:border-l-0 lg:pl-0">
              {group.label ? <div aria-hidden="true" className="hidden px-3 pb-1 text-xs text-muted-foreground lg:block">{group.label}</div> : null}
              {group.items.map(({ id, label, icon: Icon }) => (
                <a key={id} href={`#/${id}`} title={label} aria-label={label} aria-current={navId === id ? "page" : undefined}
                  onPointerEnter={() => void preloadView(id)} onFocus={() => void preloadView(id)} onTouchStart={() => void preloadView(id)}
                  className={cn(row, "shrink-0", navId === id
                    ? "bg-raised text-foreground shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_0_0_1px_hsl(var(--border))]"
                    : "text-subtle hover:bg-raised/60 hover:text-foreground")}>
                  <Icon className={cn("h-4 w-4 shrink-0", navId === id ? "text-foreground" : "text-muted-foreground")} strokeWidth={1.5} />
                  <span className="hidden sm:inline">{label}</span>
                </a>
              ))}
            </div>
          ))}
        </nav>
        <div className="hidden flex-col gap-0.5 lg:flex">
          <button type="button" className={cn(row, "text-subtle hover:bg-raised/60 hover:text-foreground")} onClick={toggleTheme}>
            {dark ? <Sun className="h-4 w-4 text-muted-foreground" strokeWidth={1.5} /> : <Moon className="h-4 w-4 text-muted-foreground" strokeWidth={1.5} />}
            {dark ? "Light theme" : "Dark theme"}
          </button>
          <button type="button" className={cn(row, "text-subtle hover:bg-raised/60 hover:text-foreground")} onClick={onAuthError}>
            <LogOut className="h-4 w-4 text-muted-foreground" strokeWidth={1.5} />Sign out
          </button>
        </div>
      </aside>
      <main className="mx-auto w-full min-w-0 max-w-[1440px] px-4 py-8 sm:px-6 lg:px-8">
        {navId === "health" ? (
          <nav aria-label="Health sections" className="mb-6 flex gap-4 border-b">
            {HEALTH_TABS.map(({ id, label }) => (
              <a key={id} href={`#/${id}`} aria-current={view === id ? "page" : undefined}
                onPointerEnter={() => void preloadView(id)} onFocus={() => void preloadView(id)}
                className={cn("-mb-px border-b-2 pb-2 text-sm transition-colors duration-150",
                  view === id ? "border-foreground text-foreground" : "border-transparent text-subtle hover:text-foreground")}>
                {label}
              </a>
            ))}
          </nav>
        ) : null}
        <ViewBoundary view={view}><Suspense fallback={null}><View onAuthError={onAuthError} /></Suspense></ViewBoundary>
      </main>
    </div>
  );
}
