// Places: end-to-end encrypted location history. Heat map, day timeline, frequent places and Google Timeline
// import. The server only has ciphertext; it is decrypted here with the Places key, which lives in memory while the
// page is open and unlocked (never in the clear in localStorage or on the server; with a passkey, wrapped on this
// device and only with Touch ID / fingerprint).
import { Check, ChevronLeft, ChevronRight, Fingerprint, KeyRound, Lock, LockOpen, MapPin, Upload } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { PlacesMap } from "@/components/PlacesMap";
import { hours as fmtHours, kms, PlacesPatterns } from "@/components/PlacesStats";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Empty, ErrorBox, MiniStat, PageHeader, SafeBoundary, Section } from "@/components/widgets";
import { AuthError } from "@/lib/api";
import { dtf, fmtN, localISO, pad } from "@/lib/format";
import { deriveKey, generateKeyText, type Key, KeyGone, keyProblem, type KeySet, usable, wipe } from "@/lib/places/crypto";
import {
  checkKey, type DayData, fetchDay, fetchImport, fetchIndex, fetchLabels, fetchNames, type ImportData, type LocIndex, pool,
  uploadImport, uploadLabels,
} from "@/lib/places/data";
import {
  buildPlaces, daySegments, detectStays, heatPoints, isoDay, type Label, localDayStart, MAX_STAY_S, mergeStays, normalizePoints,
  type Place, type Point, pointsBetween, type Segment, type Trip, type Visit,
} from "@/lib/places/model";
import { computeStats, findHome } from "@/lib/places/stats";
import { describePlace, type Gazetteer, parseGazetteer } from "@/lib/places/names";
import { loadRing, type Ring, saveRing } from "@/lib/places/keyring";
import { enrollPasskey, forgetPasskey, hasPasskey, PasskeyError, passkeyAvailable, rewrapPasskey, unlockWithPasskey } from "@/lib/places/passkey";
import { monthBounds, parseJsonLenient, parseTimeline, type Parsed, toMonthlyPayloads } from "@/lib/places/parse";
import { cn } from "@/lib/utils";

const RANGES = [{ v: 7, l: "7 days" }, { v: 30, l: "30 days" }, { v: 90, l: "90 days" }, { v: 365, l: "1 year" }, { v: 0, l: "All" }];
const WEEKDAYS = ["S", "M", "T", "W", "T", "F", "S"];
const IDLE_LOCK_MS = 20 * 60 * 1000;
const HIDDEN_LOCK_MS = 5 * 60 * 1000;
const MAX_IMPORT_BYTES = 1024 * 1024 * 1024;

const clock = (t: number) => { const d = new Date(t * 1000); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; };
const dur = (s: number) => {
  const m = Math.round(s / 60);
  return m < 60 ? `${m} min` : `${Math.floor(m / 60)} h ${pad(m % 60)}`;
};
const km = (m: number) => (m >= 1000 ? `${(m / 1000).toLocaleString("en-US", { maximumFractionDigits: 1 })} km` : `${fmtN(m)} m`);
const placeName = (p: Place | undefined | null, auto?: string | null) => p?.name ?? auto ?? (p ? `Unnamed place (${p.lat.toFixed(3)}, ${p.lon.toFixed(3)})` : "Place");
const shortDate = (t: number) => dtf({ day: "numeric", month: "short", year: "2-digit" }).format(new Date(t * 1000));

function useDark() {
  const [dark, setDark] = useState(() => document.documentElement.classList.contains("dark"));
  useEffect(() => {
    const mo = new MutationObserver(() => setDark(document.documentElement.classList.contains("dark")));
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    return () => mo.disconnect();
  }, []);
  return dark;
}

// ---------------------------------------------------------------- lock

type Verdict = "wrong" | "unknown" | null;

function Unlock({ onUnlock, verdict, error, busy, empty, passkey, onPasskey, onForget }: {
  onUnlock: (text: string, force: boolean) => void; verdict: Verdict; error: string | null; busy: boolean; empty: boolean;
  passkey: boolean; onPasskey: () => void; onForget: () => void;
}) {
  const [text, setText] = useState("");
  const [again, setAgain] = useState("");
  const [fresh, setFresh] = useState<string | null>(null);
  const problem = text ? keyProblem(text) : null;
  const submit = () => { if (!keyProblem(text)) onUnlock(text, false); };
  // No <form> and no password autocomplete: the browser doesn't offer to save the key in its own manager
  // (1Password still fills it: it recognizes the password-type field).
  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><Lock className="h-4 w-4" strokeWidth={1.5} />Unlock Places</CardTitle>
          <CardDescription>
            The key decrypts your history here, in this browser, and is wiped from memory when you close the tab, lock, or
            after 20 min idle. To avoid typing it every time, open it once and turn on Touch ID or fingerprint on this device.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {passkey ? (
              <div className="flex flex-wrap items-center gap-3 rounded-md border bg-raised px-3 py-3">
                <Button disabled={busy} onClick={onPasskey}><Fingerprint className="h-4 w-4" strokeWidth={1.5} />Open with Touch ID or fingerprint</Button>
                <button type="button" className="text-xs text-muted-foreground hover:underline" onClick={onForget}>Forget on this device</button>
              </div>
            ) : null}
            <input type="password" name="lugares-key" autoComplete="off" spellCheck={false} value={text}
              onChange={(e) => setText(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") submit(); }}
              placeholder="Places key (24 to 32 characters)"
              className="h-10 w-full rounded-md border bg-raised px-3 font-mono text-sm outline-none focus:ring-1 focus:ring-ring" />
            {problem ? <p className="text-xs text-warn">{problem}</p> : null}
            {error ? <p className="text-xs text-bad">{error}</p> : null}
            {verdict === "unknown" ? (
              <div className="space-y-2 rounded-md border bg-raised px-3 py-3 text-xs">
                <p>There is nothing encrypted yet to check the key against. Type it again to confirm: anything saved with a
                  mistyped key can't be opened.</p>
                <input type="password" autoComplete="off" spellCheck={false} value={again} onChange={(e) => setAgain(e.target.value)}
                  className="h-9 w-full rounded-md border bg-card px-3 font-mono text-sm outline-none" />
                <Button size="sm" disabled={busy || again !== text} onClick={() => onUnlock(text, true)}>Confirm and open</Button>
              </div>
            ) : null}
            {verdict === "wrong" ? (
              <div className="space-y-2 rounded-md border bg-raised px-3 py-3 text-xs">
                <p>That key doesn't open anything recent. If you know it's the right one (for example, someone pushed junk with
                  the phone's token), open it anyway. Whatever it can't open is counted separately, below the summary, and not shown.</p>
                <Button size="sm" variant="outline" disabled={busy} onClick={() => onUnlock(text, true)}>Open anyway</Button>
              </div>
            ) : null}
            <Button disabled={busy || !text || Boolean(problem)} onClick={submit}>
              <LockOpen className="h-4 w-4" strokeWidth={1.5} />{busy ? "Checking…" : "Unlock"}
            </Button>
          </div>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><KeyRound className="h-4 w-4" strokeWidth={1.5} />First time?</CardTitle>
          <CardDescription>
            {empty ? "Nothing is saved yet. " : ""}The key is created here, in the browser, not on zephyr. Save it in your personal
            1Password vault and also set it in OwnTracks as "Encryption key". Without it, nobody, not even zephyr, can read your history.
            If you lose it, the history is lost.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <Button variant="outline" size="sm" onClick={() => setFresh(generateKeyText())}>Generate new key</Button>
          {fresh ? (
            <div className="space-y-2">
              <code className="block select-all break-all rounded-md border bg-raised px-3 py-2 font-mono text-sm">{fresh}</code>
              <p className="text-xs text-muted-foreground">
                Copy it to 1Password (vault Personal, item "Diego OS Lugares") before using it. It won't be shown again.
              </p>
              <Button size="sm" variant="ghost" onClick={() => { setText(fresh); setFresh(null); }}>Use this key</Button>
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------- change key

type RotationState = { phase: "idle" | "saving" } | { phase: "done"; passkeyNote: string | null } | { phase: "error"; message: string };

function RotatePanel({ state, stale, onRotate, onClose }: { state: RotationState; stale: boolean; onRotate: (text: string) => void; onClose: () => void }) {
  const [fresh, setFresh] = useState(() => generateKeyText());
  const [again, setAgain] = useState("");
  const [forkOk, setForkOk] = useState(false);
  const done = state.phase === "done";
  useEffect(() => { if (done) { setFresh(""); setAgain(""); } }, [done]); // don't leave the new key on screen
  return (
    <Card className="mb-4">
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><KeyRound className="h-4 w-4" strokeWidth={1.5} />Change the Places key</CardTitle>
        <CardDescription>
          The new key keeps the old ones in a keyring encrypted with it: the new key alone opens everything, old data too. An
          old key that leaks no longer opens anything saved after the change. Nothing is re-encrypted or deleted, and what was
          already encrypted with the old key still opens with it (backups too).
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {done ? (
          <div className="space-y-2">
            <p className="flex items-center gap-2 font-medium"><Check className="h-4 w-4 text-ok" strokeWidth={1.5} />Done: this tab now uses the new key.</p>
            <p className="text-xs text-muted-foreground">
              Still to do on the phone: OwnTracks → Preferences → Security → Encryption key = the new one. Until then it keeps sending
              with the old key and it still opens here. On other devices with Touch ID / fingerprint: open with the new key and turn it on again.
            </p>
            {state.passkeyNote ? <p className="text-xs text-muted-foreground">{state.passkeyNote}</p> : null}
            <Button size="sm" variant="outline" onClick={onClose}>Close</Button>
          </div>
        ) : (
          <>
            <div className="space-y-1">
              <p className="text-xs text-muted-foreground">1. Your new key, generated here:</p>
              <code className="block select-all break-all rounded-md border bg-raised px-3 py-2 font-mono text-sm">{fresh}</code>
              <p className="text-xs text-muted-foreground">
                2. Save it in 1Password (vault Personal, item "Diego OS Lugares") as the password, and keep the old one in a
                "previous key" field.
              </p>
            </div>
            <div className="space-y-1">
              <p className="text-xs text-muted-foreground">3. Paste it from 1Password to confirm it was saved correctly:</p>
              <input type="password" autoComplete="off" spellCheck={false} value={again} onChange={(e) => setAgain(e.target.value)}
                className="h-9 w-full rounded-md border bg-raised px-3 font-mono text-sm outline-none focus:ring-1 focus:ring-ring" />
              {again && again !== fresh ? <p className="text-xs text-warn">Doesn't match the new key.</p> : null}
            </div>
            {stale ? (
              // Changing from an old key splits the history in two: the newest key wouldn't open what this one saves.
              <label className="flex items-start gap-2 rounded-md border border-warn/40 bg-raised px-3 py-2 text-xs">
                <input type="checkbox" className="mt-0.5" checked={forkOk} onChange={(e) => setForkOk(e.target.checked)} />
                <span>There is a keyring this key doesn't open. If you already changed keys before, cancel and open with that one:
                  changing from here leaves two histories that can't open each other. Check this only if that keyring is junk or a failed attempt.</span>
              </label>
            ) : null}
            {state.phase === "error" ? <p className="text-xs text-bad">{state.message}</p> : null}
            <div className="flex flex-wrap gap-2">
              <Button size="sm" disabled={state.phase === "saving" || !fresh || again !== fresh || (stale && !forkOk)} onClick={() => onRotate(fresh)}>
                {state.phase === "saving" ? "Saving the keyring…" : "Switch to the new key"}
              </Button>
              <Button size="sm" variant="ghost" disabled={state.phase === "saving"} onClick={onClose}>Cancel</Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------- day timeline

function DayTimeline({ segments, onPlace, nameOf }: { segments: Segment[]; onPlace: (p: Place) => void; nameOf: (p: Place) => string }) {
  if (!segments.length) return <Empty>No location data this day</Empty>;
  return (
    <ol className="relative space-y-1 border-l pl-4">
      {segments.map((s, i) => (
        <li key={i} className="relative py-1.5">
          <span className={cn("absolute -left-[21px] top-3 h-2.5 w-2.5 rounded-full border-2 border-card",
            s.kind === "stay" ? "bg-ink" : s.kind === "move" ? "bg-muted-foreground" : "gap-hatch bg-raised")} />
          <div className="flex items-baseline justify-between gap-3 text-sm">
            {s.kind === "stay" ? (
              <button type="button" className="min-w-0 truncate text-left font-medium hover:underline" onClick={() => s.stay.place && onPlace(s.stay.place)}>
                {s.stay.place ? nameOf(s.stay.place) : s.stay.name ?? "Place"}
              </button>
            ) : s.kind === "move" ? (
              <span className="text-subtle">Trip {s.mode} · {km(s.meters)}</span>
            ) : (
              <span className="text-muted-foreground">No data</span>
            )}
            <span className="shrink-0 font-mono text-xs text-muted-foreground tabular">{clock(s.s)} to {clock(s.e)}</span>
          </div>
          <div className="text-xs text-muted-foreground">{dur(s.e - s.s)}{s.kind === "stay" && s.stay.src === "google" ? " · from Google" : ""}</div>
        </li>
      ))}
    </ol>
  );
}

// ---------------------------------------------------------------- view

interface Loaded { days: Map<string, DayData>; imports: Map<string, ImportData> }

export function Places(props: { onAuthError: () => void }) {
  // If something decrypted has an unexpected shape, only this view goes down, not the whole dashboard.
  return <SafeBoundary fallback={<ErrorBox message="something in your history could not be shown (unexpected shape)" />}><PlacesView {...props} /></SafeBoundary>;
}

function PlacesView({ onAuthError }: { onAuthError: () => void }) {
  const dark = useDark();
  const keyRef = useRef<Key | null>(null);
  // Old keys (from the keyring, keyring.ts), each with its retirement time: they only open what arrived before it;
  // nothing is ever encrypted with them.
  const ringRef = useRef<{ key: Key; until: number }[]>([]);
  const alive = useRef(true);
  const keySet = (key: Key): KeySet => ({ current: key, older: ringRef.current });
  const [staleRing, setStaleRing] = useState<Ring | null>(null);
  const [rotation, setRotation] = useState<RotationState | null>(null);
  const rotationRef = useRef<RotationState["phase"] | null>(null);
  rotationRef.current = rotation?.phase ?? null;
  const [unlocked, setUnlocked] = useState(false);
  const [index, setIndex] = useState<LocIndex | null | "off">(null);
  const [error, setError] = useState<string | null>(null);
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [verdict, setVerdict] = useState<Verdict>(null);
  const [labelsSkipped, setLabelsSkipped] = useState(0);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [range, setRange] = useState(30);
  const [hours, setHours] = useState<[number, number]>([0, 24]);
  const [weekdays, setWeekdays] = useState<boolean[]>([true, true, true, true, true, true, true]);
  const [heatMode, setHeatMode] = useState<"tiempo" | "recorridos">("tiempo");
  const [day, setDay] = useState(() => localISO(new Date()));
  const [showDay, setShowDay] = useState(false);
  const [focus, setFocus] = useState<{ lat: number; lon: number } | null>(null);
  const [labels, setLabels] = useState<Label[]>([]);
  const [loaded, setLoaded] = useState<Loaded>({ days: new Map(), imports: new Map() });
  const [editing, setEditing] = useState<{ place: Place; name: string } | null>(null);
  const [selected, setSelected] = useState<Place | null>(null);
  const [passkey, setPasskey] = useState(() => hasPasskey());
  const [passkeyMsg, setPasskeyMsg] = useState<string | null>(null);
  const tried = useRef(false);

  const fail = useCallback((e: unknown) => {
    if (e instanceof AuthError) onAuthError(); else setError((e as Error).message);
  }, [onAuthError]);

  const lock = useCallback(() => {
    wipe(keyRef.current);
    keyRef.current = null;
    ringRef.current.forEach((o) => wipe(o.key));
    ringRef.current = [];
    setStaleRing(null);
    setRotation(null);
    setUnlocked(false);
    setLoaded({ days: new Map(), imports: new Map() });
    setLabels([]);
    setLabelsSkipped(0);
    setEditing(null);
    setSelected(null);
    setFocus(null);
    setVerdict(null);
    setPasskeyMsg(null);
    tried.current = true;
  }, []);

  useEffect(() => {
    fetchIndex().then((i) => setIndex(i ?? "off")).catch(fail);
  }, [fail]);

  // Auto-lock: 20 min without touching anything, or 5 min with the tab hidden. And on leaving the view. With wall
  // clocks (Date.now), not only setTimeout: timers stop while the device sleeps.
  useEffect(() => {
    if (!unlocked) return;
    let last = Date.now();
    let hiddenAt: number | null = document.hidden ? Date.now() : null;
    const check = () => {
      const now = Date.now();
      if (now - last > IDLE_LOCK_MS || (hiddenAt !== null && now - hiddenAt > HIDDEN_LOCK_MS)) lock();
    };
    const bump = () => { check(); last = Date.now(); };
    const vis = () => { check(); hiddenAt = document.hidden ? Date.now() : null; };
    const timer = window.setInterval(check, 15_000);
    const events = ["pointerdown", "keydown", "wheel"] as const;
    events.forEach((ev) => window.addEventListener(ev, bump, { passive: true }));
    document.addEventListener("visibilitychange", vis);
    window.addEventListener("focus", check);
    return () => {
      window.clearInterval(timer);
      events.forEach((ev) => window.removeEventListener(ev, bump));
      document.removeEventListener("visibilitychange", vis);
      window.removeEventListener("focus", check);
    };
  }, [unlocked, lock]);
  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; wipe(keyRef.current); ringRef.current.forEach((o) => wipe(o.key)); };
  }, []);

  const onUnlock = (text: string, force: boolean) => openWith(deriveKey(text), force);

  const openWith = async (key: Key, force: boolean) => {
    if (!index || index === "off") { wipe(key); return; }
    setBusy(true); setUnlockError(null);
    try {
      if (!force) {
        const v = await checkKey(key, index);
        if (v !== "ok") { wipe(key); setVerdict(v); if (v === "wrong") setUnlockError("That key doesn't open your history."); return; }
      }
      const ring = index.blobs.keyring?.length ? await loadRing(key, index.blobs.keyring) : null;
      if (!alive.current) { wipe(key); ring?.older.forEach((o) => wipe(o.key)); return; } // the view closed in the meantime
      ringRef.current.forEach((o) => wipe(o.key));
      ringRef.current = ring?.older ?? [];
      setStaleRing(ring?.stale ? ring : null);
      keyRef.current = key;
      setVerdict(null);
      setUnlocked(true);
      fetchLabels(keySet(key), index.blobs.labels).then((r) => {
        if (keyRef.current !== key) return; // locked in the meantime
        setLabels(r.labels); setLabelsSkipped(r.skipped);
      }).catch(fail);
    } catch (e) { wipe(key); fail(e); } finally { setBusy(false); }
  };

  // The passkey's key was saved already checked and AES-GCM authenticates it: it opens without testing it again.
  const onPasskey = async () => {
    setUnlockError(null);
    try { await openWith(await unlockWithPasskey(), true); }
    catch (e) {
      if ((e as Error).name === "NotAllowedError") return;      // Touch ID / fingerprint was cancelled
      setUnlockError(e instanceof PasskeyError ? e.message : `Passkey: ${(e as Error).message}`);
    }
  };
  const onForget = () => { forgetPasskey(); setPasskey(false); };
  const onEnroll = async () => {
    const key = keyRef.current;
    if (!usable(key)) return;
    setPasskeyMsg("Confirm with Touch ID or your fingerprint…");
    try {
      await enrollPasskey(key);
      setPasskey(true);
      setPasskeyMsg("Done. On this device, Places now opens with Touch ID or fingerprint.");
    } catch (e) {
      setPasskeyMsg((e as Error).name === "NotAllowedError" ? null
        : e instanceof PasskeyError ? e.message : `Could not turn it on: ${(e as Error).message}`);
    }
  };

  // With a passkey on this device, it is requested right away on entry (if the browser allows it without a click;
  // otherwise the button stays). Only when the view opens: after "Lock" or the auto-lock it isn't requested again by itself.
  useEffect(() => {
    if (tried.current || !passkey || unlocked || !index || index === "off" || !document.hasFocus()) return;
    tried.current = true;
    void onPasskey();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [passkey, unlocked, index]);

  // date range
  const today = localISO(new Date());
  const firstDay = useMemo(() => {
    if (!index || index === "off") return today;
    const c = [index.days[0]?.day, ...index.blobs.import.map((b) => b.period_start)].filter((x): x is string => Boolean(x)).sort();
    return c[0] ?? today;
  }, [index, today]);
  const from = useMemo(() => {
    if (range === 0) return firstDay;
    const d = new Date(); d.setDate(d.getDate() - (range - 1)); return localISO(d);
  }, [range, firstDay]);
  const fromTs = localDayStart(new Date(`${from}T12:00:00`));
  const toTs = localDayStart(new Date(`${today}T12:00:00`)) + 86400;

  // load what's missing from the range (days ±1, for time zones; overlapping imports)
  useEffect(() => {
    const key = keyRef.current;
    if (!unlocked || !key || !index || index === "off") return;
    const lo = isoDay(fromTs - 86400), hi = isoDay(toTs + 86400);
    const wantDays = index.days.filter((d) => d.day >= lo && d.day <= hi && !loaded.days.has(d.day)).map((d) => d.day);
    if (showDay && !loaded.days.has(day)) for (const d of index.days) if (Math.abs(Date.parse(d.day) - Date.parse(day)) <= 86400000 && !loaded.days.has(d.day) && !wantDays.includes(d.day)) wantDays.push(d.day);
    const wantImports = index.blobs.import.filter((b) => b.period_end >= lo && b.period_start <= hi && !loaded.imports.has(b.name));
    if (!wantDays.length && !wantImports.length) return;
    let cancelled = false;
    const total = wantDays.length + wantImports.length;
    let done = 0;
    const tick = () => { done += 1; if (!cancelled) setProgress(`Decrypting ${done} of ${total}…`); };
    (async () => {
      try {
        const keys = keySet(key);
        const days = await pool(wantDays, 6, async (d) => { const r = await fetchDay(keys, d); tick(); return [d, r] as const; });
        const imps = await pool(wantImports, 3, async (b) => { const r = await fetchImport(keys, b); tick(); return [b.name, r] as const; });
        if (cancelled || keyRef.current !== key) return;
        setLoaded((prev) => ({ days: new Map([...prev.days, ...days]), imports: new Map([...prev.imports, ...imps]) }));
      } catch (e) { fail(e); } finally { if (!cancelled) setProgress(null); }
    })();
    return () => { cancelled = true; };
  }, [unlocked, index, fromTs, toTs, loaded, fail, showDay, day]);

  // model: all in memory, recomputed when data or labels change
  const model = useMemo(() => {
    const raw: Point[] = [];
    const visits: Visit[] = [];
    const trips: Trip[] = [];
    let bad = 0, badImports = 0, skewed = 0, late = 0;
    const devices = new Set<string>();
    const add = <T,>(into: T[], from: T[]) => { for (const x of from) into.push(x); }; // no push(...): millions of points
    for (const d of loaded.days.values()) { add(raw, d.points); bad += d.bad; skewed += d.skewed; late += d.late; d.devices.forEach((x) => devices.add(x)); }
    for (const imp of loaded.imports.values()) {
      if (!imp.ok) { badImports += 1; continue; }
      add(raw, imp.points); add(visits, imp.visits); add(trips, imp.trips);
    }
    const points = normalizePoints(raw);
    const stays = mergeStays(detectStays(points), visits);
    const places = buildPlaces(stays, labels);
    return { points, stays, places, trips, bad, badImports, skewed, late, devices };
  }, [loaded, labels]);

  const keep = useCallback((t: number) => {
    if (t < fromTs || t >= toTs) return false;
    const d = new Date(t * 1000);
    const h = d.getHours();
    const inHours = hours[0] <= hours[1] ? h >= hours[0] && h < hours[1] : h >= hours[0] || h < hours[1];
    return inHours && weekdays[d.getDay()];
  }, [fromTs, toTs, hours, weekdays]);

  const view = useMemo(() => {
    const stays = model.stays.filter((s) => s.e > fromTs && s.s < toTs);
    const points = pointsBetween(model.points, fromTs, toTs);
    const heat = heatPoints(heatMode, stays, points, keep, fromTs, toTs);
    const placeSet = new Map<Place, { seconds: number; visits: number; last: number }>();
    for (const s of stays) {
      if (!s.place || !keep(s.s)) continue;
      const acc = placeSet.get(s.place) ?? { seconds: 0, visits: 0, last: 0 };
      acc.seconds += Math.min(s.e, toTs) - Math.max(s.s, fromTs); acc.visits += 1; acc.last = Math.max(acc.last, s.e);
      placeSet.set(s.place, acc);
    }
    const ranked = [...placeSet.entries()].sort((a, b) => b[1].seconds - a[1].seconds);
    const nDays = Math.round((toTs - fromTs) / 86400);
    return { heat, ranked, nDays, nPoints: points.length };
  }, [model, fromTs, toTs, heatMode, keep]);

  const home = useMemo(() => findHome(model.places, model.stays), [model]);
  const stats = useMemo(() => computeStats({ stays: model.stays, points: model.points, trips: model.trips, places: model.places,
    home, fromTs, toTs, keep }), [model, home, fromTs, toTs, keep]);

  const dayView = useMemo(() => {
    const s = localDayStart(new Date(`${day}T12:00:00`));
    const e = s + 86400;
    const pts = pointsBetween(model.points, s, e);
    return { path: pts, segments: daySegments(s, e, model.stays, model.points, model.trips) };
  }, [model, day]);

  // Before saving: is this still the current key? If there is a newer keyring it doesn't open, whatever is saved with it
  // can be read by whoever has this key and the new key ignores it. It asks (junk from someone with the dashboard token
  // also triggers this: that's why it asks instead of refusing).
  const confirmWrite = useCallback(async (key: Key): Promise<boolean> => {
    const fresh = await fetchIndex();
    if (!fresh) return false;
    const r = await loadRing(key, fresh.blobs.keyring ?? []);
    r.older.forEach((o) => wipe(o.key));
    if (!r.stale) return true;
    setStaleRing(r);
    return window.confirm("There is a newer Places key than this one. Whatever you save now can be read by anyone with this key, "
      + "and the new key won't see it. Save anyway?");
  }, []);

  const saveLabels = async (next: Label[]) => {
    const key = keyRef.current;
    if (!usable(key) || rotation?.phase === "saving") return;
    try {
      if (!(await confirmWrite(key))) return;
      await uploadLabels(key, next);
      if (keyRef.current === key) { setLabels(next); setEditing(null); }
    } catch (e) { if (!(e instanceof KeyGone)) fail(e); }
  };
  // Changing keys: first the keyring (encrypted with the new key, checked round trip); only if that worked does the tab
  // switch to the new key. Nothing is re-encrypted or deleted; the phone can keep the old key until you change it.
  const rotate = async (text: string) => {
    const old = keyRef.current;
    if (!usable(old) || !index || index === "off" || keyProblem(text)) return;
    if (importer.phase === "uploading") { setRotation({ phase: "error", message: "Wait for the import to finish." }); return; }
    const next = deriveKey(text);
    setRotation({ phase: "saving" });
    try {
      const retired = await saveRing(next, keySet(old), async () => {
        const fresh = await fetchIndex();
        if (!fresh) throw new Error("Places is not turned on on this server");
        setIndex(fresh);
        return fresh.blobs.keyring ?? [];
      });
      if (keyRef.current !== old || !alive.current) { wipe(next); retired.forEach((r) => wipe(r.key)); return; } // locked
      const before = ringRef.current;
      ringRef.current = retired; // copies, each with its retirement time
      keyRef.current = next;
      wipe(old);
      before.forEach((o) => wipe(o.key));
      setLoaded((prev) => ({ days: new Map(prev.days), imports: new Map(prev.imports) })); // retry whatever was cut off
      let passkeyNote: string | null = null;
      if (passkey) {
        try { await rewrapPasskey(next); passkeyNote = "Touch ID / fingerprint on this device now opens with the new key."; }
        catch (e) {
          passkeyNote = (e as Error).name === "NotAllowedError" || e instanceof PasskeyError
            ? "Touch ID / fingerprint on this device still has the old key: forget it here and turn it on again."
            : `Touch ID / fingerprint: ${(e as Error).message}`;
        }
      }
      setRotation({ phase: "done", passkeyNote });
    } catch (e) {
      wipe(next);
      if (e instanceof AuthError) { onAuthError(); return; }
      setRotation({ phase: "error", message: e instanceof KeyGone ? "It locked halfway; the key was not changed." : (e as Error).message });
    }
  };

  // Approximate name (street, neighborhood, known place) for places you haven't named; looked up here, offline.
  const [gazetteer, setGazetteer] = useState<Gazetteer | null>(null);
  useEffect(() => {
    if (!unlocked || gazetteer || !index || index === "off" || !index.names) return;
    let gone = false;
    fetchNames().then((raw) => { if (!gone && raw) setGazetteer(parseGazetteer(raw)); }).catch(() => { /* no names: the fallback stays */ });
    return () => { gone = true; };
  }, [unlocked, gazetteer, index]);
  const autoNames = useMemo(() => {
    const out = new Map<string, string>();
    if (gazetteer) for (const p of model.places) if (!p.name) { const n = describePlace(gazetteer, p.lat, p.lon); if (n) out.set(p.id, n); }
    return out;
  }, [gazetteer, model]);
  const nameOf = useCallback((p: Place) => placeName(p, autoNames.get(p.id)), [autoNames]);
  const onPlace = useCallback((p: Place) => { setFocus({ lat: p.lat, lon: p.lon }); setSelected(p); }, []);
  const placeStats = useMemo(() => {
    if (!selected) return null;
    const mine = model.stays.filter((s) => s.place?.id === selected.id);
    const byHour = new Array(24).fill(0), byDay = new Array(7).fill(0);
    for (const s of mine) {
      const end = Math.min(s.e, s.s + MAX_STAY_S);
      for (let t = s.s; t < end; t += 900) {
        const d = new Date(t * 1000);
        const slice = Math.min(900, end - t);
        byHour[d.getHours()] += slice; byDay[d.getDay()] += slice;
      }
    }
    const first = mine.reduce((a, s) => Math.min(a, s.s), Infinity), last = mine.reduce((a, s) => Math.max(a, s.e), 0);
    const total = mine.reduce((a, s) => a + (s.e - s.s), 0);
    return { place: model.places.find((p) => p.id === selected.id) ?? selected, visits: mine.length, first, last, total, byHour, byDay };
  }, [selected, model]);

  const importer = useTimelineImport(keyRef, () => { fetchIndex().then((i) => setIndex(i ?? "off")).catch(fail); }, fail,
    async (key) => rotationRef.current !== "saving" && confirmWrite(key));
  const header = (
    <PageHeader title="Places" subtitle="Where you have been. Encrypted on your phone and in this browser; zephyr stores data it cannot read"
      actions={unlocked ? (
        <div className="flex flex-wrap items-center gap-2">
          {passkeyAvailable() && !passkey ? (
            <Button variant="outline" size="sm" onClick={() => void onEnroll()}><Fingerprint className="h-4 w-4" strokeWidth={1.5} />Use Touch ID or fingerprint here</Button>
          ) : null}
          <ImportButton importer={importer} />
          <Button variant="outline" size="sm" disabled={rotation?.phase === "saving" || importer.phase === "uploading"} onClick={() => setRotation((r) => (r ? null : { phase: "idle" }))}>
            <KeyRound className="h-4 w-4" strokeWidth={1.5} />Change key
          </Button>
          <Button variant="outline" size="sm" onClick={lock}><Lock className="h-4 w-4" strokeWidth={1.5} />Lock</Button>
        </div>
      ) : null} />
  );
  if (error) return <>{header}<ErrorBox message={error} /></>;
  if (index === null) return <>{header}<Empty>Loading…</Empty></>;
  if (index === "off") return <>{header}<Empty>Places is not turned on on this server</Empty></>;
  if (!unlocked) {
    return <>{header}<Unlock onUnlock={onUnlock} verdict={verdict} error={unlockError} busy={busy} empty={!index.days.length && !index.blobs.import.length}
      passkey={passkey} onPasskey={() => void onPasskey()} onForget={onForget} /></>;
  }

  const shiftDay = (n: number) => { const d = new Date(`${day}T12:00:00`); d.setDate(d.getDate() + n); setDay(localISO(d)); setShowDay(true); };
  return (
    <div className="relative" {...importer.dropProps}>
      {importer.dragging ? (
        <div className="pointer-events-none fixed inset-4 z-50 flex items-center justify-center rounded-xl border-2 border-dashed border-ink bg-background/85 text-base font-medium">
          <span className="flex items-center gap-2"><Upload className="h-5 w-5" strokeWidth={1.5} />Drop your Timeline.json to import it</span>
        </div>
      ) : null}
      {header}
      <ImportPanel importer={importer} />
      {passkeyMsg ? <p className="mb-3 text-xs text-muted-foreground">{passkeyMsg}</p> : null}
      {staleRing ? (
        <div className="mb-3 rounded-md border border-warn/40 bg-raised px-3 py-2 text-xs">
          <p className="font-medium">This key is no longer the current one.</p>
          <p className="text-muted-foreground">
            There is a newer keyring{staleRing.newestStale ? ` (${shortDate(Date.parse(staleRing.newestStale) / 1000)})` : ""} that
            this key doesn't open: the key was changed and here you only see what came before. Lock and open with the new key
            {passkey ? "; then forget Touch ID / fingerprint on this device and turn it on again" : ""}. If you didn't change keys, it's junk
            someone uploaded: it opens nothing and can be ignored.
          </p>
        </div>
      ) : null}
      {rotation ? <RotatePanel state={rotation} stale={Boolean(staleRing)} onRotate={(t) => void rotate(t)} onClose={() => setRotation(null)} /> : null}
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <Tabs value={String(range)} onValueChange={(v) => setRange(Number(v))}><TabsList>
          {RANGES.map((r) => <TabsTrigger key={r.v} value={String(r.v)}>{r.l}</TabsTrigger>)}
        </TabsList></Tabs>
        <Tabs value={heatMode} onValueChange={(v) => setHeatMode(v as "tiempo" | "recorridos")}><TabsList>
          <TabsTrigger value="tiempo">Time</TabsTrigger><TabsTrigger value="recorridos">Routes</TabsTrigger>
        </TabsList></Tabs>
        <label className="flex items-center gap-1.5 text-xs text-muted-foreground">From
          <select className="h-8 rounded-md border bg-raised px-1 text-sm text-foreground" value={hours[0]} onChange={(e) => setHours([Number(e.target.value), hours[1]])}>
            {Array.from({ length: 24 }, (_, h) => <option key={h} value={h}>{pad(h)}:00</option>)}
          </select>to
          <select className="h-8 rounded-md border bg-raised px-1 text-sm text-foreground" value={hours[1]} onChange={(e) => setHours([hours[0], Number(e.target.value)])}>
            {Array.from({ length: 24 }, (_, h) => h + 1).map((h) => <option key={h} value={h}>{pad(h)}:00</option>)}
          </select>
        </label>
        <div className="flex gap-1">
          {WEEKDAYS.map((w, i) => (
            <button key={i} type="button" aria-pressed={weekdays[i]} onClick={() => setWeekdays(weekdays.map((x, j) => (j === i ? !x : x)))}
              className={cn("h-8 w-7 rounded-md border text-xs", weekdays[i] ? "bg-raised text-foreground" : "text-muted-foreground opacity-50")}>{w}</button>
          ))}
        </div>
        {progress ? <span className="text-xs text-muted-foreground">{progress}</span> : null}
      </div>

      <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-5">
        <MiniStat label="Away from home" value={stats.home && stats.daysWithData ? `${fmtHours(stats.awayS / stats.daysWithData)} a day` : "—"}
          sub={stats.home ? "average over days with data" : 'name your home "Home"'} />
        <MiniStat label="At home" value={stats.home && stats.known ? `${fmtN((100 * stats.homeS) / stats.known)}%` : "—"} sub="of the time with data" />
        <MiniStat label="Distance" value={kms(stats.meters)}
          sub={stats.daysWithData ? `${kms(stats.meters / stats.daysWithData)} a day` : "no trips"} />
        <MiniStat label="Places" value={fmtN(stats.places)} sub={stats.newPlaces ? `${fmtN(stats.newPlaces)} for the first time` : "none new"} />
        <MiniStat label="Farthest from home" value={stats.farthest ? kms(stats.farthest.meters) : "—"}
          sub={stats.farthest ? shortDate(stats.farthest.t) : stats.home ? "no points" : "home not known yet"} />
      </div>
      <p className="mt-2 text-xs text-muted-foreground">
        {fmtN(stats.daysWithData)} of {fmtN(view.nDays)} {view.nDays === 1 ? "day" : "days"} with data · {fmtN(view.nPoints)} {view.nPoints === 1 ? "point" : "points"}{model.devices.size ? ` from ${[...model.devices].join(", ")}` : ""}
        {model.bad + model.badImports ? ` · ${fmtN(model.bad + model.badImports)} did not open with your key and are ignored` : ""}
        {model.skewed ? ` · ${fmtN(model.skewed)} with an impossible date, set aside` : ""}
        {model.late ? ` · ${fmtN(model.late)} arrived with the old key after the grace period: change it in OwnTracks (they show when you open with the old key)` : ""}
      </p>

      <div className="mt-4 grid gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        <Card className="h-[420px] overflow-hidden p-0 sm:h-[560px]">
          {index.tiles.length ? null : <div className="border-b px-4 py-2 text-xs text-warn">No local base map: only the heat on an empty background.</div>}
          <PlacesMap tiles={index.tiles} heat={showDay ? [] : view.heat} path={showDay ? dayView.path : null}
            places={view.ranked.map(([p]) => p)} focus={focus} dark={dark} onPlace={onPlace} placeTitle={nameOf} />
        </Card>
        <Card className="flex h-[560px] flex-col">
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between gap-2">
              <CardTitle>Day</CardTitle>
              <div className="flex items-center gap-1">
                <Button size="icon" variant="ghost" aria-label="Previous day" onClick={() => shiftDay(-1)}><ChevronLeft className="h-4 w-4" /></Button>
                <input type="date" value={day} max={today} onChange={(e) => { if (e.target.value) { setDay(e.target.value); setShowDay(true); } }}
                  className="h-8 rounded-md border bg-raised px-2 text-sm" />
                <Button size="icon" variant="ghost" aria-label="Next day" disabled={day >= today} onClick={() => shiftDay(1)}><ChevronRight className="h-4 w-4" /></Button>
              </div>
            </div>
            <div className="flex gap-2 text-xs">
              <button type="button" className={cn("rounded px-2 py-0.5", !showDay ? "bg-raised text-foreground" : "text-muted-foreground")} onClick={() => setShowDay(false)}>Heat map</button>
              <button type="button" className={cn("rounded px-2 py-0.5", showDay ? "bg-raised text-foreground" : "text-muted-foreground")} onClick={() => setShowDay(true)}>Day route</button>
            </div>
          </CardHeader>
          <CardContent className="min-h-0 flex-1 overflow-y-auto">
            <DayTimeline segments={dayView.segments} onPlace={(p) => { onPlace(p); }} nameOf={nameOf} />
          </CardContent>
        </Card>
      </div>

      {placeStats ? <PlaceDetail stats={placeStats} onClose={() => setSelected(null)} nameOf={nameOf} /> : null}

      <PlacesPatterns stats={stats} placeName={nameOf} />

      {labelsSkipped ? (
        <Card className="mt-4 p-4 text-xs text-warn">
          {fmtN(labelsSkipped)} newer {labelsSkipped === 1 ? "set" : "sets"} of names did not open with your key: showing the latest one that does.
          If you didn't upload them, someone with the dashboard token is writing junk.
        </Card>
      ) : null}

      <Section title="Frequent places" subtitle="Sorted by time, with the range and filters above. Names you set are encrypted just like the points" />
      {view.ranked.length ? (
        <Card className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead><tr className="border-b text-left text-xs text-muted-foreground">
              <th className="px-4 py-2 font-normal">Place</th><th className="px-4 py-2 text-right font-normal">Time</th>
              <th className="px-4 py-2 text-right font-normal">Visits</th><th className="px-4 py-2 text-right font-normal">Last</th><th className="px-4 py-2" />
            </tr></thead>
            <tbody>
              {view.ranked.slice(0, 25).map(([p, s]) => (
                <tr key={p.id} className="border-b last:border-0">
                  <td className="max-w-[320px] px-4 py-2">
                    {editing?.place === p ? (
                      <form className="flex gap-2" onSubmit={(e) => {
                        e.preventDefault();
                        const name = editing.name.trim().slice(0, 80);
                        const rest = labels.filter((l) => l !== p.label);
                        void saveLabels(name ? [...rest, { id: p.label?.id ?? crypto.randomUUID(), lat: p.lat, lon: p.lon, r: p.label?.r ?? 150, name }] : rest);
                      }}>
                        <input autoFocus value={editing.name} maxLength={80} placeholder={nameOf(p)} onChange={(e) => setEditing({ place: p, name: e.target.value })}
                          className="h-8 min-w-0 flex-1 rounded-md border bg-raised px-2 text-sm" />
                        <Button size="sm" type="submit">Save</Button>
                      </form>
                    ) : (
                      <button type="button" className="flex min-w-0 items-center gap-2 text-left hover:underline" onClick={() => onPlace(p)}>
                        <MapPin className="h-3.5 w-3.5 shrink-0 text-muted-foreground" strokeWidth={1.5} />
                        <span className={cn("truncate", !p.name && "text-muted-foreground")}>{nameOf(p)}</span>
                      </button>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-4 py-2 text-right tabular">{dur(s.seconds)}</td>
                  <td className="px-4 py-2 text-right tabular">{fmtN(s.visits)}</td>
                  <td className="whitespace-nowrap px-4 py-2 text-right text-muted-foreground tabular">{shortDate(s.last)}</td>
                  <td className="px-4 py-2 text-right">
                    {editing?.place === p ? null : <Button size="sm" variant="ghost" onClick={() => setEditing({ place: p, name: p.label?.name ?? "" })}>{p.label ? "Rename" : "Name"}</Button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      ) : <Empty>No stays in this range</Empty>}

    </div>
  );
}

// ---------------------------------------------------------------- one place

function PlaceDetail({ stats, onClose, nameOf }: { stats: { place: Place; visits: number; first: number; last: number; total: number; byHour: number[]; byDay: number[] }; onClose: () => void; nameOf: (p: Place) => string }) {
  const maxH = Math.max(...stats.byHour, 1), maxD = Math.max(...stats.byDay, 1);
  return (
    <Card className="mt-4">
      <CardHeader className="pb-2">
        <div className="flex items-center justify-between gap-3">
          <CardTitle className="truncate">{nameOf(stats.place)}</CardTitle>
          <Button size="sm" variant="ghost" onClick={onClose}>Close</Button>
        </div>
        <CardDescription>
          {fmtN(stats.visits)} {stats.visits === 1 ? "visit" : "visits"} · {dur(stats.total)} in total · first {shortDate(stats.first)} · last {shortDate(stats.last)} · everything decrypted, no filters
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-6 md:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <div>
          <div className="mb-2 text-xs text-muted-foreground">What time you're there</div>
          <div className="flex h-20 items-end gap-[2px]">
            {stats.byHour.map((v, h) => (
              <div key={h} title={`${pad(h)}:00 · ${dur(v)}`} className="flex-1 rounded-t-[2px] bg-ink/80" style={{ height: `${Math.max(2, (100 * v) / maxH)}%`, opacity: v ? 1 : 0.15 }} />
            ))}
          </div>
          <div className="mt-1 flex justify-between font-mono text-[10px] text-muted-foreground"><span>00</span><span>06</span><span>12</span><span>18</span><span>24</span></div>
        </div>
        <div>
          <div className="mb-2 text-xs text-muted-foreground">Which days</div>
          <div className="flex h-20 items-end gap-1">
            {[1, 2, 3, 4, 5, 6, 0].map((d) => (
              <div key={d} className="flex flex-1 flex-col items-center gap-1">
                <div className="w-full rounded-t-[2px] bg-ink/80" style={{ height: `${Math.max(2, (64 * stats.byDay[d]) / maxD)}px`, opacity: stats.byDay[d] ? 1 : 0.15 }} />
                <span className="font-mono text-[10px] text-muted-foreground">{WEEKDAYS[d]}</span>
              </div>
            ))}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------- Google Timeline import

type Importer = ReturnType<typeof useTimelineImport>;

/** Google Timeline import: read and encrypted in this browser; only ciphertext goes to the server, one blob per month. */
function useTimelineImport(keyRef: React.MutableRefObject<Key | null>, onDone: () => void, onError: (e: unknown) => void,
  canWrite: (key: Key) => Promise<boolean>) {
  const [parsed, setParsed] = useState<Parsed | null>(null);
  const [notes, setNotes] = useState<string[]>([]);
  const [phase, setPhase] = useState<"idle" | "reading" | "ready" | "uploading" | "done" | "error">("idle");
  const [message, setMessage] = useState<string | null>(null);
  const [progress, setProgress] = useState<{ month: string; i: number; n: number } | null>(null);
  const [dragging, setDragging] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const depth = useRef(0);

  const reset = () => { setParsed(null); setNotes([]); setPhase("idle"); setMessage(null); setProgress(null); };

  const read = async (files: File[]) => {
    const json = files.filter((f) => /\.json$/i.test(f.name) || f.type === "application/json");
    if (!json.length) { setPhase("error"); setMessage("That is not a Google Timeline .json."); return; }
    setPhase("reading"); setMessage(json.length === 1 ? json[0].name : `${json.length} files`); setParsed(null); setNotes([]);
    const all: Parsed = { format: "", points: [], visits: [], trips: [] };
    const formats = new Set<string>();
    const found: string[] = [];
    try {
      for (const f of json) {
        if (f.size > MAX_IMPORT_BYTES) throw new Error(`${f.name} is larger than 1 GB`);
        const got = parseJsonLenient(await f.text());
        const one = parseTimeline(got.value);
        formats.add(one.format);
        for (const x of one.points) all.points.push(x);
        for (const x of one.visits) all.visits.push(x);
        for (const x of one.trips) all.trips.push(x);
        if (got.damage !== null) {
          found.push(`${f.name} was damaged: skipped ${fmtN(got.skipped)} ${got.skipped === 1 ? "entry" : "entries"}`
            + (got.truncated ? " and everything after the damage" : "") + `. Where the damage is (digits masked): "${got.damage}"`);
        }
      }
      all.format = [...formats].filter((x) => x !== "desconocido").join(" + ");
      setParsed(all); setNotes(found);
      if (all.points.length + all.visits.length) { setPhase("ready"); setMessage(null); }
      else { setPhase("error"); setMessage("Found nothing to import in that file."); }
    } catch (e) {
      setPhase("error"); setMessage(`Could not read it: ${(e as Error).message}`);
    }
  };

  const upload = async () => {
    const key = keyRef.current;
    if (!usable(key) || !parsed) return;
    const months = toMonthlyPayloads(parsed);
    setPhase("uploading"); setMessage(null);
    try {
      if (!(await canWrite(key))) { setPhase("ready"); setMessage("Nothing was uploaded."); return; }
      for (let i = 0; i < months.length; i++) {
        // If the page locked halfway, stop: never encrypt with a wiped key (it would be readable).
        if (keyRef.current !== key || !usable(key)) throw new KeyGone("locked");
        setProgress({ month: months[i].month, i, n: months.length });
        await uploadImport(key, months[i], monthBounds(months[i].month));
      }
      setPhase("done"); setProgress(null); setParsed(null);
      setMessage(`${months.length === 1 ? "1 month saved and encrypted" : `${fmtN(months.length)} months saved and encrypted`}. You can now delete the file from this device.`);
      onDone();
    } catch (e) {
      setPhase("error"); setProgress(null);
      setMessage(e instanceof KeyGone ? "Places locked and the upload stopped. Open it and import again: what was already uploaded isn't duplicated."
        : `Upload failed: ${(e as Error).message}`);
      if (e instanceof AuthError) onError(e);
    }
  };

  const busy = phase === "reading" || phase === "uploading";
  const hasFiles = (e: React.DragEvent) => Array.from(e.dataTransfer.types).includes("Files");
  const dropProps = {
    onDragEnter: (e: React.DragEvent) => { if (!hasFiles(e) || busy) return; depth.current += 1; setDragging(true); },
    onDragOver: (e: React.DragEvent) => { if (hasFiles(e) && !busy) e.preventDefault(); },
    onDragLeave: (e: React.DragEvent) => { if (!hasFiles(e)) return; depth.current = Math.max(0, depth.current - 1); if (!depth.current) setDragging(false); },
    onDrop: (e: React.DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault(); depth.current = 0; setDragging(false);
      if (!busy) void read(Array.from(e.dataTransfer.files));
    },
  };
  const pick = () => input.current?.click();
  const inputEl = (
    <input ref={input} type="file" accept=".json,application/json" multiple className="hidden"
      onChange={(e) => { void read(Array.from(e.target.files ?? [])); e.target.value = ""; }} />
  );
  return { parsed, notes, phase, message, progress, dragging, busy, pick, inputEl, dropProps, upload, reset };
}

function ImportButton({ importer }: { importer: Importer }) {
  return (
    <>
      <Button variant="outline" size="sm" disabled={importer.busy} onClick={importer.pick}
        title="Timeline.json exported from the phone, or Records.json and Semantic Location History from Google Takeout. You can also drop it on the page.">
        <Upload className="h-4 w-4" strokeWidth={1.5} />Import from Google
      </Button>
      {importer.inputEl}
    </>
  );
}

function ImportPanel({ importer }: { importer: Importer }) {
  const { parsed, notes, phase, message, progress } = importer;
  if (phase === "idle") return null;
  const span = parsed && parsed.points.length + parsed.visits.length ? (() => {
    let lo = Infinity, hi = -Infinity;
    for (const p of parsed.points) { if (p.t < lo) lo = p.t; if (p.t > hi) hi = p.t; }
    for (const v of parsed.visits) { if (v.s < lo) lo = v.s; if (v.e > hi) hi = v.e; }
    return `${shortDate(lo)} to ${shortDate(hi)}`;
  })() : null;
  const months = phase === "ready" && parsed ? toMonthlyPayloads(parsed).length : 0;
  return (
    <Card className="mb-4" role="status" aria-live="polite">
      <CardContent className="flex flex-wrap items-center gap-x-6 gap-y-3 py-4 text-[13px]">
        <div className="flex min-w-0 flex-1 items-center gap-3">
          <span className={cn("flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-raised",
            phase === "error" && "text-warn", phase === "done" && "text-ink")}>
            {phase === "done" ? <Check className="h-4 w-4" strokeWidth={1.5} /> : <Upload className="h-4 w-4" strokeWidth={1.5} />}
          </span>
          <div className="min-w-0">
            {phase === "reading" ? <div>Reading <span className="text-subtle">{message}</span> in this browser…</div> : null}
            {phase === "ready" && parsed ? (
              <>
                <div className="font-medium">{parsed.format || "Google Timeline"}{span ? <span className="font-normal text-subtle"> · {span}</span> : null}</div>
                <div className="text-muted-foreground">
                  {fmtN(parsed.points.length)} {parsed.points.length === 1 ? "point" : "points"} · {fmtN(parsed.visits.length)} {parsed.visits.length === 1 ? "visit" : "visits"} · {fmtN(parsed.trips.length)} {parsed.trips.length === 1 ? "trip" : "trips"}. Encrypted here and uploaded in {fmtN(months)} {months === 1 ? "block" : "blocks"}, one per month.
                </div>
              </>
            ) : null}
            {phase === "uploading" && progress ? (
              <>
                <div>Encrypting and uploading <span className="font-mono tabular">{progress.month}</span> <span className="text-muted-foreground">({fmtN(progress.i + 1)} of {fmtN(progress.n)})</span></div>
                <div className="mt-2 h-1 w-full max-w-sm overflow-hidden rounded-[2px] bg-raised">
                  <div className="h-full bg-ink transition-[width] duration-300" style={{ width: `${(100 * (progress.i + 1)) / progress.n}%` }} />
                </div>
              </>
            ) : null}
            {phase === "done" || phase === "error" ? <div className={cn(phase === "error" && "text-warn")}>{message}</div> : null}
            {notes.map((n) => <div key={n} className="mt-1 text-xs text-warn">{n}</div>)}
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {phase === "ready" ? <Button size="sm" onClick={() => void importer.upload()}>Encrypt and save</Button> : null}
          {phase === "ready" || phase === "error" ? <Button size="sm" variant="ghost" onClick={importer.reset}>Discard</Button> : null}
          {phase === "done" ? <Button size="sm" variant="ghost" onClick={importer.reset}>Close</Button> : null}
        </div>
      </CardContent>
    </Card>
  );
}
