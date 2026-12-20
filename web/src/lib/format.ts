// Dates and numbers in en-US. Money is MXN shown with a plain "$" (narrowSymbol; "symbol" would print "MX$").
export const LOCALE = "en-US";
const nf = new Intl.NumberFormat(LOCALE);
const money = new Intl.NumberFormat(LOCALE, { style: "currency", currency: "MXN", currencyDisplay: "narrowSymbol", maximumFractionDigits: 0 });

export const fmtN = (v: number | null | undefined) => (v === null || v === undefined ? "—" : nf.format(Math.round(v)));
export const fmtMoney = (minor: number) => money.format(minor / 100);
export const pad = (n: number) => String(n).padStart(2, "0");
export const localISO = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
export const daysAgo = (n: number) => { const d = new Date(); d.setDate(d.getDate() - n); return localISO(d); };
// Creating an Intl.DateTimeFormat is costly (toLocaleDateString makes one per call) and the charts format each
// axis tick many times while measuring: one formatter per set of options, made once.
const dtfs = new Map<string, Intl.DateTimeFormat>();
export function dtf(opts: Intl.DateTimeFormatOptions): Intl.DateTimeFormat {
  const key = JSON.stringify(opts);
  let f = dtfs.get(key);
  if (!f) { f = new Intl.DateTimeFormat(LOCALE, opts); dtfs.set(key, f); }
  return f;
}
// And the finished text per date: a 30-day axis asks for the same 30 strings over and over.
function memo(fn: (key: string) => string, max = 2000): (key: string) => string {
  const seen = new Map<string, string>();
  return (key) => {
    let out = seen.get(key);
    if (out === undefined) {
      out = fn(key);
      if (seen.size >= max) seen.clear();
      seen.set(key, out);
    }
    return out;
  };
}
const DAY_MONTH = dtf({ day: "numeric", month: "short" });
const WEEKDAY_DAY = dtf({ weekday: "short", day: "numeric" });
const DATE_TIME = dtf({ day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
const MONTH_YEAR = dtf({ month: "long", year: "numeric" });
const MONTH_SHORT = dtf({ month: "short" });
const CLOCK = dtf({ hour: "2-digit", minute: "2-digit", hour12: false });
const dayText = memo((iso) => DAY_MONTH.format(new Date(iso.length === 10 ? `${iso}T12:00:00` : iso)));
const weekdayText = memo((iso) => WEEKDAY_DAY.format(new Date(`${iso}T12:00:00`)));
export const fmtDay = (iso?: string | null) => (!iso ? "—" : dayText(iso));
export const fmtWeekday = (iso: string) => weekdayText(iso);
export const fmtDateTime = (iso?: string | null) => (!iso ? "never" : DATE_TIME.format(new Date(iso)));
export const hm = (min: number | null | undefined) => (min === null || min === undefined ? "—" : `${Math.floor(min / 60)} h ${pad(Math.round(min % 60))}`);
export const hhmm = (min: number) => `${pad(Math.floor(min / 60) % 24)}:${pad(Math.round(min % 60))}`;
export const toMinutes = (t?: string | null) => (t ? Number(t.slice(0, 2)) * 60 + Number(t.slice(3, 5)) : null);
export const monthName = memo((key: string) => {
  const [y, m] = key.split("-").map(Number);
  return MONTH_YEAR.format(new Date(y, m - 1, 15));
});
export const monthShort = memo((key: string) => {
  const [y, m] = key.split("-").map(Number);
  return MONTH_SHORT.format(new Date(y, m - 1, 15));
});

export const EXERCISE_LABEL: Record<string, string> = {
  STRENGTH_TRAINING: "Strength", WEIGHTLIFTING: "Weights", WALKING: "Walk", CARDIO_WORKOUT: "Cardio", RUNNING: "Run",
  STATIONARY_BIKE: "Stationary bike", SWIMMING: "Swim", RACKET_SPORTS: "Racket", GOLF: "Golf", WORKOUT: "Workout",
};
export const SOURCE_LABEL: Record<string, string> = {
  fitbit: "Fitbit", diego_money: "Diego Money", diego_money_balances: "Diego Money · balances", cuadra: "Cuadra", tenaz: "Tenaz",
  uag_canvas: "UAG Canvas", oralb: "Oral-B", kasa_energy: "Kasa · desk", smart_wake: "Wake-up alarm", bedroom_ops: "Bedroom",
  hidro: "Hidro", career_ops: "Career Ops", linkedin: "LinkedIn", whatsapp_bot: "WhatsApp bot", tivra: "Tivra",
};
export const STATUS_LABEL: Record<string, string> = { ok: "Up to date", stale: "Behind", failed: "Failing", never_run: "No data yet", disabled: "Off" };

// Ticks on whole hours for "time of day" axes (minutes since midnight).
export function hourTicks(values: (number | null)[]): number[] {
  const v = values.filter((x): x is number => x !== null);
  if (!v.length) return [];
  const lo = Math.floor(Math.min(...v) / 60) * 60, hi = Math.ceil(Math.max(...v) / 60) * 60;
  const step = hi - lo > 6 * 60 ? 120 : 60;
  const out: number[] = [];
  for (let t = lo; t <= hi; t += step) out.push(t);
  return out;
}

const nf1 = new Intl.NumberFormat(LOCALE, { maximumFractionDigits: 1 });
export const fmtN1 = (v: number | null | undefined) => (v === null || v === undefined ? "—" : nf1.format(v));
export const fmtWh = (v: number | null | undefined) => (v === null || v === undefined ? "—" : v >= 1000 ? `${nf1.format(v / 1000)} kWh` : `${nf.format(Math.round(v))} Wh`);
export const fmtMoneyOrDash = (minor: number | null | undefined) => (minor === null || minor === undefined ? "—" : fmtMoney(minor));
// Money axis in pesos (not cents): $12k, $1.2M.
export const moneyTick = (pesos: number) => {
  const a = Math.abs(pesos), sign = pesos < 0 ? "−" : "";
  return a >= 1e6 ? `${sign}$${nf1.format(a / 1e6)}M` : a >= 1000 ? `${sign}$${Math.round(a / 1000)}k` : `${sign}$${Math.round(a)}`;
};
export const fmtPct = (v: number | null | undefined, digits = 0) => (v === null || v === undefined ? "—" : `${v.toFixed(digits)}%`);
// Browser's local time for an ISO instant (e.g. fetched_at).
export const fmtClock = (iso?: string | null) => {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : CLOCK.format(d);
};
// Time written in the ISO (source zone): "…T06:04:31-06:00" → "06:04".
export const wallClock = (iso?: unknown) => (typeof iso === "string" && iso.length >= 16 && iso[10] === "T" ? iso.slice(11, 16) : "—");
