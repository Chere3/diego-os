const nf = new Intl.NumberFormat("es-MX");
const money = new Intl.NumberFormat("es-MX", { style: "currency", currency: "MXN", maximumFractionDigits: 0 });

export const fmtN = (v: number | null | undefined) => (v === null || v === undefined ? "—" : nf.format(Math.round(v)));
export const fmtMoney = (minor: number) => money.format(minor / 100);
export const pad = (n: number) => String(n).padStart(2, "0");
export const localISO = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
export const daysAgo = (n: number) => { const d = new Date(); d.setDate(d.getDate() - n); return localISO(d); };
export const fmtDay = (iso?: string | null) =>
  !iso ? "—" : new Date(iso.length === 10 ? `${iso}T12:00:00` : iso).toLocaleDateString("es-MX", { day: "numeric", month: "short" });
export const fmtWeekday = (iso: string) => new Date(`${iso}T12:00:00`).toLocaleDateString("es-MX", { weekday: "short", day: "numeric" });
export const fmtDateTime = (iso?: string | null) =>
  !iso ? "nunca" : new Date(iso).toLocaleString("es-MX", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
export const hm = (min: number | null | undefined) => (min === null || min === undefined ? "—" : `${Math.floor(min / 60)} h ${pad(Math.round(min % 60))}`);
export const hhmm = (min: number) => `${pad(Math.floor(min / 60) % 24)}:${pad(Math.round(min % 60))}`;
export const toMinutes = (t?: string | null) => (t ? Number(t.slice(0, 2)) * 60 + Number(t.slice(3, 5)) : null);
export const monthName = (key: string) => {
  const [y, m] = key.split("-").map(Number);
  return new Date(y, m - 1, 15).toLocaleDateString("es-MX", { month: "long", year: "numeric" });
};
export const monthShort = (key: string) => {
  const [y, m] = key.split("-").map(Number);
  return new Date(y, m - 1, 15).toLocaleDateString("es-MX", { month: "short" });
};

export const EXERCISE_ES: Record<string, string> = {
  STRENGTH_TRAINING: "Fuerza", WEIGHTLIFTING: "Pesas", WALKING: "Caminata", CARDIO_WORKOUT: "Cardio", RUNNING: "Carrera",
  STATIONARY_BIKE: "Bici fija", SWIMMING: "Natación", RACKET_SPORTS: "Raqueta", GOLF: "Golf", WORKOUT: "Entrenamiento",
};
export const SOURCE_ES: Record<string, string> = { fitbit: "Fitbit", diego_money: "Diego Money", tenaz: "Tenaz" };
export const STATUS_ES: Record<string, string> = { ok: "Al día", stale: "Atrasada", failed: "Fallando", never_run: "Sin datos aún", disabled: "Apagada" };

// Marcas en horas redondas para ejes de "hora del día" (minutos desde medianoche).
export function hourTicks(values: (number | null)[]): number[] {
  const v = values.filter((x): x is number => x !== null);
  if (!v.length) return [];
  const lo = Math.floor(Math.min(...v) / 60) * 60, hi = Math.ceil(Math.max(...v) / 60) * 60;
  const step = hi - lo > 6 * 60 ? 120 : 60;
  const out: number[] = [];
  for (let t = lo; t <= hi; t += step) out.push(t);
  return out;
}
