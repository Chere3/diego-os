// Kasa desk: shared by Overview and Home. Kept apart so Overview doesn't pull the Home view into its file.
import { arr, num, obj, type Obj, str } from "@/lib/data";

export const isEcho = (name: string) => name === "Alexa" || name === "Echo";

// For Overview: desk watts right now.
export function deskWattsNow(data: Obj | undefined | null): number | null {
  if (!data) return null;
  const outlets = arr(data.outlets).map(obj).filter((o): o is Obj => o !== null).filter((o) => !isEcho(str(o.outlet) ?? ""));
  const vals = outlets.map((o) => num(o.power_w)).filter((v): v is number => v !== null);
  return vals.length ? vals.reduce((a, b) => a + b, 0) : null;
}
