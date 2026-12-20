// Places: all decryption happens HERE, in the browser. The server only stores and serves ciphertext.
//
// The key is the same OwnTracks "Encryption key": an ASCII string the app pads with zeros to 32 bytes
// (libsodium secretbox = XSalsa20-Poly1305). Format of each message: nonce(24) || secretbox (16-byte MAC + data).
// The key lives in memory (never in clear in localStorage, the URL or the server) and is wiped on lock.
// Optional per device: wrapped with a passkey (passkey.ts), which only opens with Touch ID / fingerprint.
import nacl from "tweetnacl";

export const KEY_MIN = 24;
export const KEY_MAX = 32;
const NONCE = nacl.secretbox.nonceLength; // 24

export type Key = Uint8Array & { readonly __key: unique symbol };
/** One key or several (the current one first, then the keyring's: keyring.ts). Decrypts with whichever opens; always
 * encrypts with a single one, the current key. */
export type Keys = Key | readonly Key[];
const many = (keys: Keys): readonly Key[] => (Array.isArray(keys) ? keys : [keys as Key]);

/** The current key and the older ones, each with its retirement (`until`, ms): an older key only opens what ARRIVED at
 * zephyr before it was retired. So whoever holds a leaked old key (or a tab that kept using it) cannot slip in new
 * names, imports or keyrings: the current key ignores them. */
export interface KeySet { current: Key; older: readonly { key: Key; until: number }[] }
/** Phone points: OwnTracks keeps the previous key until Diego changes it there; they are accepted for 14 days. */
export const POINT_GRACE_MS = 14 * 86400_000;

export function isKeySet(k: Key | KeySet): k is KeySet {
  return !(k instanceof Uint8Array);
}

/** The keys that may open something that arrived at `arrivedMs` (null = unknown: only the current one). */
export function keysAt(k: Key | KeySet, arrivedMs: number | null, graceMs = 0): Key[] {
  if (!isKeySet(k)) return [k];
  const out = [k.current];
  if (arrivedMs !== null && Number.isFinite(arrivedMs)) for (const o of k.older) if (arrivedMs < o.until + graceMs) out.push(o.key);
  return out;
}

/** Problem with the typed key (null = fine). Printable ASCII only: that way OwnTracks and the browser see the same bytes. */
export function keyProblem(text: string): string | null {
  if (!/^[\x21-\x7e]*$/.test(text)) return "Only ASCII letters, digits and symbols (no spaces or accents).";
  if (text.length < KEY_MIN) return `At least ${KEY_MIN} characters (the key protects your whole history).`;
  if (text.length > KEY_MAX) return `At most ${KEY_MAX} characters: OwnTracks only uses 32 bytes.`;
  return null;
}

export function deriveKey(text: string): Key {
  const key = new Uint8Array(32);
  key.set(new TextEncoder().encode(text).subarray(0, 32));
  return key as Key;
}

export function wipe(key: Key | null) {
  key?.fill(0);
}

/** New 32-character [A-Za-z0-9] key (~190 bits), generated here; it is saved in 1Password, not on zephyr. */
export function generateKeyText(): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const out: string[] = [];
  const buf = new Uint8Array(1);
  while (out.length < 32) {
    crypto.getRandomValues(buf);
    if (buf[0] < 248) out.push(alphabet[buf[0] % 62]); // no bias: 248 = 4 × 62
  }
  return out.join("");
}

export function b64encode(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function b64decode(text: string): Uint8Array {
  const bin = atob(text);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function open(keys: Keys, sealed: Uint8Array): Uint8Array | null {
  if (sealed.length < NONCE + nacl.secretbox.overheadLength) return null;
  for (const key of many(keys)) {
    if (!usable(key)) continue; // a wiped key (lock halfway through) opens nothing
    const plain = nacl.secretbox.open(sealed.subarray(NONCE), sealed.subarray(0, NONCE), key);
    if (plain) return plain;
  }
  return null;
}

export class KeyGone extends Error {}

/** A wiped key (lock in the middle of an upload) is 32 zeros: encrypting with it would leave data readable by
 * anyone. Never encrypt with such a key. */
export function usable(key: Key | null): key is Key {
  return Boolean(key) && key!.some((b) => b !== 0);
}

export function seal(key: Key, plain: Uint8Array): Uint8Array {
  if (!usable(key)) throw new KeyGone("key wiped");
  const nonce = nacl.randomBytes(NONCE);
  const box = nacl.secretbox(plain, nonce, key);
  const out = new Uint8Array(NONCE + box.length);
  out.set(nonce);
  out.set(box, NONCE);
  return out;
}

async function pipe(data: Uint8Array, stream: CompressionStream | DecompressionStream, maxBytes = Infinity): Promise<Uint8Array> {
  const body = new Blob([data]).stream().pipeThrough(stream);
  if (maxBytes === Infinity) return new Uint8Array(await new Response(body).arrayBuffer());
  // With a cap: a gzip "bomb" (kB that become GB) is cut off here, without filling memory.
  const reader = body.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) { await reader.cancel(); throw new Error("too large"); }
    parts.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const part of parts) { out.set(part, at); at += part.length; }
  return out;
}

/** JSON → gzip → secretbox. For imports and labels (the page uploads them; the server cannot read them). */
export async function sealJson(key: Key, value: unknown): Promise<Uint8Array> {
  const gz = await pipe(new TextEncoder().encode(JSON.stringify(value)), new CompressionStream("gzip"));
  return seal(key, gz);
}

/** `maxBytes`: cap on the decompressed size (the keyring and labels are small; an import is one month). */
export async function openJson<T>(keys: Keys, sealed: Uint8Array, maxBytes = 512 * 1024 * 1024): Promise<T | null> {
  const gz = open(keys, sealed);
  if (!gz) return null;
  try {
    return JSON.parse(new TextDecoder().decode(await pipe(gz, new DecompressionStream("gzip"), maxBytes))) as T;
  } catch {
    return null;
  }
}

/** An OwnTracks message: the stored line carries `c` = base64(nonce || secretbox(JSON)). */
export function openOwnTracks(keys: Keys, b64: string): Record<string, unknown> | null {
  let sealed: Uint8Array;
  try { sealed = b64decode(b64); } catch { return null; }
  const plain = open(keys, sealed);
  if (!plain) return null;
  try {
    const msg = JSON.parse(new TextDecoder().decode(plain));
    return msg && typeof msg === "object" && !Array.isArray(msg) ? msg as Record<string, unknown> : null;
  } catch {
    return null;
  }
}
