// Passkey unlock (Touch ID on the Mac, fingerprint on the Pixel): optional and per device.
//
// The device stores the Places key WRAPPED: AES-GCM with a key derived from the WebAuthn PRF extension. The
// authenticator only releases that secret after verifying the user (fingerprint, Touch ID or device PIN), so what is
// stored in localStorage is useless without Diego's finger, and it never leaves the device or reaches zephyr.
//
// Without PRF (a browser or passkey manager that lacks it) nothing is stored: there is never a plaintext fallback.
//
// STORE and INFO are a storage key and the HKDF info string, and the rp/user names are what existing passkeys were
// enrolled with: all stay byte-for-byte as they were (Spanish feature name included).
import { type Key, usable } from "./crypto";

const STORE = "diego-os-lugares-passkey-v1";
const INFO = new TextEncoder().encode("diego-os lugares passkey wrap v1");

interface Stored { v: 1; cred: string; salt: string; iv: string; ct: string; at: number }

const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));

export class PasskeyError extends Error {}

export function passkeyAvailable(): boolean {
  return typeof window !== "undefined" && window.isSecureContext && "PublicKeyCredential" in window && Boolean(navigator.credentials);
}

function load(): Stored | null {
  try {
    const raw = localStorage.getItem(STORE);
    if (!raw) return null;
    const s = JSON.parse(raw) as Stored;
    return s && s.v === 1 && typeof s.cred === "string" && typeof s.salt === "string" && typeof s.iv === "string"
      && typeof s.ct === "string" ? s : null;
  } catch { return null; }
}

export function hasPasskey(): boolean {
  return passkeyAvailable() && load() !== null;
}

export function forgetPasskey() {
  try { localStorage.removeItem(STORE); } catch { /* no storage */ }
}

async function wrapKey(prf: ArrayBuffer): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", prf, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: INFO }, base,
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

type PrfOut = { enabled?: boolean; results?: { first?: ArrayBuffer } };
const prfOf = (cred: PublicKeyCredential): PrfOut | undefined =>
  (cred.getClientExtensionResults() as { prf?: PrfOut }).prf;

async function evalPrf(credId: Uint8Array, salt: Uint8Array): Promise<ArrayBuffer> {
  const got = await navigator.credentials.get({
    publicKey: {
      challenge: rand(32),
      allowCredentials: [{ type: "public-key", id: credId }],
      userVerification: "required",
      timeout: 60_000,
      extensions: { prf: { eval: { first: salt } } } as AuthenticationExtensionsClientInputs,
    },
  }) as PublicKeyCredential | null;
  const first = got ? prfOf(got)?.results?.first : undefined;
  if (!first) throw new PasskeyError("This passkey manager does not provide the secret (PRF) that is needed.");
  return first;
}

/** Creates a Places passkey on this device and stores the wrapped key. Asks for Touch ID/fingerprint once or twice. */
export async function enrollPasskey(live: Key): Promise<void> {
  if (!passkeyAvailable()) throw new PasskeyError("This browser does not support passkeys.");
  // Copy BEFORE Touch ID: if the tab locks meanwhile, the live key turns into zeros and zeros would get wrapped
  // (the passkey would silently stop working).
  if (!usable(live)) throw new PasskeyError("Places locked.");
  const key = live.slice() as Key;
  try { await enroll(key); } finally { key.fill(0); }
}

async function enroll(key: Key): Promise<void> {
  const salt = rand(32);
  const created = await navigator.credentials.create({
    publicKey: {
      rp: { name: "Diego OS · Lugares" },
      user: { id: rand(16), name: "lugares", displayName: "Diego OS Lugares" },
      challenge: rand(32),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
      timeout: 60_000,
      extensions: { prf: { eval: { first: salt } } } as AuthenticationExtensionsClientInputs,
    },
  }) as PublicKeyCredential | null;
  if (!created) throw new PasskeyError("The passkey was not created.");
  const credId = new Uint8Array(created.rawId);
  const prf = prfOf(created);
  if (prf?.enabled === false) throw new PasskeyError("That passkey manager does not support PRF; pick the device one (iCloud or Google).");
  const secret = prf?.results?.first ?? await evalPrf(credId, salt);
  const iv = rand(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await wrapKey(secret), key));
  const record: Stored = { v: 1, cred: b64(credId), salt: b64(salt), iv: b64(iv), ct: b64(ct), at: Date.now() };
  try { localStorage.setItem(STORE, JSON.stringify(record)); } catch { throw new PasskeyError("This browser does not allow saving."); }
}

/** Asks for Touch ID/fingerprint and returns this device's Places key. */
export async function unlockWithPasskey(): Promise<Key> {
  const s = load();
  if (!s) throw new PasskeyError("There is no Places passkey on this device.");
  const secret = await evalPrf(unb64(s.cred), unb64(s.salt));
  let plain: ArrayBuffer;
  try {
    plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(s.iv) }, await wrapKey(secret), unb64(s.ct));
  } catch {
    throw new PasskeyError("The passkey does not open the stored key. Forget this device and turn it on again.");
  }
  const key = new Uint8Array(plain);
  if (key.length !== 32 || !usable(key as Key)) { key.fill(0); throw new PasskeyError("Invalid stored key. Forget this device and turn it on again."); }
  return key as Key;
}

/** After changing the Places key: stores the NEW one wrapped with this device's same passkey (another Touch ID /
 * fingerprint, without creating another passkey). New salt, so the PRF secret and the wrapping are new too. */
export async function rewrapPasskey(live: Key): Promise<void> {
  const s = load();
  if (!s) throw new PasskeyError("There is no Places passkey on this device.");
  if (!usable(live)) throw new PasskeyError("Places locked.");
  const key = live.slice() as Key; // copy before Touch ID (see enrollPasskey)
  try {
    const salt = rand(32);
    const secret = await evalPrf(unb64(s.cred), salt);
    const iv = rand(12);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await wrapKey(secret), key));
    const record: Stored = { v: 1, cred: s.cred, salt: b64(salt), iv: b64(iv), ct: b64(ct), at: Date.now() };
    try { localStorage.setItem(STORE, JSON.stringify(record)); } catch { throw new PasskeyError("This browser does not allow saving."); }
  } finally { key.fill(0); }
}
