// Verschlüsselte Ablage der Wörter: PBKDF2-SHA256 (600.000 Runden) + AES-GCM 256, nur lokal.
const KEY = 'taosigner-vault-v1';
const ITER = 600000;
const enc = new TextEncoder(), dec = new TextDecoder();
// In Stücken umwandeln: „...“ über ein großes Array (z. B. Tracking mit Hunderten Bewegungen) sprengt sonst den Aufrufstapel.
export const b64 = u => { const a = new Uint8Array(u); let s = ''; for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function deriveKey(pin, salt, iter) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
export async function encrypt(secret, pin) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(pin, salt, ITER);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(secret)));
  return { v: 1, iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
}
export async function decrypt(blob, pin) {
  const key = await deriveKey(pin, unb64(blob.salt), blob.iter);
  try { return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(blob.iv) }, key, unb64(blob.ct)))); }
  catch { throw new Error('Falsche PIN'); }
}
/** Klartext neben den Blobs: der zufällige Schlüssel macht die AES-Hülle kryptographisch gleichwertig unverschlüsselt. */
export const NO_PIN_WARN = 'Ohne PIN wird dein Seed unverschlüsselt in diesem Browser gespeichert. Jeder mit Zugriff auf dieses Gerät kann die Wallet öffnen und Geld senden. Nur für Test-Wallets/kleine Beträge.';
let pendingNoPinKey = null;
export function makeNoPinKey() {
  return b64(crypto.getRandomValues(new Uint8Array(32)));
}
export function isNoPin(st) {
  if (st === undefined) { try { st = JSON.parse(localStorage.getItem(KEY)); } catch { st = null; } }
  return !!(st && st.noPin === true && typeof st.noPinKey === 'string' && st.noPinKey.length > 0);
}
export function noPinKey(st) {
  if (st === undefined) { try { st = JSON.parse(localStorage.getItem(KEY)); } catch { st = null; } }
  return isNoPin(st) ? st.noPinKey : null;
}
export function armNoPin(key) { pendingNoPinKey = key; }
export function disarmNoPin() { pendingNoPinKey = null; }

export const storage = {
  load() { try { return JSON.parse(localStorage.getItem(KEY)); } catch { return null; } },
  save(v) {
    const cur = this.load();
    const out = { ...v };
    if (out.noPin === false) { delete out.noPin; delete out.noPinKey; }
    else if (pendingNoPinKey) { out.noPin = true; out.noPinKey = pendingNoPinKey; pendingNoPinKey = null; }
    else if (cur && cur.noPin && cur.noPinKey && out.noPinKey == null && out.noPin !== false) {
      out.noPin = true; out.noPinKey = cur.noPinKey;
    }
    localStorage.setItem(KEY, JSON.stringify(out));
  },
  clear() { pendingNoPinKey = null; localStorage.removeItem(KEY); },
};

// ---------- Sitzungsschlüssel für die Watch-only-Liste ----------
// Eigener Salt → eigener Schlüssel (nicht der Seed-Schlüssel). Der CryptoKey ist nicht exportierbar und lebt nur,
// solange die App entsperrt ist; damit lassen sich Watch-only-Konten ohne erneute PIN-Eingabe speichern.
export async function newKey(pin) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return { key: await deriveKey(pin, salt, ITER), meta: { salt: b64(salt), iter: ITER } };
}
export async function keyFor(blob, pin) { return deriveKey(pin, unb64(blob.salt), blob.iter); }
export async function sealWith(secret, key, meta) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(secret)));
  return { v: 1, iter: meta.iter, salt: meta.salt, iv: b64(iv), ct: b64(ct) };
}
export async function openWith(blob, key) {
  try { return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(blob.iv) }, key, unb64(blob.ct)))); }
  catch { throw new Error('Falsche PIN'); }
}

/** Blobs mit altem PIN-Material auf neues umschlüsseln. noPin: true legt noPinKey = newPin ab und markiert den Tresor. */
export async function rewrap(st, oldPin, newPin, { noPin = false } = {}) {
  const out = { ...st };
  if (st.blob) out.blob = await encrypt(await decrypt(st.blob, oldPin), newPin);
  let wkey = null, wmeta = null;
  if (st.wblob) {
    const data = await openWith(st.wblob, await keyFor(st.wblob, oldPin));
    const nk = await newKey(newPin);
    out.wblob = await sealWith(data, nk.key, nk.meta);
    wkey = nk.key; wmeta = nk.meta;
  }
  if (noPin) { out.noPin = true; out.noPinKey = newPin; }
  else { out.noPin = false; delete out.noPinKey; }
  return { st: out, wkey, wmeta };
}
