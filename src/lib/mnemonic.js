import { validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
export const normalize = m => String(m).normalize('NFKD').toLowerCase().trim().split(/\s+/).join(' ');
export function check(m) {
  const n = normalize(m), words = n.split(' ');
  if (![12, 15, 18, 21, 24].includes(words.length)) return { ok: false, msg: `${words.length} Wörter – erwartet werden 12 oder 24.` };
  const bad = words.filter(w => !wordlist.includes(w));
  if (bad.length) return { ok: false, msg: 'Unbekannte Wörter: ' + bad.join(', ') };
  if (!validateMnemonic(n, wordlist)) return { ok: false, msg: 'Prüfsumme stimmt nicht – Tippfehler oder falsche Reihenfolge?' };
  return { ok: true, value: n };
}

// ---------- Wortvorschläge (reine Logik, ohne DOM – unit-getestet) ----------
export const WORDS = wordlist;
const WORDSET = new Set(wordlist);
export const isWord = w => WORDSET.has(w);
/** Eingabe eines Wortfelds säubern: nur a–z, klein. */
export const cleanWord = s => String(s).normalize('NFKD').toLowerCase().replace(/[^a-z]/g, '');
/** Bis zu n Vorschläge für einen Anfang (ab 1 Buchstaben), exakter Treffer zuerst. */
export function suggest(prefix, n = 6) {
  const p = cleanWord(prefix);
  if (!p) return [];
  const out = [];
  for (const w of wordlist) { if (w.startsWith(p)) { out.push(w); if (out.length >= n && !WORDSET.has(p)) break; } }
  if (WORDSET.has(p)) { out.splice(out.indexOf(p), 1); out.unshift(p); }
  return out.slice(0, n);
}
/**
 * Zustand eines Wortfelds: 'empty' | 'partial' (gültiger Anfang) | 'word' (ganzes Wort) | 'invalid'.
 * auto: Wort, das automatisch übernommen werden darf – nur wenn eindeutig UND (≥ 4 Buchstaben getippt
 * oder getippt = ganzes Wort ohne längere Alternativen). BIP39-Englisch ist ab 4 Buchstaben eindeutig.
 */
export function wordState(raw) {
  const p = cleanWord(raw);
  if (!p) return { state: 'empty', value: '', matches: [], auto: null };
  const matches = wordlist.filter(w => w.startsWith(p));
  const state = WORDSET.has(p) ? 'word' : matches.length ? 'partial' : 'invalid';
  const auto = matches.length === 1 && (p.length >= 4 || matches[0] === p) ? matches[0] : null;
  return { state, value: p, matches: matches.slice(0, 6), count: matches.length, auto };
}
/** Eingefügten Text in Wörter zerlegen (Kommas, Zeilen, Nummerierung „1. abandon“ werden ignoriert). */
export function splitPasted(text) {
  return String(text).normalize('NFKD').toLowerCase().replace(/\d+[.):]?/g, ' ').split(/[^a-z]+/).filter(Boolean);
}

/** Nur führende/abschließende Zeilenenden entfernen – sonst unverändert (kein trim, keine Kleinschreibung). */
const stripEdgeNewlines = s => String(s).replace(/^\r?\n+/, '').replace(/\r?\n+$/, '');

export const URI_PASS_HINT = 'Passphrase nach /// erkannt und ins Passphrase-Feld übernommen. Für TAO hängt die App /// selbst an.';
export const URI_PATH_HINT = ' Ableitungspfade vor /// wurden nicht übernommen.';
export const uriPassHint = pathIgnored => URI_PASS_HINT + (pathIgnored ? URI_PATH_HINT : '');

/**
 * Einfügen/Tippen einer Secret-URI: Wörter vor dem ersten „///", Passphrase danach unverändert.
 * Ein Ableitungspfad (/soft, //hard) vor „///" zählt nicht als Wort und wird nicht übernommen.
 * Ohne „///" ist passphrase null (nicht erkannt).
 */
export function parsePasted(text) {
  const raw = String(text ?? '');
  const sep = raw.indexOf('///');
  if (sep < 0) return { words: splitPasted(raw), passphrase: null, pathIgnored: false };
  let head = raw.slice(0, sep);
  const passphrase = stripEdgeNewlines(raw.slice(sep + 3));
  let pathIgnored = false;
  const slash = head.indexOf('/');
  if (slash >= 0) { head = head.slice(0, slash); pathIgnored = true; }
  return { words: splitPasted(head), passphrase, pathIgnored };
}

// ---------- Passphrase ----------
/** Gespeichertes Geheimnis vereinheitlichen. Altes Format (v1): { mnemonic }. Neu (v2): { mnemonic, passphrase, taoPassphrase }. */
export function unpackSecret(s) {
  if (!s || typeof s.mnemonic !== 'string') throw new Error('Gespeicherte Daten unlesbar.');
  const passphrase = typeof s.passphrase === 'string' ? s.passphrase : '';
  return { mnemonic: s.mnemonic, passphrase, taoPassphrase: passphrase ? s.taoPassphrase !== false : false };
}
export function packSecret({ mnemonic, passphrase = '', taoPassphrase = true }) {
  return passphrase ? { mnemonic, passphrase, taoPassphrase: !!taoPassphrase } : { mnemonic };
}
/** Hinweise zu riskanten Passphrasen (werden NICHT verändert – jedes Zeichen zählt). */
export function passphraseHints(p) {
  const h = [];
  if (!p) return h;
  if (/^\s|\s$/.test(p)) h.push('Leerzeichen am Anfang oder Ende zählen mit.');
  if (/\s{2,}/.test(p)) h.push('Mehrere Leerzeichen hintereinander zählen mit.');
  if (/[^\x20-\x7e]/.test(p)) h.push('Umlaute/Sonderzeichen: Wallets normalisieren Unicode unterschiedlich (BTC: NFKD, Polkadot.js: NFC). Am sichersten nur A–Z, a–z, 0–9 und einfache Satzzeichen.');
  return h;
}
