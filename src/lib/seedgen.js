// BIP39-Seed-Generator, letztes Wort, Adress-Blockung. Reine Logik ohne DOM (unit-getestet).
// Nichts hier loggt oder speichert Wörter.
import { entropyToMnemonic, mnemonicToEntropy, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';

export const ENT_BYTES = { 12: 16, 24: 32 };
/** Benötigte Würfe für volle Entropie ohne Systemzufall (wie SeedSigner/Coldcard): log2(6) ≈ 2,585 Bit/Wurf. */
export const DICE_ROLLS = { 12: 50, 24: 99 };
export const COIN_FLIPS = { 12: 128, 24: 256 };
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
const wipe = a => { if (a && a.fill) a.fill(0); };

/** Würfel- bzw. Münzeingabe säubern. Würfel: nur 1–6. Münze: K/Kopf/H = 1, Z/Zahl/T = 0. */
export function parseDice(s) {
  const t = String(s).replace(/[\s,;.]/g, '');
  if (/[^1-6]/.test(t)) throw new Error('Würfelwürfe: nur Ziffern 1 bis 6.');
  return t;
}
export function parseCoins(s) {
  const t = String(s).toUpperCase().replace(/[\s,;.]/g, '').replace(/[KH1]/g, '1').replace(/[ZT0]/g, '0');
  if (/[^01]/.test(t)) throw new Error('Münzwürfe: nur K (Kopf) oder Z (Zahl) bzw. 1/0.');
  return t;
}
/** Entropie aus Würfeleingabe in Bit (Schätzung). */
export const diceBits = rolls => rolls.length * Math.log2(6);

/**
 * Systementropie mit eigener Eingabe mischen (nicht ersetzen):
 * entropie = SHA-256( systemzufall ‖ UTF-8("dice:" + würfe | "coin:" + bits) )[0 … n)
 * Ist die Systementropie gut, bleibt der Seed sicher, egal wie schlecht die Eingabe ist – und umgekehrt.
 */
export function mixEntropy(sys, kind, data, nBytes) {
  if (!(sys instanceof Uint8Array) || sys.length < nBytes) throw new Error('Systementropie fehlt.');
  const extra = utf8ToBytes(`${kind}:${data}`);
  const buf = new Uint8Array(sys.length + extra.length); buf.set(sys); buf.set(extra, sys.length);
  const h = sha256(buf); wipe(buf);
  const out = h.slice(0, nBytes); wipe(h);
  return out;
}

/** Nur aus Würfeln (ohne Systemzufall) – identisch zu SeedSigner „Dice Rolls“ und bitcoiner.guide „Base 10“: SHA-256(würfe-string). */
export function diceOnlyEntropy(rolls, words) {
  if (rolls.length < DICE_ROLLS[words]) throw new Error(`Zu wenige Würfe: ${rolls.length} von mindestens ${DICE_ROLLS[words]}.`);
  const h = sha256(utf8ToBytes(rolls)); const out = h.slice(0, ENT_BYTES[words]); wipe(h); return out;
}

/**
 * Neuen Seed erzeugen. mode: 'system' (nur crypto.getRandomValues) | 'mix' (System + Würfel/Münze) | 'dice' (nur Würfel).
 * Liefert { mnemonic, mode, bits } – die Wörter nur im Speicher.
 */
export function generate({ words = 24, mode = 'system', dice = '', coins = '', sys = null } = {}) {
  const n = ENT_BYTES[words]; if (!n) throw new Error('Nur 12 oder 24 Wörter.');
  let ent;
  if (mode === 'dice') ent = diceOnlyEntropy(parseDice(dice), words);
  else {
    const s = sys || rnd(n);
    if (mode === 'mix') {
      const d = dice ? parseDice(dice) : '', c = coins ? parseCoins(coins) : '';
      if (!d && !c) throw new Error('Keine eigenen Würfe eingegeben.');
      ent = mixEntropy(s, d ? 'dice' : 'coin', d || c, n);
    } else ent = s.slice(0, n);
    if (!sys) wipe(s);
  }
  const mnemonic = entropyToMnemonic(ent, wordlist); wipe(ent);
  return { mnemonic, mode, bits: n * 8 };
}

/**
 * Alle gültigen letzten Wörter zu 11 bzw. 23 Wörtern.
 * 12 Wörter = 132 Bit = 128 Entropie + 4 Prüfsumme → 11 Wörter legen 121 Bit fest, 7 Bit frei → 128 Kandidaten.
 * 24 Wörter = 264 Bit = 256 Entropie + 8 Prüfsumme → 23 Wörter legen 253 Bit fest, 3 Bit frei → 8 Kandidaten.
 */
export function lastWordCandidates(words) {
  const list = words.map(w => String(w).normalize('NFKD').toLowerCase().trim());
  const total = list.length + 1;
  if (total !== 12 && total !== 24) throw new Error('11 oder 23 Wörter eingeben.');
  const idx = list.map(w => { const i = wordlist.indexOf(w); if (i < 0) throw new Error(`„${w}“ ist kein BIP39-Wort.`); return i; });
  const entBits = total === 12 ? 128 : 256, free = entBits - 11 * list.length; // 7 bzw. 3
  const bits = idx.map(i => i.toString(2).padStart(11, '0')).join('');
  const out = [];
  for (let f = 0; f < (1 << free); f++) {
    const eb = bits + f.toString(2).padStart(free, '0');
    const ent = new Uint8Array(entBits / 8);
    for (let k = 0; k < ent.length; k++) ent[k] = parseInt(eb.slice(k * 8, k * 8 + 8), 2);
    const m = entropyToMnemonic(ent, wordlist); wipe(ent);
    out.push(m.split(' ')[total - 1]);
  }
  const codes = out.map((_, f) => f.toString(2).padStart(free, '0'));
  return { candidates: out, codes, freeBits: free, checksumBits: total === 12 ? 4 : 8 };
}
/** Gleichverteilt zufällig (Anzahl ist Zweierpotenz → Maske ohne Verzerrung). */
export function pickRandom(list) {
  const n = list.length; if (!n || (n & (n - 1))) throw new Error('Liste muss Zweierpotenz lang sein.');
  const r = new Uint32Array(1); crypto.getRandomValues(r);
  return list[r[0] & (n - 1)];
}
export const QUIZ_COUNT = 3;
export const QUIZ_FAIL_LIMIT = 3;
export const QUIZ_SKIP_WARN = 'Nur für Test-Wallets – Seed könnte falsch notiert sein, Wiederherstellung später unmöglich.';
/** Antworten gegen den Seed prüfen (trim, Groß/Klein egal über cleanWord-semantik: lower+trim). */
export function checkQuiz(words, pos, answers) {
  const norm = v => String(v || '').trim().toLowerCase();
  const wrong = pos.filter((p, i) => norm(Array.isArray(answers) ? answers[i] : answers[p]) !== norm(words[p]));
  return { ok: !wrong.length, wrong };
}
/** k verschiedene zufällige Positionen 0 … n-1 (aufsteigend) – für die Abfrage nach dem Notieren. */
export function quizPositions(n, k = QUIZ_COUNT) {
  const set = new Set(), r = new Uint32Array(1);
  while (set.size < k) { crypto.getRandomValues(r); const lim = Math.floor(2 ** 32 / n) * n; if (r[0] < lim) set.add(r[0] % n); }
  return [...set].sort((a, b) => a - b);
}
export const isValid = m => validateMnemonic(m, wordlist);
export { mnemonicToEntropy };

/** Adresse in Viererblöcke teilen (wie auf dem Display gelesen). */
export const groupAddr = (a, n = 4) => String(a).match(new RegExp(`.{1,${n}}`, 'g')) || [];
/** Anfang/Ende zum Hervorheben: je `edge` Zeichen, auf ganze Blöcke gerundet (Standard 8 = 2 Blöcke). */
export function addrParts(a, edge = 8) {
  const s = String(a); if (s.length <= edge * 2) return { head: s, mid: '', tail: '' };
  return { head: s.slice(0, edge), mid: s.slice(edge, s.length - edge), tail: s.slice(s.length - edge) };
}
