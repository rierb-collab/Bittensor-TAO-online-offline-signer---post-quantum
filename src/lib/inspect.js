// QR-Inspektor (Online-Programm): zeigt Byte für Byte, was ein QR-Code des Offline-Signierers enthält.
// Läuft nur lokal. Er kann prüfen, dass nichts Zusätzliches mitgeschickt wird – ein in den Zufallswerten einer
// Signatur verstecktes Leck (Kleptografie) ist von außen dagegen grundsätzlich nicht erkennbar.
import { decodeAddress, encodeAddress } from '@polkadot/util-crypto';
import { VaultFrames } from './signer-tao.js';
import * as PQ from './pqtao.js';
import { FINNEY_GENESIS } from './pvault.js';

const hx = u => Array.from(u, b => b.toString(16).padStart(2, '0')).join('');
const short = u => (u.length > 12 ? `${hx(u.subarray(0, 6))}…${hx(u.subarray(-6))}` : hx(u));
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const part = (name, len, value, ok = true, note = '') => ({ name, len, value, ok, note });

/** Klassische Signatur: Text „01“ + 64 Byte (sr25519). */
function classicSig(t) {
  const b = Uint8Array.from(t.slice(2).match(/../g), h => parseInt(h, 16));
  const marker = (b[63] & 0x80) !== 0; // schnorrkel setzt dieses Bit in jeder sr25519-Signatur
  return {
    type: 'Signature (classic, sr25519)', total: 65,
    parts: [part('Scheme', 1, '01 = sr25519'), part('Signature R', 32, short(b.subarray(0, 32))), part('Signature s', 32, short(b.subarray(32)), marker, marker ? 'sr25519 marker bit set' : 'sr25519 marker bit missing')],
    ok: marker,
    summary: marker ? 'Only a signature (65 bytes). Nothing else is in this QR code.' : 'Has the length of a signature, but is not a valid sr25519 signature.',
  };
}

/** Quantensichere Signatur (Signer, 5367 Byte). */
function pqSig(signer, framed) {
  const h = signer.subarray(0, PQ.HEADER_LEN), sig = signer.subarray(PQ.HEADER_LEN);
  const account = h.subarray(0, 32), pk = h.subarray(42, 42 + PQ.PK_LEN), commit = h.subarray(42 + PQ.PK_LEN);
  const verOk = h[32] === PQ.VERSION && h[33] === PQ.PROFILE_FIXED, zero = h.subarray(34, 42).every(b => !b);
  const commitOk = eq(PQ.commitment(pk), commit);
  const accOk = commitOk && eq(PQ.accountOf(PQ.descriptorOf(commit)), account);
  const ok = verOk && zero && commitOk && accOk;
  return {
    type: 'Signature (quantum-safe, ML-DSA-65)', total: signer.length + (framed ? 5 : 0),
    parts: [
      ...(framed ? [part('Marker "KWPQ1"', 5, 'identifies a quantum-safe signature')] : []),
      part('Account', 32, encodeAddress(account, 42), accOk, accOk ? 'derived from the public key below' : 'does not match the public key'),
      part('Version / scheme', 2, `${h[32]} / ${h[33]}`, verOk, 'ML-DSA-65 standard'),
      part('Reserved', 8, short(h.subarray(34, 42)), zero, zero ? 'all zero' : 'not zero – unexpected'),
      part('Public key', PQ.PK_LEN, short(pk), true, 'public, needed by the network to verify'),
      part('Next-key commitment', 64, short(commit), commitOk, commitOk ? 'hash of the public key' : 'does not match the public key'),
      part('Signature', PQ.SIG_LEN, short(sig)),
    ],
    ok,
    summary: ok ? `Only the signature with the public key of the account (${signer.length} bytes). All fixed fields are as expected; nothing else is in this QR code.` : 'Structure differs from a quantum-safe signature of the TAO-Signer.',
  };
}

/** Konto-QR (klassisch oder quantensicher). */
function accountQr(t) {
  const m = /^substrate:([1-9A-HJ-NP-Za-km-z]{40,60}):(0x[0-9a-fA-F]{64})(?::mldsa65:(0x[0-9a-fA-F]+))?$/.exec(t);
  if (!m) return null;
  let addrOk = true; try { decodeAddress(m[1]); } catch { addrOk = false; }
  const genOk = m[2].toLowerCase() === FINNEY_GENESIS;
  const parts = [part('Prefix', 10, 'substrate:'), part('Address (public)', m[1].length, m[1], addrOk, addrOk ? 'checksum OK' : 'invalid checksum'), part('Network', 66, genOk ? 'Bittensor Finney' : m[2], genOk)];
  let ok = addrOk && genOk;
  if (m[3]) {
    let pqOk = true; try { PQ.parsePqAccountQr(t); } catch { pqOk = false; }
    parts.push(part('Descriptor (public)', (m[3].length - 2) / 2, short(Uint8Array.from(m[3].slice(2).match(/../g), x => parseInt(x, 16))), pqOk, pqOk ? 'address is derived from it' : 'does not match the address'));
    ok = ok && pqOk;
  }
  return { type: m[3] ? 'Account QR (quantum-safe)' : 'Account QR (classic)', total: t.length, parts, ok, summary: ok ? 'Only public account data (address and network). Nothing secret is in this QR code.' : 'Looks like an account QR, but some fields are not valid.' };
}

function unknown(t, bytes) {
  const b = bytes && bytes.length ? bytes : new TextEncoder().encode(t);
  return { type: 'Unknown content', total: b.length, parts: [part('Content', b.length, t && /^[\x20-\x7e]*$/.test(t) ? (t.length > 80 ? t.slice(0, 80) + '…' : t) : short(b), false, 'not a format the TAO-Signer produces')], ok: false, summary: 'The offline signer never shows such a QR code. Do not use it and check where it came from.' };
}

/** Sammler für scanPanel: liest einen einzelnen QR oder die animierten Rahmen einer quantensicheren Signatur. */
export const inspectCollector = () => {
  const vf = new VaultFrames();
  return {
    feed(text, bytes) {
      const t = String(text || '').trim().replace(/\s+/g, '');
      const done = result => ({ state: 'done', progress: 1, got: 1, total: 1, result });
      if (bytes && bytes.length > 5 && bytes[0] === 0) {
        const r = vf.feed(bytes);
        if (r.state !== 'done') return r;
        const d = r.result;
        if (d.length === PQ.SIGNER_LEN + 5 && eq(d.subarray(0, 5), PQ.SIG_MAGIC)) return { ...r, result: pqSig(d.subarray(5), true) };
        return { ...r, result: unknown('', d) };
      }
      if (/^01[0-9a-fA-F]{128}$/.test(t)) return done(classicSig(t));
      if (/^pqsig:[0-9a-fA-F]+$/i.test(t)) {
        const b = Uint8Array.from(t.slice(6).match(/../g) || [], h => parseInt(h, 16));
        return done(b.length === PQ.SIGNER_LEN ? pqSig(b, false) : unknown(t));
      }
      if (/^substrate:/.test(t)) return done(accountQr(t) || unknown(t));
      return done(unknown(String(text || ''), bytes));
    },
  };
};
