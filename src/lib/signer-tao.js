// Offline-Signierer (nur Bittensor): Dieses Gerät hält den Seed, bleibt ohne Netz und signiert, was das Online-Programm per QR vorlegt.
// Grundsatz: Nichts wird signiert, was nicht vorher aus den Daten selbst im Klartext hergeleitet und angezeigt wurde.
// Übernommen aus krypto-wallet (src/signer.js), Bitcoin-Teil entfernt, dazu: nur Überweisungen werden signiert.
import { hex } from '@scure/base';
import { TypeRegistry, Metadata } from '@polkadot/types';
import { compactFromU8a, u8aToHex, hexToU8a, u8aEq } from '@polkadot/util';
import { blake2AsU8a, encodeAddress } from '@polkadot/util-crypto';
import { merkleizeFrom } from './taotx.js';
import { FINNEY_GENESIS, splitUos, joinFrames } from './pvault.js';

// ---------- TAO (Bittensor) ----------
/**
 * Metadaten einer Runtime laden. Mit ihnen wird die Transaktion entschlüsselt – und nur signiert, wenn die Transaktion
 * die Prüfsumme genau dieser Metadaten mitsigniert (CheckMetadataHash). Falsche Metadaten führen so nie zu einer
 * gültigen Transaktion: Die Chain lehnt sie ab.
 */
export function loadMeta(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 1000 || !(bytes[0] === 0x6d && bytes[1] === 0x65 && bytes[2] === 0x74 && bytes[3] === 0x61)) throw new Error('Keine Bittensor-Metadaten-Datei (erwartet Metadaten v15).');
  const reg = new TypeRegistry(); let md;
  try { md = new Metadata(reg, bytes); } catch (e) { throw new Error('Metadaten nicht lesbar: ' + e.message); }
  if (md.version !== 15) throw new Error(`Metadaten Version ${md.version} – benötigt wird Version 15.`);
  reg.setMetadata(md, undefined, undefined, true);
  const exts = md.asV15.extrinsic.signedExtensions.map(e => e.identifier.toString());
  reg.setSignedExtensions(exts);
  if (!exts.includes('CheckMetadataHash')) throw new Error('Diese Runtime kennt keine Metadaten-Prüfsumme – wird nicht unterstützt.');
  const ver = md.asV15.pallets.find(p => p.name.toString() === 'System')?.constants.find(c => c.name.toString() === 'Version');
  if (!ver) throw new Error('Metadaten ohne Runtime-Version.');
  const rv = reg.createType('RuntimeVersion', ver.value.toU8a(true));
  const specVersion = rv.specVersion.toNumber(), specName = rv.specName.toString();
  const m = merkleizeFrom(bytes, { specName, specVersion });
  return { reg, md, specVersion, specName, transactionVersion: rv.transactionVersion.toNumber(), digest: m.digest, proofFor: m.proofFor, size: bytes.length };
}

/** QR-Bilder von der Online-Seite einsammeln (Vault-Rahmen, Reihenfolge egal). feed(bytes) → { state, got, total, result? } */
export class VaultFrames {
  constructor() { this.total = null; this.parts = new Map(); }
  feed(b) {
    if (!(b instanceof Uint8Array) || b.length < 6 || b[0] !== 0) throw new Error('Kein Transaktions-QR im Polkadot-Vault-Format.');
    const n = (b[1] << 8) | b[2], i = (b[3] << 8) | b[4];
    if (!n || i >= n) throw new Error('Ungültiger Teil-QR.');
    if (this.total !== n) { this.total = n; this.parts = new Map(); }
    const fresh = !this.parts.has(i); this.parts.set(i, b);
    if (this.parts.size === n) return { state: 'done', progress: 1, got: n, total: n, result: joinFrames([...this.parts.values()]) };
    return { state: fresh ? 'progress' : 'same', progress: this.parts.size / n, got: this.parts.size, total: n };
  }
}

const RAO = 1000000000n;
export const fmtTao = rao => { const v = BigInt(rao), i = v / RAO, f = (v % RAO).toString().padStart(9, '0').replace(/0+$/, ''); return i.toString().replace(/\B(?=(\d{3})+(?!\d))/g, '.') + (f ? ',' + f : ''); };
const AMOUNT_ARGS = /^(value|amount|amount_staked|amount_unstaked|amountStaked|amountUnstaked|alpha_amount|limit_price)$/;
/** Call (auch verschachtelt) in lesbare Zeilen: [{ label, value }] */
function describeCall(call, depth = 0) {
  const lines = [{ label: depth ? 'Enthält' : 'Aktion', value: `${call.section}.${call.method}`, strong: true }];
  const defs = call.meta.args;
  call.args.forEach((arg, i) => {
    const name = defs[i].name.toString(), type = defs[i].type.toString();
    if (arg?.toRawType?.() === 'Call' || type === 'Call' || /RuntimeCall$/.test(type)) { try { lines.push(...describeCall(arg, depth + 1)); return; } catch { /* unten roh anzeigen */ } }
    if (Array.isArray(arg) && arg.length && /Call/.test(type)) { arg.forEach(c => { try { lines.push(...describeCall(c, depth + 1)); } catch { lines.push({ label: name, value: c.toString() }); } }); return; }
    let value = arg.toString();
    if (/Balance|u64|u128|Compact/.test(type) && AMOUNT_ARGS.test(name) && /^\d+$/.test(value)) value = `${fmtTao(value)} TAO`;
    else { const h = arg.toHuman?.(); if (h && typeof h === 'object' && h.Id) value = String(h.Id); }
    lines.push({ label: name, value });
  });
  return lines;
}

/**
 * Transaktions-Payload vom Online-Gerät lesen (UOS: 53 | Krypto | Typ | Public Key | [Beweis] | Call+Erweiterungen | Genesis).
 * metas: geladene Metadaten (loadMeta). → Beschreibung + alles zum Signieren. Wirft verständliche Fehler mit code.
 */
export function parseTaoPayload(bytes, metas) {
  let s;
  try { s = splitUos(bytes); } catch { throw Object.assign(new Error('Kein Transaktions-QR im Polkadot-Vault-Format.'), { code: 'NOT_UOS' }); }
  if (s.crypto !== 'sr25519' && s.crypto !== 'mldsa65') throw Object.assign(new Error(`Signaturverfahren ${s.crypto || 'unbekannt'} wird nicht unterstützt (nur sr25519 und quantensicher ML-DSA-65).`), { code: 'CRYPTO' });
  if (s.kind !== 6 && s.kind !== 2) throw Object.assign(new Error(s.kind === 3 ? 'Das ist eine Nachricht, keine Transaktion – wird nicht signiert.' : `Payload-Typ 0x${s.kind.toString(16)} wird nicht unterstützt.`), { code: 'KIND' });
  if (s.genesis !== FINNEY_GENESIS) throw Object.assign(new Error('Diese Transaktion ist nicht für Bittensor (anderes Netz) – wird nicht signiert.'), { code: 'NETWORK' });
  const body = s.body, gen = hexToU8a(FINNEY_GENESIS);
  // Kandidaten für den Beginn von „Länge | Call | Erweiterungen“: bei Typ 2 Position 0, bei Typ 6 hinter dem Beweis.
  const cands = [];
  const tryAt = i => {
    let off, len;
    try { const [o, l] = compactFromU8a(body.subarray(i)); off = o; len = Number(l); } catch { return; }
    const rest = body.length - (i + off + len);
    if (!(len >= 2 && len < 100000 && rest >= 70 && rest <= 600)) return;
    // In den Erweiterungen steht der Genesis-Hash; direkt davor Spec- und Transaktionsversion (je u32 LE)
    const ext = body.subarray(i + off + len);
    for (let g = 8; g + 32 <= ext.length; g++) {
      if (!u8aEq(ext.subarray(g, g + 32), gen)) continue;
      const dv = new DataView(ext.buffer, ext.byteOffset + g - 8, 8);
      cands.push({ i, off, len, spec: dv.getUint32(0, true), txv: dv.getUint32(4, true) });
      return;
    }
  };
  if (s.kind === 2) tryAt(0); else for (let i = 0; i < body.length - 72; i++) tryAt(i);
  if (!cands.length) throw Object.assign(new Error('Transaktion nicht lesbar (Aufbau unerwartet).'), { code: 'FORMAT' });
  const specs = [...new Set(cands.map(c => c.spec))];
  let lastErr = null;
  for (const c of cands) {
    const meta = metas.find(m => m.specVersion === c.spec); if (!meta) continue;
    try {
      const ex = meta.reg.createType('ExtrinsicPayload', body.subarray(c.i), { version: 4 });
      const blob = ex.toU8a({ method: true });
      if (blob.length !== body.length - c.i - c.off) continue;
      if (ex.genesisHash.toHex() !== FINNEY_GENESIS || ex.specVersion.toNumber() !== meta.specVersion) continue;
      if (s.kind === 6 && !u8aEq(meta.proofFor(blob), body.subarray(0, c.i))) continue; // Beweis muss exakt zu Metadaten + Transaktion passen
      const mh = ex.metadataHash;
      const hash = mh && mh.isSome ? mh.unwrap().toHex() : null;
      if (!hash) throw Object.assign(new Error('Die Transaktion signiert keine Metadaten-Prüfsumme mit. Ohne sie kann dieses Gerät nicht sicherstellen, dass die Anzeige stimmt – wird nicht signiert.'), { code: 'NO_HASH' });
      if (hash !== meta.digest) throw Object.assign(new Error('Die Metadaten-Prüfsumme der Transaktion passt nicht zu den Metadaten auf diesem Gerät – wird nicht signiert.'), { code: 'HASH' });
      const call = meta.reg.createType('Call', ex.method);
      return {
        address: encodeAddress(s.pubKey, 42), pubKey: s.pubKey, crypto: s.crypto, blob, kind: s.kind, specVersion: meta.specVersion, transactionVersion: c.txv,
        section: call.section, method: call.method, lines: describeCall(call),
        nonce: ex.nonce.toNumber(), tip: ex.tip.toBigInt(), mortal: ex.era.isMortalEra, eraPeriod: ex.era.isMortalEra ? ex.era.asMortalEra.period.toNumber() : 0,
        message: blob.length > 256 ? blake2AsU8a(blob, 256) : blob, bytes: blob.length, callHex: u8aToHex(ex.method),
      };
    } catch (e) { if (e.code) throw e; lastErr = e; }
  }
  if (!metas.some(m => specs.includes(m.specVersion))) {
    throw Object.assign(new Error(`Diese Transaktion gehört zur Bittensor-Version ${specs.join('/')}. Auf diesem Gerät liegen Metadaten für ${metas.map(m => m.specVersion).join(', ') || 'keine Version'}. Bitte die passende Metadaten-Datei vom Online-Gerät per USB-Stick laden.`), { code: 'NEED_META', specs });
  }
  throw Object.assign(new Error('Transaktion nicht lesbar' + (lastErr ? ': ' + lastErr.message : '.')), { code: 'FORMAT' });
}
/** Signieren. pair: sr25519-Schlüsselpaar des Seeds; muss zur Adresse der Transaktion gehören. → QR-Text wie Vault („01“ + Signatur-Hex). */
export function signTao(parsed, pair) {
  if (parsed.crypto === 'mldsa65') throw Object.assign(new Error('Quantensichere Transaktion – braucht den ML-DSA-Schlüssel.'), { code: 'WRONG_KEY' });
  if (!u8aEq(pair.publicKey, parsed.pubKey)) throw Object.assign(new Error('Diese Transaktion ist für ein anderes Konto bestimmt – der Seed auf diesem Gerät passt nicht dazu (anderer Seed, Ableitungspfad oder Passphrase).'), { code: 'WRONG_KEY' });
  const sig = pair.sign(parsed.message);
  return '01' + hex.encode(sig);
}
export const accountQrText = address => `substrate:${address}:${FINNEY_GENESIS}`;

// ---------- Quantensicher (ML-DSA-65 Standard) ----------
/** Konto-QR für ein quantensicheres Konto: wie Vault, plus Kennung und Descriptor (damit das Online-Gerät die Adresse nachrechnen kann). */
export const pqAccountQrText = info => `substrate:${info.address}:${FINNEY_GENESIS}:mldsa65:${info.descriptor}`;
/** Signieren mit dem ML-DSA-Schlüssel (PQ.keyFrom…): ganzer Payload, kein blake2. → 5367-Byte-Signer (Header + Signatur). */
export function signTaoPq(parsed, key, PQ) {
  if (parsed.crypto !== 'mldsa65') throw Object.assign(new Error('Das ist keine quantensichere Transaktion.'), { code: 'WRONG_KEY' });
  if (!u8aEq(key.account, parsed.pubKey)) throw Object.assign(new Error('Diese Transaktion ist für ein anderes quantensicheres Konto bestimmt – der Seed auf diesem Gerät passt nicht dazu (andere Wörter oder Passphrase-Einstellung für TAO).'), { code: 'WRONG_KEY' });
  return PQ.signPayload(key, parsed.blob);
}

// ---------- Nur Überweisungen ----------
/** Erlaubte Aufrufe: TAO von einem Konto auf ein anderes überweisen. Alles andere lehnt dieser Signierer ab. */
export const ALLOWED = ['balances.transferKeepAlive', 'balances.transferAllowDeath'];
export function assertTransfer(parsed) {
  const name = `${parsed.section}.${parsed.method}`;
  if (!ALLOWED.includes(name)) throw Object.assign(new Error(`Dieser Signierer signiert nur Überweisungen. Vorgelegt wurde „${name}“ – wird nicht signiert.`), { code: 'NOT_TRANSFER', call: name });
  if (parsed.lines.filter(l => l.label === 'Aktion' || l.label === 'Enthält').length !== 1) throw Object.assign(new Error('Verschachtelte Aufrufe werden nicht signiert.'), { code: 'NOT_TRANSFER' });
  return parsed;
}
