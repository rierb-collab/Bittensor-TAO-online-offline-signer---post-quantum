// Offline-Signierer (nur Bittensor): Dieses Gerät hält den Seed, bleibt ohne Netz und signiert, was das Online-Programm per QR vorlegt.
// Grundsatz: Nichts wird signiert, was nicht vorher aus den Daten selbst im Klartext hergeleitet und angezeigt wurde.
// Seit 0.5.0 ohne eigene Metadaten: Die Transaktion wird nur mit dem mitgeschickten Metadaten-Beweis gelesen
// (RFC-0078, wie Ledger, siehe proofmeta.js). Runtime-Updates von Bittensor brauchen deshalb kein Update hier.
import { hex } from '@scure/base';
import { encodeAddress, blake2AsU8a } from '@polkadot/util-crypto';
import { compactFromU8a, u8aEq, hexToU8a, u8aToHex } from '@polkadot/util';
import { FINNEY_GENESIS, splitUos, joinFrames } from './pvault.js';
import { readProof, proofDigest, decodePayload } from './proofmeta.js';

/** QR-Bilder von der Online-Seite einsammeln (Vault-Rahmen, Reihenfolge egal). feed(bytes) → { state, got, total, result? } */
export class VaultFrames {
  constructor() { this.total = null; this.parts = new Map(); }
  feed(b) {
    if (!(b instanceof Uint8Array) || b.length < 6 || b[0] !== 0) throw new Error('Not a transaction QR.');
    const n = (b[1] << 8) | b[2], i = (b[3] << 8) | b[4];
    if (!n || i >= n) throw new Error('Invalid partial QR.');
    if (this.total !== n) { this.total = n; this.parts = new Map(); }
    const fresh = !this.parts.has(i); this.parts.set(i, b);
    if (this.parts.size === n) return { state: 'done', progress: 1, got: n, total: n, result: joinFrames([...this.parts.values()]) };
    return { state: fresh ? 'progress' : 'same', progress: this.parts.size / n, got: this.parts.size, total: n };
  }
}

const RAO = 1000000000n;
export const fmtTao = rao => { const v = BigInt(rao), i = v / RAO, f = (v % RAO).toString().padStart(9, '0').replace(/0+$/, ''); return i.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (f ? '.' + f : ''); };
const AMOUNT_ARGS = /^(value|amount|amount_staked|amount_unstaked|alpha_amount|limit_price)$/;
const err = (msg, code) => Object.assign(new Error(msg), { code });
const camel = s => String(s).replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase());
const lowerFirst = s => s.charAt(0).toLowerCase() + s.slice(1);
const pathEnds = (v, name) => Array.isArray(v.path) && v.path[v.path.length - 1] === name;
const isCall = v => v.kind === 'variant' && pathEnds(v, 'RuntimeCall');

/** Wert aus dem Decoder in lesbaren Text. */
function show(v, name) {
  if (!v) return '';
  if (v.kind === 'prim') {
    if (AMOUNT_ARGS.test(name || '') && /^(u64|u128|compactU64|compactU128)$/.test(v.type)) return `${fmtTao(v.value)} TAO`;
    return String(v.value);
  }
  if (v.kind === 'bytes') return u8aToHex(v.value);
  if (v.kind === 'composite') {
    if (pathEnds(v, 'AccountId32') && v.fields.length === 1 && v.fields[0].value.kind === 'bytes' && v.fields[0].value.value.length === 32) return encodeAddress(v.fields[0].value.value, 42);
    if (v.fields.length === 1) return show(v.fields[0].value, v.fields[0].name || name);
    return '{ ' + v.fields.map(f => `${f.name ?? ''}: ${show(f.value, f.name)}`).join(', ') + ' }';
  }
  if (v.kind === 'variant') {
    if (pathEnds(v, 'MultiAddress') && v.name === 'Id' && v.fields.length === 1) return show(v.fields[0].value, name);
    return v.fields.length ? `${v.name}(${v.fields.map(f => show(f.value, f.name || name)).join(', ')})` : v.name;
  }
  if (v.kind === 'tuple') return '(' + v.items.map(x => show(x, name)).join(', ') + ')';
  if (v.kind === 'seq') return '[' + v.items.map(x => show(x, name)).join(', ') + ']';
  return '?';
}

/** RuntimeCall (auch verschachtelt) in Zeilen [{ label, value }]. */
function describeCall(call, depth = 0) {
  const inner = call.fields[0]?.value;
  if (call.fields.length !== 1 || inner?.kind !== 'variant') throw err('Call structure not readable.', 'FORMAT');
  const section = lowerFirst(call.name), method = camel(inner.name);
  const lines = [{ label: depth ? 'Contains' : 'Action', value: `${section}.${method}`, strong: true }];
  for (const f of inner.fields) {
    const v = f.value, name = f.name || '';
    if (isCall(v)) { lines.push(...describeCall(v, depth + 1).lines); continue; }
    if (v.kind === 'seq' && v.items.some(isCall)) { v.items.forEach(c => isCall(c) ? lines.push(...describeCall(c, depth + 1).lines) : lines.push({ label: name, value: show(c, name) })); continue; }
    lines.push({ label: name, value: show(v, name) });
  }
  return { section, method, lines };
}

const ext = (list, id) => list.find(e => e.id === id)?.value;
const unwrap = v => { while (v && v.kind === 'composite' && v.fields.length === 1) v = v.fields[0].value; return v; };
const primOf = v => { v = unwrap(v); return v?.kind === 'prim' ? v.value : undefined; };
const bytesOf = v => { v = unwrap(v); return v?.kind === 'bytes' ? v.value : undefined; };

/**
 * Transaktions-Payload vom Online-Gerät lesen (UOS: 53 | Krypto | Typ 6 | Public Key | Beweis | Länge+Call | Erweiterungen | Genesis).
 * Braucht keine Metadaten-Datei: alles kommt aus dem Beweis, dessen Prüfsumme mitsigniert und von der Chain geprüft wird.
 * → Beschreibung + alles zum Signieren. Wirft verständliche Fehler mit code.
 */
export function parseTaoPayload(bytes) {
  let s;
  try { s = splitUos(bytes); } catch { throw err('Not a transaction QR.', 'NOT_UOS'); }
  if (s.crypto !== 'sr25519' && s.crypto !== 'mldsa65') throw err(`Signature scheme ${s.crypto || 'unknown'} is not supported (only sr25519 and quantum-safe ML-DSA-65).`, 'CRYPTO');
  if (s.kind === 3) throw err('This is a message, not a transaction – not signed.', 'KIND');
  if (s.kind === 2) throw err('This transaction comes without a metadata proof. Please create it with the TAO-Signer online program.', 'NO_PROOF');
  if (s.kind !== 6) throw err(`Payload type 0x${s.kind.toString(16)} is not supported.`, 'KIND');
  if (s.genesis !== FINNEY_GENESIS) throw err('This transaction is not for Bittensor (other network) – not signed.', 'NETWORK');

  // 1. Beweis lesen und Prüfsumme daraus berechnen
  const { proof, length } = readProof(s.body);
  const info = proof.info;
  if (info.specName !== 'node-subtensor' || info.base58Prefix !== 42 || info.decimals !== 9 || info.tokenSymbol !== 'TAO') {
    throw err(`The metadata proof is not for Bittensor (${info.specName}, ${info.tokenSymbol}) – not signed.`, 'NETWORK');
  }
  if (proof.extrinsic.version !== 4) throw err(`Extrinsic version ${proof.extrinsic.version} is not supported.`, 'FORMAT');
  const digest = proofDigest(proof);

  // 2. Länge | Call | Erweiterungen | signierte Zusatzdaten
  const rest = s.body.subarray(length);
  let off, len;
  try { const [o, l] = compactFromU8a(rest); off = o; len = Number(l); } catch { throw err('Transaction not readable (unexpected structure).', 'FORMAT'); }
  if (!(len >= 2 && off + len < rest.length)) throw err('Transaction not readable (unexpected structure).', 'FORMAT');
  const blob = rest.slice(off); // Call ohne Längenpräfix + Erweiterungen = das, was signiert wird
  const { call, extra, signed } = decodePayload(proof, blob, len);

  // 3. Prüfsumme muss mitsigniert sein (CheckMetadataHash: Modus „Enabled“ + genau diese Prüfsumme)
  const mode = unwrap(ext(extra, 'CheckMetadataHash')), mh = ext(signed, 'CheckMetadataHash');
  const mhBytes = mh?.kind === 'variant' && mh.name === 'Some' ? bytesOf(mh.fields[0]?.value) : undefined;
  if (mode?.kind !== 'variant' || mode.name !== 'Enabled' || !mhBytes) throw err('The transaction does not sign a metadata checksum. Without it this device cannot ensure that the display is correct – not signed.', 'NO_HASH');
  if (!u8aEq(mhBytes, digest)) throw err('The metadata checksum signed by the transaction does not match its metadata proof – not signed.', 'HASH');

  // 4. Netz, Version
  const gen = bytesOf(ext(signed, 'CheckGenesis'));
  if (!gen || !u8aEq(gen, hexToU8a(FINNEY_GENESIS))) throw err('This transaction is not for Bittensor (other network) – not signed.', 'NETWORK');
  if (Number(primOf(ext(signed, 'CheckSpecVersion'))) !== info.specVersion) throw err('Runtime version in the transaction and in the metadata proof differ – not signed.', 'FORMAT');
  const txv = Number(primOf(ext(signed, 'CheckTxVersion')));

  // 5. Lesbar machen
  if (!isCall(call)) throw err('Call structure not readable.', 'FORMAT');
  const d = describeCall(call);
  const nonce = Number(primOf(ext(extra, 'CheckNonce')) ?? 0);
  const tip = BigInt(primOf(ext(extra, 'ChargeTransactionPayment')) ?? 0);
  const era = unwrap(ext(extra, 'CheckMortality'));
  let mortal = false, eraPeriod = 0;
  if (era?.kind === 'variant' && era.name !== 'Immortal') {
    mortal = true;
    const enc = era.index + (Number(primOf(era.fields[0]?.value) ?? 0) << 8);
    eraPeriod = 2 << (enc % 16);
  }
  return {
    address: encodeAddress(s.pubKey, 42), pubKey: s.pubKey, crypto: s.crypto, blob, kind: s.kind,
    specVersion: info.specVersion, transactionVersion: txv, digest: u8aToHex(digest),
    section: d.section, method: d.method, lines: d.lines,
    nonce, tip, mortal, eraPeriod,
    message: blob.length > 256 ? blake2AsU8a(blob, 256) : blob, bytes: blob.length, callHex: u8aToHex(blob.subarray(0, len)),
  };
}

/** Signieren. pair: sr25519-Schlüsselpaar des Seeds; muss zur Adresse der Transaktion gehören. → QR-Text wie Vault („01“ + Signatur-Hex). */
export function signTao(parsed, pair) {
  if (parsed.crypto === 'mldsa65') throw err('Quantum-safe transaction – needs the ML-DSA key.', 'WRONG_KEY');
  if (!u8aEq(pair.publicKey, parsed.pubKey)) throw err('This transaction is for a different account – the seed on this device does not match (different seed, derivation path or passphrase).', 'WRONG_KEY');
  const sig = pair.sign(parsed.message);
  return '01' + hex.encode(sig);
}
export const accountQrText = address => `substrate:${address}:${FINNEY_GENESIS}`;

// ---------- Quantensicher (ML-DSA-65 Standard) ----------
/** Konto-QR für ein quantensicheres Konto: wie Vault, plus Kennung und Descriptor (damit das Online-Gerät die Adresse nachrechnen kann). */
export const pqAccountQrText = info => `substrate:${info.address}:${FINNEY_GENESIS}:mldsa65:${info.descriptor}`;
/** Signieren mit dem ML-DSA-Schlüssel (PQ.keyFrom…): ganzer Payload, kein blake2. → 5367-Byte-Signer (Header + Signatur). */
export function signTaoPq(parsed, key, PQ) {
  if (parsed.crypto !== 'mldsa65') throw err('This is not a quantum-safe transaction.', 'WRONG_KEY');
  if (!u8aEq(key.account, parsed.pubKey)) throw err('This transaction is for a different quantum-safe account – the seed on this device does not match (different words or passphrase).', 'WRONG_KEY');
  return PQ.signPayload(key, parsed.blob);
}

// ---------- Nur Überweisungen ----------
/** Erlaubte Aufrufe: TAO von einem Konto auf ein anderes überweisen. Alles andere lehnt dieser Signierer ab. */
export const ALLOWED = ['balances.transferKeepAlive', 'balances.transferAllowDeath'];
export function assertTransfer(parsed) {
  const name = `${parsed.section}.${parsed.method}`;
  if (!ALLOWED.includes(name)) throw err(`This signer only signs transfers. Presented: "${name}" – not signed.`, 'NOT_TRANSFER');
  if (parsed.lines.filter(l => l.label === 'Action' || l.label === 'Contains').length !== 1) throw err('Nested calls are not signed.', 'NOT_TRANSFER');
  const names = parsed.lines.slice(1).map(l => l.label).join(',');
  if (names !== 'dest,value') throw err(`Unexpected transfer fields (${names}) – not signed.`, 'NOT_TRANSFER');
  if (!/^5[1-9A-HJ-NP-Za-km-z]{47}$/.test(parsed.lines[1].value) || !/ TAO$/.test(parsed.lines[2].value)) throw err('Transfer recipient or amount not readable – not signed.', 'NOT_TRANSFER');
  return parsed;
}
