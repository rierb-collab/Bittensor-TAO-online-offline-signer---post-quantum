// Transaktion nur mit dem mitgeschickten Metadaten-Beweis lesen (RFC-0078, wie Ledger) – ohne eigene Metadaten-Datei.
//
// Ablauf:
//  1. Beweis decodieren und prüfen, dass er kanonisch kodiert ist (keine versteckten Zusatzbytes).
//  2. Aus den Blättern (Typ-Einträgen) und Zwischen-Hashes die Wurzel des Typ-Baums berechnen.
//  3. Prüfsumme = BLAKE3(V1(Wurzel, BLAKE3(Erweiterungs-Metadaten), Spec-Version, Name, SS58, Dezimalen, Symbol)).
//  4. Call und Erweiterungen nur mit den Typen aus dem Beweis decodieren; jedes Byte muss verbraucht werden.
//  5. Die Transaktion muss genau diese Prüfsumme mitsignieren (CheckMetadataHash, Modus 1).
//
// Warum das ohne eigene Metadaten sicher ist: Die Prüfsumme steckt in der Signatur. Die Chain vergleicht sie mit
// ihren echten Metadaten und verwirft die Transaktion bei jeder Abweichung. Ein gefälschter Beweis (andere Typen,
// andere Namen, andere Dezimalen) ergibt eine andere Prüfsumme – die Signatur wäre für die Chain wertlos.
import { proof as proofCodec, extrinsicMetadata as extMetaCodec, lookupType } from '@polkadot-api/merkleize-metadata';
import { Blake3256, compact, str, bool, u8, u16, u32, u64, u128, u256, i8, i16, i32, i64, i128, i256, ScaleEnum, Struct, Bytes, _void } from '@polkadot-api/substrate-bindings';

const hash32 = Bytes(32);
const digestCodec = ScaleEnum({
  V0: _void,
  V1: Struct({ typeInformationTreeRoot: hash32, extrinsicMetadataHash: hash32, specVersion: u32, specName: str, base58Prefix: u16, decimals: u8, tokenSymbol: str }),
});
const fail = (msg, code = 'PROOF') => Object.assign(new Error(msg), { code });
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const concat = (...xs) => { const o = new Uint8Array(xs.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of xs) { o.set(x, p); p += x.length; } return o; };

/** Beweis vom Anfang von `bytes` lesen. → { proof, length } – wirft, wenn er nicht exakt kanonisch kodiert ist. */
export function readProof(bytes) {
  let p;
  bytes = bytes.slice(); // Kopie, s. o.
  try { p = proofCodec.dec(bytes); } catch (e) { throw fail('Metadata proof not readable: ' + e.message); }
  const enc = proofCodec.enc(p);
  if (enc.length > bytes.length || !eq(enc, bytes.subarray(0, enc.length))) throw fail('Metadata proof is not canonically encoded.');
  if (p.leaves.length !== p.leafIdxs.length || !p.leaves.length) throw fail('Metadata proof is incomplete.');
  return { proof: p, length: enc.length };
}

const level = i => Math.log2(i + 1) | 0;
const ancestor = (from, n) => (from + 1 >> n) - 1;
/** Wurzel des Typ-Baums aus Blättern + Zwischen-Hashes (gleiche Durchlauf-Reihenfolge wie beim Erzeugen). */
export function proofRoot(p) {
  const leafHashes = p.leaves.map(l => Blake3256(lookupType.enc(l)));
  const idxs = p.leafIdxs;
  for (let k = 1; k < idxs.length; k++) if (idxs.indexOf(idxs[k]) !== k) throw fail('Metadata proof has duplicate leaves.');
  let t = 0, q = 0, depth = 0;
  const node = i => {
    if (++depth > 64) throw fail('Metadata proof too deep.');
    try {
      if (t === idxs.length) { if (q >= p.proofs.length) throw fail('Metadata proof: hashes missing.'); return p.proofs[q++]; }
      const target = idxs[t];
      if (target === i) return leafHashes[t++];
      if (level(target) <= level(i) || i !== ancestor(target, level(target) - level(i))) { if (q >= p.proofs.length) throw fail('Metadata proof: hashes missing.'); return p.proofs[q++]; }
      return Blake3256(concat(node(2 * i + 1), node(2 * i + 2)));
    } finally { depth--; }
  };
  const root = node(0);
  if (t !== idxs.length || q !== p.proofs.length) throw fail('Metadata proof has unused parts.');
  return root;
}

/** Prüfsumme der Metadaten, wie sie die Chain berechnet. → Uint8Array(32) */
export function proofDigest(p) {
  return Blake3256(digestCodec.enc({ tag: 'V1', value: {
    typeInformationTreeRoot: proofRoot(p), extrinsicMetadataHash: Blake3256(extMetaCodec.enc(p.extrinsic)), ...p.info,
  } }));
}

// ---------- Decoder nur über die Typen des Beweises ----------
const PRIM = { bool, char: u8, str, u8, u16, u32, u64, u128, u256, i8, i16, i32, i64, i128, i256, void: _void,
  compactU8: compact, compactU16: compact, compactU32: compact, compactU64: compact, compactU128: compact, compactU256: compact };

class Reader {
  constructor(b) { this.b = b; this.o = 0; }
  take(codec) {
    // Codec auf den Rest anwenden, verbrauchte Länge über erneutes Kodieren bestimmen (kanonisch)
    const rest = this.b.slice(this.o); // Kopie: die Codecs lesen sonst ab dem Anfang des Puffers
    let v; try { v = codec.dec(rest); } catch { throw fail('Transaction does not match the metadata proof.', 'FORMAT'); }
    const n = codec.enc(v).length;
    if (n > rest.length || !eq(codec.enc(v), rest.subarray(0, n))) throw fail('Transaction is not canonically encoded.', 'FORMAT');
    this.o += n; return v;
  }
  bytes(n) { if (this.o + n > this.b.length) throw fail('Transaction is shorter than its types say.', 'FORMAT'); const r = this.b.subarray(this.o, this.o + n); this.o += n; return r; }
}

/** Decoder über den Typ-Einträgen des Beweises. Unbekannte Typen/Varianten → Fehler (Beweis passt nicht). */
export function makeDecoder(p) {
  const byId = new Map();
  p.leaves.forEach(l => { const a = byId.get(l.typeId); if (a) a.push(l); else byId.set(l.typeId, [l]); });
  let depth = 0;
  const dec = (r, ref) => {
    if (ref.tag !== 'perId') { const c = PRIM[ref.tag]; if (!c) throw fail('Unknown primitive type in proof.'); const v = r.take(c); return { kind: 'prim', type: ref.tag, value: v }; }
    const ls = byId.get(ref.value);
    if (!ls) throw fail(`Type ${ref.value} missing in metadata proof.`);
    if (++depth > 64) throw fail('Transaction nested too deep.', 'FORMAT');
    try {
      const first = ls[0], path = first.path;
      if (first.typeDef.tag === 'enumeration') {
        if (ls.some(l => l.typeDef.tag !== 'enumeration')) throw fail('Metadata proof mixes type kinds.');
        const idx = r.bytes(1)[0];
        const v = ls.find(l => l.typeDef.value.index === idx);
        if (!v) throw fail('Variant missing in metadata proof.');
        const fields = v.typeDef.value.fields.map(f => ({ name: f.name, typeName: f.typeName, value: dec(r, f.ty) }));
        return { kind: 'variant', path, name: v.typeDef.value.name, index: idx, fields };
      }
      if (ls.length !== 1) throw fail('Metadata proof has duplicate types.');
      const td = first.typeDef;
      switch (td.tag) {
        case 'composite': return { kind: 'composite', path, fields: td.value.map(f => ({ name: f.name, typeName: f.typeName, value: dec(r, f.ty) })) };
        case 'tuple': return { kind: 'tuple', path, items: td.value.map(t => dec(r, t)) };
        case 'sequence': {
          const n = Number(r.take(compact));
          if (td.value.tag === 'u8') return { kind: 'bytes', path, value: r.bytes(n) };
          if (n > r.b.length - r.o) throw fail('Sequence longer than the transaction.', 'FORMAT');
          return { kind: 'seq', path, items: Array.from({ length: n }, () => dec(r, td.value)) };
        }
        case 'array': {
          if (td.value.typeParam.tag === 'u8') return { kind: 'bytes', path, value: r.bytes(td.value.len) };
          if (td.value.len > r.b.length - r.o) throw fail('Array longer than the transaction.', 'FORMAT');
          return { kind: 'seq', path, items: Array.from({ length: td.value.len }, () => dec(r, td.value.typeParam)) };
        }
        default: throw fail(`Type kind ${td.tag} is not supported.`);
      }
    } finally { depth--; }
  };
  return dec;
}

/**
 * Payload (Call ohne Längenpräfix + Erweiterungen + signierte Zusatzdaten) mit dem Beweis decodieren.
 * → { call, extra: [{ id, value }], signed: [{ id, value }] }. Jedes Byte muss genau einmal gelesen werden.
 */
export function decodePayload(p, blob, callLen) {
  const dec = makeDecoder(p), r = new Reader(blob);
  const call = dec(r, p.extrinsic.callTy);
  if (callLen != null && r.o !== callLen) throw fail('Call length does not match the metadata proof.', 'FORMAT');
  const exts = p.extrinsic.signedExtensions;
  const extra = exts.map(e => ({ id: e.identifier, value: dec(r, e.includedInExtrinsic) }));
  const signed = exts.map(e => ({ id: e.identifier, value: dec(r, e.includedInSignedData) }));
  if (r.o !== blob.length) throw fail('Transaction has extra bytes the metadata proof does not explain.', 'FORMAT');
  return { call, extra, signed };
}
