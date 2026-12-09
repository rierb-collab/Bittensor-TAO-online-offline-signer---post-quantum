// Polkadot Vault (ehem. Parity Signer, github.com/novasamatech/parity-signer) als Air-Gap-Signer für TAO (Bittensor Finney).
// Protokoll: UOS (docs/src/development/UOS.md). Wir nutzen Payload-Typ 0x06 „Transaktion mit Metadaten-Beweis“
// (RFC-0078, transaction_parsing: parse_transaction_with_proof): Vault braucht dafür KEINE vollständigen Metadaten,
// prüft den Beweis gegen den mitsignierten CheckMetadataHash-Digest und zeigt die Tx daraus an.
// QR: Byte-Modus, Legacy-Multipart (00 | Anzahl u16 BE | Index u16 BE | Daten), von Vault (qr_reader_phone) gelesen.
// Konto-Export von Vault: Text „substrate:<SS58-Adresse>:0x<genesis>“; Signatur-QR: Text-Hex der MultiSignature (01 + 64 B sr25519).
import { decodeAddress, encodeAddress, sr25519Verify, ed25519Verify, blake2AsU8a, checkAddress } from '@polkadot/util-crypto';
import { u8aToHex, hexToU8a, u8aConcat, compactToU8a, stringToU8a, u8aEq } from '@polkadot/util';

export const FINNEY_GENESIS = '0x2f0555cc76fc2840a25a6ea3b9637146806f1f44b090c175ffde2a7e5ab36c03';
export const SS58 = 42;
// mldsa65 (8, wie CRYPTO_MLDSA65_FIXED im Bittensor-SDK): nur unser eigener Offline-Signierer, nicht Polkadot Vault. Public-Key-Feld = 32-Byte-Konto-ID.
export const CRYPTO = { ed25519: 0, sr25519: 1, ecdsa: 2, mldsa65: 8 };
const CRYPTO_NAME = ['ed25519', 'sr25519', 'ecdsa', , , , , , 'mldsa65'];
export const PORTAL = 'https://metadata.novasama.io/#/node-subtensor';
/** Bekannte andere Netze (Genesis-Hash) – nur für verständliche Fehlermeldungen. */
export const KNOWN_GENESIS = {
  '0x91b171bb158e2d3848fa23a9f1c25182fb8e20313b2c1eb49219da7a70ce90c3': 'Polkadot',
  '0xb0a8d493285c2df73290dfb7e61f870f17b41801197a149ca93654499ea3dafe': 'Kusama',
  '0xe143f23803ac50e8f6f8e62695d1ce9e4e1d68aa36c1cd2cfd15340213f3423e': 'Westend',
};

/**
 * Konto-QR aus Vault lesen: substrate:<adresse>:0x<genesis>[:…]
 * allowForeign: Schlüssel aus einem anderen Netz (z. B. Polkadot) annehmen und ins Bittensor-Format (SS58 42) umrechnen.
 * Praxis (Nutzertest mit tao.app, 19.11.2026): Vault signiert damit auch Bittensor-Transaktionen. Ergebnis trägt foreignGenesis/foreignNetwork.
 */
export function parseAccountQr(text, { allowForeign = false } = {}) {
  if (/^substrate:[^:]+:0x[0-9a-fA-F]{64}:mldsa65(:|$)/.test(String(text || '').trim())) throw Object.assign(new Error('Das ist ein quantensicheres Konto (ML-DSA) vom Offline-Signierer dieser App – bitte unter Wallets › „Offline-Signierer – TAO quantensicher“ hinzufügen.'), { code: 'PQ_ACCOUNT' });
  const m = /^substrate:([1-9A-HJ-NP-Za-km-z]{40,60}):(0x[0-9a-fA-F]{64})(?::.*)?$/.exec(String(text || '').trim());
  if (!m) throw Object.assign(new Error('Kein Polkadot-Vault-Konto-QR (erwartet „substrate:Adresse:0xGenesis“).'), { code: 'NOT_ACCOUNT' });
  let pub;
  try { pub = decodeAddress(m[1]); } catch { throw Object.assign(new Error('Adresse im QR ungültig (Prüfsumme).'), { code: 'BAD_ADDRESS' }); }
  const genesis = m[2].toLowerCase();
  if (genesis !== FINNEY_GENESIS && allowForeign) {
    return { address: encodeAddress(pub, SS58), pubKey: u8aToHex(pub), genesis: FINNEY_GENESIS, foreignGenesis: genesis, foreignNetwork: KNOWN_GENESIS[genesis] || null, exportedPrefixOk: false, raw: m[1] };
  }
  if (genesis !== FINNEY_GENESIS) {
    const net = KNOWN_GENESIS[genesis];
    throw Object.assign(new Error(`Dieser Schlüssel ist in Vault für das Netz ${net ? `„${net}“` : `mit Genesis ${genesis.slice(0, 10)}…`} angelegt, nicht für Bittensor. `
      + 'Vault signiert Bittensor-Transaktionen nur mit einem Schlüssel im Netz Bittensor. So geht es: 1. Bittensor-Netz in Vault laden (Anleitung „Vault einrichten“). '
      + '2. In Vault im Key Set „+“ bzw. „Derive“ wählen und als Netz Bittensor einstellen. 3. Den Konto-QR dieses Bittensor-Schlüssels hier scannen (Adresse beginnt mit 5).'),
      { code: 'WRONG_NETWORK', genesis, network: net || null, taoAddress: encodeAddress(pub, SS58) });
  }
  let prefix = null; try { const c = checkAddress(m[1], SS58); prefix = c[0] ? SS58 : null; } catch {}
  return { address: encodeAddress(pub, SS58), pubKey: u8aToHex(pub), genesis, exportedPrefixOk: prefix === SS58, raw: m[1] };
}

/**
 * UOS-Payload „Transaktion mit Metadaten-Beweis“ (0x06):
 * 53 | Krypto | 06 | Public Key | MetadataProof (SCALE) | Compact(len) Call | Extensions | Genesis-Hash
 * exPayload: polkadot.js ExtrinsicPayload (mode 1 + Digest), proof: Bytes von merkleize…getProofForExtrinsicPayload.
 */
export function buildUos({ pubKey, crypto = 'sr25519', proof, exPayload, genesis = FINNEY_GENESIS }) {
  const pk = typeof pubKey === 'string' ? hexToU8a(pubKey) : pubKey;
  if (crypto !== 'mldsa65' && exPayload.toU8a({ method: true }).length === 257) throw Object.assign(new Error('Payload genau 257 Bytes: Vault und Chain hashen unterschiedlich – bitte Betrag minimal ändern.'), { code: 'EDGE_257' });
  const withLen = exPayload.toU8a(); // Call mit Compact-Länge + Extensions (wie polkadot.js createSignPayload)
  return u8aConcat(new Uint8Array([0x53, CRYPTO[crypto], 0x06]), pk, proof, withLen, hexToU8a(genesis));
}
/** Vault-seitiges Zerlegen (für Tests/Gegenprüfung): Prelude, Key, Rest, Genesis. */
export function splitUos(bytes) {
  if (bytes[0] !== 0x53) throw new Error('kein Substrate-UOS');
  const crypto = CRYPTO_NAME[bytes[1]], kind = bytes[2], klen = bytes[1] === 2 ? 33 : 32;
  return { crypto, kind, pubKey: bytes.slice(3, 3 + klen), body: bytes.slice(3 + klen, bytes.length - 32), genesis: u8aToHex(bytes.slice(-32)) };
}

/** Legacy-Multipart-Rahmen (UOS): 00 | frame_count u16 BE | frame_index u16 BE | Daten. */
export function frames(bytes, size = 1024) {
  const n = Math.max(1, Math.ceil(bytes.length / size));
  if (n > 0xffff) throw new Error('zu groß');
  return Array.from({ length: n }, (_, i) => u8aConcat(new Uint8Array([0, n >> 8, n & 255, i >> 8, i & 255]), bytes.slice(i * size, (i + 1) * size)));
}
/** Rahmen wieder zusammensetzen (Reihenfolge egal, wie Vault). */
export function joinFrames(list) {
  let total = null; const parts = new Map();
  for (const f of list) {
    if (f[0] !== 0) throw new Error('kein Legacy-Rahmen');
    const n = (f[1] << 8) | f[2], i = (f[3] << 8) | f[4];
    if (total === null) total = n; else if (total !== n) throw new Error('Rahmenanzahl widersprüchlich');
    parts.set(i, f.slice(5));
  }
  if (parts.size !== total) return null;
  return u8aConcat(...Array.from({ length: total }, (_, i) => parts.get(i)));
}
/** Bytes → String für qrcode-generator im Byte-Modus (je Zeichen ein Byte). */
export const toQrString = b => Array.from(b, x => String.fromCharCode(x)).join('');

/** Was Vault signiert: Call + Extensions (ohne Längenpräfix); > 257 Bytes → blake2-256 (Vault: transaction_signing). */
export function signedMessage(exPayload) {
  const m = exPayload.toU8a({ method: true });
  return m.length > 257 ? blake2AsU8a(m, 256) : m;
}

/** Signatur-QR aus Vault lesen: Hex-Text der SCALE-MultiSignature (00 ed25519 | 01 sr25519 | 02 ecdsa). */
export function parseSignatureQr(text) {
  const s = String(text || '').trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]+$/.test(s)) throw Object.assign(new Error('Kein Signatur-QR von Polkadot Vault.'), { code: 'NOT_SIG' });
  const b = hexToU8a('0x' + s);
  if ((b[0] === 0 || b[0] === 1) && b.length === 65) return { crypto: CRYPTO_NAME[b[0]], sig: b.slice(1) };
  if (b[0] === 2 && b.length === 66) return { crypto: 'ecdsa', sig: b.slice(1) };
  if (b.length === 64) return { crypto: null, sig: b };
  throw Object.assign(new Error(`Unerwartete Signaturlänge (${b.length} Bytes).`), { code: 'NOT_SIG' });
}

/** Signatur gegen Payload und Konto prüfen. */
export function verifySignature({ exPayload, sig, crypto, address }) {
  const pub = decodeAddress(address), msg = signedMessage(exPayload);
  if (crypto && crypto !== 'sr25519' && crypto !== 'ed25519') return false;
  const ok = f => { try { return f(msg, sig, pub); } catch { return false; } };
  if ((!crypto || crypto === 'sr25519') && ok(sr25519Verify)) return 'sr25519';
  if ((!crypto || crypto === 'ed25519') && ok(ed25519Verify)) return 'ed25519';
  return false;
}

// ---------- Netz-Einrichtung in Vault (add_specs, unsigniert) ----------
/**
 * add_specs-Payload (UOS 0xc1), unsigniert (Krypto 0xff): 53 ff c1 | SCALE(Vec<u8> = SCALE(NetworkSpecs)).
 * NetworkSpecs (definitions::network_specs): base58prefix u16, color String, decimals u8, encryption enum, genesis_hash [u8;32],
 * logo String, name String, path_id String, secondary_color String, title String, unit String.
 */
export function addSpecsPayload({ genesis = FINNEY_GENESIS, name = 'node-subtensor', title = 'Bittensor', unit = 'TAO', decimals = 9, base58prefix = SS58, encryption = 'sr25519', color = '#000000', secondaryColor = '#262626', logo = 'bittensor', pathId = '//bittensor' } = {}) {
  const str = s => { const b = stringToU8a(s); return u8aConcat(compactToU8a(b.length), b); };
  const specs = u8aConcat(
    new Uint8Array([base58prefix & 255, base58prefix >> 8]), str(color), new Uint8Array([decimals]), new Uint8Array([CRYPTO[encryption]]),
    hexToU8a(genesis), str(logo), str(name), str(pathId), str(secondaryColor), str(title), str(unit));
  return u8aConcat(new Uint8Array([0x53, 0xff, 0xc1]), compactToU8a(specs.length), specs);
}
export { u8aEq };

/**
 * load_metadata-Payload (UOS 0x80), unsigniert: 53 ff 80 | SCALE(Vec<u8> Metadaten V14 inkl. „meta“-Präfix) | Genesis-Hash.
 * Optional – für Sendungen aus dieser App nicht nötig (0x06 bringt den Beweis mit). Groß (~400 KB → ~200 Rahmen).
 */
export function loadMetadataPayload(metaV14, genesis = FINNEY_GENESIS) {
  if (!(metaV14[0] === 0x6d && metaV14[1] === 0x65 && metaV14[2] === 0x74 && metaV14[3] === 0x61)) throw new Error('Metadaten ohne „meta“-Präfix');
  return u8aConcat(new Uint8Array([0x53, 0xff, 0x80]), compactToU8a(metaV14.length), metaV14, hexToU8a(genesis));
}

/** Die decodierte Überweisung (Anzeige/Kontrolle). */
export function describeTransfer(prep) {
  const m = prep.tx.method;
  return { section: m.section, method: m.method, to: m.args[0].toString(), amountRao: BigInt(m.args[1].toString()) };
}

/**
 * Signatur-QR von Vault anhängen: Format prüfen, Signatur gegen genau unseren Payload + Absender prüfen,
 * Tx zusammensetzen und unabhängig nachkontrollieren (Absender, Signatur, Inhalt). Wirft code BAD_SIG/NOT_SIG.
 */
export function attachVaultSignature(prep, from, sigText) {
  const ps = parseSignatureQr(sigText);
  if (ps.crypto === 'ecdsa') throw Object.assign(new Error('ecdsa-Signatur – für TAO-Konten nicht unterstützt.'), { code: 'BAD_SIG' });
  const kind = verifySignature({ exPayload: prep.exPayload, sig: ps.sig, crypto: ps.crypto, address: from });
  if (!kind) throw Object.assign(new Error('Signatur passt nicht zu dieser Transaktion bzw. diesem Konto (anderer QR, veraltet oder falsches Konto in Vault?).'), { code: 'BAD_SIG' });
  prep.tx.addSignature(from, { [kind]: ps.sig }, prep.json);
  const reg = prep.tx.registry, re = reg.createType('Extrinsic', prep.tx.toU8a());
  if (!re.isSigned || re.signer.toString() !== encodeAddress(decodeAddress(from), SS58)) throw Object.assign(new Error('Absender passt nicht'), { code: 'BAD_SIG' });
  if (!u8aEq(re.method.toU8a(), prep.tx.method.toU8a())) throw Object.assign(new Error('Inhalt verändert'), { code: 'BAD_SIG' });
  if (!verifySignature({ exPayload: prep.exPayload, sig: re.signature.toU8a().subarray(-64), crypto: kind, address: from })) throw Object.assign(new Error('Signatur ungültig'), { code: 'BAD_SIG' });
  return { hex: prep.tx.toHex(), hash: prep.tx.hash.toHex(), crypto: kind };
}
export const pubKeyOf = address => decodeAddress(address);
