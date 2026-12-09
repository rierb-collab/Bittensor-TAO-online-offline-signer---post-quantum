// Quantensichere TAO-Konten (Bittensor „HashedAccounts“, Runtime ≥ 488): Standard-ML-DSA-65 (Profil 5, SDK-Typ 8).
// Feste (zustandslose) Variante: keine Registrierung, kein Pfand, normale SS58-Adresse (5…), normaler Nonce.
// Nachgebaut nach subtensor main: primitives/hashed/src/mldsa.rs + sdk/bittensor-core/src/keys/mldsa.rs.
//   master   = BIP39-Seed(24 Wörter, Passphrase)[0..32]
//   key_seed = HKDF-SHA512(salt "bittensor/ms/v2/derive", IKM master, info SCALE(2u8, 5u8, 0u8, index u64), 32)
//   (pk, sk) = ML-DSA-65.KeyGen(key_seed)        – index = erster 0..255, dessen Konto-ID kein Ed25519-/Ristretto-Punkt ist
//   commit   = SHAKE256("bittensor/ms/v2/key" ‖ 02 ‖ 04 ‖ pk, 64)
//   descr    = 02 ‖ 05 ‖ commit                   (66 Bytes)
//   account  = blake2b-256("bittensor/ms/v2/account" ‖ descr)
// Signieren: Signer = MultiAddress::Raw(Header 2058 B ‖ ML-DSA-Signatur 3309 B), Signatur-Feld = Ed25519(0x4d × 64) als Träger.
//   Transkript = "bittensor/ms/v2/transaction" ‖ Header ‖ SCALE(call, extensions, implicit), Kontext "bittensor/ms/v2/tx" (reines ML-DSA).
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { blake2b } from '@noble/hashes/blake2.js';
import { ed25519, RistrettoPoint } from '@noble/curves/ed25519';
import { mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { encodeAddress, decodeAddress } from '@polkadot/util-crypto';

export const VERSION = 2;
export const PROFILE_FIXED = 5;        // ML-DSA-65 Standard (fest)
export const SDK_CRYPTO_TYPE = 8;      // CRYPTO_MLDSA65_FIXED im Bittensor-SDK
export const PK_LEN = 1952, SIG_LEN = 3309, HEADER_LEN = 2058, SIGNER_LEN = 5367;
export const SEARCH_LIMIT = 256;
export const CARRIER = new Uint8Array(64).fill(0x4d);
const te = new TextEncoder();
const DERIVE_SALT = te.encode('bittensor/ms/v2/derive');
const KEY_DOMAIN = te.encode('bittensor/ms/v2/key');
const ACCOUNT_DOMAIN = te.encode('bittensor/ms/v2/account');
const TX_DOMAIN = te.encode('bittensor/ms/v2/transaction');
const TX_CONTEXT = te.encode('bittensor/ms/v2/tx');

const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const u64le = n => { const b = new Uint8Array(8); let v = BigInt(n); for (let i = 0; i < 8; i++) { b[i] = Number(v & 0xffn); v >>= 8n; } return b; };
const err = (msg, code) => Object.assign(new Error(msg), { code });

/** 24 Wörter (256 Bit) + optionale Passphrase → 32-Byte-Master (wie Bittensor-SDK). */
export function masterFromMnemonic(mnemonic, passphrase = '') {
  const m = String(mnemonic || '').trim().toLowerCase().split(/\s+/).join(' ');
  if (m.split(' ').length !== 24) throw err('Quantensichere Wallets brauchen genau 24 Wörter', 'PQ_WORDS');
  if (!validateMnemonic(m, wordlist)) throw err('Seed ungültig (Prüfsumme)', 'BAD_MNEMONIC');
  return mnemonicToSeedSync(m, passphrase || '').slice(0, 32);
}

export function deriveKeySeed(master, profile = PROFILE_FIXED, role = 0, index = 0) {
  if (role !== 0) throw err('Nur Transaktions-Schlüssel', 'PQ_ROLE');
  return hkdf(sha512, master, DERIVE_SALT, cat(Uint8Array.of(VERSION, profile, role), u64le(index)), 32);
}
export const commitment = pk => shake256(cat(KEY_DOMAIN, Uint8Array.of(VERSION, 4), pk), { dkLen: 64 });
export const descriptorOf = (commit, profile = PROFILE_FIXED) => cat(Uint8Array.of(VERSION, profile), commit);
export const accountOf = descriptor => blake2b(cat(ACCOUNT_DOMAIN, descriptor), { dkLen: 32 });

/** true, wenn die 32 Bytes weder als Ed25519-Punkt noch als Ristretto-Punkt lesbar sind (kein klassischer Schlüssel möglich). */
export function rejectsLegacy(account) {
  try { ed25519.ExtendedPoint.fromHex(account, true); return false; } catch { /* kein Edwards-Punkt */ }
  try { RistrettoPoint.fromHex(account); return false; } catch { /* kein Ristretto-Punkt */ }
  return true;
}

/** Vollständiger Schlüssel aus dem 32-Byte-Master. Enthält den geheimen Schlüssel – nur kurz im Speicher halten. */
export function keyFromMaster(master, limit = SEARCH_LIMIT) {
  if (!(master instanceof Uint8Array) || master.length !== 32) throw err('Master muss 32 Bytes sein', 'PQ_MASTER');
  for (let index = 0; index < limit; index++) {
    const seed = deriveKeySeed(master, PROFILE_FIXED, 0, index);
    const { publicKey, secretKey } = ml_dsa65.keygen(seed);
    const commit = commitment(publicKey);
    if (commit.every(b => b === 0)) continue;
    const descriptor = descriptorOf(commit);
    const account = accountOf(descriptor);
    if (rejectsLegacy(account)) return { index, publicKey, secretKey, commit, descriptor, account };
  }
  throw err('Schlüsselsuche erschöpft', 'PQ_EXHAUSTED');
}
export const keyFromMnemonic = (mnemonic, passphrase = '') => keyFromMaster(masterFromMnemonic(mnemonic, passphrase));

/** Öffentliche Daten zum Speichern (kein Geheimnis). */
export function publicInfo(key, ss58 = 42) {
  return { address: encodeAddress(key.account, ss58), account: hex(key.account), descriptor: hex(key.descriptor), index: key.index, scheme: 'mldsa65' };
}

/** Header (2058 Bytes): account ‖ version ‖ algorithm ‖ generation u64 ‖ pk ‖ next_commitment. */
export function headerOf(key) {
  return cat(key.account, Uint8Array.of(VERSION, PROFILE_FIXED), u64le(0), key.publicKey, key.commit);
}

/** Signiert den Payload (= call ‖ extensions ‖ implicit, ohne blake2-Kürzung) → 5367-Byte-Signer. */
export function signPayload(key, payload, extraEntropy) {
  const header = headerOf(key);
  const transcript = cat(TX_DOMAIN, header, payload);
  const sig = ml_dsa65.sign(transcript, key.secretKey, { context: TX_CONTEXT, ...(extraEntropy ? { extraEntropy } : {}) });
  if (sig.length !== SIG_LEN) throw err('Signaturlänge unerwartet', 'BAD_SIG');
  if (!ml_dsa65.verify(sig, transcript, key.publicKey, { context: TX_CONTEXT })) throw err('Eigene Signatur ungültig', 'BAD_SIG');
  return cat(header, sig);
}

/** Prüft einen Signer (wie die Chain: Header gültig + Signatur über Transkript). */
export function verifySigner(signer, payload) {
  if (signer.length !== SIGNER_LEN) return false;
  const header = signer.subarray(0, HEADER_LEN), sig = signer.subarray(HEADER_LEN);
  const account = header.subarray(0, 32), pk = header.subarray(42, 42 + PK_LEN), next = header.subarray(42 + PK_LEN);
  if (header[32] !== VERSION || header[33] !== PROFILE_FIXED || header.subarray(34, 42).some(b => b)) return false;
  const commit = commitment(pk);
  if (!eq(commit, next) || !eq(accountOf(descriptorOf(commit)), account) || !rejectsLegacy(account)) return false;
  return ml_dsa65.verify(sig, cat(TX_DOMAIN, header, payload), pk, { context: TX_CONTEXT });
}

const compact = n => {
  if (n < 64) return Uint8Array.of(n << 2);
  if (n < 1 << 14) return Uint8Array.of(((n << 2) | 1) & 0xff, (n << 2 | 1) >> 8);
  if (n < 1 << 30) { const v = (n << 2 | 2) >>> 0; return Uint8Array.of(v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255); }
  throw err('Zu lang', 'TOO_LONG');
};
const readCompact = (b, i) => {
  const m = b[i] & 3;
  if (m === 0) return [b[i] >> 2, 1];
  if (m === 1) return [(b[i] | (b[i + 1] << 8)) >> 2, 2];
  if (m === 2) return [((b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 2), 4];
  throw err('Länge zu groß', 'BAD_TX');
};

/**
 * Baut die fertige Extrinsic: nimmt eine mit Platzhalter (MultiAddress::Id(account), Ed25519(0x4d×64)) signierte v4-Extrinsic
 * und ersetzt die Adresse durch MultiAddress::Raw(signer).
 */
export function spliceSigner(placeholderTx, account, signer) {
  const [len, off] = readCompact(placeholderTx, 0);
  const body = placeholderTx.subarray(off);
  if (body.length !== len || body[0] !== 0x84 || body[1] !== 0x00) throw err('Unerwartetes Extrinsic-Format', 'BAD_TX');
  if (!eq(body.subarray(2, 34), account)) throw err('Platzhalter-Konto passt nicht', 'BAD_TX');
  if (body[34] !== 0x00 || !eq(body.subarray(35, 99), CARRIER)) throw err('Platzhalter-Signatur passt nicht', 'BAD_TX');
  const out = cat(Uint8Array.of(0x84, 0x02), compact(signer.length), signer, body.subarray(34));
  return cat(compact(out.length), out);
}

// ---------- Offline-Signierer: Konto-QR und Rücktransport der Signatur ----------
const GENESIS_RE = /^0x2f0555cc76fc2840a25a6ea3b9637146806f1f44b090c175ffde2a7e5ab36c03$/i;
/** Konto-QR „substrate:Adresse:Genesis:mldsa65:Descriptor“ lesen und die Adresse aus dem Descriptor nachrechnen. */
export function parsePqAccountQr(text) {
  const m = /^substrate:([1-9A-HJ-NP-Za-km-z]{40,60}):(0x[0-9a-fA-F]{64}):mldsa65:(0x[0-9a-fA-F]{132})$/.exec(String(text || '').trim());
  if (!m) throw err('Kein Konto-QR eines quantensicheren Kontos (erwartet „substrate:…:mldsa65:…“ vom Offline-Signierer dieser App).', 'NOT_PQ_ACCOUNT');
  if (!GENESIS_RE.test(m[2])) throw err('Konto gehört nicht zu Bittensor (anderes Netz).', 'WRONG_NETWORK');
  let account;
  try { account = decodeAddress(m[1]); } catch { throw err('Adresse im QR ungültig (Prüfsumme).', 'BAD_ADDRESS'); }
  const descriptor = unhex(m[3]);
  if (descriptor[0] !== VERSION || descriptor[1] !== PROFILE_FIXED) throw err('Unbekanntes quantensicheres Verfahren (erwartet ML-DSA-65 Standard).', 'PQ_PROFILE');
  if (!eq(accountOf(descriptor), account) || !rejectsLegacy(account)) throw err('Adresse passt nicht zum Descriptor – QR beschädigt oder manipuliert.', 'PQ_MISMATCH');
  return { address: m[1], descriptor: hex(descriptor), account };
}
/** Signer (5367 B) für den Rückweg: binär mit Kennung „KWPQ1“ (für animierte QR-Rahmen) bzw. als Text „pqsig:…“. */
export const SIG_MAGIC = Uint8Array.of(0x4b, 0x57, 0x50, 0x51, 0x01);
export const signerToBytes = signer => cat(SIG_MAGIC, signer);
export const signerToText = signer => 'pqsig:' + hex(signer).slice(2);
export function signerFrom(input) {
  if (typeof input === 'string') {
    const m = /^pqsig:([0-9a-fA-F]+)$/.exec(input.trim().replace(/\s+/g, ''));
    if (!m) throw err('Keine quantensichere Signatur (erwartet „pqsig:…“).', 'NOT_SIG');
    input = unhex('0x' + m[1]);
  } else if (input instanceof Uint8Array && eq(input.subarray(0, 5), SIG_MAGIC)) input = input.subarray(5);
  if (!(input instanceof Uint8Array) || input.length !== SIGNER_LEN) throw err(`Quantensichere Signatur hat falsche Länge (${input?.length ?? 0} statt ${SIGNER_LEN} Bytes).`, 'NOT_SIG');
  return input.slice();
}

export const hex = u => '0x' + Array.from(u, b => b.toString(16).padStart(2, '0')).join('');
const unhex = s => Uint8Array.from(s.replace(/^0x/i, '').match(/../g) || [], h => parseInt(h, 16));
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
