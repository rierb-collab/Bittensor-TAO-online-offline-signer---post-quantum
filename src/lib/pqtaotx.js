// Transaktionen von quantensicheren TAO-Konten (ML-DSA-65 Standard) bauen, prüfen und senden.
// Der Payload ist derselbe wie bei klassischen Konten (call ‖ extensions ‖ implicit); nur Adresse + Signatur sind anders.
import { encodeAddress, decodeAddress } from '@polkadot/util-crypto';
import { u8aToHex, u8aEq } from '@polkadot/util';
import { CARRIER, SIGNER_LEN, signPayload, verifySigner, spliceSigner } from './pqtao.js';

export const SS58 = 42;

/** Unsignierten Payload (CheckMetadataHash mode 0) für einen beliebigen Call bauen. */
export async function preparePq(api, { account, tx, era = 64, nonce: fixedNonce }) {
  const from = encodeAddress(account, SS58);
  // fixedNonce: für MEV-Shield (Hülle N, innere Tx N+1) – sonst die nächste freie Nonce des Kontos
  const [nonce, header] = await Promise.all([fixedNonce != null ? api.registry.createType('u32', fixedNonce) : api.rpc.system.accountNextIndex(from), api.rpc.chain.getHeader()]);
  const blockNumber = header.number.toNumber();
  const eraObj = api.registry.createType('ExtrinsicEra', { current: blockNumber, period: era });
  const opts = {
    address: from, blockHash: header.hash, blockNumber, era: eraObj, genesisHash: api.genesisHash,
    method: tx.method, nonce, runtimeVersion: api.runtimeVersion, signedExtensions: api.registry.signedExtensions,
    tip: 0, version: 4,
  };
  if (api.registry.signedExtensions.includes('CheckMetadataHash')) opts.mode = 0;
  const json = api.registry.createType('SignerPayload', opts, { version: 4 }).toPayload();
  const blob = api.registry.createType('ExtrinsicPayload', json, { version: 4 }).toU8a({ method: true });
  return { tx, json, blob, from, nonce: nonce.toNumber(), blockNumber, blockHash: header.hash.toHex() };
}

/** Signiert lokal mit dem ML-DSA-Schlüssel und baut die fertigen Extrinsic-Bytes. */
export function signPq(prep, key) {
  const signer = signPayload(key, prep.blob);
  if (!verifySigner(signer, prep.blob)) throw Object.assign(new Error('Signature invalid'), { code: 'BAD_SIG' });
  prep.tx.addSignature(prep.from, { ed25519: CARRIER }, prep.json);
  const bytes = spliceSigner(prep.tx.toU8a(), key.account, signer);
  return { bytes, hex: u8aToHex(bytes), length: bytes.length };
}

// Hinweis: api.call.* kodiert die Extrinsic für diese Runtime-APIs falsch (Runtime-Panic) – daher state.call mit
// explizit kodierten Argumenten, ausgeführt am aktuellen Block (Parent = übergebener Hash).
const bestHash = async api => (await api.rpc.chain.getHeader()).hash;

/** Lässt die Chain die fertige Tx prüfen (ohne zu senden). ok=true oder Grund (z. B. payment, badProof). */
export async function validatePq(api, signed) {
  const at = await bestHash(api);
  const arg = api.createType('(TransactionSource, Extrinsic, BlockHash)', ['External', signed.hex, at]).toHex();
  const r = api.createType('TransactionValidity', await api.rpc.state.call('TaggedTransactionQueue_validate_transaction', arg, at));
  if (r.isOk) return { ok: true };
  const e = r.asErr;
  const inner = e.isInvalid ? e.asInvalid : e.asUnknown;
  return { ok: false, kind: e.isInvalid ? 'invalid' : 'unknown', reason: inner.type, text: inner.toString() };
}

/** Exakte Gebühr der fertig signierten Tx (Rao). */
export async function feePq(api, signed) {
  const at = await bestHash(api);
  const arg = api.createType('(Extrinsic, u32)', [signed.hex, signed.length]).toHex();
  const info = api.createType('RuntimeDispatchInfo', await api.rpc.state.call('TransactionPaymentApi_query_info', arg, at));
  return info.partialFee.toBigInt();
}

/** Bauen + signieren + von der Chain prüfen lassen. Liefert alles für Anzeige und Senden. */
export async function buildPqTransfer(api, key, { to, amountRao, keepAlive = true }) {
  const tx = keepAlive ? api.tx.balances.transferKeepAlive(String(to).trim(), amountRao) : api.tx.balances.transferAllowDeath(String(to).trim(), amountRao);
  const prep = await preparePq(api, { account: key.account, tx });
  const signed = signPq(prep, key);
  const [fee, check] = await Promise.all([feePq(api, signed), validatePq(api, signed)]);
  return { prep, signed, fee, check, extrinsic: asExtrinsic(api, signed) };
}

/**
 * Signer vom Offline-Signierer an eine mit taotx.prepareCall gebaute Tx (mode 1 + Metadaten-Beweis) hängen:
 * Konto prüfen, Signatur gegen genau diesen Payload prüfen, Platzhalter setzen und durch MultiAddress::Raw ersetzen.
 */
export function attachPqSigner(prep, address, signer) {
  const account = decodeAddress(address);
  if (signer.length !== SIGNER_LEN || !u8aEq(signer.subarray(0, 32), account)) throw Object.assign(new Error('Signature comes from a different account.'), { code: 'BAD_SIG' });
  if (!verifySigner(signer, prep.blob)) throw Object.assign(new Error('Signature does not match this transaction (different QR or outdated?).'), { code: 'BAD_SIG' });
  prep.tx.addSignature(address, { ed25519: CARRIER }, prep.json);
  const bytes = spliceSigner(prep.tx.toU8a(), account, signer);
  return { bytes, hex: u8aToHex(bytes), length: bytes.length };
}

/** Als polkadot.js-Extrinsic (für submitSigned in tao.js). */
export const asExtrinsic = (api, signed) => api.createType('Extrinsic', signed.hex);
