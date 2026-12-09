// Gemeinsamer TAO-Transaktionsbau mit RFC-0078-Metadaten-Beweis (lokal), genutzt von Ledger (taoledger.js) und Polkadot Vault (pvault.js).
import { merkleizeMetadata } from '@polkadot-api/merkleize-metadata';
import { blake2AsU8a } from '@polkadot/util-crypto';
import { u8aToHex } from '@polkadot/util';
export const SS58 = 42;

// ---------- Metadaten-Beweis (RFC-0078), rein lokal ----------
const metaCache = new Map();
/** Merkleisierte Metadaten der aktuellen Runtime (gecacht pro specVersion). */
export async function chainMetadata(api) {
  const specVersion = api.runtimeVersion.specVersion.toNumber();
  if (metaCache.has(specVersion)) return metaCache.get(specVersion);
  const has = api.call?.metadata?.metadataAtVersion;
  if (!has) throw Object.assign(new Error('Node does not deliver metadata v15'), { code: 'NO_META' });
  const opt = await api.call.metadata.metadataAtVersion(15);
  if (opt.isNone) throw Object.assign(new Error('Node does not deliver metadata v15'), { code: 'NO_META' });
  const bytes = opt.unwrap().toU8a(true);
  const m = merkleizeFrom(bytes, { specName: api.runtimeVersion.specName.toString(), specVersion });
  metaCache.set(specVersion, m);
  return m;
}
export function merkleizeFrom(metadataBytes, hint = {}) {
  const m = merkleizeMetadata(metadataBytes, { decimals: 9, tokenSymbol: 'TAO', base58Prefix: SS58, ...hint });
  return { digest: u8aToHex(m.digest()), proofFor: payload => m.getProofForExtrinsicPayload(payload), raw: m };
}
export function hasMetadataHashExt(api) {
  return api.registry.signedExtensions.includes('CheckMetadataHash');
}

// ---------- Transaktion bauen ----------
/**
 * Baut balances.transferKeepAlive als signierbaren Payload mit CheckMetadataHash (mode 1 + Digest),
 * dazu den Metadaten-Beweis für den Ledger. Liefert alles, um nach dem Signieren die Tx zusammenzusetzen.
 */
export async function prepareTransfer(api, { from, to, amountRao, era = 64 }) {
  return prepareCall(api, { from, tx: api.tx.balances.transferKeepAlive(String(to).trim(), amountRao), era });
}
/** Wie prepareTransfer, aber für einen beliebigen Call (z. B. multisig.asMulti) – Ledger/Vault-Payload inkl. Metadaten-Beweis. */
export async function prepareCall(api, { from, tx, era = 64, nonce: fixedNonce }) {
  if (!hasMetadataHashExt(api)) throw Object.assign(new Error('Runtime without CheckMetadataHash'), { code: 'NO_META' });
  const meta = await chainMetadata(api);
  // fixedNonce: für MEV-Shield (Hülle N, innere Tx N+1) – sonst die nächste freie Nonce des Kontos
  const [nonce, header] = await Promise.all([fixedNonce != null ? api.registry.createType('u32', fixedNonce) : api.rpc.system.accountNextIndex(from), api.rpc.chain.getHeader()]);
  const blockNumber = header.number.toNumber();
  const eraObj = api.registry.createType('ExtrinsicEra', { current: blockNumber, period: era });
  const payload = api.registry.createType('SignerPayload', {
    address: from, blockHash: header.hash, blockNumber, era: eraObj, genesisHash: api.genesisHash,
    method: tx.method, nonce, runtimeVersion: api.runtimeVersion, signedExtensions: api.registry.signedExtensions,
    tip: 0, version: 4, mode: 1, metadataHash: meta.digest,
  }, { version: 4 });
  const json = payload.toPayload();
  const exPayload = api.registry.createType('ExtrinsicPayload', json, { version: 4 });
  const blob = exPayload.toU8a({ method: true });
  const proof = meta.proofFor(blob);
  return { tx, json, exPayload, blob, proof, digest: meta.digest, nonce: nonce.toNumber(), blockNumber, eraPeriod: era };
}

/** Was der Ledger tatsächlich signiert (Substrate: > 256 Bytes → blake2-256). */
export const signedMessage = blob => (blob.length > 256 ? blake2AsU8a(blob, 256) : blob);

