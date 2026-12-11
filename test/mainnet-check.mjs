// Trockenlauf gegen Bittensor-Mainnet – SENDET NICHTS. Mit frisch erzeugten Wegwerf-Seeds (ohne Guthaben):
// Online baut die Überweisung + QR-Payload → Offline liest NUR mit dem mitgeschickten Metadaten-Beweis, prüft (nur
// Überweisungen) und signiert → Online hängt die Signatur an → die Chain prüft (validate_transaction).
// Erwartet: „Payment“ (Signatur gültig, nur kein Guthaben). Ein kaputter oder manipulierter Weg ergibt „BadProof“.
// Dazu Angriffe auf den Beweis und ein Gegencheck mit dem alten Leser (vollständige Metadaten von der Chain).
import { cryptoWaitReady } from '@polkadot/util-crypto';
import { u8aConcat, u8aToHex } from '@polkadot/util';
import { proof as proofCodec } from '@polkadot-api/merkleize-metadata';
import * as T from '../src/lib/tao.js';
import * as PV from '../src/lib/pvault.js';
import * as PQ from '../src/lib/pqtao.js';
import * as PQT from '../src/lib/pqtaotx.js';
import * as TX from '../src/lib/taotx.js';
import * as SGN from '../src/lib/signer-tao.js';
import * as PM from '../src/lib/proofmeta.js';
import * as SG from '../src/lib/seedgen.js';
import * as LEG from './signer-meta-legacy.mjs';

const ok = (c, m) => { if (!c) { console.error('✗', m); process.exitCode = 1; } else console.log('✓', m); };
const codeOf = f => { try { f(); return null; } catch (e) { return e.code || e.message; } };
await cryptoWaitReady();
const api = await T.getApi();
const spec = api.runtimeVersion.specVersion.toNumber();
console.log('Knoten', api._url, '· Runtime', spec, '· Signierer ohne eigene Metadaten');
// Nur für den Gegencheck mit dem alten Leser: vollständige Metadaten frisch von der Chain
const legacyMeta = LEG.loadMeta((await api.call.metadata.metadataAtVersion(15)).unwrap().toU8a(true));
const mnemonic = SG.generate({ words: 24 }).mnemonic; // Wegwerf-Seed, nur im Speicher
const to = T.pairFrom(SG.generate({ words: 12 }).mnemonic).address;
const uosOf = (from, kind, prep) => PV.buildUos({ pubKey: PV.pubKeyOf(from), crypto: kind === 'pq' ? 'mldsa65' : 'sr25519', proof: prep.proof, exPayload: prep.exPayload });

for (const kind of ['sr', 'pq']) {
  const pair = kind === 'sr' ? T.pairFrom(mnemonic, '', '') : null;
  const key = kind === 'pq' ? PQ.keyFromMnemonic(mnemonic, '') : null;
  const from = kind === 'sr' ? pair.address : PQ.publicInfo(key).address;
  for (const method of ['transferKeepAlive', 'transferAllowDeath']) {
    const tx = api.tx.balances[method](to, 12345678n);
    const prep = await TX.prepareCall(api, { from, tx, era: 128 });
    const uos = uosOf(from, kind, prep);
    // QR-Rahmen hin und zurück
    const vf = new SGN.VaultFrames(); let r; for (const f of PV.frames(uos, 400)) r = vf.feed(f);
    const p = SGN.assertTransfer(SGN.parseTaoPayload(r.result));
    ok(p.method === method && p.address === from && p.lines.find(l => l.label === 'dest').value === to && /^0\.012345678 TAO$/.test(p.lines.find(l => l.label === 'value').value)
      && p.specVersion === spec && p.digest === prep.digest && p.eraPeriod === 128 && p.nonce === prep.nonce, `${kind}/${method}: Anzeige aus dem Beweis stimmt (Version ${p.specVersion}, Prüfsumme = Chain)`);
    // Gegencheck: alter Leser mit vollständigen Metadaten kommt zum selben Ergebnis
    const old = LEG.parseTaoPayloadWithMeta(r.result, [legacyMeta]);
    ok(u8aToHex(old.blob) === u8aToHex(p.blob) && u8aToHex(old.message) === u8aToHex(p.message) && old.method === p.method
      && JSON.stringify(old.lines.map(l => [l.label, l.value])) === JSON.stringify(p.lines.map(l => [l.label, l.value])), `${kind}/${method}: gleiches Ergebnis wie der alte Leser mit Metadaten-Datei`);
    let hex;
    if (kind === 'sr') hex = PV.attachVaultSignature(prep, from, SGN.signTao(p, pair)).hex;
    else {
      const signer = SGN.signTaoPq(p, key, PQ);
      const vf2 = new SGN.VaultFrames(); let r2; for (const f of PV.frames(PQ.signerToBytes(signer), 800)) r2 = vf2.feed(f);
      hex = PQT.attachPqSigner(prep, from, PQ.signerFrom(r2.result)).hex;
    }
    const c = await PQT.validatePq(api, { hex });
    ok(!c.ok && c.reason === 'Payment', `${kind}/${method}: Chain prüft Signatur → ${c.ok ? 'ok' : c.reason} (erwartet Payment)`);
  }
  if (key) key.secretKey.fill(0);
}

// ---------- Angriffe ----------
{
  const pair = T.pairFrom(mnemonic), from = pair.address;
  const prep = await TX.prepareCall(api, { from, tx: api.tx.balances.transferAllowDeath(to, 5000000000n), era: 64 });
  const pk = PV.pubKeyOf(from), gen = PV.FINNEY_GENESIS;
  const withLen = prep.exPayload.toU8a();
  const raw = (proofBytes, payloadBytes) => u8aConcat(new Uint8Array([0x53, 0x01, 0x06]), pk, proofBytes, payloadBytes, gen);
  const { proof } = PM.readProof(prep.proof);

  // A) Gefälschter Beweis, in sich stimmig: „transfer_allow_death“ heißt plötzlich „transfer_keep_alive“ (Anzeige-Angriff).
  //    Die gefälschte Prüfsumme wird in den Payload geschrieben, damit der Signierer zustimmt – die Chain muss ablehnen.
  const fake = structuredClone(proof);
  const leaf = fake.leaves.find(l => l.typeDef.tag === 'enumeration' && l.typeDef.value.name === 'transfer_allow_death');
  leaf.typeDef.value.name = 'transfer_keep_alive';
  const fakeDigest = PM.proofDigest(fake), realDigest = PM.proofDigest(proof);
  ok(u8aToHex(realDigest) === prep.digest, 'Prüfsumme aus dem Beweis = Prüfsumme der Chain-Metadaten');
  const i = u8aToHex(withLen).indexOf(u8aToHex(realDigest).slice(2));
  const fakePayload = withLen.slice(); fakePayload.set(fakeDigest, (i - 2) / 2);
  ok(i > 0 && codeOf(() => SGN.parseTaoPayload(raw(proofCodec.enc(fake), withLen))) === 'HASH', 'A1: gefälschter Beweis ohne passende Prüfsumme → abgelehnt (HASH)');
  const pf = SGN.assertTransfer(SGN.parseTaoPayload(raw(proofCodec.enc(fake), fakePayload)));
  ok(pf.method === 'transferKeepAlive', 'A2: stimmig gefälschter Beweis täuscht die Anzeige („keep alive“) …');
  const fakeSig = SGN.signTao(pf, pair);
  ok(codeOf(() => PV.attachVaultSignature(prep, from, fakeSig)) === 'BAD_SIG', 'A3: … das Online-Programm erkennt die Signatur als unpassend (BAD_SIG) …');
  const direct = api.tx.balances.transferAllowDeath(to, 5000000000n); direct.addSignature(from, '0x' + fakeSig, prep.json);
  const cf = await PQT.validatePq(api, { hex: direct.toHex() });
  ok(!cf.ok && cf.reason === 'BadProof', `A4: … und die Chain lehnt sie direkt ab → ${cf.ok ? 'ok' : cf.reason} (erwartet BadProof)`);

  // B) Beweis mit Zusatz-Hash / fehlendem Blatt / angehängten Bytes / ohne Beweis
  const extra = structuredClone(proof); extra.proofs.push(new Uint8Array(32));
  ok(codeOf(() => SGN.parseTaoPayload(raw(proofCodec.enc(extra), withLen))) === 'PROOF', 'B1: überzähliger Hash im Beweis → abgelehnt');
  const fewer = structuredClone(proof); const k = fewer.leaves.findIndex(l => l.typeDef.tag === 'enumeration' && l.typeDef.value.name === 'transfer_allow_death');
  fewer.leaves.splice(k, 1); fewer.leafIdxs.splice(k, 1);
  ok(['PROOF', 'FORMAT', 'HASH'].includes(codeOf(() => SGN.parseTaoPayload(raw(proofCodec.enc(fewer), withLen)))), 'B2: Beweis ohne das Blatt der Überweisung → abgelehnt');
  ok(codeOf(() => SGN.parseTaoPayload(raw(prep.proof, u8aConcat(withLen, new Uint8Array([0]))))) === 'FORMAT', 'B3: angehängtes Byte im Payload → abgelehnt');
  ok(codeOf(() => SGN.parseTaoPayload(u8aConcat(new Uint8Array([0x53, 0x01, 0x02]), pk, withLen, gen))) === 'NO_PROOF', 'B4: Payload ohne Beweis → abgelehnt (NO_PROOF)');
  const badInfo = structuredClone(proof); badInfo.info.decimals = 6;
  ok(codeOf(() => SGN.parseTaoPayload(raw(proofCodec.enc(badInfo), withLen))) === 'NETWORK', 'B5: Beweis mit falschen Dezimalen (Betrag ×1000) → abgelehnt');
  // C) Prüfsumme deaktiviert (mode 0): Payload ohne Prüfsumme wird nicht signiert
  const noHash = await (async () => {
    const header = await api.rpc.chain.getHeader();
    const payload = api.registry.createType('SignerPayload', { address: from, blockHash: header.hash, blockNumber: header.number, era: api.registry.createType('ExtrinsicEra', { current: header.number, period: 64 }), genesisHash: api.genesisHash, method: api.tx.balances.transferKeepAlive(to, 1n).method, nonce: 0, runtimeVersion: api.runtimeVersion, signedExtensions: api.registry.signedExtensions, tip: 0, version: 4, mode: 0 }, { version: 4 });
    const ex = api.registry.createType('ExtrinsicPayload', payload.toPayload(), { version: 4 });
    const m = TX.merkleizeFrom((await api.call.metadata.metadataAtVersion(15)).unwrap().toU8a(true), { specName: 'node-subtensor', specVersion: spec });
    return raw(m.proofFor(ex.toU8a({ method: true })), ex.toU8a());
  })();
  ok(codeOf(() => SGN.parseTaoPayload(noHash)) === 'NO_HASH', 'C: Payload ohne mitsignierte Prüfsumme → abgelehnt (NO_HASH)');
}

// ---------- Nur Überweisungen ----------
{
  const from = T.pairFrom(mnemonic).address;
  const prep = await TX.prepareCall(api, { from, tx: api.tx.subtensorModule.addStake(to, 1, 1000000n), era: 64 });
  ok(codeOf(() => SGN.assertTransfer(SGN.parseTaoPayload(uosOf(from, 'sr', prep)))) === 'NOT_TRANSFER', 'Staking-Aufruf wird abgelehnt (NOT_TRANSFER)');
  const prep2 = await TX.prepareCall(api, { from, tx: api.tx.utility.batch([api.tx.balances.transferKeepAlive(to, 1n)]), era: 64 });
  ok(codeOf(() => SGN.assertTransfer(SGN.parseTaoPayload(uosOf(from, 'sr', prep2)))) === 'NOT_TRANSFER', 'Batch mit Überweisung wird abgelehnt');
  const prep3 = await TX.prepareCall(api, { from, tx: api.tx.balances.transferKeepAlive(to, 1n), era: 64 });
  ok(codeOf(() => SGN.signTao(SGN.parseTaoPayload(uosOf(from, 'sr', prep3)), T.pairFrom(SG.generate({ words: 12 }).mnemonic))) === 'WRONG_KEY', 'Fremder Seed signiert nicht (WRONG_KEY)');
  console.log(`   Größe: Beweis ${prep3.proof.length} B, Payload ${prep3.blob.length} B`);
}
await api.disconnect();
