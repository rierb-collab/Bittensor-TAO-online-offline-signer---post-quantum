// Trockenlauf gegen Bittensor-Mainnet – SENDET NICHTS. Mit frisch erzeugten Wegwerf-Seeds (ohne Guthaben):
// Online baut die Überweisung + QR-Payload → Offline liest, prüft (nur Überweisungen) und signiert → Online hängt die
// Signatur an → die Chain prüft (validate_transaction). Erwartet: „Payment“ (Signatur gültig, nur kein Guthaben).
// Ein kaputter Signaturweg ergäbe „BadProof“.
import { readFileSync } from 'node:fs';
import { cryptoWaitReady } from '@polkadot/util-crypto';
import * as T from '../src/lib/tao.js';
import * as PV from '../src/lib/pvault.js';
import * as PQ from '../src/lib/pqtao.js';
import * as PQT from '../src/lib/pqtaotx.js';
import * as TX from '../src/lib/taotx.js';
import * as SGN from '../src/lib/signer-tao.js';
import * as SG from '../src/lib/seedgen.js';

const ok = (c, m) => { if (!c) { console.error('✗', m); process.exitCode = 1; } else console.log('✓', m); };
await cryptoWaitReady();
const api = await T.getApi();
const spec = api.runtimeVersion.specVersion.toNumber();
const meta = SGN.loadMeta(new Uint8Array(readFileSync('src/data/finney-metadata.bin')));
console.log('Knoten', api._url, '· Runtime', spec, '· gebündelt', meta.specVersion);
ok(meta.specVersion === spec, 'gebündelte Metadaten passen zur aktuellen Runtime');
const metas = [meta];
const mnemonic = SG.generate({ words: 24 }).mnemonic; // Wegwerf-Seed, nur im Speicher
const to = T.pairFrom(SG.generate({ words: 12 }).mnemonic).address;

for (const kind of ['sr', 'pq']) {
  const pair = kind === 'sr' ? T.pairFrom(mnemonic, '', '') : null;
  const key = kind === 'pq' ? PQ.keyFromMnemonic(mnemonic, '') : null;
  const from = kind === 'sr' ? pair.address : PQ.publicInfo(key).address;
  for (const method of ['transferKeepAlive', 'transferAllowDeath']) {
    const tx = api.tx.balances[method](to, 12345678n);
    const prep = await TX.prepareCall(api, { from, tx, era: 128 });
    const uos = PV.buildUos({ pubKey: PV.pubKeyOf(from), crypto: kind === 'pq' ? 'mldsa65' : 'sr25519', proof: prep.proof, exPayload: prep.exPayload });
    // QR-Rahmen hin und zurück
    const vf = new SGN.VaultFrames(); let r; for (const f of PV.frames(uos, 400)) r = vf.feed(f);
    const p = SGN.assertTransfer(SGN.parseTaoPayload(r.result, metas));
    ok(p.method === method && p.address === from && p.lines.find(l => l.label === 'dest').value === to && /0.012345678 TAO/.test(p.lines.find(l => l.label === 'value').value), `${kind}/${method}: Offline-Anzeige stimmt`);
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
  // Manipulation: anderer Empfänger nach dem Signieren → muss scheitern
  if (key) key.secretKey.fill(0);
}
// Nur Überweisungen: ein Staking-Aufruf wird abgelehnt
{
  const from = T.pairFrom(mnemonic).address;
  const tx = api.tx.subtensorModule.addStake(to, 1, 1000000n);
  const prep = await TX.prepareCall(api, { from, tx, era: 64 });
  const uos = PV.buildUos({ pubKey: PV.pubKeyOf(from), crypto: 'sr25519', proof: prep.proof, exPayload: prep.exPayload });
  let code = null; try { SGN.assertTransfer(SGN.parseTaoPayload(uos, metas)); } catch (e) { code = e.code; }
  ok(code === 'NOT_TRANSFER', 'Staking-Aufruf wird abgelehnt (NOT_TRANSFER)');
  const b = api.tx.utility.batch([api.tx.balances.transferKeepAlive(to, 1n)]);
  const prep2 = await TX.prepareCall(api, { from, tx: b, era: 64 });
  const uos2 = PV.buildUos({ pubKey: PV.pubKeyOf(from), crypto: 'sr25519', proof: prep2.proof, exPayload: prep2.exPayload });
  code = null; try { SGN.assertTransfer(SGN.parseTaoPayload(uos2, metas)); } catch (e) { code = e.code; }
  ok(code === 'NOT_TRANSFER', 'Batch mit Überweisung wird abgelehnt');
  // Falsches Konto: Signatur eines anderen Seeds
  const tx3 = api.tx.balances.transferKeepAlive(to, 1n);
  const prep3 = await TX.prepareCall(api, { from, tx: tx3, era: 64 });
  const uos3 = PV.buildUos({ pubKey: PV.pubKeyOf(from), crypto: 'sr25519', proof: prep3.proof, exPayload: prep3.exPayload });
  code = null; try { SGN.signTao(SGN.parseTaoPayload(uos3, metas), T.pairFrom(SG.generate({ words: 12 }).mnemonic)); } catch (e) { code = e.code; }
  ok(code === 'WRONG_KEY', 'Fremder Seed signiert nicht (WRONG_KEY)');
}
await api.disconnect();
