// Holt die aktuellen Bittensor-Metadaten (v15) und legt sie für den Offline-Signierer ab:
//   src/data/finney-metadata.bin  – wird in die App gebündelt (der Signierer zeigt damit Transaktionen im Klartext)
// Aufruf: node tools/fetch-tao-metadata.mjs     (braucht Netz; nach jedem Runtime-Update der Chain erneut ausführen)
import { ApiPromise, WsProvider } from '@polkadot/api';
import { writeFileSync, mkdirSync } from 'node:fs';
const api = await ApiPromise.create({ provider: new WsProvider('wss://entrypoint-finney.opentensor.ai:443'), noInitWarn: true });
const opt = await api.call.metadata.metadataAtVersion(15);
if (opt.isNone) throw new Error('Node liefert keine Metadaten v15');
const bytes = opt.unwrap().toU8a(true);
mkdirSync(new URL('../src/data/', import.meta.url), { recursive: true });
writeFileSync(new URL('../src/data/finney-metadata.bin', import.meta.url), bytes);
console.log(`spec ${api.runtimeVersion.specName} ${api.runtimeVersion.specVersion}, tx ${api.runtimeVersion.transactionVersion}, ${bytes.length} Bytes, Genesis ${api.genesisHash.toHex()}`);
await api.disconnect(); process.exit(0);
