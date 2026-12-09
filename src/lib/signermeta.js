// Bittensor-Metadaten für den Offline-Signierer: eine Version ist in die App gebündelt (Stand beim Bau),
// weitere lassen sich als Datei laden (vom Online-Gerät per USB-Stick) und bleiben im Browser-Speicher.
import { loadMeta } from './signer-tao.js';
import { base64 } from '@scure/base';

const LS = 'taosigner-meta-v1';
let cache = null;
const store = () => { try { return globalThis.localStorage || null; } catch { return null; } };
const readStored = () => { try { return JSON.parse(store()?.getItem(LS) || '{}') || {}; } catch { return {}; } };

/** Alle verfügbaren Metadaten (gebündelt + geladen), neueste zuerst. */
export async function metas() {
  if (cache) return cache;
  const list = [];
  try { const b = (await import('../data/finney-metadata.bin')).default; const m = loadMeta(b); m.source = 'gebündelt'; list.push(m); } catch { /* ohne gebündelte Metadaten: nur geladene */ }
  for (const b64 of Object.values(readStored())) {
    try { const m = loadMeta(base64.decode(b64)); m.source = 'geladen'; if (!list.some(x => x.specVersion === m.specVersion)) list.push(m); } catch { /* kaputter Eintrag */ }
  }
  cache = list.sort((a, b) => b.specVersion - a.specVersion);
  return cache;
}
/** Metadaten-Datei übernehmen (geprüft durch loadMeta). Es bleiben höchstens die zwei neuesten geladenen Versionen. */
export async function addMetaFile(bytes) {
  const m = loadMeta(bytes);
  const all = readStored(); all[m.specVersion] = base64.encode(bytes);
  for (const k of Object.keys(all).map(Number).sort((a, b) => b - a).slice(2)) delete all[k];
  try { store()?.setItem(LS, JSON.stringify(all)); } catch { throw new Error('Speicher voll – Metadaten konnten nicht abgelegt werden.'); }
  cache = null;
  return m;
}
