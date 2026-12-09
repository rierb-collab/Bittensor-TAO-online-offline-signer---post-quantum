// Bittensor (Finney Mainnet): sr25519 wie Polkadot.js/btcli, Guthaben, Gebühr, Senden.
import { ApiPromise, WsProvider } from '@polkadot/api';
import { Keyring } from '@polkadot/keyring';
import { cryptoWaitReady, checkAddress, decodeAddress, base58Decode } from '@polkadot/util-crypto';

export const RPCS = ['wss://entrypoint-finney.opentensor.ai:443', 'wss://lite.chain.opentensor.ai:443'];
export const SS58 = 42, DEC = 9n, RAO = 1000000000n;
let apiP = null;

export async function ready() { await cryptoWaitReady(); }

/**
 * Secret-URI wie Substrate/Polkadot.js: "<wörter><pfad>///<passphrase>".
 * Die Passphrase geht dort in mnemonicToMiniSecret(wörter, passphrase) ein (PBKDF2 über die BIP39-Entropie,
 * Salt "mnemonic"+Passphrase) – NICHT der BTC-BIP39-Seed. btcli (regen-coldkey) kennt keine Passphrase.
 */
export function suri(mnemonic, path = '', password = '') {
  return mnemonic + (path || '') + (password ? '///' + password : '');
}
export function pairFrom(mnemonic, path = '', password = '') {
  const kr = new Keyring({ type: 'sr25519', ss58Format: SS58 });
  return kr.addFromUri(suri(mnemonic, path, password));
}
export async function deriveAddress(mnemonic, path = '', password = '') { await ready(); return pairFrom(mnemonic, path, password).address; }

export function isValidAddress(a) { try { return checkAddress(String(a).trim(), SS58)[0] === true; } catch { return false; } }
/** Erklärt, warum eine Adresse nicht passt (z. B. anderes SS58-Netzformat). */
export function addressHint(a) {
  a = String(a || '').trim();
  if (!a) return 'Bitte Bittensor-Adresse eingeben.';
  if (isValidAddress(a)) return '';
  try {
    decodeAddress(a); // gültige SS58-Adresse, aber anderes Netz
    const b = base58Decode(a), prefix = b[0] < 64 ? b[0] : (((b[0] & 0x3f) << 2) | (b[1] >> 6) | ((b[1] & 0x3f) << 8));
    return `Das ist eine Adresse im SS58-Format ${prefix}${prefix === 0 ? ' (Polkadot)' : prefix === 2 ? ' (Kusama)' : ''} – Bittensor nutzt Format 42 (Adressen beginnen mit 5…).`;
  } catch { return 'Keine gültige Bittensor-Adresse (Tippfehler? SS58-Prüfsumme stimmt nicht).'; }
}

export function getApi() {
  if (apiP) return apiP;
  apiP = (async () => {
    let lastErr;
    for (const url of RPCS) {
      const provider = new WsProvider(url, false);
      try {
        await Promise.race([provider.connect(), new Promise((_, r) => setTimeout(() => r(new Error('Timeout')), 10000))]);
        await Promise.race([provider.isReady, new Promise((_, r) => setTimeout(() => r(new Error('Timeout')), 10000))]);
        const api = await Promise.race([ApiPromise.create({ provider, noInitWarn: true }), new Promise((_, r) => setTimeout(() => r(new Error('Timeout')), 25000))]);
        provider.on('disconnected', () => { apiP = null; });
        api._url = url;
        return api;
      } catch (e) { lastErr = e; try { await provider.disconnect(); } catch {} }
    }
    apiP = null;
    throw new Error('Bittensor-Node nicht erreichbar: ' + (lastErr?.message || ''));
  })();
  return apiP;
}

export async function getBalance(address) {
  const api = await getApi();
  const a = await api.query.system.account(address);
  const free = a.data.free.toBigInt(), reserved = a.data.reserved.toBigInt(), frozen = (a.data.frozen ?? a.data.miscFrozen).toBigInt();
  const ed = api.consts.balances.existentialDeposit.toBigInt();
  return { free, reserved, frozen, ed, rpc: api._url };
}

export async function estimateFee(from, to, amountRao) {
  const api = await getApi();
  const info = await api.tx.balances.transferKeepAlive(to.trim(), amountRao).paymentInfo(from);
  return info.partialFee.toBigInt();
}

/** Bereits signierte Tx (z. B. vom Ledger) senden und bis zum Block verfolgen. */
export async function submitSigned(tx, from, onStatus = () => {}) {
  const api = await getApi();
  return new Promise((resolve, reject) => {
    let unsub;
    const txHash = tx.hash;
    api.rpc.author.submitAndWatchExtrinsic(tx, status => {
      if (status.isReady || status.isBroadcast) onStatus('Gesendet, warte auf Block …');
      if (status.isInvalid || status.isDropped || status.isUsurped) { unsub?.(); return reject(new Error('Transaktion vom Netzwerk verworfen: ' + status.type)); }
      if (status.isInBlock || status.isFinalized) {
        unsub?.();
        const blockHash = status.isInBlock ? status.asInBlock : status.asFinalized;
        api.rpc.chain.getBlock(blockHash).then(async b => {
          const idx = b.block.extrinsics.findIndex(x => x.hash.toHex() === txHash.toHex());
          const num = b.block.header.number.toNumber();
          let failed = null;
          try {
            const evs = await (await api.at(blockHash)).query.system.events();
            const ev = evs.find(e => e.phase.isApplyExtrinsic && e.phase.asApplyExtrinsic.toNumber() === idx && api.events.system.ExtrinsicFailed.is(e.event));
            if (ev) { const de = ev.event.data[0]; failed = de.isModule ? (d => `${d.section}.${d.name}`)(api.registry.findMetaError(de.asModule)) : de.toString(); }
          } catch {}
          if (failed) return reject(new Error('Transaktion fehlgeschlagen: ' + failed));
          resolve({ hash: txHash.toHex(), block: num, blockHash: blockHash.toHex(), index: idx, url: idx >= 0 ? `https://taostats.io/extrinsic/${num}-${String(idx).padStart(4, '0')}` : explorerAddr(from), accountUrl: explorerAddr(from), chainUrl: chainBlockUrl(blockHash.toHex()) });
        }, () => resolve({ hash: txHash.toHex(), url: explorerAddr(from), accountUrl: explorerAddr(from) }));
      }
    }).then(u => { unsub = u; }, reject);
  });
}

export function fmtTao(rao, digits = 9) {
  const neg = rao < 0n; const s = (neg ? -rao : rao).toString().padStart(10, '0');
  let f = s.slice(-9).slice(0, digits).replace(/0+$/, '');
  return (neg ? '-' : '') + s.slice(0, -9) + (f ? ',' + f : '');
}
export function parseTao(str) {
  const s = String(str).trim().replace(',', '.');
  if (!/^\d*(\.\d{0,9})?$/.test(s) || s === '' || s === '.') throw new Error('Ungültiger Betrag (max. 9 Nachkommastellen).');
  const [i, f = ''] = s.split('.');
  return BigInt(i || '0') * RAO + BigInt((f + '000000000').slice(0, 9));
}
export const explorerAddr = a => `https://taostats.io/account/${a}`;
/** Block sofort ansehen, ohne auf einen Indexer zu warten: Polkadot.js Apps liest direkt vom Finney-Node. */
export const chainBlockUrl = blockHash => `https://polkadot.js.org/apps/?rpc=${encodeURIComponent(RPCS[0])}#/explorer/query/${blockHash}`;
