// TAO-Signer · online part. Knows only public data (addresses). Builds transfers, shows them as QR for the offline
// signer, reads the signature back, lets the chain check it and only sends after explicit confirmation.
import { cryptoWaitReady } from '@polkadot/util-crypto';
import { $, $$, esc, on, err, busy, stopMedia, qrCanvas, animQr, scanPanel, textCollector, addrHtml, download, NOAUTO } from './ui.js';
import * as T from './lib/tao.js';
import * as PV from './lib/pvault.js';
import * as PQ from './lib/pqtao.js';
import * as PQT from './lib/pqtaotx.js';
import * as TX from './lib/taotx.js';
import { VaultFrames } from './lib/signer-tao.js';

const VERSION = typeof __APP_VERSION__ !== 'undefined' ? __APP_VERSION__ : 'dev';
const KEY = 'taosigner-online-v1';
const app = $('#app');
const accounts = () => { try { return JSON.parse(localStorage.getItem(KEY)) || []; } catch { return []; } };
const saveAccounts = l => localStorage.setItem(KEY, JSON.stringify(l));
const html = s => { stopMedia(); app.innerHTML = s; window.scrollTo(0, 0); };
const title = t => { $('#title').textContent = t; };
const byId = id => accounts().find(a => a.id === id);
const kindName = a => (a.kind === 'pq' ? '🛡️ quantum-safe' : 'classic');

function route() {
  const h = location.hash.replace(/^#/, '') || '/';
  const [, page, id] = h.split('/');
  if (page === 'add') return viewAdd();
  if (page === 'recv' && byId(id)) return viewRecv(byId(id));
  if (page === 'send' && byId(id)) return viewSend(byId(id));
  if (page === 'meta') return viewMeta();
  return viewHome();
}
const nav = active => `<nav class="tabs" id="tabs">${[['/', '👛 Accounts'], ['/add', '➕ Account'], ['/meta', '📄 Metadata']]
  .map(([h, t]) => `<a href="#${h}" class="${h === active ? 'on' : ''}">${t}</a>`).join('')}</nav>`;

// ---------- Accounts ----------
function viewHome() {
  title('Accounts');
  const list = accounts();
  html(`${nav('/')}${list.length ? '' : `<div class="card" id="intro"><h2>Welcome</h2>
      <p>This program is the <b>online half</b> of your TAO-Signer. It only knows your addresses. Signing happens on the offline device; data goes back and forth via QR codes.</p>
      <a class="btn" href="#/add" id="toAdd">➕ Add account from the offline signer</a></div>`}
    ${list.map(a => `<div class="card acct" data-id="${esc(a.id)}"><h3>${esc(a.name)} <small class="muted">${kindName(a)}</small></h3>
      ${addrHtml(a.address)}<p class="big" id="bal-${esc(a.id)}">… TAO</p><p class="small muted" id="bal2-${esc(a.id)}"></p>
      <div class="grid3"><a class="btn sec" href="#/recv/${esc(a.id)}">📥 Receive</a><a class="btn" href="#/send/${esc(a.id)}">📤 Send</a><button type="button" class="btn sec del" data-id="${esc(a.id)}">🗑 Remove</button></div></div>`).join('')}
    <p class="small muted center">Version ${esc(VERSION)}</p>`);
  $$('.del').forEach(b => on(b, 'click', () => {
    const a = byId(b.dataset.id);
    if (!confirm(`Remove account "${a.name}" from this program? (The funds stay on chain, only the display goes away. Add it again via the account QR.)`)) return;
    saveAccounts(accounts().filter(x => x.id !== a.id)); route();
  }));
  for (const a of list) {
    T.getBalance(a.address).then(b => {
      const el = $('#bal-' + a.id); if (!el) return;
      el.textContent = `${T.fmtTao(b.free)} TAO`;
      $('#bal2-' + a.id).textContent = `${b.reserved ? `reserved ${T.fmtTao(b.reserved)} · ` : ''}${b.frozen ? `frozen ${T.fmtTao(b.frozen)} · ` : ''}node ${b.rpc.replace('wss://', '').split(':')[0]}`;
    }, e => { const el = $('#bal-' + a.id); if (el) { el.textContent = 'Balance not available'; $('#bal2-' + a.id).textContent = e.message; } });
  }
}

/** Read account QR: classic "substrate:address:genesis" or quantum-safe "…:mldsa65:descriptor". */
function parseAccount(text) {
  const t = String(text || '').trim();
  if (/:mldsa65:/.test(t)) { const r = PQ.parsePqAccountQr(t); return { kind: 'pq', address: r.address, descriptor: r.descriptor }; }
  const r = PV.parseAccountQr(t); return { kind: 'sr', address: r.address };
}
function viewAdd() {
  title('Add account');
  html(`${nav('/add')}<div class="card" id="addCard"><h3>➕ Account from the offline signer</h3>
    <ol class="small steps"><li>On the offline device: <b>👤 Accounts</b> › choose quantum-safe or classic.</li><li>Here tap "Start camera" and scan the account QR.</li></ol>
    <div id="addScan"></div><div id="addRes"></div></div>`);
  scanPanel($('#addScan'), acc => {
    const same = accounts().find(a => a.address === acc.address);
    $('#addRes').innerHTML = `<div class="card ok" id="addFound"><h3>✓ Account read</h3>
      <div class="kv"><span>Address (${kindName(acc)})</span>${addrHtml(acc.address, 'addr big')}</div>
      <p class="small amberT">Compare start and end with the offline device.</p>
      ${same ? `<p class="small">Already added as "${esc(same.name)}".</p>` : `<label for="addName">Name</label><input id="addName" maxlength="40" value="${acc.kind === 'pq' ? 'TAO quantum-safe' : 'TAO'}" ${NOAUTO}>
      <button type="button" class="btn" id="addSave">Save</button>`}</div>`;
    on('#addSave', 'click', () => {
      const rec = { id: Math.random().toString(36).slice(2, 10), name: ($('#addName').value.trim() || 'TAO').slice(0, 40), created: Date.now(), ...acc };
      saveAccounts([...accounts(), rec]); location.hash = '#/';
    });
  }, { collector: textCollector(parseAccount), what: 'Account QR', hint: 'Hold the account QR from the offline signer in the frame …', placeholder: 'substrate:5…:0x2f05…' });
}

function viewRecv(a) {
  title('Receive');
  html(`${nav('')}<div class="card center" id="recvCard"><h3>📥 Receive TAO · ${esc(a.name)}</h3>
    <div id="recvQr"></div>${addrHtml(a.address, 'addr big')}
    <button type="button" class="btn sec" id="recvCopy">Copy address</button>
    <p class="small muted">Bittensor (Finney), SS58 format 42. ${a.kind === 'pq' ? 'Quantum-safe account – receives like any TAO address.' : ''} Only accept TAO on Bittensor.</p></div>`);
  $('#recvQr').appendChild(qrCanvas(a.address, 'Address as QR code'));
  on('#recvCopy', 'click', async e => { try { await navigator.clipboard.writeText(a.address); e.target.textContent = '✓ Copied'; } catch { e.target.textContent = 'Copy not possible'; } });
}

// ---------- Send ----------
let pqDummy = null;
/** Fee of a quantum-safe tx: sign with a throw-away key (same size) and let the chain calculate it. */
async function pqFee(api, tx) {
  pqDummy = pqDummy || PQ.keyFromMaster(crypto.getRandomValues(new Uint8Array(32)));
  return PQT.feePq(api, PQT.signPq(await PQT.preparePq(api, { account: pqDummy.account, tx }), pqDummy));
}
/** Signature from the offline signer: classic "01…" text, quantum-safe animated frames or "pqsig:…". */
const sigCollector = kind => () => {
  if (kind === 'sr') return { feed(text) { return { state: 'done', got: 1, total: 1, progress: 1, result: String(text || '').trim() }; } };
  const vf = new VaultFrames();
  return {
    feed(text, bytes) {
      const t = String(text || '').trim();
      if (/^pqsig:/i.test(t)) return { state: 'done', progress: 1, got: 1, total: 1, result: PQ.signerFrom(t) };
      if (bytes && bytes.length > 5 && bytes[0] === 0) { const r = vf.feed(bytes); return r.state === 'done' ? { ...r, result: PQ.signerFrom(r.result) } : r; }
      throw new Error('Not a quantum-safe signature QR from the offline signer.');
    },
  };
};
function viewSend(a) {
  title('Send');
  html(`${nav('')}<div class="card" id="sendCard"><h3>📤 Send TAO · ${esc(a.name)}</h3>
    <p class="small muted">From ${addrHtml(a.address)} (${kindName(a)})</p>
    <label for="to">Recipient (Bittensor address, starts with 5)</label><input id="to" ${NOAUTO}><p class="small errT" id="toHint"></p>
    <label for="amt">Amount in TAO</label><input id="amt" inputmode="decimal" ${NOAUTO} placeholder="e.g. 0.5">
    <p class="small muted" id="balInfo">Loading balance …</p>
    <label class="chk"><input type="checkbox" id="allowDeath"> Account may be emptied (otherwise the minimum balance stays)</label>
    <p class="error" id="err" hidden></p>
    <button type="button" class="btn" id="prep">Check and show QR for the offline signer</button></div>
    <div id="step2"></div>`);
  let bal = null;
  T.getBalance(a.address).then(b => { bal = b; $('#balInfo').textContent = `Available: ${T.fmtTao(b.free - b.frozen)} TAO · minimum balance on the account: ${T.fmtTao(b.ed)} TAO`; }, e => { $('#balInfo').textContent = 'Balance not available: ' + e.message; });
  on('#to', 'input', e => { $('#toHint').textContent = e.target.value.trim() ? T.addressHint(e.target.value) : ''; });
  on('#prep', 'click', e => busy(e.target, async () => {
    err($('#err'), null);
    try {
      const to = $('#to').value.trim();
      if (!T.isValidAddress(to)) throw new Error(T.addressHint(to));
      if (to === a.address) throw new Error('Recipient is the same account.');
      const amountRao = T.parseTao($('#amt').value);
      if (amountRao <= 0n) throw new Error('Amount must be greater than 0.');
      await cryptoWaitReady();
      const api = await T.getApi();
      if (api.genesisHash.toHex() !== PV.FINNEY_GENESIS) throw new Error('Unexpected network – aborted.');
      const keepAlive = !$('#allowDeath').checked;
      const mk = () => (keepAlive ? api.tx.balances.transferKeepAlive(to, amountRao) : api.tx.balances.transferAllowDeath(to, amountRao));
      const fee = a.kind === 'pq' ? await pqFee(api, mk()) : (await mk().paymentInfo(a.address)).partialFee.toBigInt();
      const b = bal || await T.getBalance(a.address);
      const avail = b.free - b.frozen;
      if (amountRao + fee > avail) throw new Error(`Not enough TAO: amount ${T.fmtTao(amountRao)} + fee ${T.fmtTao(fee)} > available ${T.fmtTao(avail)}.`);
      if (keepAlive && avail - amountRao - fee < b.ed) throw new Error(`Less than ${T.fmtTao(b.ed)} TAO (minimum balance) would remain. Lower the amount or tick "Account may be emptied".`);
      $('#sendCard').hidden = true;
      await round(api, a, { to, amountRao, fee, tx: mk() });
    } catch (ex) { err($('#err'), ex); }
  }));
}
async function round(api, a, { to, amountRao, fee, tx }) {
  const box = $('#step2');
  const prep = await TX.prepareCall(api, { from: a.address, tx, era: 128 });
  const uos = PV.buildUos({ pubKey: PV.pubKeyOf(a.address), crypto: a.kind === 'pq' ? 'mldsa65' : 'sr25519', proof: prep.proof, exPayload: prep.exPayload });
  box.innerHTML = `<div class="card" id="roundCard"><h3>1. Sign on the offline device</h3>
    <div class="kv"><span>To</span>${addrHtml(to, 'addr big')}</div>
    <div class="kv total"><span>Amount</span><b class="big">${T.fmtTao(amountRao)} TAO</b></div>
    <div class="kv"><span>Network fee (approx.)</span><b>${T.fmtTao(fee)} TAO</b></div>
    <ol class="small steps"><li>On the offline device: <b>🔏 Sign</b> › "Scan transaction QR" and scan this QR.</li>
      <li>Compare recipient and amount there and sign.</li><li>Scan the signature QR below.</li></ol>
    <div id="txQr"></div>
    <details class="small"><summary>No camera: transfer as text</summary><textarea rows="3" readonly id="txText">${Array.from(uos, x => x.toString(16).padStart(2, '0')).join('')}</textarea></details>
    <p class="small muted">Does the offline signer report a different Bittensor version? Download the file under <a href="#/meta">📄 Metadata</a> and transfer it via USB stick.</p>
    <p class="small muted">Valid for about 128 blocks (roughly 25 minutes).</p></div>
    <div class="card" id="sigCard"><h3>2. Scan signature</h3><div id="sigScan"></div><p class="error" id="sigErr" hidden></p></div><div id="step3"></div>`;
  animQr($('#txQr'), uos, { id: 'txQrC', label: 'Transaction as QR code for the offline signer' });
  scanPanel($('#sigScan'), (sig, x) => {
    (async () => {
      err($('#sigErr'), null);
      const hex = a.kind === 'pq' ? PQT.attachPqSigner(prep, a.address, sig).hex : PV.attachVaultSignature(prep, a.address, sig).hex;
      const c = await PQT.validatePq(api, { hex });
      if (!c.ok) throw new Error(`The chain would reject the transaction (${c.reason === 'Payment' ? 'not enough free TAO for the fee' : c.reason}). Nothing was sent.`);
      confirmSend(api, a, { to, amountRao, fee, hex });
    })().catch(ex => { err($('#sigErr'), ex); x.rescan(); });
  }, { collector: sigCollector(a.kind), startLabel: '📷 Scan signature', what: 'Signature', hint: 'Hold the signature QR from the offline signer in the frame …', placeholder: a.kind === 'pq' ? 'pqsig:…' : '01…' });
}
function confirmSend(api, a, { to, amountRao, fee, hex }) {
  stopMedia();
  $('#roundCard').hidden = true; $('#sigCard').hidden = true;
  $('#step3').innerHTML = `<div class="card confirm" id="sendConfirm"><h3>3. Send</h3>
    <p class="okT small">✓ The signature matches exactly this transfer and this account. ✓ The chain has checked the transaction (not sent).</p>
    <div class="kv"><span>To</span>${addrHtml(to, 'addr big')}</div>
    <div class="kv total"><span>Amount</span><b class="big">${T.fmtTao(amountRao)} TAO</b></div>
    <div class="kv"><span>Fee (approx.)</span><b>${T.fmtTao(fee)} TAO</b></div>
    <p class="small amberT">A transfer cannot be reversed.</p>
    <p class="error" id="sendErr" hidden></p>
    <button type="button" class="btn red" id="sendGo">Send now</button><a class="btn sec" href="#/">Cancel</a></div>`;
  on('#sendGo', 'click', e => busy(e.target, async () => {
    err($('#sendErr'), null);
    try {
      const r = await T.submitSigned(api.createType('Extrinsic', hex), a.address, s => { e.target.textContent = s; });
      $('#step3').innerHTML = `<div class="card ok" id="sent"><h3>✓ Sent</h3><p class="small">${T.fmtTao(amountRao)} TAO to ${esc(to)}${r.block ? ` · block ${r.block}` : ''}</p>
        <p class="small"><code>${esc(r.hash)}</code></p><a class="btn sec" href="${esc(r.url)}" target="_blank" rel="noopener">View on taostats.io</a><a class="btn" href="#/">Done</a></div>`;
    } catch (ex) { err($('#sendErr'), ex); }
  }));
}

// ---------- Metadata for the offline signer ----------
function viewMeta() {
  title('Metadata');
  html(`${nav('/meta')}<div class="card" id="metaCard"><h3>📄 Metadata for the offline signer</h3>
    <p class="small">After a Bittensor update the offline signer does not know the new version yet and says so when scanning. Then download the file of the current version here, copy it to the offline device via USB stick and load it there under <b>📄 Version</b>.</p>
    <p class="small muted" id="metaVer">Querying current version …</p>
    <div class="small" id="metaSrc"></div><p class="error" id="metaErr" hidden></p>
    <button type="button" class="btn" id="metaDl">Download metadata file</button><div class="small" id="metaDone"></div></div>`);
  const srcHtml = api => {
    const url = api._url || T.RPCS[0];
    const check = `https://polkadot.js.org/apps/?rpc=${encodeURIComponent(url)}#/explorer`;
    return `<p><b>Source:</b> downloaded directly from the Bittensor network node <code>${esc(url)}</code> (official Opentensor Finney endpoint), runtime metadata v15. Nothing is changed in between.</p>
      <p>Check this node and its version yourself: <a href="${esc(check)}" target="_blank" rel="noopener" id="metaCheckLink">polkadot.js.org/apps connected to ${esc(url.replace('wss://', '').split(':')[0])}</a> (shows the runtime version at the top left).</p>`;
  };
  T.getApi().then(api => { $('#metaVer').textContent = `Current Bittensor version on the network: ${api.runtimeVersion.specVersion.toNumber()}`; $('#metaSrc').innerHTML = srcHtml(api); }, e => { $('#metaVer').textContent = e.message; });
  on('#metaDl', 'click', e => busy(e.target, async () => {
    err($('#metaErr'), null);
    try {
      const api = await T.getApi(); const opt = await api.call.metadata.metadataAtVersion(15);
      if (opt.isNone) throw new Error('The node does not deliver metadata.');
      const bytes = opt.unwrap().toU8a(true), spec = api.runtimeVersion.specVersion.toNumber();
      const sha = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), x => x.toString(16).padStart(2, '0')).join('');
      const digest = (await TX.chainMetadata(api)).digest;
      const name = `bittensor-metadata-${spec}.bin`;
      download(name, bytes);
      $('#metaDone').innerHTML = `<p class="okT">✓ ${esc(name)} (${(bytes.length / 1024).toFixed(0)} KB) downloaded from <code>${esc(api._url || '')}</code></p>
        <div class="kv"><span>Metadata checksum (also shown by the offline signer under 📄 Version)</span><code id="metaDigest">${esc(digest)}</code></div>
        <div class="kv"><span>SHA-256 of the file</span><code id="metaSha">${sha}</code></div>`;
    } catch (ex) { err($('#metaErr'), ex); }
  }));
}

addEventListener('hashchange', route);
route();
