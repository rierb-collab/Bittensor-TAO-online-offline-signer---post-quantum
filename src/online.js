// TAO-Signierer · Online-Teil. Kennt nur öffentliche Daten (Adressen). Baut Überweisungen, zeigt sie als QR für den
// Offline-Signierer, liest die Signatur zurück, lässt die Chain prüfen und sendet erst nach ausdrücklicher Bestätigung.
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
const kindName = a => (a.kind === 'pq' ? '🛡️ quantensicher' : 'klassisch');

function route() {
  const h = location.hash.replace(/^#/, '') || '/';
  const [, page, id] = h.split('/');
  if (page === 'add') return viewAdd();
  if (page === 'recv' && byId(id)) return viewRecv(byId(id));
  if (page === 'send' && byId(id)) return viewSend(byId(id));
  if (page === 'meta') return viewMeta();
  return viewHome();
}
const nav = active => `<nav class="tabs" id="tabs">${[['/', '👛 Konten'], ['/add', '➕ Konto'], ['/meta', '📄 Metadaten']]
  .map(([h, t]) => `<a href="#${h}" class="${h === active ? 'on' : ''}">${t}</a>`).join('')}</nav>`;

// ---------- Konten ----------
function viewHome() {
  title('TAO-Signierer (online)');
  const list = accounts();
  html(`${nav('/')}${list.length ? '' : `<div class="card" id="intro"><h2>Willkommen</h2>
      <p>Dieses Programm ist die <b>Online-Hälfte</b> deines TAO-Signierers. Es kennt nur deine Adressen. Unterschrieben wird auf dem Offline-Gerät, die Daten gehen per QR-Code hin und her.</p>
      <a class="btn" href="#/add" id="toAdd">➕ Konto vom Offline-Signierer hinzufügen</a></div>`}
    ${list.map(a => `<div class="card acct" data-id="${esc(a.id)}"><h3>${esc(a.name)} <small class="muted">${kindName(a)}</small></h3>
      ${addrHtml(a.address)}<p class="big" id="bal-${esc(a.id)}">… TAO</p><p class="small muted" id="bal2-${esc(a.id)}"></p>
      <div class="grid3"><a class="btn sec" href="#/recv/${esc(a.id)}">📥 Empfangen</a><a class="btn" href="#/send/${esc(a.id)}">📤 Senden</a><button type="button" class="btn sec del" data-id="${esc(a.id)}">🗑 Entfernen</button></div></div>`).join('')}
    <p class="small muted center">Version ${esc(VERSION)} · <a href="https://taostats.io" target="_blank" rel="noopener">taostats.io</a></p>`);
  $$('.del').forEach(b => on(b, 'click', () => {
    const a = byId(b.dataset.id);
    if (!confirm(`Konto „${a.name}“ aus diesem Programm entfernen? (Das Geld bleibt auf der Chain, nur die Anzeige verschwindet. Wieder hinzufügen per Konto-QR.)`)) return;
    saveAccounts(accounts().filter(x => x.id !== a.id)); route();
  }));
  for (const a of list) {
    T.getBalance(a.address).then(b => {
      const el = $('#bal-' + a.id); if (!el) return;
      el.textContent = `${T.fmtTao(b.free)} TAO`;
      $('#bal2-' + a.id).textContent = `${b.reserved ? `reserviert ${T.fmtTao(b.reserved)} · ` : ''}${b.frozen ? `gesperrt ${T.fmtTao(b.frozen)} · ` : ''}Knoten ${b.rpc.replace('wss://', '').split(':')[0]}`;
    }, e => { const el = $('#bal-' + a.id); if (el) { el.textContent = 'Guthaben nicht abrufbar'; $('#bal2-' + a.id).textContent = e.message; } });
  }
}

/** Konto-QR lesen: klassisch „substrate:Adresse:Genesis“ oder quantensicher „…:mldsa65:Descriptor“. */
function parseAccount(text) {
  const t = String(text || '').trim();
  if (/:mldsa65:/.test(t)) { const r = PQ.parsePqAccountQr(t); return { kind: 'pq', address: r.address, descriptor: r.descriptor }; }
  const r = PV.parseAccountQr(t); return { kind: 'sr', address: r.address };
}
function viewAdd() {
  title('Konto hinzufügen');
  html(`${nav('/add')}<div class="card" id="addCard"><h3>➕ Konto vom Offline-Signierer</h3>
    <ol class="small steps"><li>Am Offline-Gerät: <b>👤 Konten</b> › klassisch oder 🛡️ quantensicher wählen.</li><li>Hier „Kamera starten“ und den Konto-QR scannen.</li></ol>
    <div id="addScan"></div><div id="addRes"></div></div>`);
  scanPanel($('#addScan'), acc => {
    const same = accounts().find(a => a.address === acc.address);
    $('#addRes').innerHTML = `<div class="card ok" id="addFound"><h3>✓ Konto gelesen</h3>
      <div class="kv"><span>Adresse (${kindName(acc)})</span>${addrHtml(acc.address, 'addr big')}</div>
      <p class="small amberT">Vergleiche Anfang und Ende mit der Anzeige am Offline-Gerät.</p>
      ${same ? `<p class="small">Schon vorhanden als „${esc(same.name)}“.</p>` : `<label for="addName">Name</label><input id="addName" maxlength="40" value="${acc.kind === 'pq' ? 'TAO quantensicher' : 'TAO'}" ${NOAUTO}>
      <button type="button" class="btn" id="addSave">Speichern</button>`}</div>`;
    on('#addSave', 'click', () => {
      const rec = { id: Math.random().toString(36).slice(2, 10), name: ($('#addName').value.trim() || 'TAO').slice(0, 40), created: Date.now(), ...acc };
      saveAccounts([...accounts(), rec]); location.hash = '#/';
    });
  }, { collector: textCollector(parseAccount), what: 'Konto-QR', hint: 'Konto-QR vom Offline-Signierer in den Rahmen halten …', placeholder: 'substrate:5…:0x2f05…' });
}

function viewRecv(a) {
  title('Empfangen');
  html(`${nav('')}<div class="card center" id="recvCard"><h3>📥 TAO empfangen · ${esc(a.name)}</h3>
    <div id="recvQr"></div>${addrHtml(a.address, 'addr big')}
    <button type="button" class="btn sec" id="recvCopy">Adresse kopieren</button>
    <p class="small muted">Bittensor (Finney), SS58-Format 42. ${a.kind === 'pq' ? 'Quantensicheres Konto – Empfang wie bei jeder TAO-Adresse.' : ''} Nur TAO auf Bittensor senden lassen.</p></div>`);
  $('#recvQr').appendChild(qrCanvas(a.address, 'Adresse als QR-Code'));
  on('#recvCopy', 'click', async e => { try { await navigator.clipboard.writeText(a.address); e.target.textContent = '✓ Kopiert'; } catch { e.target.textContent = 'Kopieren nicht möglich'; } });
}

// ---------- Senden ----------
let pqDummy = null;
/** Gebühr einer quantensicheren Tx: mit einem Wegwerf-Schlüssel signieren (gleiche Größe) und von der Chain berechnen lassen. */
async function pqFee(api, tx) {
  pqDummy = pqDummy || PQ.keyFromMaster(crypto.getRandomValues(new Uint8Array(32)));
  return PQT.feePq(api, PQT.signPq(await PQT.preparePq(api, { account: pqDummy.account, tx }), pqDummy));
}
/** Signatur vom Offline-Signierer: klassisch „01…“-Text, quantensicher animierte Rahmen oder „pqsig:…“. */
const sigCollector = kind => () => {
  if (kind === 'sr') return { feed(text) { return { state: 'done', got: 1, total: 1, progress: 1, result: String(text || '').trim() }; } };
  const vf = new VaultFrames();
  return {
    feed(text, bytes) {
      const t = String(text || '').trim();
      if (/^pqsig:/i.test(t)) return { state: 'done', progress: 1, got: 1, total: 1, result: PQ.signerFrom(t) };
      if (bytes && bytes.length > 5 && bytes[0] === 0) { const r = vf.feed(bytes); return r.state === 'done' ? { ...r, result: PQ.signerFrom(r.result) } : r; }
      throw new Error('Kein quantensicherer Signatur-QR vom Offline-Signierer.');
    },
  };
};
function viewSend(a) {
  title('Senden');
  html(`${nav('')}<div class="card" id="sendCard"><h3>📤 TAO senden · ${esc(a.name)}</h3>
    <p class="small muted">Von ${addrHtml(a.address)} (${kindName(a)})</p>
    <label for="to">Empfänger (Bittensor-Adresse, beginnt mit 5)</label><input id="to" ${NOAUTO}><p class="small errT" id="toHint"></p>
    <label for="amt">Betrag in TAO</label><input id="amt" inputmode="decimal" ${NOAUTO} placeholder="z. B. 0,5">
    <p class="small muted" id="balInfo">Guthaben wird geladen …</p>
    <label class="chk"><input type="checkbox" id="allowDeath"> Konto darf leer werden (sonst bleibt der Mindestbetrag stehen)</label>
    <p class="error" id="err" hidden></p>
    <button type="button" class="btn" id="prep">Prüfen und QR für den Offline-Signierer anzeigen</button></div>
    <div id="step2"></div>`);
  let bal = null;
  T.getBalance(a.address).then(b => { bal = b; $('#balInfo').textContent = `Verfügbar: ${T.fmtTao(b.free - b.frozen)} TAO · Mindestbetrag auf dem Konto: ${T.fmtTao(b.ed)} TAO`; }, e => { $('#balInfo').textContent = 'Guthaben nicht abrufbar: ' + e.message; });
  on('#to', 'input', e => { $('#toHint').textContent = e.target.value.trim() ? T.addressHint(e.target.value) : ''; });
  on('#prep', 'click', e => busy(e.target, async () => {
    err($('#err'), null);
    try {
      const to = $('#to').value.trim();
      if (!T.isValidAddress(to)) throw new Error(T.addressHint(to));
      if (to === a.address) throw new Error('Empfänger ist dasselbe Konto.');
      const amountRao = T.parseTao($('#amt').value);
      if (amountRao <= 0n) throw new Error('Betrag muss größer als 0 sein.');
      await cryptoWaitReady();
      const api = await T.getApi();
      if (api.genesisHash.toHex() !== PV.FINNEY_GENESIS) throw new Error('Unerwartetes Netz – abgebrochen.');
      const keepAlive = !$('#allowDeath').checked;
      const mk = () => (keepAlive ? api.tx.balances.transferKeepAlive(to, amountRao) : api.tx.balances.transferAllowDeath(to, amountRao));
      const fee = a.kind === 'pq' ? await pqFee(api, mk()) : (await mk().paymentInfo(a.address)).partialFee.toBigInt();
      const b = bal || await T.getBalance(a.address);
      const avail = b.free - b.frozen;
      if (amountRao + fee > avail) throw new Error(`Nicht genug TAO: Betrag ${T.fmtTao(amountRao)} + Gebühr ${T.fmtTao(fee)} > verfügbar ${T.fmtTao(avail)}.`);
      if (keepAlive && avail - amountRao - fee < b.ed) throw new Error(`Danach blieben weniger als ${T.fmtTao(b.ed)} TAO (Mindestbetrag). Betrag verringern oder „Konto darf leer werden“ wählen.`);
      $('#sendCard').hidden = true;
      await round(api, a, { to, amountRao, fee, tx: mk() });
    } catch (ex) { err($('#err'), ex); }
  }));
}
async function round(api, a, { to, amountRao, fee, tx }) {
  const box = $('#step2');
  const prep = await TX.prepareCall(api, { from: a.address, tx, era: 128 });
  const uos = PV.buildUos({ pubKey: PV.pubKeyOf(a.address), crypto: a.kind === 'pq' ? 'mldsa65' : 'sr25519', proof: prep.proof, exPayload: prep.exPayload });
  box.innerHTML = `<div class="card" id="roundCard"><h3>1. Am Offline-Gerät signieren</h3>
    <div class="kv"><span>An</span>${addrHtml(to, 'addr big')}</div>
    <div class="kv total"><span>Betrag</span><b class="big">${T.fmtTao(amountRao)} TAO</b></div>
    <div class="kv"><span>Netzwerkgebühr (ca.)</span><b>${T.fmtTao(fee)} TAO</b></div>
    <ol class="small steps"><li>Am Offline-Gerät: <b>🔏 Signieren</b> › „Transaktions-QR scannen“ und diesen QR scannen.</li>
      <li>Dort Empfänger und Betrag vergleichen, mit PIN signieren.</li><li>Den Signatur-QR unten scannen.</li></ol>
    <div id="txQr"></div>
    <details class="small"><summary>Ohne Kamera: als Text übertragen</summary><textarea rows="3" readonly id="txText">${Array.from(uos, x => x.toString(16).padStart(2, '0')).join('')}</textarea></details>
    <p class="small muted">Meldet der Offline-Signierer eine andere Bittensor-Version? Unter <a href="#/meta">📄 Metadaten</a> die Datei herunterladen und per USB-Stick übertragen.</p>
    <p class="small muted">Gültig ca. 128 Blöcke (rund 25 Minuten).</p></div>
    <div class="card" id="sigCard"><h3>2. Signatur scannen</h3><div id="sigScan"></div><p class="error" id="sigErr" hidden></p></div><div id="step3"></div>`;
  animQr($('#txQr'), uos, { id: 'txQrC', label: 'Transaktion als QR-Code für den Offline-Signierer' });
  scanPanel($('#sigScan'), (sig, x) => {
    (async () => {
      err($('#sigErr'), null);
      let hex;
      if (a.kind === 'pq') hex = PQT.attachPqSigner(prep, a.address, sig).hex;
      else hex = PV.attachVaultSignature(prep, a.address, sig).hex;
      const c = await PQT.validatePq(api, { hex });
      if (!c.ok) throw new Error(`Die Chain würde die Transaktion ablehnen (${c.reason === 'Payment' ? 'zu wenig freies TAO für die Gebühr' : c.reason}). Nichts gesendet.`);
      confirmSend(api, a, { to, amountRao, fee, hex });
    })().catch(ex => { err($('#sigErr'), ex); x.rescan(); });
  }, { collector: sigCollector(a.kind), startLabel: '📷 Signatur scannen', what: 'Signatur', hint: 'Signatur-QR vom Offline-Signierer in den Rahmen halten …', placeholder: a.kind === 'pq' ? 'pqsig:…' : '01…' });
}
function confirmSend(api, a, { to, amountRao, fee, hex }) {
  stopMedia();
  $('#roundCard').hidden = true; $('#sigCard').hidden = true;
  $('#step3').innerHTML = `<div class="card confirm" id="sendConfirm"><h3>3. Senden</h3>
    <p class="okT small">✓ Signatur passt zu genau dieser Überweisung und diesem Konto. ✓ Die Chain hat die Transaktion geprüft (nicht gesendet).</p>
    <div class="kv"><span>An</span>${addrHtml(to, 'addr big')}</div>
    <div class="kv total"><span>Betrag</span><b class="big">${T.fmtTao(amountRao)} TAO</b></div>
    <div class="kv"><span>Gebühr (ca.)</span><b>${T.fmtTao(fee)} TAO</b></div>
    <p class="small amberT">Eine Überweisung lässt sich nicht rückgängig machen.</p>
    <p class="error" id="sendErr" hidden></p>
    <button type="button" class="btn red" id="sendGo">Jetzt senden</button><a class="btn sec" href="#/">Abbrechen</a></div>`;
  on('#sendGo', 'click', e => busy(e.target, async () => {
    err($('#sendErr'), null);
    try {
      const r = await T.submitSigned(api.createType('Extrinsic', hex), a.address, s => { $('#sendErr').hidden = true; e.target.textContent = s; });
      $('#step3').innerHTML = `<div class="card ok" id="sent"><h3>✓ Gesendet</h3><p class="small">${T.fmtTao(amountRao)} TAO an ${esc(to)}${r.block ? ` · Block ${r.block}` : ''}</p>
        <p class="small"><code>${esc(r.hash)}</code></p><a class="btn sec" href="${esc(r.url)}" target="_blank" rel="noopener">Auf taostats.io ansehen</a><a class="btn" href="#/">Fertig</a></div>`;
    } catch (ex) { err($('#sendErr'), ex); }
  }));
}

// ---------- Metadaten für den Offline-Signierer ----------
function viewMeta() {
  title('Metadaten');
  html(`${nav('/meta')}<div class="card" id="metaCard"><h3>📄 Metadaten für den Offline-Signierer</h3>
    <p class="small">Nach einem Bittensor-Update kennt der Offline-Signierer die neue Version noch nicht und meldet das beim Scannen. Dann hier die Datei der aktuellen Version herunterladen, per USB-Stick aufs Offline-Gerät kopieren und dort unter <b>📄 Version</b> laden.</p>
    <p class="small muted" id="metaVer">Aktuelle Version wird abgefragt …</p><p class="error" id="metaErr" hidden></p>
    <button type="button" class="btn" id="metaDl">Metadaten-Datei herunterladen</button></div>`);
  T.getApi().then(api => { $('#metaVer').textContent = `Aktuelle Bittensor-Version im Netz: ${api.runtimeVersion.specVersion.toNumber()}`; }, e => { $('#metaVer').textContent = e.message; });
  on('#metaDl', 'click', e => busy(e.target, async () => {
    err($('#metaErr'), null);
    try {
      const api = await T.getApi(); const opt = await api.call.metadata.metadataAtVersion(15);
      if (opt.isNone) throw new Error('Der Knoten liefert keine Metadaten.');
      download(`bittensor-metadaten-${api.runtimeVersion.specVersion.toNumber()}.bin`, opt.unwrap().toU8a(true));
    } catch (ex) { err($('#metaErr'), ex); }
  }));
}

addEventListener('hashchange', route);
route();
