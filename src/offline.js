// TAO-Signer · offline part. Runs as a single HTML file on a device that never goes online.
// Holds the seed (encrypted, PIN optional), shows account QR codes, reads transfers via camera, shows them in plain text
// and signs them. Network access is blocked by the Content-Security-Policy (connect-src 'none').
import { cryptoWaitReady } from '@polkadot/util-crypto';
import { $, $$, esc, on, err, busy, stopMedia, qrCanvas, animQr, scanPanel, addrHtml, NOAUTO, fromHex, toHex } from './ui.js';
import * as SG from './lib/seedgen.js';
import * as MN from './lib/mnemonic.js';
import * as PQ from './lib/pqtao.js';
import * as SGN from './lib/signer-tao.js';
import * as SM from './lib/signermeta.js';
import { encrypt, decrypt } from './lib/vault.js';
import { pairFrom } from './lib/tao.js';

const VERSION = typeof __APP_VERSION__ !== 'undefined' ? __APP_VERSION__ : 'dev';
const KEY = 'taosigner-v1';
const app = $('#app');
const load = () => { try { return JSON.parse(localStorage.getItem(KEY)); } catch { return null; } };
const save = st => localStorage.setItem(KEY, JSON.stringify(st));
const html = s => { stopMedia(); app.innerHTML = s; window.scrollTo(0, 0); };
const title = t => { $('#title').textContent = t; };
const PIN_MIN = 4;
const pinFields = (label = 'PIN (optional)') => `<label for="pin1">${label}</label><input id="pin1" type="password" inputmode="numeric" ${NOAUTO} placeholder="leave empty = no PIN">
  <label for="pin2">Repeat PIN</label><input id="pin2" type="password" inputmode="numeric" ${NOAUTO}>`;
const pinField = (id = 'pin') => `<label for="${id}">PIN</label><input id="${id}" type="password" inputmode="numeric" ${NOAUTO}>`;
/** New PIN from the two fields; empty = no PIN (returns null). */
const pinFrom = () => {
  const a = $('#pin1').value, b = $('#pin2').value;
  if (a !== b) throw new Error('The two PINs do not match.');
  if (!a) return null;
  if (a.length < PIN_MIN) throw new Error(`The PIN needs at least ${PIN_MIN} characters.`);
  return a;
};
/** Without a PIN the seed is encrypted with a random key stored next to it (equivalent to unencrypted). */
const randomKey = () => toHex(crypto.getRandomValues(new Uint8Array(32)));
const hasPin = st => !st.nopin;
/** Decrypt the secret briefly, use it, forget it. */
async function withSecret(pin, fn) {
  const st = load(); if (!st) throw new Error('No seed on this device.');
  const key = st.nopin || pin;
  if (!key) throw new Error('Please enter your PIN.');
  const s = await decrypt(st.blob, key);
  try { return await fn(s); } finally { s.mnemonic = ''; s.passphrase = ''; }
}
const pinValue = id => ($('#' + id) ? $('#' + id).value : '');

// ---------- Routing ----------
function route() {
  const st = load();
  const h = location.hash.replace(/^#/, '') || '/';
  if (!st && !['/gen', '/import', '/lastword'].includes(h)) return viewWelcome();
  if (h === '/gen') return viewGen();
  if (h === '/lastword') return viewLastWord();
  if (h === '/import') return viewImport();
  if (h === '/accounts') return viewAccounts();
  if (h === '/meta') return viewMeta();
  if (h === '/settings') return viewSettings();
  return viewSign();
}
function nav(active) {
  return `<nav class="tabs" id="tabs">${[['/', '🔏 Sign'], ['/accounts', '👤 Accounts'], ['/meta', '📄 Version'], ['/settings', '⚙️ Device']]
    .map(([h, t]) => `<a href="#${h}" class="${h === active ? 'on' : ''}">${t}</a>`).join('')}</nav>`;
}
function onlineWarn() {
  return navigator.onLine ? '<p class="card warn small" id="onlineWarn">⚠️ This device reports a network connection. For an offline signer: airplane mode on, Wi-Fi, Bluetooth and mobile data off, no SIM card. This program itself never connects (blocked).</p>' : '';
}

function viewWelcome() {
  title('Start');
  html(`${onlineWarn()}<div class="card"><h2>🔏 TAO-Signer</h2>
    <p>This device becomes your <b>offline signer</b> for Bittensor (TAO). It holds your words (seed), stays offline and signs transfers that the online program shows you as a QR code.</p>
    <p class="small muted">The seed never leaves this device. Only QR codes are exchanged: account address and signature.</p></div>
    <div class="card"><h3>Set up seed</h3>
      <a class="btn" href="#/gen" id="toGen">🎲 Create new seed</a>
      <a class="btn sec" href="#/import" id="toImport">⌨️ Enter existing seed</a>
      <a class="btn sec" href="#/lastword" id="toLastWord">✍️ Own words + calculate last word</a>
      <p class="small muted">The quantum-safe account (ML-DSA) needs <b>24 words</b>.</p></div>
    <p class="small muted center">Version ${esc(VERSION)}</p>`);
}

// ---------- Create seed ----------
function viewGen() {
  title('Create new seed');
  html(`${onlineWarn()}<div class="card" id="genCard"><h3>🎲 Create new seed</h3>
    <label>Number of words</label>
    <div class="seg" id="genWords"><button type="button" data-n="24" class="on">24 words (recommended)</button><button type="button" data-n="12">12 words</button></div>
    <p class="small amberT" id="gen12Warn" hidden>With 12 words there is only the classic account (sr25519), no quantum-safe one.</p>
    <label>Randomness</label>
    <div class="seg wide" id="genMode"><button type="button" data-m="system" class="on">Device</button><button type="button" data-m="dice">Device + dice</button><button type="button" data-m="coin">Device + coin</button><button type="button" data-m="diceonly">Dice only</button></div>
    <p class="small muted" id="genModeInfo"></p>
    <div id="genInput" hidden><label for="genRolls" id="genRollsLbl">Rolls</label><textarea id="genRolls" rows="3" ${NOAUTO}></textarea><p class="small muted" id="genCount"></p></div>
    <p class="error" id="genErr" hidden></p>
    <button type="button" class="btn" id="genGo">Create seed</button></div><div id="genOut"></div>`);
  let words = 24, mode = 'system';
  const info = {
    system: 'Randomness from the device\'s random number generator (crypto.getRandomValues).',
    dice: 'Device randomness is mixed with your dice rolls (SHA-256). Safe as long as one of the two is good.',
    coin: 'Device randomness is mixed with your coin flips (SHA-256). H = heads, T = tails.',
    diceonly: 'Only from your dice rolls (like SeedSigner "Dice Rolls") – verifiable, but only as good as your rolls. At least 99 rolls for 24 words, 50 for 12.',
  };
  const count = () => {
    const v = $('#genRolls').value;
    try {
      if (mode === 'coin') { const c = SG.parseCoins(v); $('#genCount').textContent = `${c.length} coin flips (${c.length} bits)`; }
      else { const d = SG.parseDice(v); $('#genCount').textContent = `${d.length} rolls (≈ ${Math.floor(SG.diceBits(d))} bits)${mode === 'diceonly' ? ` · needed: ${SG.DICE_ROLLS[words]}` : ''}`; }
    } catch (e) { $('#genCount').textContent = e.message; }
  };
  const upd = () => {
    $$('#genWords button').forEach(b => b.classList.toggle('on', Number(b.dataset.n) === words));
    $$('#genMode button').forEach(b => b.classList.toggle('on', b.dataset.m === mode));
    $('#gen12Warn').hidden = words !== 12;
    $('#genModeInfo').textContent = info[mode];
    $('#genInput').hidden = mode === 'system';
    $('#genRollsLbl').textContent = mode === 'coin' ? 'Coin flips (H/T)' : 'Dice rolls (digits 1–6)';
    count();
  };
  $$('#genWords button').forEach(b => on(b, 'click', () => { words = Number(b.dataset.n); upd(); }));
  $$('#genMode button').forEach(b => on(b, 'click', () => { mode = b.dataset.m; upd(); }));
  on('#genRolls', 'input', count);
  upd();
  on('#genGo', 'click', () => {
    err($('#genErr'), null);
    try {
      const v = $('#genRolls').value;
      const r = mode === 'system' ? SG.generate({ words })
        : mode === 'diceonly' ? SG.generate({ words, mode: 'dice', dice: v })
          : SG.generate({ words, mode: 'mix', dice: mode === 'dice' ? v : '', coins: mode === 'coin' ? v : '' });
      $('#genCard').hidden = true; $('#genRolls').value = '';
      showWords(r.mnemonic.split(' '));
    } catch (e) { err($('#genErr'), e); }
  });
}
/** Show words → write down → check → secure. */
function showWords(words) {
  const box = $('#genOut') || app;
  box.innerHTML = `<div class="card" id="wordsCard"><h3>Your ${words.length} words</h3>
    <p class="small amberT">Write them down <b>on paper</b> (or metal), in this order. No photo, no file. Whoever has these words has your TAO.</p>
    <ol class="words" id="wordList">${words.map(w => `<li>${esc(w)}</li>`).join('')}</ol>
    <label class="chk"><input type="checkbox" id="wordsOk"> I have written down all ${words.length} words and compared them again.</label>
    <button type="button" class="btn" id="wordsNext" disabled>Continue to check</button>
    <button type="button" class="btn sec" id="wordsSkip" disabled>Skip check</button></div>`;
  on('#wordsOk', 'change', e => { $('#wordsNext').disabled = $('#wordsSkip').disabled = !e.target.checked; });
  on('#wordsNext', 'click', () => quiz(words, box));
  on('#wordsSkip', 'click', () => skipQuiz(words, box));
}
function quiz(words, box, fails = 0) {
  const pos = SG.quizPositions(words.length);
  box.innerHTML = `<div class="card" id="quizCard"><h3>Check</h3>
    <p class="small">Enter these words from your paper:</p>
    ${pos.map((p, i) => `<label for="q${i}">Word no. ${p + 1}</label><input id="q${i}" ${NOAUTO}>`).join('')}
    <p class="error" id="quizErr" hidden></p>
    <button type="button" class="btn" id="quizGo">Check</button>
    <button type="button" class="btn sec" id="quizBack">Show words again</button>
    <button type="button" class="btn sec" id="quizSkip">Skip check</button></div>`;
  on('#quizBack', 'click', () => showWords(words));
  on('#quizSkip', 'click', () => skipQuiz(words, box));
  on('#quizGo', 'click', () => {
    const r = SG.checkQuiz(words, pos, pos.map((_, i) => $('#q' + i).value));
    if (!r.ok) {
      if (fails + 1 >= SG.QUIZ_FAIL_LIMIT) { showWords(words); return; }
      err($('#quizErr'), new Error(`Not correct: word no. ${r.wrong.map(p => p + 1).join(', ')}. Please check your paper.`));
      fails++; return;
    }
    setupSecret(words.join(' '), box);
  });
}
/** Skip the check – with a clear warning and confirmation. */
function skipQuiz(words, box) {
  if (!confirm('Skip the check?\n\nIf a word is written down wrongly, the account cannot be restored later and the funds are lost. Recommended only for test wallets or if you have double-checked the words.')) return;
  setupSecret(words.join(' '), box);
}

// ---------- Word fields: one field per word, suggestions, auto-complete ----------
/**
 * counts: allowed word counts (e.g. [24, 12]). Typing: once the beginning is unique (usually 4 letters) the word is
 * completed and focus moves to the next field. Suggestions to tap below the fields. Pasting several words spreads them.
 * → { words() (null if incomplete/invalid), clear() }
 */
function wordGrid(box, counts, { onChange = () => {} } = {}) {
  let n = counts[0];
  box.innerHTML = `<div class="seg" id="wgCount">${counts.map(c => `<button type="button" data-n="${c}" class="${c === n ? 'on' : ''}">${c} words</button>`).join('')}</div>
    <div class="wgrid" id="wgGrid"></div><div class="chips sugg" id="wgSugg"></div><p class="small" id="wgState"></p>`;
  const grid = $('#wgGrid', box), sugg = $('#wgSugg', box);
  const inputs = () => $$('input', grid);
  let carry = null; // { i: field, rest: letters of the just-completed word still to swallow }
  const mark = inp => {
    const s = MN.wordState(inp.value);
    inp.classList.toggle('okW', s.state === 'word'); inp.classList.toggle('badW', s.state === 'invalid');
    return s;
  };
  const state = () => {
    const l = inputs().map(i => MN.wordState(i.value));
    const done = l.filter(s => s.state === 'word').length, bad = l.map((s, i) => (s.state === 'invalid' ? i + 1 : 0)).filter(Boolean);
    const el = $('#wgState', box);
    el.textContent = `${done} of ${n} words${bad.length ? ` · no valid word in field ${bad.join(', ')}` : ''}`;
    el.className = 'small ' + (bad.length ? 'errT' : 'muted');
    onChange();
  };
  const set = (i, w) => { const inp = inputs()[i]; inp.value = MN.cleanWord(w); mark(inp); };
  const next = i => { const l = inputs(); sugg.innerHTML = ''; if (i + 1 < l.length) l[i + 1].focus(); else l[i].blur(); };
  const showSugg = i => {
    const inp = inputs()[i]; if (!inp) return;
    const s = MN.wordState(inp.value);
    const list = s.state === 'empty' || (s.state === 'word' && s.count === 1) ? [] : MN.suggest(inp.value, 6);
    sugg.innerHTML = list.map(w => `<button type="button" class="chip" data-w="${esc(w)}">${esc(w)}</button>`).join('');
    $$('.chip', sugg).forEach(b => {
      b.addEventListener('mousedown', e => e.preventDefault()); // keep focus in the field
      on(b, 'click', () => { set(i, b.dataset.w); state(); next(i); });
    });
  };
  const spread = (i, ws) => {
    ws.slice(0, n - i).forEach((w, k) => set(i + k, w));
    state(); inputs()[Math.min(i + ws.length, n - 1)].focus();
    if (ws.length > n - i) err($('#wgState', box), new Error(`${ws.length} words pasted – only ${n - i} fit into the fields.`));
  };
  const build = () => {
    grid.innerHTML = Array.from({ length: n }, (_, i) => `<label class="wcell"><span>${i + 1}</span><input id="w${i}" ${NOAUTO} inputmode="text" enterkeyhint="next" aria-label="Word ${i + 1}"></label>`).join('');
    inputs().forEach((inp, i) => {
      on(inp, 'focus', () => { if (carry && carry.i !== i) carry = null; showSugg(i); });
      on(inp, 'input', () => {
        const raw = inp.value;
        if (raw.trim() && /\s/.test(raw.trim())) { spread(i, MN.splitPasted(raw)); return; } // several words
        const endSpace = /\s$/.test(raw);
        // Letters that continue the just-completed word (or a space) are not taken into the new field
        if (carry && carry.i === i) {
          const c = MN.cleanWord(raw);
          if (!c && endSpace) { inp.value = ''; carry = null; return; }
          if (c && carry.rest.startsWith(c)) { carry.rest = carry.rest.slice(c.length); inp.value = ''; return; }
          carry = null;
        }
        inp.value = MN.cleanWord(raw);
        const s = mark(inp);
        if (s.auto && s.auto !== inp.value) { const typed = inp.value; set(i, s.auto); carry = i + 1 < n ? { i: i + 1, rest: s.auto.slice(typed.length) } : null; state(); next(i); return; }
        if (s.state === 'word' && (s.count === 1 || endSpace)) { state(); next(i); return; }
        if (endSpace && s.matches.length) { set(i, s.matches[0]); state(); next(i); return; }
        state(); showSugg(i);
      });
      on(inp, 'keydown', e => {
        if (e.key === 'Enter') {
          e.preventDefault();
          const s = MN.wordState(inp.value);
          if (s.state !== 'word' && s.matches.length) { set(i, s.matches[0]); state(); }
          next(i);
        } else if (e.key === 'Backspace' && !inp.value && i > 0) { e.preventDefault(); inputs()[i - 1].focus(); }
      });
      on(inp, 'paste', e => {
        const ws = MN.splitPasted(e.clipboardData?.getData('text') || '');
        if (ws.length < 2) return;
        e.preventDefault(); spread(i, ws);
      });
    });
    sugg.innerHTML = ''; state();
  };
  $$('#wgCount button', box).forEach(b => on(b, 'click', () => {
    const keep = inputs().map(x => x.value);
    n = Number(b.dataset.n); $$('#wgCount button', box).forEach(x => x.classList.toggle('on', x === b));
    build(); keep.slice(0, n).forEach((w, i) => { if (w) set(i, w); }); state();
  }));
  build();
  return {
    words: () => { const l = inputs().map(x => MN.cleanWord(x.value)); return l.every(MN.isWord) ? l : null; },
    clear: () => { inputs().forEach(x => { x.value = ''; }); sugg.innerHTML = ''; },
  };
}

// ---------- Last word ----------
function viewLastWord() {
  title('Calculate last word');
  html(`${onlineWarn()}<div class="card" id="lwCard"><h3>✍️ Own words + last word</h3>
    <p class="small">You picked 23 (or 11) words yourself, e.g. with dice. The last word contains a checksum and has to be calculated. Several are valid – one is picked at random, or you choose.</p>
    <div id="lwGrid"></div><p class="error" id="lwErr" hidden></p>
    <button type="button" class="btn" id="lwGo">Calculate possible last words</button><div id="lwOut"></div></div><div id="genOut"></div>`);
  const g = wordGrid($('#lwGrid'), [23, 11], { onChange: () => { const o = $('#lwOut'); if (o) o.innerHTML = ''; } });
  on('#lwGo', 'click', () => {
    err($('#lwErr'), null);
    try {
      const list = g.words();
      if (!list) throw new Error('Please fill all fields with valid words.');
      const r = SG.lastWordCandidates(list);
      const pick = SG.pickRandom(r.candidates);
      $('#lwOut').innerHTML = `<p class="small">Valid last words (${r.candidates.length}):</p>
        <div class="chips" id="lwChips">${r.candidates.map(w => `<button type="button" class="chip ${w === pick ? 'on' : ''}" data-w="${esc(w)}">${esc(w)}</button>`).join('')}</div>
        <p class="small">Picked at random: <b id="lwPick">${esc(pick)}</b> (tap another one to choose it)</p>
        <button type="button" class="btn" id="lwUse">Continue with this word</button>`;
      let w = pick;
      $$('#lwChips .chip').forEach(b => on(b, 'click', () => { w = b.dataset.w; $$('#lwChips .chip').forEach(x => x.classList.toggle('on', x === b)); $('#lwPick').textContent = w; }));
      on('#lwUse', 'click', () => { $('#lwCard').hidden = true; const all = [...list, w]; g.clear(); showWords(all); });
    } catch (e) { err($('#lwErr'), e); }
  });
}

// ---------- Import ----------
function viewImport() {
  title('Enter seed');
  html(`${onlineWarn()}<div class="card" id="impCard"><h3>⌨️ Enter existing seed</h3>
    <p class="small">12 or 24 words (BIP39, English), e.g. from btcli, Polkadot.js, Talisman or your wallet. After the first letters the word is completed; suggestions to tap appear below the fields.</p>
    <div id="impGrid"></div>
    <p class="small amberT" id="imp12Warn" hidden>With 12 words there is only the classic account (sr25519), no quantum-safe one. The quantum-safe account needs 24 words.</p>
    <p class="error" id="impErr" hidden></p>
    <button type="button" class="btn" id="impGo">Continue</button></div><div id="genOut"></div>`);
  const g = wordGrid($('#impGrid'), [24, 12], {
    onChange: () => {
      err($('#impErr'), null);
      const w = $('#imp12Warn'); if (w) w.hidden = $$('#impGrid #wgGrid input').length !== 12;
    },
  });
  on('#impGo', 'click', () => {
    const l = g.words();
    if (!l) return err($('#impErr'), new Error('Please fill all fields with valid words.'));
    const c = MN.check(l.join(' '));
    if (!c.ok) return err($('#impErr'), new Error(c.msg));
    g.clear(); $('#impCard').hidden = true;
    setupSecret(c.value, $('#genOut'));
  });
}

// ---------- Passphrase + PIN, derive accounts, save ----------
function setupSecret(mnemonic, box) {
  const n = mnemonic.split(' ').length;
  box.innerHTML = `<div class="card" id="setupCard"><h3>Secure</h3>
    <details class="small" id="ppBox"><summary>Passphrase (optional)</summary>
      <p>A passphrase creates a different address.</p>
      <input id="pp" type="password" ${NOAUTO} placeholder="leave empty = no passphrase">
      <label for="pp2">Repeat passphrase</label><input id="pp2" type="password" ${NOAUTO}>
      <label class="chk"><input type="checkbox" id="ppShow"> Show passphrase</label></details>
    ${pinFields()}
    <p class="small muted">Without a PIN, anyone who holds this device can sign.</p>
    <p class="error" id="setErr" hidden></p>
    <button type="button" class="btn" id="setGo">Save and derive accounts</button></div>`;
  on('#ppShow', 'change', e => { $('#pp').type = $('#pp2').type = e.target.checked ? 'text' : 'password'; });
  on('#setGo', 'click', e => busy(e.target, async () => {
    err($('#setErr'), null);
    try {
      const pin = pinFrom(), passphrase = $('#pp').value;
      if (passphrase !== $('#pp2').value) throw new Error('The two passphrases do not match.');
      await cryptoWaitReady();
      const sr = pairFrom(mnemonic, '', passphrase).address;
      let pq = null;
      if (n === 24) { const k = PQ.keyFromMnemonic(mnemonic, passphrase); try { pq = PQ.publicInfo(k); } finally { k.secretKey.fill(0); } }
      const nopin = pin ? null : randomKey();
      const blob = await encrypt({ mnemonic, passphrase }, pin || nopin);
      save({ v: 1, created: Date.now(), words: n, pass: !!passphrase, sr, pq, blob, ...(nopin ? { nopin } : {}) });
      mnemonic = '';
      justCreated = true;
      if (location.hash === '#/accounts') route(); else location.hash = '#/accounts';
    } catch (ex) { err($('#setErr'), ex); }
  }));
}

// ---------- Accounts (account QR for the online program) ----------
let justCreated = false;
function viewAccounts() {
  const st = load(); title('Accounts');
  const fresh = justCreated; justCreated = false;
  html(`${nav('/accounts')}${onlineWarn()}
    ${fresh ? `<div class="card ok" id="createdCard"><h3>✓ Wallet set up</h3><p class="small">${st.pq
      ? 'Two TAO accounts were derived from your 24 words: the <b>quantum-safe</b> one (ML-DSA-65) and the classic one (sr25519). Both belong to the same words.'
      : 'The classic TAO account (sr25519) was derived from your 12 words. A quantum-safe account needs 24 words.'}</p></div>` : ''}
    <div class="card" id="acctCard"><h3>👤 Add account on the online device</h3>
    <p class="small">In the online program choose "Add account" and scan this QR code. Only the address (public) is transferred.</p>
    <div class="seg wide" id="acctSeg"><button type="button" data-a="pq" ${st.pq ? '' : 'disabled'}>🛡️ TAO quantum-safe</button><button type="button" data-a="sr">TAO classic (sr25519)</button></div>
    ${st.pq ? '' : '<p class="small muted">Quantum-safe requires 24 words.</p>'}
    <div class="center" id="acctQr"></div><div id="acctInfo"></div></div>`);
  const show = which => {
    $$('#acctSeg button').forEach(b => b.classList.toggle('on', b.dataset.a === which));
    const text = which === 'pq' ? SGN.pqAccountQrText(st.pq) : SGN.accountQrText(st.sr);
    const addr = which === 'pq' ? st.pq.address : st.sr;
    const box = $('#acctQr'); box.innerHTML = ''; box.appendChild(qrCanvas(text, 'Account QR'));
    $('#acctInfo').innerHTML = `<div class="kv"><span>${which === 'pq' ? 'Quantum-safe address (ML-DSA-65)' : 'Classic address (sr25519)'}</span>${addrHtml(addr, 'addr big')}</div>
      ${which === 'pq' ? '<p class="small muted">Quantum-safe account following the Bittensor standard (ML-DSA-65, profile 5).</p>' : '<p class="small muted">Same address as in btcli / Polkadot.js with these words (no derivation path).</p>'}
      ${st.pass ? '<p class="small amberT">With passphrase.</p>' : ''}
      <details class="small"><summary>No camera: transfer as text</summary><textarea rows="3" readonly id="acctText">${esc(text)}</textarea></details>`;
  };
  $$('#acctSeg button').forEach(b => on(b, 'click', () => { if (!b.disabled) show(b.dataset.a); }));
  show(st.pq ? 'pq' : 'sr');
}

// ---------- Sign ----------
/** Collects the transaction from the online program: animated frames (bytes) or hex text "53…". */
const txCollector = () => {
  const vf = new SGN.VaultFrames();
  return {
    feed(text, bytes) {
      const t = String(text || '').trim();
      if (/^(0x)?53[0-9a-fA-F]+$/.test(t)) return { state: 'done', got: 1, total: 1, progress: 1, result: fromHex(t) };
      if (bytes && bytes[0] === 0x53) return { state: 'done', got: 1, total: 1, progress: 1, result: bytes };
      if (bytes && bytes.length > 5 && bytes[0] === 0) return vf.feed(bytes);
      throw new Error('Not a transaction QR from the online program.');
    },
  };
};
function viewSign() {
  const st = load(); title('Sign');
  html(`${nav('/')}${onlineWarn()}<div class="card" id="sgCard"><h3>🔏 Sign transfer</h3>
    <p class="small">Prepare a transfer in the online program. It shows an (animated) QR code. Scan it here, check it, sign – the signature goes back as a QR code.</p>
    <div id="sgScan"></div><div id="sgReview"></div></div>`);
  const review = $('#sgReview');
  const kv = (k, v, cls = '') => `<div class="kv ${cls}"><span>${esc(k)}</span>${v}</div>`;
  const again = '<button type="button" class="btn sec" id="sgAgain">Scan another transaction</button>';
  const startScan = () => {
    review.innerHTML = '';
    scanPanel($('#sgScan'), res => { onScanned(res).catch(ex => {
      startScan();
      review.innerHTML = `<p class="error" id="sgScanErr">${esc(ex.message || ex)}</p>${ex.code === 'NEED_META' ? '<p class="small" id="sgNeedMeta">👉 Load the matching metadata file under <a href="#/meta">📄 Version</a> (from the online program via USB stick).</p>' : ''}`;
    }); }, { collector: txCollector, startLabel: '📷 Scan transaction QR', what: 'Transaction', hint: 'Hold the QR code from the online program in the frame …', placeholder: 'Transaction as hex (53…)' });
  };
  const onScanned = async bytes => {
    $('#sgScan').innerHTML = '';
    const p = SGN.assertTransfer(SGN.parseTaoPayload(bytes, await SM.metas()));
    const pq = p.crypto === 'mldsa65';
    const mine = pq ? st.pq && p.address === st.pq.address : p.address === st.sr;
    const to = p.lines.find(l => l.label === 'dest')?.value, amt = p.lines.find(l => l.label === 'value')?.value;
    review.innerHTML = `<div class="confirm" id="sgTx">
      ${kv('Action', `<b>${p.method === 'transferKeepAlive' ? 'Transfer (account stays open)' : 'Transfer (account may be emptied)'}</b>`)}
      ${kv('To', addrHtml(to, 'addr big'))}
      ${kv('Amount', `<b class="big" id="sgAmt">${esc(amt)}</b>`, 'total')}
      ${kv('From', addrHtml(p.address))}
      ${pq ? '<p class="small okT" id="sgPq">🛡️ Quantum-safe account (ML-DSA-65) – the signature goes back as an animated QR code.</p>' : ''}
      <p class="small muted">Bittensor (Finney) · version ${p.specVersion} · nonce ${p.nonce}${p.tip ? ` · tip ${SGN.fmtTao(p.tip)} TAO` : ''} · ${p.mortal ? `valid for about ${p.eraPeriod} blocks` : 'no expiry'} · metadata checksum OK${p.kind === 6 ? ', proof OK' : ''}. The network fee comes on top (shown by the online program).</p>
      ${mine ? '' : '<p class="error" id="sgNotMine">This transaction belongs to a different account than this seed – it cannot be signed here.</p>'}
      <p class="small"><b>Compare recipient (start and end) and amount with the online device.</b> If anything differs: do not sign.</p>
      ${mine ? (hasPin(st) ? pinField() : '') + '<p class="error" id="sgErr" hidden></p><button type="button" class="btn red" id="sgSign">Sign</button>' : ''}${again}</div>`;
    on('#sgAgain', 'click', startScan);
    on('#sgSign', 'click', ev => busy(ev.target, async () => {
      err($('#sgErr'), null);
      try {
        const pin = pinValue('pin');
        if (pq) {
          const signer = await withSecret(pin, s => { const key = PQ.keyFromMnemonic(s.mnemonic, s.passphrase); try { return SGN.signTaoPq(p, key, PQ); } finally { key.secretKey.fill(0); } });
          showResult('Signed (quantum-safe)', 'Scan this animated QR code with the online program ("Scan signature"). It is only sent from there.', PQ.signerToText(signer));
          animQr($('#sgOut'), PQ.signerToBytes(signer), { id: 'sgPqQr', label: 'Quantum-safe signature as animated QR code' });
          return;
        }
        await cryptoWaitReady();
        const sig = await withSecret(pin, s => SGN.signTao(p, pairFrom(s.mnemonic, '', s.passphrase)));
        showResult('Signed', 'Scan this QR code with the online program ("Scan signature"). It is only sent from there.', sig);
        $('#sgOut').appendChild(qrCanvas(sig, 'Signature QR'));
      } catch (ex) { err($('#sgErr'), ex); }
    }));
    review.scrollIntoView({ block: 'start' });
  };
  const showResult = (t, sub, asText) => {
    review.innerHTML = `<p class="okT" id="sgDone"><b>✓ ${esc(t)}</b></p><p class="small">${esc(sub)}</p><div class="center" id="sgOut"></div>
      <details class="small" id="sgOutTextBox"><summary>No camera: transfer as text</summary><textarea id="sgOutText" rows="3" readonly>${esc(asText)}</textarea><p class="muted">Contains only the signature, no secret data.</p></details>${again}`;
    on('#sgAgain', 'click', startScan);
  };
  startScan();
}

// ---------- Metadata ----------
async function viewMeta() {
  title('Bittensor version');
  html(`${nav('/meta')}<div class="card" id="metaCard"><h3>📄 Bittensor version (metadata)</h3>
    <p class="small">To show a transaction safely in plain text, this device needs the metadata of the Bittensor version (runtime) it was built for. After a Bittensor update: in the online program "Download metadata file", copy it here via USB stick and load it below.</p>
    <p class="small muted">The checksum is the same value the online program shows when downloading the file – compare them.</p>
    <ul id="metaList" class="small"></ul>
    <label for="metaFile">Load metadata file (bittensor-metadata-….bin)</label><input type="file" id="metaFile" accept=".bin,application/octet-stream">
    <p class="error" id="metaErr" hidden></p><p class="okT small" id="metaOk" hidden></p></div>`);
  const list = async () => { $('#metaList').innerHTML = (await SM.metas()).map(m => `<li>Version <b>${m.specVersion}</b> · ${esc(m.source)} · ${(m.size / 1024).toFixed(0)} KB<br><span class="muted">Checksum</span> <code class="digest">${esc(m.digest)}</code></li>`).join('') || '<li>none</li>'; };
  await list();
  on('#metaFile', 'change', async e => {
    err($('#metaErr'), null); $('#metaOk').hidden = true;
    const f = e.target.files[0]; if (!f) return;
    try {
      const bytes = new Uint8Array(await f.arrayBuffer());
      const m = await SM.addMetaFile(bytes);
      const sha = toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
      $('#metaOk').innerHTML = `✓ Version ${m.specVersion} loaded.<br><span class="muted">Checksum</span> <code>${esc(m.digest)}</code><br><span class="muted">SHA-256 of the file</span> <code id="metaSha">${sha}</code><br><span class="muted">Compare with the values the online program showed when downloading.</span>`;
      $('#metaOk').hidden = false; await list();
    }
    catch (ex) { err($('#metaErr'), ex); }
    e.target.value = '';
  });
}

// ---------- Device ----------
function viewSettings() {
  const st = load(); title('Device');
  const withPin = hasPin(st);
  html(`${nav('/settings')}<div class="card" id="infoCard"><h3>⚙️ This device</h3>
    <p class="small">Seed: ${st.words} words${st.pass ? ' + passphrase' : ''} · ${withPin ? 'protected by PIN' : 'no PIN'} · set up on ${new Date(st.created).toLocaleDateString('en-GB')} · program version ${esc(VERSION)}</p></div>
    <div class="card" id="showCard"><h3>Show words</h3><p class="small">To write them down again. Nobody may watch, no camera nearby.</p>
      ${withPin ? pinField('pinShow') : ''}<p class="error" id="showErr" hidden></p><button type="button" class="btn sec" id="showGo">Show words</button><div id="showOut"></div></div>
    <div class="card" id="pinCard"><h3>${withPin ? 'Change or remove PIN' : 'Set PIN'}</h3>
      ${withPin ? pinField('pinOld') : ''}${pinFields(withPin ? 'New PIN (empty = remove PIN)' : 'New PIN')}
      <p class="error" id="pinErr" hidden></p><p class="okT small" id="pinOk" hidden></p><button type="button" class="btn sec" id="pinGo">Save PIN</button></div>
    <div class="card warn" id="wipeCard"><h3>Delete everything</h3><p class="small">Removes the encrypted seed from this device. Without your written-down words the funds are lost afterwards.</p>
      <label class="chk"><input type="checkbox" id="wipeOk"> I have the words on paper and have checked them.</label>
      <button type="button" class="btn red" id="wipeGo" disabled>Delete seed from this device</button></div>`);
  on('#showGo', 'click', e => busy(e.target, async () => {
    err($('#showErr'), null);
    try {
      await withSecret(pinValue('pinShow'), s => {
        $('#showOut').innerHTML = `<ol class="words">${s.mnemonic.split(' ').map(w => `<li>${esc(w)}</li>`).join('')}</ol>${s.passphrase ? '<p class="small amberT">+ passphrase (not shown).</p>' : ''}<button type="button" class="btn sec" id="hideWords">Hide</button>`;
      });
      if ($('#pinShow')) $('#pinShow').value = '';
      on('#hideWords', 'click', () => { $('#showOut').innerHTML = ''; });
      setTimeout(() => { const o = $('#showOut'); if (o) o.innerHTML = ''; }, 120000);
    } catch (ex) { err($('#showErr'), ex); }
  }));
  on('#pinGo', 'click', e => busy(e.target, async () => {
    err($('#pinErr'), null); $('#pinOk').hidden = true;
    try {
      const np = pinFrom(), cur = load();
      if (!np && !hasPin(cur)) throw new Error('Please enter a new PIN.');
      const s = await decrypt(cur.blob, cur.nopin || pinValue('pinOld'));
      const nopin = np ? null : randomKey();
      cur.blob = await encrypt(s, np || nopin); s.mnemonic = ''; s.passphrase = '';
      if (nopin) cur.nopin = nopin; else delete cur.nopin;
      save(cur);
      $('#pinOk').textContent = np ? '✓ PIN saved.' : '✓ PIN removed.'; $('#pinOk').hidden = false;
      setTimeout(viewSettings, 1200);
    } catch (ex) { err($('#pinErr'), ex); }
  }));
  on('#wipeOk', 'change', e => { $('#wipeGo').disabled = !e.target.checked; });
  on('#wipeGo', 'click', () => {
    if (!confirm('Really delete the seed from this device? This cannot be undone.')) return;
    localStorage.removeItem(KEY); location.hash = '#/'; route();
  });
}

addEventListener('hashchange', route);
route();
