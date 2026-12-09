// TAO-Signierer · Offline-Teil. Läuft als einzelne HTML-Datei (bzw. Android-App) auf einem Gerät, das nie online ist.
// Hält den Seed (PIN-verschlüsselt), zeigt Konto-QRs, liest Überweisungen per Kamera, zeigt sie im Klartext und signiert sie.
// Netzwerkzugriff ist per Content-Security-Policy (connect-src 'none') technisch gesperrt.
import { cryptoWaitReady } from '@polkadot/util-crypto';
import { $, $$, esc, on, err, busy, stopMedia, qrCanvas, animQr, scanPanel, addrHtml, NOAUTO, fromHex } from './ui.js';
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
const PIN_MIN = 6;
const pinFields = () => `<label for="pin1">PIN (mindestens ${PIN_MIN} Zeichen)</label><input id="pin1" type="password" inputmode="numeric" ${NOAUTO}>
  <label for="pin2">PIN wiederholen</label><input id="pin2" type="password" inputmode="numeric" ${NOAUTO}>`;
const pinField = (id = 'pin') => `<label for="${id}">PIN</label><input id="${id}" type="password" inputmode="numeric" ${NOAUTO}>`;
const pinFrom = () => {
  const a = $('#pin1').value, b = $('#pin2').value;
  if (a.length < PIN_MIN) throw new Error(`Die PIN braucht mindestens ${PIN_MIN} Zeichen.`);
  if (a !== b) throw new Error('Die beiden PINs stimmen nicht überein.');
  return a;
};
/** Geheimnis kurz entschlüsseln, benutzen, vergessen. */
async function withSecret(pin, fn) {
  const st = load(); if (!st) throw new Error('Kein Seed auf diesem Gerät.');
  if (!pin) throw new Error('Bitte PIN eingeben.');
  const s = await decrypt(st.blob, pin);
  try { return await fn(s); } finally { s.mnemonic = ''; s.passphrase = ''; }
}

// ---------- Start ----------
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
  return `<nav class="tabs" id="tabs">${[['/', '🔏 Signieren'], ['/accounts', '👤 Konten'], ['/meta', '📄 Version'], ['/settings', '⚙️ Gerät']]
    .map(([h, t]) => `<a href="#${h}" class="${h === active ? 'on' : ''}">${t}</a>`).join('')}</nav>`;
}
function onlineWarn() {
  return navigator.onLine ? '<p class="card warn small" id="onlineWarn">⚠️ Dieses Gerät meldet eine Netzwerkverbindung. Für einen Offline-Signierer: Flugmodus an, WLAN, Bluetooth und mobile Daten aus, keine SIM-Karte. Dieses Programm selbst baut keine Verbindung auf (gesperrt).</p>' : '';
}

function viewWelcome() {
  title('Start');
  html(`${onlineWarn()}<div class="card"><h2>🔏 TAO-Signierer</h2>
    <p>Dieses Gerät wird dein <b>Offline-Signierer</b> für Bittensor (TAO). Es hält deine Wörter (Seed), bleibt ohne Internet und unterschreibt Überweisungen, die dir das Online-Programm als QR-Code zeigt.</p>
    <p class="small muted">Der Seed verlässt dieses Gerät nie. Übertragen werden nur QR-Codes: Konto-Adresse und Signatur.</p></div>
    <div class="card"><h3>Seed einrichten</h3>
      <a class="btn" href="#/gen" id="toGen">🎲 Neuen Seed erzeugen</a>
      <a class="btn sec" href="#/import" id="toImport">⌨️ Vorhandenen Seed eingeben</a>
      <a class="btn sec" href="#/lastword" id="toLastWord">✍️ Eigene Wörter + letztes Wort berechnen</a>
      <p class="small muted">Für das quantensichere Konto (ML-DSA) braucht es <b>24 Wörter</b>.</p></div>
    <p class="small muted center">Version ${esc(VERSION)}</p>`);
}

// ---------- Seed erzeugen ----------
function viewGen() {
  title('Neuen Seed erzeugen');
  html(`${onlineWarn()}<div class="card" id="genCard"><h3>🎲 Neuen Seed erzeugen</h3>
    <label>Anzahl Wörter</label>
    <div class="seg" id="genWords"><button type="button" data-n="24" class="on">24 Wörter (empfohlen)</button><button type="button" data-n="12">12 Wörter</button></div>
    <p class="small amberT" id="gen12Warn" hidden>Mit 12 Wörtern gibt es nur das klassische Konto (sr25519), kein quantensicheres.</p>
    <label>Zufall</label>
    <div class="seg wide" id="genMode"><button type="button" data-m="system" class="on">Gerät</button><button type="button" data-m="dice">Gerät + Würfel</button><button type="button" data-m="coin">Gerät + Münze</button><button type="button" data-m="diceonly">Nur Würfel</button></div>
    <p class="small muted" id="genModeInfo"></p>
    <div id="genInput" hidden><label for="genRolls" id="genRollsLbl">Würfe</label><textarea id="genRolls" rows="3" ${NOAUTO}></textarea><p class="small muted" id="genCount"></p></div>
    <p class="error" id="genErr" hidden></p>
    <button type="button" class="btn" id="genGo">Seed erzeugen</button></div><div id="genOut"></div>`);
  let words = 24, mode = 'system';
  const info = {
    system: 'Zufall aus dem Zufallsgenerator des Geräts (crypto.getRandomValues).',
    dice: 'Gerätezufall wird mit deinen Würfen gemischt (SHA-256). Sicher, solange eins von beiden gut ist.',
    coin: 'Gerätezufall wird mit deinen Münzwürfen gemischt (SHA-256). K = Kopf, Z = Zahl.',
    diceonly: 'Nur aus deinen Würfen (wie SeedSigner „Dice Rolls“) – nachprüfbar, aber nur so gut wie deine Würfe. Mindestens 99 Würfe für 24 Wörter, 50 für 12.',
  };
  const count = () => {
    const v = $('#genRolls').value;
    try {
      if (mode === 'coin') { const c = SG.parseCoins(v); $('#genCount').textContent = `${c.length} Münzwürfe (${c.length} Bit)`; }
      else { const d = SG.parseDice(v); $('#genCount').textContent = `${d.length} Würfe (≈ ${Math.floor(SG.diceBits(d))} Bit)${mode === 'diceonly' ? ` · nötig: ${SG.DICE_ROLLS[words]}` : ''}`; }
    } catch (e) { $('#genCount').textContent = e.message; }
  };
  const upd = () => {
    $$('#genWords button').forEach(b => b.classList.toggle('on', Number(b.dataset.n) === words));
    $$('#genMode button').forEach(b => b.classList.toggle('on', b.dataset.m === mode));
    $('#gen12Warn').hidden = words !== 12;
    $('#genModeInfo').textContent = info[mode];
    $('#genInput').hidden = mode === 'system';
    $('#genRollsLbl').textContent = mode === 'coin' ? 'Münzwürfe (K/Z)' : 'Würfelwürfe (Ziffern 1–6)';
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
/** Wörter zeigen → notieren → Abfrage → PIN. */
function showWords(words) {
  const box = $('#genOut') || app;
  box.innerHTML = `<div class="card" id="wordsCard"><h3>Deine ${words.length} Wörter</h3>
    <p class="small amberT">Schreibe sie <b>auf Papier</b> (oder Metall), in dieser Reihenfolge. Kein Foto, keine Datei. Wer diese Wörter hat, hat dein TAO.</p>
    <ol class="words" id="wordList">${words.map(w => `<li>${esc(w)}</li>`).join('')}</ol>
    <label class="chk"><input type="checkbox" id="wordsOk"> Ich habe alle ${words.length} Wörter notiert und noch einmal verglichen.</label>
    <button type="button" class="btn" id="wordsNext" disabled>Weiter zur Kontrolle</button>
    <button type="button" class="btn sec" id="wordsSkip" disabled>Kontrolle überspringen</button></div>`;
  on('#wordsOk', 'change', e => { $('#wordsNext').disabled = $('#wordsSkip').disabled = !e.target.checked; });
  on('#wordsNext', 'click', () => quiz(words, box));
  on('#wordsSkip', 'click', () => skipQuiz(words, box));
}
function quiz(words, box, fails = 0) {
  const pos = SG.quizPositions(words.length);
  box.innerHTML = `<div class="card" id="quizCard"><h3>Kontrolle</h3>
    <p class="small">Trage diese Wörter von deinem Zettel ein:</p>
    ${pos.map((p, i) => `<label for="q${i}">Wort Nr. ${p + 1}</label><input id="q${i}" ${NOAUTO}>`).join('')}
    <p class="error" id="quizErr" hidden></p>
    <button type="button" class="btn" id="quizGo">Prüfen</button>
    <button type="button" class="btn sec" id="quizBack">Wörter noch einmal zeigen</button>
    <button type="button" class="btn sec" id="quizSkip">Kontrolle überspringen</button></div>`;
  on('#quizBack', 'click', () => showWords(words));
  on('#quizSkip', 'click', () => skipQuiz(words, box));
  on('#quizGo', 'click', () => {
    const r = SG.checkQuiz(words, pos, pos.map((_, i) => $('#q' + i).value));
    if (!r.ok) {
      if (fails + 1 >= SG.QUIZ_FAIL_LIMIT) { showWords(words); return; }
      err($('#quizErr'), new Error(`Nicht richtig: Wort Nr. ${r.wrong.map(p => p + 1).join(', ')}. Bitte Zettel prüfen.`));
      fails++; return;
    }
    setupSecret(words.join(' '), box);
  });
}

/** Kontrolle auslassen – mit deutlichem Hinweis und Bestätigung. */
function skipQuiz(words, box) {
  if (!confirm('Kontrolle überspringen?\n\nIst ein Wort falsch notiert, lässt sich das Konto später nicht wiederherstellen und das Geld ist verloren. Empfohlen nur für Test-Wallets oder wenn du die Wörter sicher doppelt geprüft hast.')) return;
  setupSecret(words.join(' '), box);
}

// ---------- Wortfelder: ein Feld pro Wort, Vorschläge, automatische Vervollständigung ----------
/**
 * counts: erlaubte Wortanzahlen (z. B. [24, 12]). Tippen: ab eindeutigem Anfang (meist 4 Buchstaben) wird das Wort
 * ergänzt und es geht zum nächsten Feld. Vorschläge zum Antippen unter den Feldern. Einfügen mehrerer Wörter
 * verteilt sie auf die Felder. → { words() (null, wenn unvollständig/ungültig), clear() }
 */
function wordGrid(box, counts, { onChange = () => {} } = {}) {
  let n = counts[0];
  box.innerHTML = `<div class="seg" id="wgCount">${counts.map(c => `<button type="button" data-n="${c}" class="${c === n ? 'on' : ''}">${c} Wörter</button>`).join('')}</div>
    <div class="wgrid" id="wgGrid"></div><div class="chips sugg" id="wgSugg"></div><p class="small" id="wgState"></p>`;
  const grid = $('#wgGrid', box), sugg = $('#wgSugg', box);
  const inputs = () => $$('input', grid);
  let carry = null; // { i: Feld, rest: noch zu „schluckende“ Buchstaben des eben ergänzten Worts }
  const mark = inp => {
    const s = MN.wordState(inp.value);
    inp.classList.toggle('okW', s.state === 'word'); inp.classList.toggle('badW', s.state === 'invalid');
    return s;
  };
  const state = () => {
    const l = inputs().map(i => MN.wordState(i.value));
    const done = l.filter(s => s.state === 'word').length, bad = l.map((s, i) => (s.state === 'invalid' ? i + 1 : 0)).filter(Boolean);
    const el = $('#wgState', box);
    el.textContent = `${done} von ${n} Wörtern${bad.length ? ` · kein gültiges Wort in Feld ${bad.join(', ')}` : ''}`;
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
      b.addEventListener('mousedown', e => e.preventDefault()); // Fokus im Feld lassen
      on(b, 'click', () => { set(i, b.dataset.w); state(); next(i); });
    });
  };
  const spread = (i, ws) => {
    ws.slice(0, n - i).forEach((w, k) => set(i + k, w));
    state(); inputs()[Math.min(i + ws.length, n - 1)].focus();
    if (ws.length > n - i) err($('#wgState', box), new Error(`${ws.length} Wörter eingefügt – nur ${n - i} passten in die Felder.`));
  };
  const build = () => {
    grid.innerHTML = Array.from({ length: n }, (_, i) => `<label class="wcell"><span>${i + 1}</span><input id="w${i}" ${NOAUTO} inputmode="text" enterkeyhint="next" aria-label="Wort ${i + 1}"></label>`).join('');
    inputs().forEach((inp, i) => {
      on(inp, 'focus', () => { if (carry && carry.i !== i) carry = null; showSugg(i); });
      on(inp, 'input', () => {
        const raw = inp.value;
        if (raw.trim() && /\s/.test(raw.trim())) { spread(i, MN.splitPasted(raw)); return; } // mehrere Wörter
        const endSpace = /\s$/.test(raw);
        // Nach dem Ergänzen weitergetippte Buchstaben desselben Worts (oder ein Leerzeichen) nicht ins neue Feld übernehmen
        if (carry && carry.i === i) {
          const c = MN.cleanWord(raw);
          if (!c && endSpace) { inp.value = ''; carry = null; return; }
          if (c && carry.rest.startsWith(c)) { carry.rest = carry.rest.slice(c.length); inp.value = ''; if (!carry.rest) carry.end = true; return; }
          carry = null;
        }
        inp.value = MN.cleanWord(raw);
        const s = mark(inp);
        if (s.auto && s.auto !== inp.value) { const typed = inp.value; set(i, s.auto); carry = i + 1 < n ? { i: i + 1, rest: s.auto.slice(typed.length) } : null; state(); next(i); return; } // eindeutig → ergänzen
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

// ---------- Letztes Wort ----------
function viewLastWord() {
  title('Letztes Wort berechnen');
  html(`${onlineWarn()}<div class="card" id="lwCard"><h3>✍️ Eigene Wörter + letztes Wort</h3>
    <p class="small">Du hast 23 (oder 11) Wörter selbst ausgewählt, z. B. ausgewürfelt. Das letzte Wort enthält eine Prüfsumme und muss berechnet werden. Es gibt mehrere gültige – eins davon wird zufällig gewählt, oder du wählst selbst.</p>
    <div id="lwGrid"></div><p class="error" id="lwErr" hidden></p>
    <button type="button" class="btn" id="lwGo">Mögliche letzte Wörter berechnen</button><div id="lwOut"></div></div><div id="genOut"></div>`);
  const g = wordGrid($('#lwGrid'), [23, 11], { onChange: () => { const o = $('#lwOut'); if (o) o.innerHTML = ''; } });
  on('#lwGo', 'click', () => {
    err($('#lwErr'), null);
    try {
      const list = g.words();
      if (!list) throw new Error('Bitte alle Felder mit gültigen Wörtern füllen.');
      const r = SG.lastWordCandidates(list);
      const pick = SG.pickRandom(r.candidates);
      $('#lwOut').innerHTML = `<p class="small">Gültige letzte Wörter (${r.candidates.length}):</p>
        <div class="chips" id="lwChips">${r.candidates.map(w => `<button type="button" class="chip ${w === pick ? 'on' : ''}" data-w="${esc(w)}">${esc(w)}</button>`).join('')}</div>
        <p class="small">Zufällig gewählt: <b id="lwPick">${esc(pick)}</b> (antippen, um ein anderes zu wählen)</p>
        <button type="button" class="btn" id="lwUse">Mit diesem Wort weiter</button>`;
      let w = pick;
      $$('#lwChips .chip').forEach(b => on(b, 'click', () => { w = b.dataset.w; $$('#lwChips .chip').forEach(x => x.classList.toggle('on', x === b)); $('#lwPick').textContent = w; }));
      on('#lwUse', 'click', () => { $('#lwCard').hidden = true; const all = [...list, w]; g.clear(); showWords(all); });
    } catch (e) { err($('#lwErr'), e); }
  });
}

// ---------- Import ----------
function viewImport() {
  title('Seed eingeben');
  html(`${onlineWarn()}<div class="card" id="impCard"><h3>⌨️ Vorhandenen Seed eingeben</h3>
    <p class="small">12 oder 24 Wörter (BIP39, Englisch), z. B. aus btcli, Polkadot.js, Talisman oder deiner Wallet. Nach den ersten Buchstaben wird das Wort ergänzt; Vorschläge erscheinen unter den Feldern zum Antippen.</p>
    <div id="impGrid"></div>
    <p class="error" id="impErr" hidden></p>
    <button type="button" class="btn" id="impGo">Weiter</button></div><div id="genOut"></div>`);
  const g = wordGrid($('#impGrid'), [24, 12], { onChange: () => err($('#impErr'), null) });
  on('#impGo', 'click', () => {
    const l = g.words();
    if (!l) return err($('#impErr'), new Error('Bitte alle Felder mit gültigen Wörtern füllen.'));
    const c = MN.check(l.join(' '));
    if (!c.ok) return err($('#impErr'), new Error(c.msg));
    g.clear(); $('#impCard').hidden = true;
    setupSecret(c.value, $('#genOut'));
  });
}

// ---------- Passphrase + PIN, Konten berechnen, speichern ----------
function setupSecret(mnemonic, box) {
  const n = mnemonic.split(' ').length;
  box.innerHTML = `<div class="card" id="setupCard"><h3>Absichern</h3>
    <details class="small" id="ppBox"><summary>Passphrase (optional, für Fortgeschrittene)</summary>
      <p>Eine Passphrase ergibt mit denselben Wörtern ein <b>anderes</b> Konto. Ohne sie ist das Geld später nicht wiederherstellbar – getrennt von den Wörtern notieren. Gleiche Bedeutung wie „///passphrase“ in Polkadot.js bzw. die TAO-Passphrase der Krypto-Wallet.</p>
      <input id="pp" type="password" ${NOAUTO} placeholder="leer lassen = keine Passphrase">
      <label for="pp2">Passphrase wiederholen</label><input id="pp2" type="password" ${NOAUTO}>
      <label class="chk"><input type="checkbox" id="ppShow"> Passphrase anzeigen</label><p class="small amberT" id="ppHint"></p></details>
    <p class="small">Die PIN verschlüsselt die Wörter auf diesem Gerät (PBKDF2, 600.000 Runden + AES-256). Sie wird zum Signieren gebraucht.</p>
    ${pinFields()}
    <p class="error" id="setErr" hidden></p>
    <button type="button" class="btn" id="setGo">Speichern und Konten berechnen</button></div>`;
  on('#pp', 'input', e => { $('#ppHint').textContent = MN.passphraseHints(e.target.value).join(' '); });
  on('#ppShow', 'change', e => { $('#pp').type = $('#pp2').type = e.target.checked ? 'text' : 'password'; });
  on('#setGo', 'click', e => busy(e.target, async () => {
    err($('#setErr'), null);
    try {
      const pin = pinFrom(), passphrase = $('#pp').value;
      if (passphrase !== $('#pp2').value) throw new Error('Die beiden Passphrasen stimmen nicht überein (jedes Zeichen zählt, auch Leerzeichen und Groß-/Kleinschreibung).');
      await cryptoWaitReady();
      const sr = pairFrom(mnemonic, '', passphrase).address;
      let pq = null;
      if (n === 24) { const k = PQ.keyFromMnemonic(mnemonic, passphrase); try { pq = PQ.publicInfo(k); } finally { k.secretKey.fill(0); } }
      const blob = await encrypt({ mnemonic, passphrase }, pin);
      save({ v: 1, created: Date.now(), words: n, pass: !!passphrase, sr, pq, blob });
      mnemonic = '';
      justCreated = true;
      if (location.hash === '#/accounts') route(); else location.hash = '#/accounts';
    } catch (ex) { err($('#setErr'), ex); }
  }));
}

// ---------- Konten (Konto-QR fürs Online-Programm) ----------
let justCreated = false;
function viewAccounts() {
  const st = load(); title('Konten');
  const fresh = justCreated; justCreated = false;
  html(`${nav('/accounts')}${onlineWarn()}
    ${fresh ? `<div class="card ok" id="createdCard"><h3>✓ Wallet eingerichtet</h3><p class="small">${st.pq
      ? 'Aus deinen 24 Wörtern wurden zwei TAO-Konten berechnet: das <b>quantensichere</b> (ML-DSA-65) und das klassische (sr25519). Beide gehören zu denselben Wörtern.'
      : 'Aus deinen 12 Wörtern wurde das klassische TAO-Konto (sr25519) berechnet. Ein quantensicheres Konto braucht 24 Wörter.'}</p></div>` : ''}
    <div class="card" id="acctCard"><h3>👤 Konto auf dem Online-Gerät anlegen</h3>
    <p class="small">Im Online-Programm „Konto hinzufügen“ wählen und diesen QR-Code scannen. Übertragen wird nur die Adresse (öffentlich).</p>
    <div class="seg wide" id="acctSeg"><button type="button" data-a="pq" ${st.pq ? '' : 'disabled'}>🛡️ TAO quantensicher</button><button type="button" data-a="sr">TAO klassisch (sr25519)</button></div>
    ${st.pq ? '' : '<p class="small muted">Quantensicher geht nur mit 24 Wörtern.</p>'}
    <div class="center" id="acctQr"></div><div id="acctInfo"></div></div>`);
  const show = which => {
    $$('#acctSeg button').forEach(b => b.classList.toggle('on', b.dataset.a === which));
    const text = which === 'pq' ? SGN.pqAccountQrText(st.pq) : SGN.accountQrText(st.sr);
    const addr = which === 'pq' ? st.pq.address : st.sr;
    const box = $('#acctQr'); box.innerHTML = ''; box.appendChild(qrCanvas(text, 'Konto-QR'));
    $('#acctInfo').innerHTML = `<div class="kv"><span>${which === 'pq' ? 'Quantensichere Adresse (ML-DSA-65)' : 'Klassische Adresse (sr25519)'}</span>${addrHtml(addr, 'addr big')}</div>
      ${which === 'pq' ? '<p class="small muted">Quantensicheres Konto nach dem Bittensor-Standard (ML-DSA-65, Profil 5). Gleiche 24 Wörter ergeben in der Krypto-Wallet dieselbe Adresse.</p>' : '<p class="small muted">Dieselbe Adresse wie in btcli / Polkadot.js mit diesen Wörtern (ohne Ableitungspfad).</p>'}
      ${st.pass ? '<p class="small amberT">Mit Passphrase.</p>' : ''}
      <details class="small"><summary>Ohne Kamera: als Text übertragen</summary><textarea rows="3" readonly id="acctText">${esc(text)}</textarea></details>`;
  };
  $$('#acctSeg button').forEach(b => on(b, 'click', () => { if (!b.disabled) show(b.dataset.a); }));
  show(st.pq ? 'pq' : 'sr');
}

// ---------- Signieren ----------
/** Sammelt die Transaktion vom Online-Programm: animierte Rahmen (Bytes) oder Hex-Text „53…“. */
const txCollector = () => {
  const vf = new SGN.VaultFrames();
  return {
    feed(text, bytes) {
      const t = String(text || '').trim();
      if (/^(0x)?53[0-9a-fA-F]+$/.test(t)) return { state: 'done', got: 1, total: 1, progress: 1, result: fromHex(t) };
      if (bytes && bytes[0] === 0x53) return { state: 'done', got: 1, total: 1, progress: 1, result: bytes };
      if (bytes && bytes.length > 5 && bytes[0] === 0) return vf.feed(bytes);
      throw new Error('Kein Transaktions-QR vom Online-Programm.');
    },
  };
};
function viewSign() {
  const st = load(); title('Signieren');
  html(`${nav('/')}${onlineWarn()}<div class="card" id="sgCard"><h3>🔏 Überweisung signieren</h3>
    <p class="small">Im Online-Programm eine Überweisung vorbereiten. Es zeigt einen (animierten) QR-Code. Hier scannen, prüfen, mit PIN signieren – die Signatur geht als QR zurück.</p>
    <div id="sgScan"></div><div id="sgReview"></div></div>`);
  const review = $('#sgReview');
  const kv = (k, v, cls = '') => `<div class="kv ${cls}"><span>${esc(k)}</span>${v}</div>`;
  const again = '<button type="button" class="btn sec" id="sgAgain">Andere Transaktion scannen</button>';
  const startScan = () => {
    review.innerHTML = '';
    scanPanel($('#sgScan'), res => { onScanned(res).catch(ex => {
      startScan();
      review.innerHTML = `<p class="error" id="sgScanErr">${esc(ex.message || ex)}</p>${ex.code === 'NEED_META' ? '<p class="small" id="sgNeedMeta">👉 Unter <a href="#/meta">📄 Version</a> die passende Metadaten-Datei laden (vom Online-Programm per USB-Stick).</p>' : ''}`;
    }); }, { collector: txCollector, startLabel: '📷 Transaktions-QR scannen', what: 'Transaktion', hint: 'QR-Code vom Online-Programm in den Rahmen halten …', placeholder: 'Transaktion als Hex (53…)' });
  };
  const onScanned = async bytes => {
    $('#sgScan').innerHTML = '';
    const p = SGN.assertTransfer(SGN.parseTaoPayload(bytes, await SM.metas()));
    const pq = p.crypto === 'mldsa65';
    const mine = pq ? st.pq && p.address === st.pq.address : p.address === st.sr;
    const to = p.lines.find(l => l.label === 'dest')?.value, amt = p.lines.find(l => l.label === 'value')?.value;
    review.innerHTML = `<div class="confirm" id="sgTx">
      ${kv('Aktion', `<b>${p.method === 'transferKeepAlive' ? 'Überweisung (Konto bleibt bestehen)' : 'Überweisung (Konto darf leer werden)'}</b>`)}
      ${kv('An', addrHtml(to, 'addr big'))}
      ${kv('Betrag', `<b class="big" id="sgAmt">${esc(amt)}</b>`, 'total')}
      ${kv('Von', addrHtml(p.address))}
      ${pq ? '<p class="small okT" id="sgPq">🛡️ Quantensicheres Konto (ML-DSA-65) – die Signatur geht als animierter QR zurück.</p>' : ''}
      <p class="small muted">Bittensor (Finney) · Version ${p.specVersion} · Nonce ${p.nonce}${p.tip ? ` · Trinkgeld ${SGN.fmtTao(p.tip)} TAO` : ''} · ${p.mortal ? `gültig ca. ${p.eraPeriod} Blöcke` : 'ohne Ablauf'} · Metadaten-Prüfsumme stimmt${p.kind === 6 ? ', Beweis stimmt' : ''}. Die Netzwerkgebühr kommt dazu (zeigt das Online-Programm).</p>
      ${mine ? '' : '<p class="error" id="sgNotMine">Diese Transaktion ist für ein anderes Konto als das dieses Seeds – sie kann hier nicht signiert werden.</p>'}
      <p class="small"><b>Vergleiche Empfänger (Anfang und Ende) und Betrag mit dem Online-Gerät.</b> Stimmt etwas nicht: nicht signieren.</p>
      ${mine ? pinField() + '<p class="error" id="sgErr" hidden></p><button type="button" class="btn red" id="sgSign">Signieren</button>' : ''}${again}</div>`;
    on('#sgAgain', 'click', startScan);
    on('#sgSign', 'click', ev => busy(ev.target, async () => {
      err($('#sgErr'), null);
      try {
        const pin = $('#pin').value;
        if (pq) {
          const signer = await withSecret(pin, s => { const key = PQ.keyFromMnemonic(s.mnemonic, s.passphrase); try { return SGN.signTaoPq(p, key, PQ); } finally { key.secretKey.fill(0); } });
          showResult('Quantensicher signiert', 'Scanne diesen animierten QR-Code mit dem Online-Programm („Signatur scannen“). Gesendet wird erst dort.', PQ.signerToText(signer));
          animQr($('#sgOut'), PQ.signerToBytes(signer), { id: 'sgPqQr', label: 'Quantensichere Signatur als animierter QR-Code' });
          return;
        }
        await cryptoWaitReady();
        const sig = await withSecret(pin, s => SGN.signTao(p, pairFrom(s.mnemonic, '', s.passphrase)));
        showResult('Signiert', 'Scanne diesen QR-Code mit dem Online-Programm („Signatur scannen“). Gesendet wird erst dort.', sig);
        $('#sgOut').appendChild(qrCanvas(sig, 'Signatur-QR'));
      } catch (ex) { err($('#sgErr'), ex); }
    }));
    review.scrollIntoView({ block: 'start' });
  };
  const showResult = (t, sub, asText) => {
    review.innerHTML = `<p class="okT" id="sgDone"><b>✓ ${esc(t)}</b></p><p class="small">${esc(sub)}</p><div class="center" id="sgOut"></div>
      <details class="small" id="sgOutTextBox"><summary>Ohne Kamera: als Text übertragen</summary><textarea id="sgOutText" rows="3" readonly>${esc(asText)}</textarea><p class="muted">Enthält nur die Signatur, keine geheimen Daten.</p></details>${again}`;
    on('#sgAgain', 'click', startScan);
  };
  startScan();
}

// ---------- Metadaten ----------
async function viewMeta() {
  title('Bittensor-Version');
  html(`${nav('/meta')}<div class="card" id="metaCard"><h3>📄 Bittensor-Version (Metadaten)</h3>
    <p class="small">Um eine Transaktion sicher im Klartext anzuzeigen, braucht dieses Gerät die Metadaten der Bittensor-Version (Runtime), für die sie gebaut wurde. Nach einem Bittensor-Update: im Online-Programm „Metadaten-Datei herunterladen“, per USB-Stick hierher kopieren und unten laden.</p>
    <ul id="metaList" class="small"></ul>
    <label for="metaFile">Metadaten-Datei laden (bittensor-metadaten-….bin)</label><input type="file" id="metaFile" accept=".bin,application/octet-stream">
    <p class="error" id="metaErr" hidden></p><p class="okT small" id="metaOk" hidden></p></div>`);
  const list = async () => { $('#metaList').innerHTML = (await SM.metas()).map(m => `<li>Version <b>${m.specVersion}</b> · ${esc(m.source)} · ${(m.size / 1024).toFixed(0)} KB</li>`).join('') || '<li>keine</li>'; };
  await list();
  on('#metaFile', 'change', async e => {
    err($('#metaErr'), null); $('#metaOk').hidden = true;
    const f = e.target.files[0]; if (!f) return;
    try { const m = await SM.addMetaFile(new Uint8Array(await f.arrayBuffer())); $('#metaOk').textContent = `✓ Version ${m.specVersion} geladen.`; $('#metaOk').hidden = false; await list(); }
    catch (ex) { err($('#metaErr'), ex); }
    e.target.value = '';
  });
}

// ---------- Gerät ----------
function viewSettings() {
  const st = load(); title('Gerät');
  html(`${nav('/settings')}<div class="card" id="infoCard"><h3>⚙️ Dieses Gerät</h3>
    <p class="small">Seed: ${st.words} Wörter${st.pass ? ' + Passphrase' : ''} · eingerichtet am ${new Date(st.created).toLocaleDateString('de-DE')} · Programmversion ${esc(VERSION)}</p></div>
    <div class="card" id="showCard"><h3>Wörter anzeigen</h3><p class="small">Zum erneuten Notieren. Niemand darf zusehen, keine Kamera in der Nähe.</p>
      ${pinField('pinShow')}<p class="error" id="showErr" hidden></p><button type="button" class="btn sec" id="showGo">Wörter anzeigen</button><div id="showOut"></div></div>
    <div class="card" id="pinCard"><h3>PIN ändern</h3>${pinField('pinOld')}${pinFields()}<p class="error" id="pinErr" hidden></p><p class="okT small" id="pinOk" hidden>✓ PIN geändert.</p><button type="button" class="btn sec" id="pinGo">PIN ändern</button></div>
    <div class="card warn" id="wipeCard"><h3>Alles löschen</h3><p class="small">Entfernt den verschlüsselten Seed von diesem Gerät. Ohne deine notierten Wörter ist das Geld danach verloren.</p>
      <label class="chk"><input type="checkbox" id="wipeOk"> Ich habe die Wörter auf Papier und habe sie geprüft.</label>
      <button type="button" class="btn red" id="wipeGo" disabled>Seed von diesem Gerät löschen</button></div>`);
  on('#showGo', 'click', e => busy(e.target, async () => {
    err($('#showErr'), null);
    try {
      await withSecret($('#pinShow').value, s => {
        $('#showOut').innerHTML = `<ol class="words">${s.mnemonic.split(' ').map(w => `<li>${esc(w)}</li>`).join('')}</ol>${s.passphrase ? '<p class="small amberT">+ Passphrase (wird nicht angezeigt).</p>' : ''}<button type="button" class="btn sec" id="hideWords">Ausblenden</button>`;
      });
      $('#pinShow').value = '';
      on('#hideWords', 'click', () => { $('#showOut').innerHTML = ''; });
      setTimeout(() => { const o = $('#showOut'); if (o) o.innerHTML = ''; }, 120000);
    } catch (ex) { err($('#showErr'), ex); }
  }));
  on('#pinGo', 'click', e => busy(e.target, async () => {
    err($('#pinErr'), null); $('#pinOk').hidden = true;
    try {
      const np = pinFrom(), cur = load();
      const s = await decrypt(cur.blob, $('#pinOld').value);
      cur.blob = await encrypt(s, np); s.mnemonic = ''; s.passphrase = '';
      save(cur); ['#pinOld', '#pin1', '#pin2'].forEach(x => { $(x).value = ''; }); $('#pinOk').hidden = false;
    } catch (ex) { err($('#pinErr'), ex); }
  }));
  on('#wipeOk', 'change', e => { $('#wipeGo').disabled = !e.target.checked; });
  on('#wipeGo', 'click', () => {
    if (!confirm('Seed wirklich von diesem Gerät löschen? Das lässt sich nicht rückgängig machen.')) return;
    localStorage.removeItem(KEY); location.hash = '#/'; route();
  });
}

addEventListener('hashchange', route);
route();
