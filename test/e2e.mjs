// Oberflächentest der gebauten Dateien (Chrome, puppeteer-core). Wegwerf-Seeds, SENDET NICHTS.
// Offline: Seed erzeugen → notieren → Kontrolle → PIN → Konto-QR; Überweisung (Hex eingefügt) prüfen und signieren.
// Online: Konto per Text hinzufügen, Guthaben, Senden-Prüfung, Metadaten-Seite.
import puppeteer from 'puppeteer-core';
import { statSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { cryptoWaitReady } from '@polkadot/util-crypto';
import * as T from '../src/lib/tao.js';
import * as PV from '../src/lib/pvault.js';
import * as TX from '../src/lib/taotx.js';
import * as SG from '../src/lib/seedgen.js';
import * as PQ from '../src/lib/pqtao.js';
import * as PQT from '../src/lib/pqtaotx.js';

const CHROME = process.env.CHROME || 'C:/Program Files/Google/Chrome/Application/chrome.exe';
const ok = (c, m) => { if (!c) { console.error('✗', m); process.exitCode = 1; } else console.log('✓', m); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const off = pathToFileURL(resolve('dist/tao-signer-offline.html')).href;
const onl = pathToFileURL(resolve('dist/tao-signer-online.html')).href;
const browser = await puppeteer.launch({ executablePath: CHROME, headless: 'new' });
const problems = [];
const page = async url => {
  const pg = await browser.newPage();
  pg.on('console', m => { if (m.type() === 'error') problems.push(m.text()); });
  pg.on('pageerror', e => problems.push(String(e)));
  pg.on('request', r => { if (url === off && !/^(file|data|blob):/.test(r.url())) problems.push('Netz im Offline-Teil: ' + r.url()); });
  await pg.goto(url); return pg;
};
const type = async (pg, sel, t) => { await pg.$eval(sel, el => { el.value = ''; }); await pg.type(sel, t); };
const click = (pg, sel) => pg.$eval(sel, el => el.click());
const text = (pg, sel) => pg.$eval(sel, el => el.textContent);

try {
  // ---------- Offline ----------
  const o = await page(off);
  ok(await o.$('#toGen'), 'Offline: Startseite');
  await o.evaluate(() => { location.hash = '#/gen'; });
  await o.waitForSelector('#genGo');
  await click(o, '#genMode button[data-m="dice"]');
  await type(o, '#genRolls', '3141526535162643364152362434');
  await click(o, '#genGo');
  await o.waitForSelector('#wordList', { timeout: 5000 }).catch(async e => { console.log('DBG', await o.$eval('#genErr', x => x.textContent), await o.$eval('#app', x => x.innerHTML.slice(0, 300)), problems); throw e; });
  const words = await o.$$eval('#wordList li', l => l.map(x => x.textContent));
  ok(words.length === 24 && SG.isValid(words.join(' ')), 'Offline: 24 gültige Wörter (Gerät + Würfel)');
  await click(o, '#wordsOk'); await click(o, '#wordsNext');
  await o.waitForSelector('#quizGo');
  const pos = await o.$$eval('#quizCard label', l => l.map(x => Number(/no\. (\d+)/.exec(x.textContent)[1]) - 1));
  for (let i = 0; i < pos.length; i++) await type(o, '#q' + i, words[pos[i]]);
  await click(o, '#quizGo');
  await o.waitForSelector('#setGo');
  await type(o, '#pin1', '246810'); await type(o, '#pin2', '246810');
  await click(o, '#setGo');
  await o.waitForSelector('#acctText', { timeout: 60000 });
  ok(await o.$('#createdCard') && /quantum-safe/.test(await text(o, '#createdCard')), 'Offline: Bestätigung „quantensicheres Konto berechnet“');
  const pqQr = await o.$eval('#acctText', el => el.value); // quantensicher wird zuerst gezeigt
  await click(o, '#acctSeg button[data-a="sr"]');
  const srQr = await o.$eval('#acctText', el => el.value);
  await cryptoWaitReady();
  const srAddr = T.pairFrom(words.join(' ')).address;
  ok(srQr === `substrate:${srAddr}:${PV.FINNEY_GENESIS}`, 'Offline: klassischer Konto-QR = Adresse aus den Wörtern');
  const pqAddr = PQ.publicInfo(PQ.keyFromMnemonic(words.join(' '))).address;
  ok(pqQr.startsWith(`substrate:${pqAddr}:`) && pqQr.includes(':mldsa65:'), 'Offline: quantensicherer Konto-QR = Adresse aus den Wörtern');
  ok(await o.$eval('canvas.qr', c => c.width > 100), 'Offline: QR gezeichnet');

  // ---------- Online ----------
  const n = await page(onl);
  ok(await n.$('#toAdd'), 'Online: Startseite');
  for (const q of [srQr, pqQr]) {
    await n.evaluate(() => { location.hash = '#/add'; });
    await n.waitForSelector('#scanTextGo');
    await n.$eval('#scanPasteBox', d => { d.open = true; });
    await type(n, '#scanText', q); await click(n, '#scanTextGo');
    await n.waitForSelector('#addSave'); await click(n, '#addSave');
    await sleep(300);
  }
  await n.waitForSelector('.acct');
  ok((await n.$$('.acct')).length === 2, 'Online: zwei Konten hinzugefügt');
  await n.waitForFunction(() => [...document.querySelectorAll('.acct .big')].every(e => !e.textContent.startsWith('…')), { timeout: 60000 });
  ok(/^0 TAO$/.test(await text(n, '.acct .big')), 'Online: Guthaben geladen (' + await text(n, '.acct .big') + ')');
  const id = await n.$eval('.acct', e => e.dataset.id);
  await n.evaluate(i => { location.hash = '#/send/' + i; }, id);
  await n.waitForSelector('#prep');
  const to = T.pairFrom(SG.generate({ words: 12 }).mnemonic).address;
  await type(n, '#to', to); await type(n, '#amt', '0,5');
  await click(n, '#prep');
  await n.waitForFunction(() => !document.querySelector('#err').hidden, { timeout: 60000 });
  ok(/Not enough TAO/.test(await text(n, '#err')), 'Online: Senden ohne Guthaben wird vorher gestoppt');
  ok(!(await n.$('#allowDeath')), 'Online: kein Häkchen „Konto leeren“ (immer transferKeepAlive)');
  ok(!(await n.$('a[href="#/meta"]')) && !(await o.$('a[href="#/meta"]')), 'Keine Metadaten-Seiten mehr (Signierer liest nur den Beweis)');
  ok(statSync('dist/tao-signer-offline.html').size < 2.6e6, `Offline-Datei ohne eingebaute Metadaten (${(statSync('dist/tao-signer-offline.html').size / 1e6).toFixed(2)} MB)`);

  // ---------- Signieren (Payload wie vom Online-Programm gebaut) ----------
  const api = await T.getApi();
  await o.bringToFront();
  for (const kind of ['sr', 'pq']) {
    const from = kind === 'sr' ? srAddr : pqAddr;
    const prep = await TX.prepareCall(api, { from, tx: api.tx.balances.transferKeepAlive(to, 250000000n), era: 128 });
    const uos = PV.buildUos({ pubKey: PV.pubKeyOf(from), crypto: kind === 'pq' ? 'mldsa65' : 'sr25519', proof: prep.proof, exPayload: prep.exPayload });
    await o.evaluate(() => { location.hash = '#/accounts'; }); await sleep(100);
    await o.evaluate(() => { location.hash = '#/'; });
    await o.waitForSelector('#scanTextGo');
    await o.$eval('#scanPasteBox', d => { d.open = true; });
    await type(o, '#scanText', Buffer.from(uos).toString('hex')); await click(o, '#scanTextGo');
    await o.waitForSelector('#sgTx');
    ok((await text(o, '#sgAmt')) === '0.25 TAO' && (await o.$eval('#sgTx .addr.big', e => e.dataset.addr)) === to, `Offline ${kind}: Empfänger und Betrag angezeigt`);
    await type(o, '#pin', '111111'); await click(o, '#sgSign');
    await o.waitForFunction(() => !document.querySelector('#sgErr').hidden, { timeout: 60000 }).catch(async e => { console.log('DBG', await o.$eval('#sgTx', x => x.innerHTML.slice(-700)), problems); throw e; });
    ok(/Wrong PIN/.test(await text(o, '#sgErr')), `Offline ${kind}: falsche PIN abgelehnt`);
    await type(o, '#pin', '246810'); await click(o, '#sgSign');
    await o.waitForSelector('#sgOutText', { timeout: 60000 });
    const sig = await o.$eval('#sgOutText', e => e.value);
    ok(kind === 'sr' ? /^01[0-9a-f]{128}$/.test(sig) : /^pqsig:[0-9a-f]{10734}$/.test(sig), `Offline ${kind}: Signatur erzeugt`);
    if (kind === 'pq') ok(Number(await o.$eval('#sgPqQr', c => c.dataset.total)) > 1, 'Offline pq: Signatur als animierter QR');
    // QR-Inspektor im Online-Programm
    const inspect = async t => {
      await n.evaluate(() => { location.hash = '#/'; }); await sleep(50);
      await n.evaluate(() => { location.hash = '#/inspect'; });
      await n.waitForSelector('#scanTextGo'); await n.$eval('#scanPasteBox', d => { d.open = true; });
      await n.$eval('#scanText', (e, v) => { e.value = v; }, t); await click(n, '#scanTextGo');
      await n.waitForSelector('#inspOut');
      return { type: await text(n, '#inspType'), sum: await text(n, '#inspSum'), ok: await n.$eval('#inspOut', e => e.classList.contains('ok')), total: await text(n, '#inspTotal') };
    };
    const ins = await inspect(sig);
    ok(ins.ok && (kind === 'sr' ? /classic/.test(ins.type) && /65 bytes/.test(ins.sum) : /quantum-safe/.test(ins.type) && /Total 5367 bytes/.test(ins.total)) && /Nothing else|nothing else/.test(ins.sum), `QR-Prüfung ${kind}: ${ins.type} – ${ins.sum.slice(0, 50)}…`);
    if (kind === 'pq') {
      const bad = sig.slice(0, 6 + 2 * 100) + (sig[206] === '0' ? '1' : '0') + sig.slice(207); // ein Bit im öffentlichen Schlüssel geändert
      const ib = await inspect(bad);
      ok(!ib.ok && /differs/.test(ib.sum), 'QR-Prüfung pq: manipulierter Schlüssel wird markiert');
    }
    const hex = kind === 'sr' ? PV.attachVaultSignature(prep, from, sig).hex : PQT.attachPqSigner(prep, from, PQ.signerFrom(sig)).hex;
    const c = await PQT.validatePq(api, { hex });
    ok(!c.ok && c.reason === 'Payment', `${kind}: Signatur aus der Oberfläche von der Chain akzeptiert (Payment)`);
  }
  {
    await n.evaluate(() => { location.hash = '#/'; }); await sleep(50); await n.evaluate(() => { location.hash = '#/inspect'; });
    await n.waitForSelector('#scanTextGo'); await n.$eval('#scanPasteBox', d => { d.open = true; });
    await n.$eval('#scanText', e => { e.value = 'abandon abandon abandon ability'; }); await click(n, '#scanTextGo');
    await n.waitForSelector('#inspOut');
    ok(!(await n.$eval('#inspOut', e => e.classList.contains('ok'))) && /Unknown/.test(await text(n, '#inspType')), 'QR-Prüfung: fremder Inhalt (z. B. Wörter) wird als unbekannt gewarnt');
  }
  await api.disconnect();
  await o.reload(); await o.waitForSelector('#sgCard');
  const ls = await o.evaluate(() => localStorage.getItem('taosigner-v1'));
  // Kurze Wörter können zufällig in Base64/Adressen auftauchen → auf Wortfolgen und die Seed-Felder prüfen
  const hit = words.filter(w => ls.includes(w));
  const stObj = JSON.parse(ls);
  ok(!ls.includes(words.slice(0, 2).join(' ')) && !words.some((w, i) => i && ls.includes(words[i - 1] + ' ' + w)) && !('mnemonic' in stObj) && typeof stObj.blob?.ct === 'string',
    'Offline: Speicher enthält keine Wörter im Klartext (nur verschlüsselt)' + (hit.length ? ` · zufällige Teilstrings: ${hit.length}` : ''));

  // ---------- Seed eingeben: Wortfelder, Vervollständigung, Einfügen, Passphrase ----------
  const ctx = await browser.createBrowserContext();
  const imp = await ctx.newPage();
  imp.on('pageerror', e => problems.push(String(e)));
  await imp.goto(off + '#/import');
  await imp.waitForSelector('#w23');
  ok((await imp.$$('#wgGrid input')).length === 24, 'Import: 24 einzelne Wortfelder');
  ok(await imp.$eval('#imp12Warn', e => e.hidden), 'Import: bei 24 Wörtern kein 12-Wörter-Hinweis');
  await click(imp, '#wgCount button[data-n="12"]');
  ok((await imp.$$('#wgGrid input')).length === 12 && !(await imp.$eval('#imp12Warn', e => e.hidden)) && /no quantum-safe/.test(await text(imp, '#imp12Warn')), 'Import: 12 Wörter → Hinweis „kein quantensicheres Konto“');
  await click(imp, '#wgCount button[data-n="24"]');
  ok(await imp.$eval('#imp12Warn', e => e.hidden) && (await imp.$$('#wgGrid input')).length === 24, 'Import: zurück auf 24 → Hinweis weg');
  const test24 = SG.generate({ words: 24 }).mnemonic.split(' ');
  // Ein Wort, das nach 4 Buchstaben eindeutig ist und länger als 4 (z. B. nicht „lab“ – Anfang von „label“)
  const w4 = test24.find(w => w.length > 4 && SG.isValid && !test24.includes(w.slice(0, 4))) || 'abandon';
  await imp.focus('#w0'); await imp.keyboard.type(w4.slice(0, 4));
  ok(await imp.$eval('#w0', e => e.value) === w4, `Import: „${w4.slice(0, 4)}“ → „${w4}“ ergänzt`);
  ok(await imp.evaluate(() => document.activeElement.id) === 'w1', 'Import: springt ins nächste Feld');
  // Ganzes Wort zu Ende getippt (+ Leerzeichen): Rest landet nicht im nächsten Feld
  await imp.$eval('#w1', e => e.focus()); await imp.keyboard.type('abandon ability ');
  ok(await imp.$eval('#w1', e => e.value) === 'abandon' && await imp.$eval('#w2', e => e.value) === 'ability' && await imp.$eval('#w3', e => e.value) === '', 'Import: Wörter ganz ausgetippt → sauber auf Felder 2 und 3');
  await imp.$eval('#w1', e => { e.value = ''; e.focus(); });
  await imp.keyboard.type('ab');
  ok((await imp.$$('#wgSugg .chip')).length > 1, 'Import: Vorschläge zu „ab“');
  await imp.$eval('#wgSugg .chip', b => b.click());
  ok(await imp.$eval('#w1', e => e.value.startsWith('ab') && e.classList.contains('okW')), 'Import: Vorschlag antippen übernimmt das Wort');
  await imp.$eval('#w0', e => e.focus());
  await imp.evaluate(t => { const dt = new DataTransfer(); dt.setData('text', t); document.querySelector('#w0').dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true })); }, test24.join(' '));
  ok((await imp.$$eval('#wgGrid input', l => l.map(e => e.value))).join(' ') === test24.join(' '), 'Import: 24 eingefügte Wörter auf die Felder verteilt');
  await click(imp, '#impGo');
  await imp.waitForSelector('#setGo');
  await imp.$eval('#ppBox', d => { d.open = true; });
  await type(imp, '#pp', 'Test Pass'); await type(imp, '#pp2', 'Test pass');
  await type(imp, '#pin1', '135791'); await type(imp, '#pin2', '135791');
  await click(imp, '#setGo');
  await imp.waitForFunction(() => !document.querySelector('#setErr').hidden);
  ok(/passphrases do not match/.test(await text(imp, '#setErr')), 'Import: abweichende Passphrase-Wiederholung abgelehnt');
  await type(imp, '#pp2', 'Test Pass'); await click(imp, '#setGo');
  await imp.waitForSelector('#acctText', { timeout: 60000 });
  const pqImp = await imp.$eval('#acctText', e => e.value);
  ok(pqImp.startsWith(`substrate:${PQ.publicInfo(PQ.keyFromMnemonic(test24.join(' '), 'Test Pass')).address}:`), 'Import: quantensicheres Konto mit Passphrase stimmt');
  await click(imp, '#acctSeg button[data-a="sr"]');
  ok((await imp.$eval('#acctText', e => e.value)).includes(T.pairFrom(test24.join(' '), '', 'Test Pass').address), 'Import: klassisches Konto mit Passphrase stimmt (wie ///Passphrase)');

  // ---------- Neuer Seed: Kontrolle überspringen ----------
  await imp.evaluate(() => { localStorage.clear(); location.hash = '#/gen'; });
  await imp.waitForSelector('#genGo'); await click(imp, '#genGo');
  await imp.waitForSelector('#wordsSkip');
  ok(await imp.$eval('#wordsSkip', b => b.disabled), 'Überspringen erst nach „notiert“ möglich');
  await click(imp, '#wordsOk');
  imp.once('dialog', d => d.accept());
  await click(imp, '#wordsSkip');
  await imp.waitForSelector('#setGo');
  ok(true, 'Kontrolle übersprungen → direkt zu PIN');
  // Ohne PIN einrichten (PIN optional)
  await click(imp, '#setGo');
  await imp.waitForSelector('#acctText', { timeout: 60000 });
  const noPinAddr = /^substrate:([^:]+)/.exec(await imp.$eval('#acctSeg button[data-a="sr"]', b => { b.click(); return document.querySelector('#acctText').value; }))[1];
  ok(await imp.evaluate(() => !!JSON.parse(localStorage.getItem('taosigner-v1')).nopin), 'Ohne PIN eingerichtet');
  {
    const api2 = await T.getApi();
    const prep = await TX.prepareCall(api2, { from: noPinAddr, tx: api2.tx.balances.transferKeepAlive(to, 1000000000n), era: 128 });
    const uos = PV.buildUos({ pubKey: PV.pubKeyOf(noPinAddr), crypto: 'sr25519', proof: prep.proof, exPayload: prep.exPayload });
    await imp.evaluate(() => { location.hash = '#/'; });
    await imp.waitForSelector('#scanTextGo');
    await imp.$eval('#scanPasteBox', d => { d.open = true; });
    await type(imp, '#scanText', Buffer.from(uos).toString('hex')); await click(imp, '#scanTextGo');
    await imp.waitForSelector('#sgSign');
    ok(!(await imp.$('#pin')), 'Ohne PIN: kein PIN-Feld beim Signieren');
    await click(imp, '#sgSign');
    await imp.waitForSelector('#sgOutText', { timeout: 60000 });
    const c = await PQT.validatePq(api2, { hex: PV.attachVaultSignature(prep, noPinAddr, await imp.$eval('#sgOutText', e => e.value)).hex });
    ok(!c.ok && c.reason === 'Payment', 'Ohne PIN signiert, Chain akzeptiert Signatur (Payment)');
    await api2.disconnect();
  }
  // PIN nachträglich setzen und wieder entfernen
  await imp.evaluate(() => { location.hash = '#/settings'; });
  await imp.waitForSelector('#pinGo');
  ok(!(await imp.$('#pinShow')), 'Ohne PIN: Wörter anzeigen ohne PIN-Feld');
  await type(imp, '#pin1', '8642'); await type(imp, '#pin2', '8642'); await click(imp, '#pinGo');
  await imp.waitForFunction(() => document.querySelector('#pinShow'), { timeout: 30000 });
  ok(await imp.evaluate(() => !JSON.parse(localStorage.getItem('taosigner-v1')).nopin), 'PIN nachträglich gesetzt');
  await type(imp, '#pinOld', '8642'); await click(imp, '#pinGo');
  await imp.waitForFunction(() => !document.querySelector('#pinShow'), { timeout: 30000 });
  ok(await imp.evaluate(() => !!JSON.parse(localStorage.getItem('taosigner-v1')).nopin), 'PIN wieder entfernt');
  await ctx.close();

  // ---------- Letztes Wort ----------
  const ctx2 = await browser.createBrowserContext();
  const lw = await ctx2.newPage();
  lw.on('pageerror', e => problems.push(String(e)));
  await lw.goto(off + '#/lastword');
  await lw.waitForSelector('#w22');
  const t23 = SG.generate({ words: 24 }).mnemonic.split(' ').slice(0, 23);
  await lw.$eval('#w0', e => e.focus());
  await lw.evaluate(t => { const dt = new DataTransfer(); dt.setData('text', t); document.querySelector('#w0').dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true })); }, t23.join(' '));
  await click(lw, '#lwGo');
  await lw.waitForSelector('#lwChips');
  const cands = await lw.$$eval('#lwChips .chip', l => l.map(b => b.textContent));
  ok(cands.length === 8 && cands.every(w => SG.isValid([...t23, w].join(' '))), 'Letztes Wort: 8 gültige Kandidaten');
  await ctx2.close();

  ok(!problems.length, 'Keine Fehler / CSP-Verstöße / Netzzugriffe im Offline-Teil' + (problems.length ? ': ' + problems.join(' | ') : ''));
} finally { await browser.close(); }
