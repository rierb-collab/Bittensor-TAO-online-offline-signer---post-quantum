// Prüft die App-Variante (dist/app): lädt von http://localhost, Service Worker aktiv, keine CSP-Fehler,
// Kamera-Schnittstelle vorhanden (sicherer Kontext) und Start ohne Netz aus dem Speicher.
import puppeteer from 'puppeteer-core';
import http from 'node:http';
import { readFileSync, existsSync } from 'node:fs';
import { extname, join } from 'node:path';

const CHROME = process.env.CHROME || 'C:/Program Files/Google/Chrome/Application/chrome.exe';
const ROOT = 'dist/app';
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.webmanifest': 'application/manifest+json', '.png': 'image/png' };
const srv = http.createServer((q, s) => {
  const p = join(ROOT, q.url === '/' ? 'index.html' : q.url.split('?')[0]);
  if (!existsSync(p)) { s.writeHead(404); return s.end(); }
  s.writeHead(200, { 'Content-Type': TYPES[extname(p)] || 'application/octet-stream' }); s.end(readFileSync(p));
}).listen(8799);

let fail = 0;
const ok = (c, m) => { console.log((c ? '✓ ' : '✗ ') + m); if (!c) fail++; };
const b = await puppeteer.launch({ executablePath: CHROME, headless: true });
const p = await b.newPage();
const errs = [];
p.on('console', m => { if (m.type() === 'error') errs.push(m.text()); });
p.on('pageerror', e => errs.push(String(e)));
await p.goto('http://localhost:8799/', { waitUntil: 'load' });
await p.waitForFunction(() => navigator.serviceWorker.controller || navigator.serviceWorker.ready.then(() => true), { timeout: 20000 });
await p.evaluate(() => navigator.serviceWorker.ready);
ok(await p.evaluate(() => !!navigator.serviceWorker.controller || navigator.serviceWorker.ready.then(r => !!r.active)), 'Service Worker aktiv');
ok(await p.evaluate(() => isSecureContext && !!navigator.mediaDevices?.getUserMedia), 'Kamera-Schnittstelle verfügbar (sicherer Kontext)');
const man = await p.evaluate(async () => (await fetch('manifest.webmanifest').catch(() => null)) === null);
ok(man, 'Seite selbst darf nichts laden (connect-src none)');
await p.waitForFunction(() => document.querySelector('main, #app, body')?.innerText.length > 50, { timeout: 15000 });
const title = await p.title();
ok(/TAO-Signer/.test(title), 'Titel: ' + title);

// Ohne Netz und ohne Server neu laden
srv.close(); srv.closeAllConnections?.();
await p.setOfflineMode(true);
await p.reload({ waitUntil: 'load' });
await p.waitForFunction(() => document.querySelector('main, #app, body')?.innerText.length > 50, { timeout: 15000 });
ok(/TAO-Signer/.test(await p.title()), 'Startet ohne Netz und ohne Server aus dem Speicher');
const bad = errs.filter(e => !/manifest.webmanifest/.test(e)); // diese Zeilen stammen vom eigenen Verbots-Test oben
ok(bad.length === 0, 'Keine Fehler/CSP-Verstöße' + (bad.length ? ': ' + bad.join(' | ') : ''));
await b.close();
console.log(fail ? `${fail} Fehler` : 'Alles ok');
process.exit(fail ? 1 : 0);
