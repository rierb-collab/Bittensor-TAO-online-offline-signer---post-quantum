// Gemeinsame Oberflächen-Bausteine für Offline-Signierer und Online-Programm: QR anzeigen (auch animiert), Kamera-Scanner.
import qrcode from 'qrcode-generator';
import { QrScanner, cameraSupport, cameraError } from './lib/qrscan.js';
import { frames, toQrString } from './lib/pvault.js';

export const $ = (s, root = document) => root.querySelector(s);
export const $$ = (s, root = document) => [...root.querySelectorAll(s)];
export const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const on = (el, ev, fn) => { const e = typeof el === 'string' ? $(el) : el; if (e) e.addEventListener(ev, fn); return e; };
export const NOAUTO = 'autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"';
export const toHex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
export const fromHex = s => { const t = String(s).trim().replace(/^0x/i, ''); if (!/^([0-9a-fA-F]{2})+$/.test(t)) throw new Error('Kein gültiger Hex-Text.'); return Uint8Array.from(t.match(/../g), h => parseInt(h, 16)); };

/** Fehler in ein <p class="error"> schreiben (null → ausblenden). */
export function err(el, e) {
  if (!el) return;
  el.textContent = e ? (e.message || String(e)) : '';
  el.hidden = !e;
}
/** Knopf während einer Aktion sperren. */
export async function busy(btn, fn) {
  if (btn.disabled) return;
  const t = btn.textContent; btn.disabled = true; btn.textContent = '… bitte warten';
  try { await fn(); } finally { if (btn.isConnected) { btn.disabled = false; btn.textContent = t; } }
}

/** Laufende Kameras und Animationen – beim Seitenwechsel stoppen. */
let MEDIA = [];
export function stopMedia() { MEDIA.forEach(m => { try { m.stop(); } catch { /* egal */ } }); MEDIA = []; }

const ALNUM = /^[0-9A-Z $%*+\-./:]*$/;
/** QR-Code scharf (ganze Pixel pro Modul) in ein Canvas zeichnen. */
export function drawQr(canvas, text, ec = 'L') {
  const q = qrcode(0, ec); q.addData(text, ALNUM.test(text) ? 'Alphanumeric' : 'Byte'); q.make();
  const n = q.getModuleCount(), m = 3, px = Math.max(4, Math.floor(760 / (n + 2 * m))), size = (n + 2 * m) * px;
  if (canvas.width !== size) canvas.width = canvas.height = size;
  const g = canvas.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, size, size); g.fillStyle = '#000';
  for (let r = 0; r < n; r++) for (let k = 0; k < n; k++) if (q.isDark(r, k)) g.fillRect((k + m) * px, (r + m) * px, px, px);
  return n;
}
/** Einzelner QR-Code (Text) als Canvas. */
export function qrCanvas(text, label = 'QR-Code') {
  const c = document.createElement('canvas'); c.className = 'qr'; c.setAttribute('aria-label', label);
  drawQr(c, text, 'M'); return c;
}

const SPEEDS = [2, 3, 4, 6, 8];
const SIZES = { S: { len: 400, label: 'Niedrig (kleine QR, mehr Bilder)' }, M: { len: 800, label: 'Mittel (Standard)' }, L: { len: 1600, label: 'Hoch (große QR, weniger Bilder)' } };
function prefs() { try { const p = JSON.parse(localStorage.getItem('taosigner-qr') || '{}'); return { fps: SPEEDS.includes(p.fps) ? p.fps : 3, size: SIZES[p.size] ? p.size : 'M' }; } catch { return { fps: 3, size: 'M' }; } }

/**
 * Bytes als QR (Byte-Modus); zu groß für einen QR → animierte Rahmen (00 | Anzahl | Index | Daten, wie Polkadot Vault).
 * Geschwindigkeit und Dichte einstellbar, damit jede Kamera mitkommt.
 */
export function animQr(box, bytes, { id = 'aqr', label = 'QR-Code' } = {}) {
  const p = prefs();
  box.innerHTML = `<div class="aqrbox"><canvas class="qr anim" id="${id}" aria-label="${esc(label)}"></canvas></div>
    <p class="small muted center" id="${id}Info"></p>
    <div class="grid2 qrset"><label>Geschwindigkeit<select id="${id}Fps">${SPEEDS.map(f => `<option value="${f}" ${f === p.fps ? 'selected' : ''}>${f} Bilder/s</option>`).join('')}</select></label>
      <label>QR-Dichte<select id="${id}Size">${Object.entries(SIZES).map(([k, v]) => `<option value="${k}" ${k === p.size ? 'selected' : ''}>${v.label}</option>`).join('')}</select></label></div>
    <button type="button" class="btn sec" id="${id}Pause">⏸ Anhalten</button>`;
  const canvas = $('#' + id, box), info = $('#' + id + 'Info', box);
  let fr = [], k = 0, timer = null, paused = false;
  const tick = () => {
    const f = fr[k % fr.length], n = drawQr(canvas, toQrString(f));
    canvas.dataset.idx = k % fr.length; canvas.dataset.total = fr.length;
    info.textContent = fr.length > 1 ? `Bild ${k % fr.length + 1} von ${fr.length} · ${p.fps} Bilder/s · ${n}×${n} Module` : `Ein einzelner QR-Code · ${n}×${n} Module`;
    k++;
  };
  const run = () => { clearInterval(timer); timer = null; if (!paused && fr.length > 1) timer = setInterval(tick, Math.round(1000 / p.fps)); };
  const setup = () => { const len = SIZES[p.size].len; fr = bytes.length <= Math.min(len, 1600) ? [bytes] : frames(bytes, len); k = 0; tick(); run(); };
  const save = () => { try { localStorage.setItem('taosigner-qr', JSON.stringify(p)); } catch { /* egal */ } };
  on($('#' + id + 'Fps', box), 'change', e => { p.fps = Number(e.target.value); save(); run(); });
  on($('#' + id + 'Size', box), 'change', e => { p.size = e.target.value; save(); setup(); });
  on($('#' + id + 'Pause', box), 'click', e => { paused = !paused; e.target.textContent = paused ? '▶ Weiter' : '⏸ Anhalten'; run(); });
  setup();
  const ctl = { stop() { clearInterval(timer); timer = null; }, get frames() { return fr; } };
  MEDIA.push(ctl); return ctl;
}

/** Sammler für einzelne Text-QR-Codes: feed(text) → { state:'done', result }. */
export const textCollector = parse => () => ({ feed(text) { return { state: 'done', got: 1, total: 1, progress: 1, result: parse(text) }; } });

/**
 * Kamera-Scanner mit Text-Ersatz. collector(): { feed(text, bytes) → { state: 'progress'|'same'|'done', got, total, progress, result } }.
 * onResult(result, { rescan }) wird einmal aufgerufen, wenn alles gelesen ist.
 */
export function scanPanel(box, onResult, { collector, startLabel = '📷 Kamera starten', what = 'QR-Code', hint = 'QR-Code in den Rahmen halten …', placeholder = '' } = {}) {
  const sup = cameraSupport();
  box.innerHTML = `<div class="scanwrap" id="scanWrap" hidden><video id="scanVideo" playsinline muted autoplay></video><div class="scanframe"></div></div>
    <div class="progress" id="scanProg" hidden><div id="scanBar"></div></div>
    <p class="small" id="scanInfo">${sup.ok && sup.secure ? '' : esc(cameraError({ name: sup.secure ? 'NO_CAMERA_API' : 'NO_HTTPS' }))}</p>
    <p class="error" id="scanErr" hidden></p>
    <button type="button" class="btn" id="scanStart">${esc(startLabel)}</button>
    <div class="grid2" id="scanCtl" hidden><button type="button" class="btn sec" id="scanSwitch">🔄 Kamera wechseln</button><button type="button" class="btn sec" id="scanStop">■ Stopp</button></div>
    <details class="small" id="scanPasteBox"><summary>Ohne Kamera: Text einfügen</summary>
      <textarea id="scanText" rows="3" ${NOAUTO} placeholder="${esc(placeholder)}"></textarea>
      <button type="button" class="btn sec" id="scanTextGo">Übernehmen</button></details>`;
  let sc = null, col = collector(), done = false;
  const q = s => $(s, box);
  const info = t => { q('#scanInfo').textContent = t; };
  const showErr = e => err(q('#scanErr'), e);
  const progress = r => {
    q('#scanProg').hidden = false; q('#scanBar').style.width = Math.round((r.progress || 0) * 100) + '%';
    info(r.total > 1 ? `${what}: ${r.got} von ${r.total} Teilen · ${Math.round(r.progress * 100)} %` : r.state === 'done' ? `${what} gelesen.` : `${what}: lese …`);
  };
  const ui = running => { q('#scanWrap').hidden = !running; q('#scanCtl').hidden = !running; q('#scanStart').hidden = running; };
  const stop = () => { if (sc) { sc.stop(); MEDIA = MEDIA.filter(x => x !== sc); sc = null; } ui(false); };
  const rescan = () => { done = false; col = collector(); q('#scanProg').hidden = true; info(''); };
  const handle = (text, bytes) => {
    if (done) return;
    let r;
    try { r = col.feed(text, bytes); } catch (e) { showErr(e); return; }
    if (r.state === 'same') return;
    showErr(null); progress(r);
    if (r.state === 'done') {
      done = true; stop();
      try { onResult(r.result, { rescan }); } catch (e) { showErr(e); done = false; col = collector(); }
    }
  };
  const start = async () => {
    showErr(null); rescan();
    try {
      stop();
      sc = new QrScanner(q('#scanVideo'), handle, x => { if (x.ended) { showErr(new Error('Kamera wurde beendet.')); stop(); } });
      MEDIA.push(sc); ui(true); info('Kamera startet …');
      await sc.start();
      if (!sc) return;
      info(hint);
      q('#scanSwitch').hidden = (await sc.cameras()).length < 2;
    } catch (e) { stop(); showErr(new Error(cameraError(e))); }
  };
  on(q('#scanStart'), 'click', start);
  on(q('#scanStop'), 'click', () => { stop(); info('Kamera gestoppt.'); });
  on(q('#scanSwitch'), 'click', async () => { try { await sc?.switchCamera(); } catch (e) { showErr(new Error(cameraError(e))); } });
  on(q('#scanTextGo'), 'click', () => {
    const t = q('#scanText').value.trim(); if (!t) return;
    rescan();
    for (const line of t.split(/\s*\n\s*/)) { handle(line, null); if (done) break; }
    if (!done && q('#scanErr').hidden) showErr(new Error('Unvollständig – bitte alle Teile einfügen.'));
  });
  return { start, stop, rescan };
}

/** Adresse lesbar: Viererblöcke, Anfang und Ende hervorgehoben. */
export function addrHtml(a, cls = 'addr') {
  const s = String(a), g = x => (x.match(/.{1,4}/g) || []).join(' ');
  if (s.length <= 16) return `<code class="${cls}">${esc(s)}</code>`;
  return `<code class="${cls}" data-addr="${esc(s)}"><b>${esc(g(s.slice(0, 8)))}</b> ${esc(g(s.slice(8, -8)))} <b>${esc(g(s.slice(-8)))}</b></code>`;
}
/** Text als Datei speichern (nur Online-Programm). */
export function download(name, bytes, type = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([bytes], { type }));
  const a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
