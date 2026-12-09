// Kamera (getUserMedia) + QR-Decoder. Decoder: zxing-wasm (ZXing-C++ als WebAssembly, lokal gebündelt –
// die .wasm-Datei liegt neben app.js und wird erst beim ersten Scannen geladen; kein CDN). Kein Bluetooth, kein Ton.
let zx = null;
export function loadDecoder() {
  if (!zx) {
    zx = import('zxing-wasm/reader').then(async m => {
      // Offline-Einzeldatei: der QR-Leser ist eingebettet (kein Nachladen möglich und nötig)
      const embedded = globalThis.__KW_ZXING_WASM__;
      if (embedded) { await m.prepareZXingModule({ overrides: { wasmBinary: embedded }, fireImmediately: true }); return m; }
      const wasm = new URL('./zxing_reader.wasm', document.baseURI).href;
      await m.prepareZXingModule({ overrides: { locateFile: (p, prefix) => (p.endsWith('.wasm') ? wasm : prefix + p) }, fireImmediately: true });
      return m;
    });
    zx.catch(() => { zx = null; });
  }
  return zx;
}

export function cameraSupport() {
  const md = globalThis.navigator?.mediaDevices;
  return { ok: !!(md && typeof md.getUserMedia === 'function'), secure: globalThis.isSecureContext !== false };
}
/** Kamerafehler → verständliches Deutsch. */
export function cameraError(e) {
  const n = e?.name || '', m = String(e?.message || e || '');
  if (n === 'NotAllowedError' || n === 'PermissionDeniedError' || /Permission|denied|not allowed/i.test(m))
    return 'Kamerazugriff verweigert. Bitte erlauben: iPhone › Einstellungen › Safari › Kamera „Erlauben“ (bzw. „aA“ in der Adressleiste › Website-Einstellungen); Android/Chrome › Schloss-Symbol › Berechtigungen › Kamera; Notebook › Kamera-Symbol in der Adressleiste. Danach „Kamera starten“ erneut tippen.';
  if (n === 'NotFoundError' || n === 'DevicesNotFoundError' || n === 'OverconstrainedError') return 'Keine Kamera gefunden. Bitte ein Gerät mit Kamera verwenden oder unten den Text einfügen.';
  if (n === 'NotReadableError' || n === 'TrackStartError' || n === 'AbortError') return 'Die Kamera ist belegt (andere App oder anderer Tab?) oder ließ sich nicht starten. Bitte schließen und erneut versuchen.';
  if (n === 'SecurityError' || n === 'NO_HTTPS') return 'Kamera nur über HTTPS bzw. in der installierten App verfügbar.';
  if (n === 'NO_CAMERA_API') return 'Dieser Browser erlaubt keinen Kamerazugriff. Bitte Safari (iPhone), Chrome (Android) oder Chrome/Edge/Firefox/Safari am Notebook verwenden.';
  if (/wasm|WebAssembly|Aborted/i.test(m)) return 'QR-Leser konnte nicht geladen werden (' + m.slice(0, 80) + ').';
  return 'Kamerafehler: ' + (m || n);
}

/**
 * Scanner an einem <video>-Element. onText(text) wird für jeden erkannten QR-Inhalt aufgerufen (auch wiederholt).
 * Rückkamera bevorzugt, Kamerawechsel, sauberes Stoppen (alle Tracks).
 */
export class QrScanner {
  constructor(video, onText, onInfo = () => {}) {
    this.video = video; this.onText = onText; this.onInfo = onInfo; this.stream = null; this.running = false; this.deviceId = null; this.facing = null;
    this.canvas = document.createElement('canvas'); this.ctx = this.canvas.getContext('2d', { willReadFrequently: true });
    this.frames = 0; this.hits = 0;
  }
  async start(deviceId = null) {
    const sup = cameraSupport();
    if (!sup.secure) throw Object.assign(new Error('https'), { name: 'NO_HTTPS' });
    if (!sup.ok) throw Object.assign(new Error('api'), { name: 'NO_CAMERA_API' });
    this.stopStream();
    const [dec] = await Promise.all([loadDecoder()]);
    this.dec = dec;
    const video = deviceId ? { deviceId: { exact: deviceId } } : { facingMode: { ideal: 'environment' } };
    Object.assign(video, { width: { ideal: 1280 }, height: { ideal: 720 } });
    const stream = await navigator.mediaDevices.getUserMedia({ audio: false, video });
    if (this.stopped) { stream.getTracks().forEach(t => t.stop()); return; }
    this.stream = stream;
    const tr = stream.getVideoTracks()[0], st = tr?.getSettings?.() || {};
    this.deviceId = st.deviceId || deviceId; this.facing = st.facingMode || null;
    const v = this.video;
    v.setAttribute('playsinline', ''); v.setAttribute('muted', ''); v.muted = true; v.autoplay = true;
    v.srcObject = stream;
    v.classList.toggle('mirror', this.facing === 'user');
    try { await v.play(); } catch {}
    tr.addEventListener('ended', () => { if (this.running) this.onInfo({ ended: true }); });
    this.running = true; this.loop();
  }
  async cameras() {
    try { return (await navigator.mediaDevices.enumerateDevices()).filter(d => d.kind === 'videoinput'); } catch { return []; }
  }
  /** Nächste Kamera (z. B. Front ↔ Rück). */
  async switchCamera() {
    const list = await this.cameras();
    if (list.length < 2) return false;
    const i = list.findIndex(d => d.deviceId === this.deviceId);
    await this.start(list[(i + 1) % list.length].deviceId);
    return true;
  }
  async loop() {
    while (this.running) {
      const v = this.video;
      if (v.readyState >= 2 && v.videoWidth) {
        const scale = Math.min(1, 1000 / Math.max(v.videoWidth, v.videoHeight));
        const w = Math.round(v.videoWidth * scale), h = Math.round(v.videoHeight * scale);
        if (this.canvas.width !== w || this.canvas.height !== h) { this.canvas.width = w; this.canvas.height = h; }
        this.ctx.drawImage(v, 0, 0, w, h);
        try {
          const res = await this.dec.readBarcodes(this.ctx.getImageData(0, 0, w, h), { formats: ['QRCode'], tryHarder: true, maxNumberOfSymbols: 1 });
          this.frames++;
          // Zweites Argument: Rohbytes (für Binär-QRs wie die Transaktions-Rahmen von Polkadot Vault)
          for (const r of res) if (r.isValid && (r.text || r.bytes?.length)) { this.hits++; if (this.running) this.onText(r.text || '', r.bytes || null); }
        } catch (e) { this.onInfo({ error: e }); }
      }
      await new Promise(r => setTimeout(r, 40));
    }
  }
  stopStream() { if (this.stream) { this.stream.getTracks().forEach(t => t.stop()); this.stream = null; } try { this.video.srcObject = null; } catch {} }
  stop() { this.running = false; this.stopped = true; this.stopStream(); }
}

/** QR-Inhalt aus einer Bilddatei (Fallback ohne Live-Kamera, z. B. Foto). */
export async function decodeFile(file) {
  const dec = await loadDecoder();
  const res = await dec.readBarcodes(file, { formats: ['QRCode'], tryHarder: true, maxNumberOfSymbols: 4 });
  return res.filter(r => r.isValid).map(r => r.text);
}
