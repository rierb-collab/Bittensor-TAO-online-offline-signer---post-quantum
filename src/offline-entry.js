// Offline-Einzeldatei: QR-Leser (WebAssembly) eingebettet statt nachgeladen.
import wasm from '../node_modules/zxing-wasm/dist/reader/zxing_reader.wasm';
globalThis.__KW_ZXING_WASM__ = wasm;
import('./offline.js');

// Nur in der App-Variante (dist/app, mit Manifest): Service Worker anmelden, damit die App nach der
// Installation über USB ohne Server und ohne Internet startet. Die Einzeldatei hat kein Manifest.
if (document.querySelector('link[rel="manifest"]') && 'serviceWorker' in navigator) {
  navigator.serviceWorker.register('./sw.js').catch(() => { /* ohne SW läuft die Seite trotzdem */ });
}
