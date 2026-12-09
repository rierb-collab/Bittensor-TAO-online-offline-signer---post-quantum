// Offline-Einzeldatei: QR-Leser (WebAssembly) eingebettet statt nachgeladen.
import wasm from '../node_modules/zxing-wasm/dist/reader/zxing_reader.wasm';
globalThis.__KW_ZXING_WASM__ = wasm;
import('./offline.js');
