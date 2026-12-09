// Baut zwei eigenständige HTML-Dateien (alles eingebettet, kein Nachladen):
//   dist/tao-signer-offline.html – für das Offline-Gerät. CSP connect-src 'none': kann technisch keine Verbindung aufbauen.
//   dist/tao-signer-online.html  – für das Online-Gerät. Verbindet sich nur mit den Bittensor-Knoten (wss).
// Dazu dist/SHA256SUMS.txt zum Prüfen der Dateien.
import { build } from 'esbuild';
import { readFileSync, writeFileSync, mkdirSync, copyFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const css = readFileSync('public/styles.css', 'utf8');
const sha = s => "'sha256-" + createHash('sha256').update(s, 'utf8').digest('base64') + "'";
const RPCS = ['wss://entrypoint-finney.opentensor.ai', 'wss://lite.chain.opentensor.ai'];

async function bundle(entry) {
  const r = await build({
    entryPoints: [entry], bundle: true, minify: true, format: 'iife', target: 'es2020', platform: 'browser',
    write: false, legalComments: 'none', logLevel: 'error',
    loader: { '.bin': 'binary', '.wasm': 'binary' },
    define: { 'process.env.NODE_ENV': '"production"', global: 'globalThis', __APP_VERSION__: JSON.stringify(pkg.version), 'import.meta.url': '"file:///tao-signer"' },
    inject: ['src/lib/shims/buffer.js'],
  });
  // In einem <script>-Block darf „</script“ nicht vorkommen
  return r.outputFiles[0].text.replace(/<\/script/gi, '<\/script').replace(/<!--/g, '<\!--');
}

mkdirSync('dist', { recursive: true });
const sums = [];
for (const [kind, connect] of [['offline', "'none'"], ['online', RPCS.join(' ')]]) {
  const js = await bundle(`src/${kind}-entry.js`);
  const csp = `default-src 'none'; script-src ${sha(js)} 'wasm-unsafe-eval'; style-src ${sha(css)}; img-src data: blob:; media-src blob: mediastream:; connect-src ${connect}; worker-src 'none'; base-uri 'none'; form-action 'none'`;
  const tpl = readFileSync(`public/${kind}.html`, 'utf8');
  const html = tpl.replace('__CSP__', () => csp).replace('__CSS__', () => css).replace('__JS__', () => js)
    .replace(/<title>([^<]*)<\/title>/, (_, t) => `<title>${t} ${pkg.version}</title>`);
  const out = `dist/tao-signer-${kind}.html`;
  writeFileSync(out, html);
  const sum = createHash('sha256').update(html, 'utf8').digest('hex');
  sums.push(`${sum}  tao-signer-${kind}.html`);
  console.log(out, (html.length / 1024 / 1024).toFixed(2), 'MB', sum);
}
// App-Variante des Offline-Signierers (dist/app/): gleiche Seite plus Manifest und Service Worker.
// Wird einmal per USB von http://localhost installiert (siehe handy-installieren.ps1) – nur dort
// bekommt Chrome auf Android Zugriff auf die Kamera. Danach läuft sie ohne Server und ohne Internet.
{
  const js = await bundle('src/offline-entry.js');
  const csp = `default-src 'none'; script-src ${sha(js)} 'wasm-unsafe-eval'; style-src ${sha(css)}; img-src 'self' data: blob:; media-src blob: mediastream:; connect-src 'none'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'`;
  const tpl = readFileSync('public/offline.html', 'utf8')
    .replace('<title>', '<link rel="manifest" href="manifest.webmanifest">\n<link rel="icon" href="icon-192.png">\n<meta name="theme-color" content="#12161f">\n<title>');
  const html = tpl.replace('__CSP__', () => csp).replace('__CSS__', () => css).replace('__JS__', () => js)
    .replace(/<title>([^<]*)<\/title>/, (_, t) => `<title>${t} ${pkg.version}</title>`);
  mkdirSync('dist/app', { recursive: true });
  writeFileSync('dist/app/index.html', html);
  writeFileSync('dist/app/sw.js', readFileSync('public/app/sw.js', 'utf8').replace('__VERSION__', pkg.version));
  for (const f of ['manifest.webmanifest', 'icon-192.png', 'icon-512.png']) copyFileSync(`public/app/${f}`, `dist/app/${f}`);
  console.log('dist/app/ (App-Variante für die USB-Installation)');
}
writeFileSync('dist/SHA256SUMS.txt', sums.join('\n') + `\n# Version ${pkg.version}\n`);
