// Erzeugt die App-Icons (public/app/icon-192.png, icon-512.png) mit Chrome. Einmalig bzw. bei Änderung ausführen.
import puppeteer from 'puppeteer-core';
import { mkdirSync } from 'node:fs';

const CHROME = process.env.CHROME || 'C:/Program Files/Google/Chrome/Application/chrome.exe';
mkdirSync('public/app', { recursive: true });
const b = await puppeteer.launch({ executablePath: CHROME, headless: true });
const p = await b.newPage();
for (const size of [192, 512]) {
  await p.setViewport({ width: size, height: size });
  // Großzügiger Rand, damit das Icon auch als „maskable“ (rund beschnitten) passt
  await p.setContent(`<body style="margin:0;width:${size}px;height:${size}px;background:#12161f;display:flex;align-items:center;justify-content:center">
    <div style="width:62%;height:62%;border-radius:22%;background:#1f6feb;display:flex;align-items:center;justify-content:center;
      font:700 ${Math.round(size * 0.42)}px/1 Georgia,serif;color:#fff;padding-bottom:${Math.round(size * 0.04)}px;box-sizing:border-box">τ</div></body>`);
  await p.screenshot({ path: `public/app/icon-${size}.png` });
  console.log('public/app/icon-' + size + '.png');
}
await b.close();
