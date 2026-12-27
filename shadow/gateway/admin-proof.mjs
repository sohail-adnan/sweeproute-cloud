// Playwright admin proof: mobile/desktop x light/dark screenshots of
// shadow/src/admin.html, overflow + panel + console checks.
// Run: node shadow/gateway/admin-proof.mjs  (playwright-core resolved
// from node_modules, PLAYWRIGHT_CORE_PATH, or the local Playwright CLI tools)
// Uses playwright-core with the locally installed Chromium; no network.
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
let chromium;
try { ({ chromium } = require('playwright-core')); }
catch { ({ chromium } = require(process.env.PLAYWRIGHT_CORE_PATH ||
  `${process.env.HOME}/workspace/tools/playwright-cli/node_modules/playwright-core`)); }
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import fs from 'node:fs';

const here = path.dirname(fileURLToPath(import.meta.url));
const html = path.resolve(here, '../src/admin.html');
const outDir = path.join(here, 'proof');
fs.mkdirSync(outDir, { recursive: true });
const exe = process.env.PLAYWRIGHT_CHROMIUM ||
  path.join(process.env.HOME, '.cache/ms-playwright/chromium-1259/chrome-linux64/chrome');
const browser = await chromium.launch({ executablePath: exe, args: ['--no-sandbox'] });
const cases = [
  { name: 'mobile-light', width: 390, height: 844, scheme: 'light' },
  { name: 'mobile-dark', width: 390, height: 844, scheme: 'dark' },
  { name: 'desktop-light', width: 1280, height: 900, scheme: 'light' },
  { name: 'desktop-dark', width: 1280, height: 900, scheme: 'dark' },
];
const results = [];
for (const c of cases) {
  const page = await browser.newPage({ viewport: { width: c.width, height: c.height }, colorScheme: c.scheme });
  const errors = [];
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('pageerror', e => errors.push(String(e)));
  await page.goto('file://' + html);
  const check = await page.evaluate(() => {
    const text = document.body.innerText;
    return {
      title: document.title,
      panels: ['Sweep fee', 'Licence', 'Revocation: immediate or grace', 'Operators and scoped keys']
        .map(p => ({ panel: p, present: text.includes(p) })),
      graceText: text.includes('Grace revocation pauses at the signed effective time'),
      settleText: text.includes('Existing paid deposits settle in every licence state'),
      noTokenText: text.includes('No token is stored in this page'),
      horizontalOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
      bg: getComputedStyle(document.body).backgroundColor,
      disabledButtons: [...document.querySelectorAll('button')].every(b => b.disabled),
    };
  });
  const shot = path.join(outDir, `admin-${c.name}.png`);
  await page.screenshot({ path: shot, fullPage: true });
  const ok = check.panels.every(p => p.present) && check.graceText && check.settleText &&
    check.noTokenText && !check.horizontalOverflow && check.disabledButtons && errors.length === 0;
  results.push({ ...c, screenshot: path.basename(shot), consoleErrors: errors, ...check, ok });
  console.log(c.name, ok ? 'OK' : 'FAIL', JSON.stringify(check), 'errors=', errors);
  await page.close();
}
await browser.close();
fs.writeFileSync(path.join(outDir, 'results.json'), JSON.stringify(results, null, 2) + '\n');
if (!results.every(r => r.ok)) process.exit(1);
console.log('OK admin proof 4/4');
