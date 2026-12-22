#!/usr/bin/env node
/**
 * Captures the README screenshots from the e2e build + fixture pages.
 *   npm run build:e2e && node scripts/screenshots.mjs
 * Set CHROMIUM_PATH to use a preinstalled Chromium.
 */
import { chromium } from '@playwright/test';
import http from 'node:http';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ext = path.join(root, 'dist/chrome-e2e');
const fixtures = path.join(root, 'tests/e2e/fixtures');
const out = path.join(root, 'docs/screenshots');
await fs.mkdir(out, { recursive: true });

const server = http.createServer(async (req, res) => {
  try {
    const body = await fs.readFile(path.join(fixtures, req.url.split('?')[0].slice(1) || 'clean.html'));
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(body);
  } catch { res.writeHead(404); res.end(); }
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const port = server.address().port;

const launch = { headless: true, args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, '--host-resolver-rules=MAP *.test 127.0.0.1'] };
if (process.env.CHROMIUM_PATH) { launch.executablePath = process.env.CHROMIUM_PATH; launch.args.push('--headless=new'); } else launch.channel = 'chromium';

for (const scheme of ['light', 'dark']) {
  const ctx = await chromium.launchPersistentContext('', { ...launch, colorScheme: scheme, viewport: { width: 1280, height: 860 } });
  let [worker] = ctx.serviceWorkers();
  if (!worker) worker = await ctx.waitForEvent('serviceworker');
  await new Promise((r) => setTimeout(r, 800));
  const id = worker.url().split('/')[2];

  // Seed the threat list so every source shows up in the dashboard.
  const tl = await ctx.newPage();
  await tl.goto(`chrome-extension://${id}/threatlist/threatlist.html`);
  await tl.fill('#import-text', 'blocked.test,phishing,seen in ticket 1042\nhttps://evil-collector.example/steal.php,phishing,kit collector\n@invoice-spam.example,spam,fake invoices');
  await tl.click('#btn-import');
  await tl.waitForTimeout(500);

  const mail = await ctx.newPage();
  await mail.goto(`http://webmail.test:${port}/typosquat-links.html`);
  await mail.waitForSelector('#late[data-link-shield]');
  await mail.evaluate(() => {
    const li = document.createElement('li');
    const a = document.createElement('a');
    a.href = 'http://blocked.test/invoice';
    a.textContent = 'Open invoice (threat-listed domain)';
    li.append(a);
    document.querySelector('ul').append(li);
  });
  await mail.waitForTimeout(800);
  await mail.locator('#homograph + .ls-badge').hover();
  await mail.waitForTimeout(200);
  if (scheme === 'light') await mail.screenshot({ path: path.join(out, 'badges-tooltip.png') });
  await mail.locator('#typo').click();
  await mail.waitForSelector('.ls-overlay');
  if (scheme === 'light') await mail.screenshot({ path: path.join(out, 'interstitial.png') });

  const phish = await ctx.newPage();
  await phish.goto(`http://account-verify.test:${port}/credential-form.html`);
  await phish.waitForSelector('.ls-banner');
  await phish.getByRole('button', { name: 'Why?' }).click();
  await phish.waitForTimeout(700);
  if (scheme === 'light') await phish.screenshot({ path: path.join(out, 'page-banner.png') });

  // Popup, pointed at the phishing tab. A real popup reads the active tab;
  // opened as a page it would see itself, so tabs.query is stubbed to the tab.
  const tabId = await worker.evaluate(async () => (await chrome.tabs.query({ url: '*://account-verify.test/*' }))[0]?.id);
  const pop = await ctx.newPage();
  await pop.setViewportSize({ width: 380, height: 600 });
  await pop.addInitScript((tid) => {
    chrome.tabs.query = (_q, cb) => { const p = chrome.tabs.get(tid).then((t) => [t]); if (cb) { p.then(cb); return undefined; } return p; };
  }, tabId);
  await pop.goto(`chrome-extension://${id}/popup/popup.html`);
  await pop.waitForTimeout(800);
  await pop.screenshot({ path: path.join(out, `popup-${scheme}.png`), fullPage: true });
  await pop.close();

  const blocked = await ctx.newPage();
  await blocked.goto(`http://blocked.test:${port}/blocked.html`).catch(() => {});
  await blocked.waitForTimeout(500);
  if (scheme === 'light') await blocked.screenshot({ path: path.join(out, 'warning-page.png') });

  // First-run page as a new user sees it (the e2e build already has access, so pretend it does not).
  const welcome = await ctx.newPage();
  await welcome.addInitScript(() => { chrome.permissions.contains = async () => false; });
  await welcome.goto(`chrome-extension://${id}/welcome/welcome.html`);
  await welcome.waitForTimeout(300);
  if (scheme === 'light') await welcome.screenshot({ path: path.join(out, 'welcome.png') });

  const dash = await ctx.newPage();
  await dash.goto(`chrome-extension://${id}/dashboard/dashboard.html`);
  await dash.waitForTimeout(800);
  await dash.screenshot({ path: path.join(out, `dashboard-${scheme}.png`), fullPage: true });

  if (scheme === 'light') {
    await tl.reload();
    await tl.waitForTimeout(500);
    await tl.screenshot({ path: path.join(out, 'threat-list.png'), fullPage: true });
    const opt = await ctx.newPage();
    await opt.goto(`chrome-extension://${id}/options/options.html`);
    await opt.waitForTimeout(400);
    // Grow the viewport to the full page so the sticky save bar sits at the end, not mid-page.
    await opt.setViewportSize({ width: 1280, height: await opt.evaluate(() => document.documentElement.scrollHeight) });
    await opt.screenshot({ path: path.join(out, 'options.png') });
  }
  await ctx.close();
}
server.closeAllConnections();
server.close();
console.log('screenshots written to docs/screenshots');
