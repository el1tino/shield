/**
 * Playwright fixtures: a persistent Chromium context with the built extension
 * loaded, the extension id, and a local HTTP server for fixture pages.
 *
 * Fixture pages are served under *.test hostnames (mapped to 127.0.0.1 via
 * --host-resolver-rules) so URLs look like real sites rather than localhost,
 * which the engine deliberately treats as trusted dev infrastructure.
 */
import { test as base, chromium } from '@playwright/test';
import http from 'node:http';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
export const EXTENSION_DIR = path.resolve(here, '../../dist/chrome-e2e');
const FIXTURE_DIR = path.join(here, 'fixtures');

async function startFixtureServer() {
  const server = http.createServer(async (req, res) => {
    const file = path.join(FIXTURE_DIR, decodeURIComponent(new URL(req.url, 'http://x').pathname.replace(/^\/+/, '') || 'clean.html'));
    try {
      const body = await fs.readFile(file);
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      res.end(body);
    } catch {
      res.writeHead(404); res.end('not found');
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { server, port: server.address().port };
}

export const test = base.extend({
  // eslint-disable-next-line no-empty-pattern
  fixtureServer: [async ({}, use) => {
    const { server, port } = await startFixtureServer();
    await use({ port, url: (host, file) => `http://${host}:${port}/${file}` });
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
  }, { scope: 'worker' }],

  // Worker-scoped browser context with the extension loaded. The built-in
  // `context` fixture is test-scoped, so we alias it below.
  // eslint-disable-next-line no-empty-pattern
  extContext: [async ({}, use) => {
    const launch = {
      headless: true,
      // Playwright turns the back/forward cache off; real browsers have it on.
      ignoreDefaultArgs: ['--disable-back-forward-cache'],
      args: [
        `--disable-extensions-except=${EXTENSION_DIR}`,
        `--load-extension=${EXTENSION_DIR}`,
        // Microsoft's sign-in CDN is referenced by the AitM fixture; keep tests offline.
        '--host-resolver-rules=MAP *.test 127.0.0.1, MAP *.test. 127.0.0.1, MAP aadcdn.msftauth.net 127.0.0.1',
      ],
    };
    // CHROMIUM_PATH lets a preinstalled browser be used; otherwise Playwright's
    // own Chromium ("channel: chromium" = new headless, which supports extensions).
    if (process.env.CHROMIUM_PATH) {
      launch.executablePath = process.env.CHROMIUM_PATH;
      launch.args.push('--headless=new');
    } else {
      launch.channel = 'chromium';
    }
    const context = await chromium.launchPersistentContext('', launch);
    await use(context);
    await context.close();
  }, { scope: 'worker' }],

  context: async ({ extContext }, use) => { await use(extContext); },

  extensionId: [async ({ extContext }, use) => {
    let [worker] = extContext.serviceWorkers();
    if (!worker) worker = await extContext.waitForEvent('serviceworker');
    // Give onInstalled time to register the content script.
    await new Promise((r) => setTimeout(r, 800));
    await use(worker.url().split('/')[2]);
  }, { scope: 'worker' }],
});

export const expect = base.expect;
