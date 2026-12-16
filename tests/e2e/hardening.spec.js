/**
 * Security hardening: the page being warned about is hostile and runs its
 * own script. These tests act as that page (page.evaluate runs in the page's
 * main world) and check it cannot defeat the warnings.
 */
import { test, expect } from './fixtures.js';

test.describe.configure({ mode: 'serial' });

test('right-clicking a high-risk link does not open the interstitial', async ({ context, fixtureServer, extensionId }) => {
  void extensionId;
  const page = await context.newPage();
  await page.goto(fixtureServer.url('webmail.test', 'typosquat-links.html'));
  await expect(page.locator('#typo')).toHaveAttribute('data-link-shield', /high|critical/);
  await page.locator('#typo').click({ button: 'right' });
  await page.waitForTimeout(300);
  await expect(page.locator('#link-shield-host .ls-overlay')).toHaveCount(0);
  await page.keyboard.press('Escape');
  await page.close();
});

test('a script-triggered click on a high-risk link is still intercepted', async ({ context, fixtureServer }) => {
  const page = await context.newPage();
  await page.goto(fixtureServer.url('webmail.test', 'typosquat-links.html'));
  await expect(page.locator('#typo')).toHaveAttribute('data-link-shield', /high|critical/);
  const before = page.url();
  await page.evaluate(() => document.getElementById('typo').click());
  await expect(page.locator('#link-shield-host .ls-overlay')).toBeVisible();
  // The page cannot press "Proceed anyway" for the user.
  await page.evaluate(() => {
    const root = document.getElementById('link-shield-host').shadowRoot; // open only in the e2e build
    [...root.querySelectorAll('button')].find((b) => b.textContent.includes('Proceed')).click();
  });
  await page.waitForTimeout(300);
  await expect(page.locator('#link-shield-host .ls-overlay')).toBeVisible();
  expect(page.url()).toBe(before);
  await page.locator('#link-shield-host').getByRole('button', { name: /Go back/ }).click();
  await page.close();
});

test('the page cannot dismiss or remove the phishing banner', async ({ context, fixtureServer }) => {
  const page = await context.newPage();
  await page.goto(fixtureServer.url('account-verify.test', 'credential-form.html'));
  const banner = page.locator('#link-shield-host .ls-banner');
  await expect(banner).toBeVisible();

  // Synthetic click on "Dismiss" from page script: ignored (not a trusted event).
  await page.evaluate(() => {
    const root = document.getElementById('link-shield-host').shadowRoot;
    [...root.querySelectorAll('button')].find((b) => b.textContent === 'Dismiss').click();
  });
  await page.waitForTimeout(200);
  await expect(banner).toBeVisible();

  // Removing the host element: it is re-attached.
  await page.evaluate(() => document.getElementById('link-shield-host').remove());
  await expect(banner).toBeVisible();

  // A real user click still works.
  await banner.getByRole('button', { name: 'Dismiss' }).click();
  await expect(banner).toHaveCount(0);
  await page.close();
});

test('the warning page rejects crafted addresses', async ({ context, extensionId }) => {
  const base = `chrome-extension://${extensionId}/warning/warning.html`;
  const page = await context.newPage();

  await page.goto(`${base}#u=javascript:alert(document.domain)`);
  await expect(page.locator('#btn-proceed')).toBeDisabled();
  await expect(page.locator('#blocked-url')).toHaveText('unknown');

  await page.goto(`${base}#u=${encodeURIComponent('https://not-listed.test/')}`);
  await page.reload();
  await expect(page.locator('#matched')).toContainText('not on your threat list');

  // Even called directly, the background refuses to create allow rules for
  // addresses that are not blocked, or that have no host at all.
  const results = await page.evaluate(async () => Promise.all([
    chrome.runtime.sendMessage({ type: 'ls:allow-blocked-once', url: 'javascript:alert(1)' }),
    chrome.runtime.sendMessage({ type: 'ls:allow-blocked-once', url: 'https://not-listed.test/' }),
  ]));
  expect(results.map((r) => r.ok)).toEqual([false, false]);
  const [worker] = context.serviceWorkers();
  const allowRules = await worker.evaluate(async () => (await chrome.declarativeNetRequest.getDynamicRules()).filter((r) => r.action.type === 'allow'));
  expect(allowRules).toEqual([]);
  await page.close();
});

test('the warning page refuses to run inside a frame', async ({ context, fixtureServer, extensionId }) => {
  const page = await context.newPage();
  await page.goto(fixtureServer.url('clickjack.test', 'clean.html'));
  await page.evaluate((src) => {
    const f = document.createElement('iframe');
    f.id = 'frame';
    f.src = src;
    document.body.append(f);
  }, `chrome-extension://${extensionId}/warning/warning.html#u=${encodeURIComponent('https://blocked.test/')}`);
  const frame = page.frameLocator('#frame');
  await expect(frame.locator('body')).toContainText('cannot be shown inside a frame');
  await expect(frame.locator('#btn-proceed')).toHaveCount(0);
  await page.close();
});
