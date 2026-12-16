/**
 * Alert sound: a phishing page triggers one synthesised tone (played by the
 * Chrome offscreen document), rescans do not repeat it, and the Options
 * switch silences it. The e2e build exposes the last alert on the worker.
 */
import { test, expect } from './fixtures.js';

test.describe.configure({ mode: 'serial' });

async function worker(context) {
  const [w] = context.serviceWorkers();
  return w || context.waitForEvent('serviceworker');
}

async function setSound(sw, patch) {
  await sw.evaluate(async (p) => {
    const { settings = {} } = await chrome.storage.local.get('settings');
    await chrome.storage.local.set({ settings: { ...settings, ...p } });
  }, patch);
}

test('a phishing page plays the alert tone once', async ({ context, fixtureServer, extensionId }) => {
  void extensionId;
  const sw = await worker(context);
  await setSound(sw, { soundEnabled: true, soundLevel: 'high' });
  await sw.evaluate(() => globalThis.__resetAlertGate());

  const page = await context.newPage();
  await page.goto(fixtureServer.url('sound-check.test', 'credential-form.html'));
  await expect(page.locator('#link-shield-host .ls-banner')).toBeVisible();

  await expect.poll(() => sw.evaluate(() => globalThis.__lastAlert?.key || ''), { timeout: 10_000 }).toMatch(/^page\|http:\/\/sound-check\.test/);
  const alert = await sw.evaluate(() => globalThis.__lastAlert);
  expect(alert.level).toBe('critical');
  // The offscreen document answered: Web Audio scheduled the critical tone.
  expect(alert.result).toMatchObject({ ok: true });
  expect(alert.result.ms).toBeGreaterThan(300);
  const offscreen = await sw.evaluate(async () => (await chrome.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'] })).length);
  expect(offscreen).toBe(1);

  // A rescan of the same page (e.g. SPA mutation) must not beep again.
  await sw.evaluate(() => { globalThis.__lastAlert = undefined; });
  await page.reload();
  await expect(page.locator('#link-shield-host .ls-banner')).toBeVisible();
  await page.waitForTimeout(1500);
  expect(await sw.evaluate(() => globalThis.__lastAlert)).toBeUndefined();
  await page.close();
});

test('turning the sound off in Options silences alerts', async ({ context, fixtureServer }) => {
  const sw = await worker(context);
  await setSound(sw, { soundEnabled: false });
  await sw.evaluate(() => globalThis.__resetAlertGate());

  const page = await context.newPage();
  await page.goto(fixtureServer.url('sound-muted.test', 'credential-form.html'));
  await expect(page.locator('#link-shield-host .ls-banner')).toBeVisible();
  await page.waitForTimeout(1500);
  expect(await sw.evaluate(() => globalThis.__lastAlert)).toBeUndefined();
  await page.close();
  await setSound(sw, { soundEnabled: true });
});

test('Options page exposes the sound controls', async ({ context, extensionId }) => {
  const page = await context.newPage();
  await page.goto(`chrome-extension://${extensionId}/options/options.html`);
  await expect(page.locator('#soundEnabled')).toBeChecked();
  await expect(page.locator('#soundLevel')).toHaveValue('high');
  await page.locator('#soundEnabled').uncheck();
  await expect(page.locator('#soundLevel')).toBeDisabled();
  await expect(page.locator('#btn-test-sound')).toBeDisabled();
  await expect(page.locator('#save-status')).toHaveText('Unsaved changes');
  await page.locator('#soundEnabled').check();
  await page.locator('#btn-save').click();
  await expect(page.locator('#save-status')).toHaveText('Saved.');
  await page.close();
});
