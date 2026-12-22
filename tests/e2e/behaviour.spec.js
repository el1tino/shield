/**
 * Behaviour that only shows in a real browser: which pages stay quiet, what
 * "paused", "dismissed" and "proceed" really do, and whether a blocked site
 * can be opened by writing its address another way.
 */
import { test, expect } from './fixtures.js';

const banner = (page) => page.locator('#link-shield-host .ls-banner');
const overlay = (page) => page.locator('#link-shield-host .ls-overlay');
const settle = (page) => page.waitForTimeout(1200);

/** An extension page, used to talk to the background the way the popup does. */
async function openAdmin(context, extensionId) {
  const page = await context.newPage();
  await page.goto(`chrome-extension://${extensionId}/options/options.html`);
  return { page, send: (msg) => page.evaluate((m) => chrome.runtime.sendMessage(m), msg) };
}

const LOGIN = '<form action="/login" method="post"><input type="password" name="p"></form>';
const GIF = 'data:image/gif;base64,R0lGODlhAQABAAAAACw=';

/** Serve HTML over https without a certificate or a network request. */
async function serve(page, host, html) {
  await page.route(`https://${host}/**`, (r) => (r.request().resourceType() === 'document'
    ? r.fulfill({ contentType: 'text/html', body: `<!doctype html><title>Log in</title>${html}` })
    : r.fulfill({ status: 404, body: '' })));
  await page.goto(`https://${host}/login`);
}

test.describe('sign-in pages', () => {
  const ordinary = {
    'Google button after the form': `<h1>Welcome back</h1>${LOGIN}<button><img src="/google-logo.svg" alt="Google"> Sign in with Google</button>`,
    'Google button before the form': `<h1>Welcome back</h1><div class="google-btn"><img src="/google-logo.svg" alt="Google"></div>${LOGIN}`,
    'Google sign-in as a link': `<h1>Welcome back</h1><a href="/auth/google"><img src="/google-logo.svg" alt="Google"></a>${LOGIN}`,
    'Facebook icon in the header': `<header><a href="https://www.facebook.com/bakery"><svg aria-label="Facebook"></svg></a></header><h1>Welcome back</h1>${LOGIN}`,
    'Facebook icon in the footer': `<h1>Welcome back</h1>${LOGIN}<footer><svg aria-label="Facebook"></svg></footer>`,
    'PayPal logo at checkout': `<h1>Checkout</h1>${LOGIN}<img class="logo" src="${GIF}" alt="PayPal">`,
    'PayPal radio option': `<h1>Checkout</h1><label><input type="radio"><img class="logo" src="${GIF}" alt="PayPal"></label>${LOGIN}`,
  };
  test('of ordinary sites stay quiet', async ({ context, extensionId }) => {
    void extensionId;
    await Promise.all(Object.entries(ordinary).map(async ([name, html], i) => {
      const page = await context.newPage();
      await serve(page, `bakery${i}.test`, html);
      await settle(page);
      await expect(banner(page), name).toHaveCount(0);
      await page.close();
    }));
  });

  const fakes = {
    'plain logo': `<img class="logo" src="${GIF}" alt="PayPal">${LOGIN}`,
    'logo linking home': `<header><a href="/"><img src="${GIF}" alt="PayPal"></a></header>${LOGIN}`,
    'logo linking to the real site': `<a href="https://www.paypal.com/us/home"><img class="logo" src="${GIF}" alt="PayPal"></a>${LOGIN}`,
    'everything inside a wrapper with a suspicious class name': `<div class="sso checkout"><img class="logo" src="${GIF}" alt="PayPal">${LOGIN}</div>`,
    'decoy password field first': `<input type="password" hidden><img class="logo" src="${GIF}" alt="PayPal">${LOGIN}`,
  };
  test('that imitate a company get the banner', async ({ context }) => {
    await Promise.all(Object.entries(fakes).map(async ([name, html], i) => {
      const page = await context.newPage();
      await serve(page, `fake${i}.test`, html);
      await expect(banner(page), name).toContainText('may be pretending to be PayPal');
      await page.close();
    }));
  });
});

test('a paused site stays quiet when the page changes, and the popup says so', async ({ context, fixtureServer, extensionId }) => {
  const admin = await openAdmin(context, extensionId);
  await admin.send({ type: 'ls:set-site-enabled', hostname: 'paused.test', enabled: false });
  const page = await context.newPage();
  await page.goto(fixtureServer.url('paused.test', 'clean.html'));
  await settle(page);
  await page.evaluate(() => {
    document.body.insertAdjacentHTML('beforeend', '<a id="dyn" href="https://paypa1-login.top/">x</a><form action="https://collect.evil.test/"><input type="password"></form>');
    history.pushState({}, '', '/step2');
  });
  await page.waitForTimeout(2200);
  await expect(page.locator('#dyn')).not.toHaveAttribute('data-link-shield', /.+/);
  await expect(banner(page)).toHaveCount(0);
  const tabId = await admin.page.evaluate(async () => (await chrome.tabs.query({ url: '*://paused.test/*' }))[0].id);
  const res = await admin.send({ type: 'ls:get-tab-state', tabId, hostname: 'paused.test' });
  expect(res.siteEnabled).toBe(false);
  expect(res.state.enabled).toBe(false);

  // Resuming scans what is there now.
  await admin.send({ type: 'ls:set-site-enabled', hostname: 'paused.test', enabled: true });
  await expect(page.locator('#dyn')).toHaveAttribute('data-link-shield', /high|critical/);
  await expect(banner(page)).toBeVisible();
  await Promise.all([page.close(), admin.page.close()]);
});

test('a dismissed banner stays away on the same page but returns on a new one', async ({ context, fixtureServer }) => {
  const page = await context.newPage();
  await page.goto(fixtureServer.url('dismiss.test', 'credential-form.html'));
  await banner(page).getByRole('button', { name: 'Dismiss' }).click();
  await page.evaluate(() => { location.hash = 'section-2'; });
  await settle(page);
  await expect(banner(page)).toHaveCount(0);
  await page.evaluate(() => { location.hash = '#/next-step'; });
  await expect(banner(page)).toBeVisible();
  await page.close();
});

test('SVG links, image maps and own redirectors get the same protection as links', async ({ context, fixtureServer }) => {
  const page = await context.newPage();
  const opened = [];
  await page.route('https://paypa1-login.top/**', (r) => { opened.push(r.request().url()); return r.abort(); });
  await page.goto(fixtureServer.url('social.test', 'link-shapes.html'));
  await expect(page.locator('#own-redirector')).toHaveAttribute('data-link-shield', /high|critical/);
  await expect(page.locator('#own-redirector-fine')).not.toHaveAttribute('data-link-shield', /.+/);
  for (const click of [
    () => page.locator('#svg rect').click(), () => page.locator('#xlink rect').click(), () => page.locator('#map-image').click({ position: { x: 40, y: 20 }, force: true }),
  ]) {
    await click();
    await expect(overlay(page)).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(overlay(page)).toHaveCount(0);
  }
  expect(opened).toEqual([]);
  await page.close();
});

test('a blocked site cannot be opened by writing its address another way', async ({ context, fixtureServer, extensionId }) => {
  const admin = await openAdmin(context, extensionId);
  // The Add form with "Domain" chosen and a full address pasted.
  const tl = await context.newPage();
  await tl.goto(`chrome-extension://${extensionId}/threatlist/threatlist.html`);
  await tl.fill('#add-value', 'http://listed.test/some/page');
  await tl.selectOption('#add-type', 'domain');
  await tl.click('#add-form button[type="submit"]');
  await expect(tl.locator('#entries tbody .value')).toHaveText('listed.test');
  await admin.send({ type: 'ls:set-whitelist', whitelist: ['good.listed.test'] });

  const { port } = fixtureServer;
  const lands = async (url) => {
    const page = await context.newPage();
    await page.goto(url).catch(() => {}); // the redirect interrupts the navigation
    await page.waitForLoadState();
    const at = page.url();
    await page.close();
    return at.startsWith('chrome-extension://') ? 'blocked' : 'opened';
  };
  expect(await lands(`http://listed.test:${port}/clean.html`)).toBe('blocked');
  expect(await lands(`http://sub.listed.test:${port}/clean.html`)).toBe('blocked');
  expect(await lands(`http://listed.test.:${port}/clean.html`)).toBe('blocked');
  expect(await lands(`http://paypal.com@listed.test:${port}/clean.html`)).toBe('blocked');
  expect(await lands(`http://notlisted.test:${port}/clean.html`)).toBe('opened');
  expect(await lands(`http://good.listed.test:${port}/clean.html`)).toBe('opened'); // trusted exception
  await Promise.all([tl.close(), admin.page.close()]);
});

test('"Proceed anyway" on a blocked link opens it without a second warning', async ({ context, fixtureServer, extensionId }) => {
  const admin = await openAdmin(context, extensionId);
  await admin.send({ type: 'ls:tl-add', entries: [{ value: 'proceed.test', type: 'domain' }] });
  const page = await context.newPage();
  await page.goto(fixtureServer.url('inbox.test', 'clean.html'));
  await page.evaluate((href) => { const a = document.createElement('a'); a.id = 'listed'; a.href = href; a.textContent = 'open'; document.body.prepend(a); }, fixtureServer.url('proceed.test', 'clean.html'));
  await expect(page.locator('#listed')).toHaveAttribute('data-link-shield-source', 'threat-list');
  await page.locator('#listed').click();
  await overlay(page).getByRole('button', { name: 'Proceed anyway' }).click();
  await expect(page).toHaveURL(fixtureServer.url('proceed.test', 'clean.html'));
  await expect(banner(page)).toContainText('on your threat list');
  await expect(banner(page).getByRole('button', { name: 'This site is safe' })).toHaveCount(0);
  await Promise.all([page.close(), admin.page.close()]);
});

test('badge and popup keep their findings after Back and after the page changes its address', async ({ context, fixtureServer, extensionId }) => {
  const admin = await openAdmin(context, extensionId);
  const [worker] = context.serviceWorkers();
  const page = await context.newPage();
  await page.goto(fixtureServer.url('goback.test', 'credential-form.html'));
  await expect(banner(page)).toBeVisible();
  const tabId = await admin.page.evaluate(async () => (await chrome.tabs.query({ url: '*://goback.test/*' }))[0].id);
  const known = async () => ({
    page: Boolean((await admin.send({ type: 'ls:get-tab-state', tabId, hostname: 'goback.test' })).state?.page?.flagged),
    badge: await worker.evaluate((id) => chrome.action.getBadgeText({ tabId: id }), tabId),
  });
  const FLAGGED = { page: true, badge: '1' };
  await expect.poll(known).toEqual(FLAGGED);

  await page.evaluate(() => history.pushState({}, '', '/step-2'));
  await page.waitForTimeout(500);
  await expect.poll(known).toEqual(FLAGGED);

  await page.evaluate(() => addEventListener('pageshow', (e) => { document.title = e.persisted ? 'restored' : 'reloaded'; }));
  await page.goto(fixtureServer.url('elsewhere.test', 'clean.html'));
  await expect.poll(known).toEqual({ page: false, badge: '' });
  await page.evaluate(() => { setTimeout(() => history.back(), 0); });
  await expect.poll(async () => (await admin.page.evaluate((id) => chrome.tabs.get(id), tabId)).title).toBe('restored'); // really from the cache
  await page.waitForTimeout(500);
  await expect.poll(known).toEqual(FLAGGED);
  await Promise.all([page.close().catch(() => {}), admin.page.close()]);
});

test('"This site is safe" asks once more, then silences the site', async ({ context, fixtureServer, extensionId }) => {
  const admin = await openAdmin(context, extensionId);
  const page = await context.newPage();
  await page.goto(fixtureServer.url('www.myclub.test', 'credential-form.html'));
  await banner(page).getByRole('button', { name: 'This site is safe' }).click();
  await expect(banner(page)).toContainText('Never do it because the page, an e-mail or a caller told you to');
  expect(await admin.send({ type: 'ls:get-whitelist' })).not.toContain('myclub.test');
  await banner(page).getByRole('button', { name: 'Keep the warning' }).click();
  await expect(banner(page)).toBeVisible();
  // Page script cannot press the buttons.
  await page.evaluate(() => {
    for (const b of document.getElementById('link-shield-host').shadowRoot.querySelectorAll('button')) if (/safe|trust/i.test(b.textContent)) b.click();
  });
  await page.waitForTimeout(300);
  expect(await admin.send({ type: 'ls:get-whitelist' })).not.toContain('myclub.test');

  await banner(page).getByRole('button', { name: 'This site is safe' }).click();
  await banner(page).getByRole('button', { name: 'Yes, trust this site' }).click();
  await expect.poll(() => admin.send({ type: 'ls:get-whitelist' })).toContain('myclub.test');
  await page.reload();
  await settle(page);
  await expect(banner(page)).toHaveCount(0);
  await Promise.all([page.close(), admin.page.close()]);
});

test('simultaneous changes are all kept, in one block rule', async ({ context, extensionId }) => {
  const admin = await openAdmin(context, extensionId);
  await admin.page.evaluate(() => Promise.all(Array.from({ length: 6 }, (_, i) => [
    chrome.runtime.sendMessage({ type: 'ls:trust-site', hostname: `trusted${i}.test` }),
    chrome.runtime.sendMessage({ type: 'ls:tl-add', entries: [{ value: `race${i}.test`, type: 'domain' }] }),
  ]).flat()));
  const trusted = await admin.send({ type: 'ls:get-whitelist' });
  expect(trusted.filter((d) => d.startsWith('trusted'))).toHaveLength(6);
  const rules = await context.serviceWorkers()[0].evaluate(() => chrome.declarativeNetRequest.getDynamicRules());
  const blocks = rules.filter((r) => r.action.type === 'redirect');
  expect(blocks).toHaveLength(1);
  expect(blocks[0].condition.requestDomains.filter((d) => d.startsWith('race'))).toHaveLength(6);
  await admin.page.close();
});

test('installing opens the welcome page; turning protection on scans open tabs', async ({ context, fixtureServer, extensionId }) => {
  const url = `chrome-extension://${extensionId}/welcome/welcome.html`;
  await expect.poll(() => context.pages().filter((p) => p.url() === url).length).toBe(1);
  // The e2e build has access from the start, so the page reports that.
  await expect(context.pages().find((p) => p.url() === url).getByRole('heading', { name: 'You are protected' })).toBeVisible();

  // Without access it asks, and explains a refusal.
  const page = await context.newPage();
  await page.addInitScript(() => { chrome.permissions.contains = async () => false; chrome.permissions.request = async () => false; });
  await page.goto(url);
  await page.getByRole('button', { name: 'Turn on protection' }).click();
  await expect(page.getByRole('alert')).toContainText('Protection is still off');
  await page.close();

  // A tab opened before protection was on gets scanned once access is granted.
  const [worker] = context.serviceWorkers();
  await worker.evaluate(() => chrome.scripting.unregisterContentScripts());
  const open = await context.newPage();
  await open.goto(fixtureServer.url('already-open.test', 'credential-form.html'));
  await settle(open);
  await expect(banner(open)).toHaveCount(0);
  await worker.evaluate(() => chrome.permissions.onAdded.dispatch({ origins: ['<all_urls>'], permissions: [] }));
  await expect(banner(open)).toBeVisible();
  expect(await worker.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts()).length)).toBe(1);
  await open.close();
});
