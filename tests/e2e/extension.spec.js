import { test, expect } from './fixtures.js';

test.describe.configure({ mode: 'serial' });

test('clean page shows no badges and no banner', async ({ context, fixtureServer, extensionId }) => {
  void extensionId;
  const page = await context.newPage();
  await page.goto(fixtureServer.url('newsletter.test', 'clean.html'));
  await page.waitForTimeout(1500);
  await expect(page.locator('.ls-badge')).toHaveCount(0);
  await expect(page.locator('a[data-link-shield]')).toHaveCount(0);
  await expect(page.locator('#link-shield-host .ls-banner')).toHaveCount(0);
  await page.close();
});

test('typosquatted links get badges, tooltips and an interstitial', async ({ context, fixtureServer }) => {
  const page = await context.newPage();
  await page.goto(fixtureServer.url('webmail.test', 'typosquat-links.html'));

  await expect(page.locator('#typo[data-link-shield]')).toHaveAttribute('data-link-shield', /high|critical/);
  await expect(page.locator('#homograph[data-link-shield]')).toHaveAttribute('data-link-shield', /suspicious|high|critical/);
  await expect(page.locator('#ip[data-link-shield]')).toHaveAttribute('data-link-shield', 'suspicious');
  await expect(page.locator('#chain[data-link-shield]')).toHaveAttribute('data-link-shield', /high|critical/);
  await expect(page.locator('#mismatch[data-link-shield]')).toHaveAttribute('data-link-shield', /suspicious|high|critical/);
  await expect(page.locator('#at[data-link-shield]')).toHaveAttribute('data-link-shield', /suspicious|high|critical/);
  await expect(page.locator('#safe')).not.toHaveAttribute('data-link-shield', /.+/);
  // Dynamically inserted link (MutationObserver path)
  await expect(page.locator('#late[data-link-shield]')).toHaveAttribute('data-link-shield', /high|critical/);

  const badges = page.locator('.ls-badge');
  expect(await badges.count()).toBeGreaterThanOrEqual(7);

  // Tooltip shows the decoded homograph and the real punycode host.
  await page.locator('#homograph + .ls-badge').hover();
  const tooltip = page.locator('#link-shield-host .ls-tooltip');
  await expect(tooltip).toBeVisible();
  await expect(tooltip).toContainText('xn--');
  await expect(tooltip).toContainText('раypal.com');

  // Clicking a high-risk link is intercepted by the interstitial.
  const before = page.url();
  await page.locator('#typo').click();
  const overlay = page.locator('#link-shield-host .ls-overlay');
  await expect(overlay).toBeVisible();
  await expect(overlay).toContainText('paypa1.com');
  await expect(overlay).toContainText('Address imitates a well-known company');
  await overlay.getByRole('button', { name: /Go back/ }).click();
  await expect(overlay).toHaveCount(0);
  expect(page.url()).toBe(before);

  // The badge count on the toolbar reflects the flagged links.
  const [worker] = context.serviceWorkers();
  const badgeText = await worker.evaluate(async () => {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return chrome.action.getBadgeText({ tabId: tab.id });
  });
  expect(Number(badgeText)).toBeGreaterThanOrEqual(7);
  await page.close();
});

test('credential-harvesting page triggers the page-level banner', async ({ context, fixtureServer }) => {
  const page = await context.newPage();
  await page.goto(fixtureServer.url('account-verify.test', 'credential-form.html'));
  const banner = page.locator('#link-shield-host .ls-banner');
  await expect(banner).toBeVisible();
  await expect(banner).toHaveAttribute('data-level', 'critical');
  await expect(banner).toContainText('This page may be pretending to be PayPal');
  await banner.getByRole('button', { name: 'Why?' }).click();
  await expect(banner).toContainText('Sends your password to a different site');
  await expect(banner).toContainText('Presents itself as PayPal');
  await expect(banner).toContainText('Page blocks right-click');
  await expect(banner).toContainText('Password would be sent without encryption');
  await banner.getByRole('button', { name: 'Dismiss' }).click();
  await expect(banner).toHaveCount(0);
  await page.waitForTimeout(600); // let the debounced scan report reach the worker
  await page.close();
});

test('threat list entry redirects navigation to the warning page', async ({ context, fixtureServer, extensionId }) => {
  const tl = await context.newPage();
  await tl.goto(`chrome-extension://${extensionId}/threatlist/threatlist.html`);
  await tl.fill('#add-value', 'blocked.test');
  await tl.fill('#add-note', 'e2e fixture');
  await tl.click('#add-form button[type="submit"]');
  await expect(tl.locator('#entries tbody')).toContainText('blocked.test');
  await tl.waitForTimeout(500); // let declarativeNetRequest rules settle

  const page = await context.newPage();
  await page.goto(fixtureServer.url('blocked.test', 'blocked.html'));
  await expect(page).toHaveURL(new RegExp(`^chrome-extension://${extensionId}/warning/warning.html#u=`));
  await expect(page.locator('#blocked-url')).toContainText('blocked.test');
  await expect(page.locator('#matched')).toContainText('blocked.test');
  await expect(page.locator('#never')).toHaveCount(0);

  // Links to a threat-listed domain are flagged as threat-list hits in pages too.
  const mail = await context.newPage();
  await mail.setContent('<a id="tl" href="http://blocked.test/x">invoice</a>');
  // setContent uses about:blank; use a served page instead.
  await mail.goto(fixtureServer.url('webmail.test', 'typosquat-links.html'));
  await mail.evaluate(() => { const a = document.createElement('a'); a.id = 'tl'; a.href = 'http://blocked.test/x'; a.textContent = 'invoice'; document.body.append(a); });
  await expect(mail.locator('#tl')).toHaveAttribute('data-link-shield-source', 'threat-list');
  await Promise.all([tl.close(), page.close(), mail.close()]);
});

test('dashboard shows history and statistics from the scans above', async ({ context, extensionId }) => {
  const page = await context.newPage();
  await page.goto(`chrome-extension://${extensionId}/dashboard/dashboard.html`);
  await expect(page.locator('#t-flagged')).not.toHaveText('0');
  await expect(page.locator('#t-page')).not.toHaveText('0');
  await expect(page.locator('#t-threat')).not.toHaveText('0');
  await expect(page.locator('#history tbody tr').first()).toBeVisible();
  await page.fill('#q', 'paypa1');
  await expect(page.locator('#history tbody tr').first()).toContainText('paypa1.com');
  await page.selectOption('#f-source', 'page');
  await page.fill('#q', '');
  await expect(page.locator('#history tbody tr').first()).toContainText('page');
  await expect(page.locator('#trend svg')).toBeVisible();
  await expect(page.locator('#reasons svg')).toBeVisible();
  // No chart text is cut off, on a wide or a narrow window.
  for (const width of [1280, 420]) {
    await page.setViewportSize({ width, height: 900 });
    await page.reload();
    await expect(page.locator('#reasons svg text').first()).toBeVisible();
    expect(await page.evaluate(() => [...document.querySelectorAll('#trend svg text, #reasons svg text, #domains svg text, #where svg text')]
      .filter((t) => { const b = t.getBBox(); return b.x < 0 || b.x + b.width > t.ownerSVGElement.viewBox.baseVal.width; })
      .map((t) => t.textContent))).toEqual([]);
  }
  await page.close();
});
