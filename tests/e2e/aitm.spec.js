/**
 * Microsoft 365 adversary-in-the-middle kits (e.g. "Hostile Harbor"): the lure
 * link starts on the real Microsoft sign-in host and bounces to the kit; the
 * kit page reuses Microsoft's sign-in assets and has no form action to catch.
 */
import { test, expect } from './fixtures.js';

test('a Microsoft sign-in link that bounces to an outside site is flagged; a Teams invite is not', async ({ context, fixtureServer, extensionId }) => {
  void extensionId;
  const page = await context.newPage();
  await page.goto(fixtureServer.url('webmail.test', 'm365-lure.html'));
  await expect(page.locator('#bounce')).toHaveAttribute('data-link-shield', /high|critical/);
  await page.waitForTimeout(500);
  await expect(page.locator('#teams')).not.toHaveAttribute('data-link-shield', /.+/);
  await page.close();
});

test('a cloned Microsoft sign-in page gets the banner once the password step appears', async ({ context, fixtureServer }) => {
  const page = await context.newPage();
  await page.goto(fixtureServer.url('docs-review-portal.test', 'm365-clone.html'));
  const banner = page.locator('#link-shield-host .ls-banner');
  await expect(banner).toBeVisible({ timeout: 10_000 });
  await banner.getByRole('button', { name: 'Why?' }).click();
  await expect(banner).toContainText('loads microsoft sign-in page assets');
  await page.close();
});
