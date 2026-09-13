import { defineConfig } from '@playwright/test';

/**
 * E2E: loads the built Chrome extension (dist/chrome-e2e) into a persistent
 * Chromium context and visits local fixture pages. See tests/e2e/fixtures.js.
 */
export default defineConfig({
  testDir: './tests/e2e',
  timeout: 60_000,
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: { trace: 'retain-on-failure' },
});
