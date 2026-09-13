#!/usr/bin/env node
/**
 * Rasterises assets/icons/icon.svg to the PNG sizes the manifest needs.
 * Uses the Chromium that Playwright already ships, so no native image
 * libraries are required. The PNGs are committed; re-run after editing the SVG.
 */
import { chromium } from '@playwright/test';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const svg = await fs.readFile(path.join(root, 'assets/icons/icon.svg'), 'utf8');
const sizes = [16, 32, 48, 128];

// Honour an explicit executable (e.g. a preinstalled Chromium) when the
// bundled browser revision is not present.
const executablePath = process.env.CHROMIUM_PATH || undefined;
const browser = await chromium.launch({ executablePath });
const page = await browser.newPage();
for (const size of sizes) {
  await page.setViewportSize({ width: size, height: size });
  await page.setContent(`<html><body style="margin:0;background:transparent">${svg.replace(/width="128" height="128"/, `width="${size}" height="${size}"`)}</body></html>`);
  const buf = await page.screenshot({ omitBackground: true, clip: { x: 0, y: 0, width: size, height: size } });
  await fs.writeFile(path.join(root, `assets/icons/icon-${size}.png`), buf);
  console.log(`icon-${size}.png`);
}
await browser.close();
