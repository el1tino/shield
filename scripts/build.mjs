#!/usr/bin/env node
/**
 * Build script: one shared source tree -> dist/chrome and dist/firefox.
 *
 *   node scripts/build.mjs                 # both targets
 *   node scripts/build.mjs --target=chrome # one target
 *   node scripts/build.mjs --watch         # rebuild on change (single target)
 *   node scripts/build.mjs --variant=e2e   # adds <all_urls> host permission so
 *                                          # Playwright can exercise always-on mode
 *
 * The manifest is assembled from src/manifests/base.json plus a per-browser
 * overlay (Chrome: background.service_worker; Firefox: background.scripts +
 * browser_specific_settings.gecko.id).
 */
import * as esbuild from 'esbuild';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = Object.fromEntries(process.argv.slice(2).map((a) => {
  const [k, v] = a.replace(/^--/, '').split('=');
  return [k, v ?? true];
}));

const targets = args.target ? [args.target] : ['chrome', 'firefox'];
const variant = args.variant || 'default';
const watch = Boolean(args.watch);

const ENTRIES = {
  'background.js': 'src/background/index.js',
  'content.js': 'src/content/index.js',
  'popup/popup.js': 'src/popup/popup.js',
  'dashboard/dashboard.js': 'src/dashboard/dashboard.js',
  'options/options.js': 'src/options/options.js',
  'threatlist/threatlist.js': 'src/threatlist/threatlist.js',
  'warning/warning.js': 'src/warning/warning.js',
  'welcome/welcome.js': 'src/welcome/welcome.js',
};

/** Per-browser extras: Chrome plays audio from an offscreen document (MV3 workers have no DOM). */
const TARGET_ENTRIES = { chrome: { 'offscreen/offscreen.js': 'src/offscreen/offscreen.js' }, firefox: {} };
const TARGET_STATIC = { chrome: ['offscreen/offscreen.html'], firefox: [] };

/** Static files copied verbatim (relative to src/, except icons). */
const STATIC = [
  'popup/popup.html', 'popup/popup.css',
  'dashboard/dashboard.html', 'dashboard/dashboard.css',
  'options/options.html', 'options/options.css',
  'threatlist/threatlist.html', 'threatlist/threatlist.css',
  'warning/warning.html', 'warning/warning.css',
  'welcome/welcome.html', 'welcome/welcome.css',
  'shared/theme.css',
  'content/content.css',
];

async function copyStatic(target, outDir) {
  for (const rel of [...STATIC, ...TARGET_STATIC[target]]) {
    const dest = path.join(outDir, rel);
    await fs.mkdir(path.dirname(dest), { recursive: true });
    await fs.copyFile(path.join(root, 'src', rel), dest);
  }
  const iconsDir = path.join(root, 'assets', 'icons');
  await fs.mkdir(path.join(outDir, 'icons'), { recursive: true });
  for (const f of await fs.readdir(iconsDir)) {
    if (f.endsWith('.png') || f.endsWith('.svg')) await fs.copyFile(path.join(iconsDir, f), path.join(outDir, 'icons', f));
  }
}

async function writeManifest(target, outDir) {
  const base = JSON.parse(await fs.readFile(path.join(root, 'src/manifests/base.json'), 'utf8'));
  const overlay = JSON.parse(await fs.readFile(path.join(root, `src/manifests/${target}.json`), 'utf8'));
  // package.json is the single source of truth for the version.
  const { version } = JSON.parse(await fs.readFile(path.join(root, 'package.json'), 'utf8'));
  // Permissions are additive (overlay adds browser-only ones); everything else overrides.
  const manifest = { ...base, ...overlay, version, permissions: [...base.permissions, ...(overlay.permissions || [])] };
  if (variant === 'e2e') {
    // Playwright cannot click through a permission prompt, so the e2e build
    // grants host access up front; the code path exercised is identical to
    // the user granting "always-on" protection from the popup.
    manifest.host_permissions = ['<all_urls>'];
    delete manifest.optional_host_permissions;
  }
  await fs.writeFile(path.join(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2));
}

async function buildTarget(target) {
  const outDir = path.join(root, 'dist', variant === 'e2e' ? `${target}-e2e` : target);
  await fs.rm(outDir, { recursive: true, force: true });
  await fs.mkdir(outDir, { recursive: true });

  const ctx = await esbuild.context({
    entryPoints: Object.fromEntries(Object.entries({ ...ENTRIES, ...TARGET_ENTRIES[target] }).map(([out, src]) => [out.replace(/\.js$/, ''), path.join(root, src)])),
    outdir: outDir,
    bundle: true,
    format: 'iife',
    target: target === 'firefox' ? ['firefox140'] : ['chrome116'],
    sourcemap: watch ? 'inline' : false,
    minify: false,
    legalComments: 'none',
    logLevel: 'info',
    define: {
      __BROWSER__: JSON.stringify(target),
      __E2E__: JSON.stringify(variant === 'e2e'),
      __VERSION__: JSON.stringify(JSON.parse(await fs.readFile(path.join(root, 'package.json'), 'utf8')).version),
    },
  });

  await copyStatic(target, outDir);
  await writeManifest(target, outDir);

  if (watch) {
    await ctx.watch();
    console.log(`[link-shield] watching ${target} -> ${path.relative(root, outDir)}`);
  } else {
    await ctx.rebuild();
    await ctx.dispose();
    console.log(`[link-shield] built ${target} -> ${path.relative(root, outDir)}`);
  }
}

for (const t of targets) {
  if (!['chrome', 'firefox'].includes(t)) {
    console.error(`Unknown target "${t}"`);
    process.exit(1);
  }
  await buildTarget(t);
}
