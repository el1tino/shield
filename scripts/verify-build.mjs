#!/usr/bin/env node
/**
 * Release guard: static checks on the *production* bundles (dist/chrome,
 * dist/firefox) that unit and e2e tests cannot see, because the e2e build
 * deliberately differs (open shadow root, pre-granted host access).
 *
 * Fails the build if a release bundle:
 *  - grants host permissions up front instead of keeping them optional;
 *  - leaves the in-page warning UI in an *open* shadow root;
 *  - uses innerHTML / outerHTML / insertAdjacentHTML / document.write / eval / new Function;
 *  - calls fetch() anywhere except the opt-in remote feed;
 *  - references a remote script or stylesheet;
 *  - is not valid UTF-8 (Chrome refuses to load such content scripts);
 *  - has a manifest version that differs from package.json.
 */
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { version } = JSON.parse(await fs.readFile(path.join(root, 'package.json'), 'utf8'));
const failures = [];
const fail = (target, msg) => failures.push(`[${target}] ${msg}`);

async function walk(dir) {
  const out = [];
  for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...await walk(p)); else out.push(p);
  }
  return out;
}

for (const target of ['chrome', 'firefox']) {
  const dir = path.join(root, 'dist', target);
  try { await fs.access(dir); } catch { fail(target, 'bundle missing, run "npm run build" first'); continue; }

  const manifest = JSON.parse(await fs.readFile(path.join(dir, 'manifest.json'), 'utf8'));
  if (manifest.version !== version) fail(target, `manifest version ${manifest.version} != package.json ${version}`);
  if (manifest.host_permissions?.length) fail(target, `host_permissions must stay optional, found ${manifest.host_permissions.join(', ')}`);
  if ((manifest.permissions || []).some((p) => p.includes('://') || p === '<all_urls>')) fail(target, 'host pattern in required permissions');

  const content = await fs.readFile(path.join(dir, 'content.js'), 'utf8');
  if (!/mode:\s*(false\s*\?\s*"open"\s*:\s*)?"closed"/.test(content) && !/attachShadow\(\{\s*mode:\s*"closed"/.test(content)) {
    fail(target, 'content.js must attach the warning UI to a closed shadow root');
  }

  for (const file of await walk(dir)) {
    if (!/\.(js|html)$/.test(file)) continue;
    const rel = path.relative(dir, file);
    const buf = await fs.readFile(file);
    try { new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch { fail(target, `${rel} is not valid UTF-8`); }
    const src = buf.toString('utf8');
    for (const [re, what] of [
      [/\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\(|document\.write\(/, 'HTML sink'],
      [/\beval\(|new Function\(/, 'dynamic code evaluation'],
      [/<script[^>]+src=["']https?:/i, 'remote script'],
      [/<link[^>]+href=["']https?:/i, 'remote stylesheet'],
    ]) if (re.test(src)) fail(target, `${rel}: ${what}`);
    if (/\bfetch\(/.test(src.replace(/\/\/.*$/gm, '')) && rel !== 'background.js') fail(target, `${rel}: fetch() outside the background worker`);
  }
  const bg = await fs.readFile(path.join(dir, 'background.js'), 'utf8');
  const fetches = (bg.match(/\bfetch\(/g) || []).length;
  if (fetches !== 1) fail(target, `background.js should contain exactly one fetch() (the opt-in remote feed), found ${fetches}`);
}

if (failures.length) {
  console.error('verify-build failed:\n  ' + failures.join('\n  '));
  process.exit(1);
}
console.log(`verify-build: chrome + firefox bundles OK (v${version})`);
