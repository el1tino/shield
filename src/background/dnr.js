/**
 * declarativeNetRequest management.
 *
 * Every `domain` entry on the threat list becomes a dynamic rule that
 * redirects top-level navigations to the local warning page. Because this is
 * enforced by the browser's network layer it catches typed-in URLs and
 * redirect chains, not only links the content script could see.
 *
 * Rules are rebuilt from storage on every change (and on startup), so a
 * restarted service worker never has to remember anything.
 */
import browser from 'webextension-polyfill';
import { getThreatEntries, getWhitelist, getTempAllow, setTempAllow } from '../shared/storage.js';
import { blockableDomains } from '../engine/threatlist.js';
import { hostMatchesDomain } from '../engine/url.js';

const BLOCK_ID_BASE = 1000;
const ALLOW_ID_BASE = 500000;
/** Chrome: MAX_NUMBER_OF_REGEX_RULES = 1000, so only the first N get the URL-carrying redirect. */
const MAX_REGEX_RULES = 900;
/** Stay under Chrome's "safe" dynamic rule budget (5000). */
export const MAX_BLOCK_RULES = 4500;
export const TEMP_ALLOW_MINUTES = 15;
export const TEMP_ALLOW_ALARM = 'ls-temp-allow-expiry';

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export async function hasAllHostsPermission() {
  try {
    return await browser.permissions.contains({ origins: ['<all_urls>'] });
  } catch {
    return false;
  }
}

/** Rebuild the full dynamic rule set from storage. */
export async function syncRules() {
  if (!browser.declarativeNetRequest) return { count: 0 };
  const [entries, whitelist, tempAllowRaw, hostAccess] = await Promise.all([
    getThreatEntries(), getWhitelist(), getTempAllow(), hasAllHostsPermission(),
  ]);

  // Expire temporary allowances.
  const now = Date.now();
  const tempAllow = Object.fromEntries(Object.entries(tempAllowRaw).filter(([, exp]) => exp > now));
  if (Object.keys(tempAllow).length !== Object.keys(tempAllowRaw).length) await setTempAllow(tempAllow);

  const domains = blockableDomains(entries)
    .filter((d) => !whitelist.some((w) => hostMatchesDomain(d, w)))
    .slice(0, MAX_BLOCK_RULES);

  const warningUrl = browser.runtime.getURL('warning/warning.html');
  const rules = domains.map((domain, i) => {
    const id = BLOCK_ID_BASE + i;
    const base = { id, priority: 1, condition: { resourceTypes: ['main_frame'] } };
    if (!hostAccess) {
      // Redirects need host access; plain blocking does not. Degrade gracefully.
      return { ...base, action: { type: 'block' }, condition: { ...base.condition, urlFilter: `||${domain}^` } };
    }
    if (i < MAX_REGEX_RULES) {
      return {
        ...base,
        action: { type: 'redirect', redirect: { regexSubstitution: `${warningUrl}#u=\\0` } },
        condition: { ...base.condition, regexFilter: `^https?://([a-z0-9.-]+\\.)?${escapeRegex(domain)}(:[0-9]+)?(/.*)?$` },
      };
    }
    return {
      ...base,
      action: { type: 'redirect', redirect: { extensionPath: '/warning/warning.html' } },
      condition: { ...base.condition, urlFilter: `||${domain}^` },
    };
  });

  const allowRules = Object.keys(tempAllow).map((domain, i) => ({
    id: ALLOW_ID_BASE + i,
    priority: 2,
    action: { type: 'allow' },
    condition: { urlFilter: `||${domain}^`, resourceTypes: ['main_frame'] },
  }));

  const existing = await browser.declarativeNetRequest.getDynamicRules();
  await browser.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: existing.map((r) => r.id),
    addRules: [...rules, ...allowRules],
  });

  // Wake up when the *earliest* temporary allowance expires (one alarm name,
  // so creating it again simply moves it).
  const nextExpiry = Math.min(...Object.values(tempAllow));
  if (Number.isFinite(nextExpiry)) await browser.alarms.create(TEMP_ALLOW_ALARM, { when: nextExpiry + 1000 });
  else await browser.alarms.clear(TEMP_ALLOW_ALARM);

  return { count: rules.length, allow: allowRules.length, mode: hostAccess ? 'redirect' : 'block' };
}

/** Let the user through a blocked domain for a short time (from the warning page). */
export async function allowTemporarily(domain) {
  const tempAllow = await getTempAllow();
  const expiresAt = Date.now() + TEMP_ALLOW_MINUTES * 60000;
  tempAllow[domain.toLowerCase()] = expiresAt;
  await setTempAllow(tempAllow);
  await syncRules();
  return expiresAt;
}
