/**
 * declarativeNetRequest management.
 *
 * The `domain` entries on the threat list become one dynamic rule that
 * redirects top-level navigations to the local warning page. Because this is
 * enforced by the browser's network layer it catches typed-in URLs and
 * redirect chains, not only links the content script could see.
 *
 * The rule is rebuilt from storage on every change (and on startup), so a
 * restarted service worker never has to remember anything.
 */
import browser from 'webextension-polyfill';
import { getThreatEntries, getWhitelist, getTempAllow, updateTempAllow } from '../shared/storage.js';
import { createSerialQueue } from '../shared/historyModel.js';
import { blockableDomains } from '../engine/threatlist.js';
import { hostMatchesDomain } from '../engine/url.js';

const BLOCK_RULE_ID = 1000;
const ALLOW_RULE_ID = 500000;
export const TEMP_ALLOW_MINUTES = 15;
export const TEMP_ALLOW_ALARM = 'ls-temp-allow-expiry';

export async function hasAllHostsPermission() {
  try {
    return await browser.permissions.contains({ origins: ['<all_urls>'] });
  } catch {
    return false;
  }
}

/** Rebuilds are queued: two overlapping ones would try to add the same rule ids. */
const queue = createSerialQueue();

/** Rebuild the full dynamic rule set from storage. */
export function syncRules() {
  return queue(rebuildRules);
}

async function rebuildRules() {
  if (!browser.declarativeNetRequest) return { count: 0 };
  const [entries, whitelist, tempAllowRaw, hostAccess] = await Promise.all([
    getThreatEntries(), getWhitelist(), getTempAllow(), hasAllHostsPermission(),
  ]);

  // Expire temporary allowances.
  const now = Date.now();
  const active = (map) => Object.fromEntries(Object.entries(map).filter(([, exp]) => exp > now));
  const tempAllow = active(tempAllowRaw);
  if (Object.keys(tempAllow).length !== Object.keys(tempAllowRaw).length) await updateTempAllow(active);

  // One rule carries every domain. Matching on the request's *host* (instead
  // of a pattern over the URL text) also covers "user@evil.com" and the root
  // dot in "evil.com.", and there is no per-domain rule budget to run out of.
  const domains = blockableDomains(entries).filter((d) => !whitelist.some((w) => hostMatchesDomain(d, w)));
  const rules = [];
  if (domains.length) {
    const condition = { resourceTypes: ['main_frame'], requestDomains: domains };
    // A trusted subdomain of a blocked domain stays reachable.
    const trusted = whitelist.filter((w) => domains.some((d) => hostMatchesDomain(w, d)));
    if (trusted.length) condition.excludedRequestDomains = trusted;
    rules.push(hostAccess
      ? {
        id: BLOCK_RULE_ID, priority: 1,
        action: { type: 'redirect', redirect: { regexSubstitution: `${browser.runtime.getURL('warning/warning.html')}#u=\\0` } },
        condition: { ...condition, regexFilter: '^https?://.*' },
      }
      // Redirects need host access; plain blocking does not. Degrade gracefully.
      : { id: BLOCK_RULE_ID, priority: 1, action: { type: 'block' }, condition });
  }
  const allowed = Object.keys(tempAllow);
  if (allowed.length) {
    rules.push({ id: ALLOW_RULE_ID, priority: 2, action: { type: 'allow' }, condition: { resourceTypes: ['main_frame'], requestDomains: allowed } });
  }

  const existing = await browser.declarativeNetRequest.getDynamicRules();
  await browser.declarativeNetRequest.updateDynamicRules({ removeRuleIds: existing.map((r) => r.id), addRules: rules });

  // Wake up when the *earliest* temporary allowance expires (one alarm name,
  // so creating it again simply moves it).
  const nextExpiry = Math.min(...Object.values(tempAllow));
  if (Number.isFinite(nextExpiry)) await browser.alarms.create(TEMP_ALLOW_ALARM, { when: nextExpiry + 1000 });
  else await browser.alarms.clear(TEMP_ALLOW_ALARM);

  return { count: domains.length, allow: allowed.length, mode: hostAccess ? 'redirect' : 'block' };
}

/** Let the user through a blocked domain for a short time (from a warning). */
export async function allowTemporarily(domain) {
  const expiresAt = Date.now() + TEMP_ALLOW_MINUTES * 60000;
  await updateTempAllow((map) => ({ ...map, [domain.toLowerCase()]: expiresAt }));
  await syncRules();
  return expiresAt;
}
