/**
 * Storage layer. All persistent state lives in `browser.storage.local` so the
 * MV3 service worker can be killed and restarted at any time without losing
 * anything. Per-tab volatile state uses `storage.session` where available.
 *
 * Everything is local to the browser profile. Nothing here talks to the
 * network (the only network access in the extension is the opt-in remote
 * threat feed in background/remoteList.js).
 */
import browser from 'webextension-polyfill';
import { DEFAULT_SUSPICIOUS_TLDS, DEFAULT_SHORTENERS } from '../engine/constants.js';
import { HISTORY_CAP, mergeHistory, createSerialQueue, normalizeWhitelistEntry, dayKey } from './historyModel.js';
import { sanitizeSettings } from './settingsModel.js';

export const KEYS = {
  SETTINGS: 'settings',
  WHITELIST: 'whitelist',
  THREAT_ENTRIES: 'threatEntries',
  THREAT_SOURCES: 'threatSources',   // { [sourceId]: { id, name, url, lastUpdated, count, error } }
  HISTORY: 'history',
  DAILY: 'dailyStats',               // { 'YYYY-MM-DD': { scanned, flagged, threat, heuristic, page } }
  SITE_DISABLED: 'siteDisabled',     // string[] of hostnames
  TEMP_ALLOW: 'tempAllow',           // { [domain]: expiresAt }
};

export { HISTORY_CAP, dayKey };
export const DAILY_RETENTION_DAYS = 90;

/** Every read-modify-write below goes through this queue (see historyModel.js). */
export const serial = createSerialQueue();

export const DEFAULT_SETTINGS = {
  sensitivity: 'medium',            // low | medium | high
  showBadges: true,
  showInterstitial: true,
  interstitialLevel: 'high',        // minimum level that triggers the click-through interstitial
  showPageBanner: true,
  pageBannerLevel: 'high',
  suspiciousTlds: DEFAULT_SUSPICIOUS_TLDS,
  shorteners: DEFAULT_SHORTENERS,
  remoteList: { enabled: false, url: '', intervalHours: 24 },
  historyEnabled: true,
  soundEnabled: true,               // short synthesised tone for dangerous findings
  soundLevel: 'high',               // high | critical
  soundVolume: 60,                  // 0..100
};

const local = browser.storage.local;
const session = browser.storage.session || null;

export async function get(key, fallback) {
  const res = await local.get(key);
  return res[key] === undefined ? fallback : res[key];
}

export async function set(key, value) {
  await local.set({ [key]: value });
}

export async function getSettings() {
  const s = await get(KEYS.SETTINGS, {});
  return sanitizeSettings({ ...s, remoteList: { ...DEFAULT_SETTINGS.remoteList, ...(s.remoteList || {}) } }, DEFAULT_SETTINGS);
}

export function setSettings(patch) {
  return serial(async () => {
    const current = await getSettings();
    const next = sanitizeSettings({ ...current, ...patch, remoteList: { ...current.remoteList, ...(patch.remoteList || {}) } }, DEFAULT_SETTINGS);
    await set(KEYS.SETTINGS, next);
    return next;
  });
}

export const getWhitelist = () => get(KEYS.WHITELIST, []);
/** Read-modify-write the whitelist atomically, so trusting two sites at once keeps both. */
export function updateWhitelist(fn) {
  return serial(async () => {
    const next = [...new Set((await fn(await getWhitelist())).map(normalizeWhitelistEntry).filter(Boolean))];
    await set(KEYS.WHITELIST, next);
    return next;
  });
}

/**
 * Read-modify-write the threat list atomically.
 * @param {(entries: object[]) => object[]} fn
 */
export function updateThreatEntries(fn) {
  return serial(async () => {
    const before = await get(KEYS.THREAT_ENTRIES, []);
    const after = await fn(before);
    await set(KEYS.THREAT_ENTRIES, after);
    return { before, after };
  });
}

export const getThreatEntries = () => get(KEYS.THREAT_ENTRIES, []);
export const getThreatSources = () => get(KEYS.THREAT_SOURCES, {});
export const setThreatSources = (s) => set(KEYS.THREAT_SOURCES, s);

export const getSiteDisabled = () => get(KEYS.SITE_DISABLED, []);
export const updateSiteDisabled = (fn) => serial(async () => set(KEYS.SITE_DISABLED, fn(await getSiteDisabled())));

export const getTempAllow = () => get(KEYS.TEMP_ALLOW, {});
export const updateTempAllow = (fn) => serial(async () => set(KEYS.TEMP_ALLOW, fn(await getTempAllow())));

/* ----------------------------------------------------------- history */

/**
 * Append scan events (deduplicated, rotated beyond HISTORY_CAP).
 * @returns {Promise<object[]>} the events that were actually stored
 */
export function appendHistory(events) {
  if (!events.length) return Promise.resolve([]);
  return serial(async () => {
    const { history, added } = mergeHistory(await get(KEYS.HISTORY, []), events);
    if (added.length) await set(KEYS.HISTORY, history);
    return added;
  });
}

export const getHistory = () => get(KEYS.HISTORY, []);
export const clearHistory = () => set(KEYS.HISTORY, []);

export function updateHistoryWhere(pred, patch) {
  return serial(async () => {
    const history = await get(KEYS.HISTORY, []);
    let changed = false;
    for (const h of history) if (pred(h)) { Object.assign(h, patch); changed = true; }
    if (changed) await set(KEYS.HISTORY, history);
  });
}

/* ------------------------------------------------------------- daily */

/** Daily aggregates survive history rotation so trend charts stay accurate. */
export function bumpDaily(counts) {
  return serial(() => bumpDailyUnsafe(counts));
}

async function bumpDailyUnsafe({ scanned = 0, flagged = 0, threat = 0, heuristic = 0, page = 0 }) {
  if (!scanned && !flagged && !threat && !heuristic && !page) return;
  const daily = await get(KEYS.DAILY, {});
  const k = dayKey();
  const d = daily[k] || { scanned: 0, flagged: 0, threat: 0, heuristic: 0, page: 0 };
  d.scanned += scanned; d.flagged += flagged; d.threat += threat; d.heuristic += heuristic; d.page += page;
  daily[k] = d;
  // rotate
  const cutoff = dayKey(Date.now() - DAILY_RETENTION_DAYS * 86400000);
  for (const key of Object.keys(daily)) if (key < cutoff) delete daily[key];
  await set(KEYS.DAILY, daily);
}

export const getDaily = () => get(KEYS.DAILY, {});
export const clearDaily = () => set(KEYS.DAILY, {});

/* --------------------------------------------------------- tab state */

const TAB_PREFIX = 'tab:';

export async function getTabState(tabId) {
  const store = session || local;
  const res = await store.get(TAB_PREFIX + tabId);
  return res[TAB_PREFIX + tabId] || null;
}

export async function setTabState(tabId, state) {
  const store = session || local;
  await store.set({ [TAB_PREFIX + tabId]: state });
}

export async function clearTabState(tabId) {
  const store = session || local;
  await store.remove(TAB_PREFIX + tabId);
}

/** Watch for changes (used by extension pages to live-refresh). */
export function onChanged(handler) {
  browser.storage.onChanged.addListener(handler);
}
