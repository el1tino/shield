/**
 * Link Shield — background service worker (Chrome) / background script (Firefox).
 *
 * Design rule: MV3 workers are non-persistent and can be terminated between
 * events. Nothing here relies on in-memory state; every handler reads what it
 * needs from storage and writes back. Listeners are registered synchronously
 * at the top level so they are re-attached whenever the worker wakes up.
 */
import browser from 'webextension-polyfill';
import { MSG } from '../shared/messages.js';
import * as store from '../shared/storage.js';
import { createRules, scoreLink, makeEntry, dedupe, parseImport, splitHostname } from '../engine/index.js';
import { syncRules, allowTemporarily } from './dnr.js';
import { REMOTE_ALARM, scheduleRemoteAlarm, updateRemoteList } from './remoteList.js';
import { ensureContentScriptRegistration, injectInto, messageTab } from './contentScripts.js';

const MENU_CHECK_LINK = 'ls-check-link';
const MENU_REPORT_PAGE = 'ls-report-page';
const MENU_SCAN_PAGE = 'ls-scan-page';

const BADGE_COLORS = { safe: '#16a34a', suspicious: '#d97706', high: '#dc2626', critical: '#7f1d1d' };
const LEVEL_ORDER = ['safe', 'suspicious', 'high', 'critical'];

/* ------------------------------------------------------------ lifecycle */

async function initialise() {
  await createMenus();
  await syncRules().catch((e) => console.warn('[Link Shield] DNR sync failed', e));
  await ensureContentScriptRegistration().catch((e) => console.warn('[Link Shield] registration failed', e));
  await scheduleRemoteAlarm();
}

browser.runtime.onInstalled.addListener(async (details) => {
  await initialise();
  if (details.reason === 'install') {
    await store.setSettings({}); // persist defaults so the options page shows them
  }
});

browser.runtime.onStartup.addListener(() => { initialise(); });

/* --------------------------------------------------------- context menus */

async function createMenus() {
  await browser.contextMenus.removeAll().catch(() => {});
  browser.contextMenus.create({ id: MENU_CHECK_LINK, title: 'Check this link with Link Shield', contexts: ['link'] });
  browser.contextMenus.create({ id: MENU_REPORT_PAGE, title: 'Report this page as phishing', contexts: ['page'] });
  browser.contextMenus.create({ id: MENU_SCAN_PAGE, title: 'Scan this page with Link Shield', contexts: ['page'] });
}

browser.contextMenus.onClicked.addListener(async (info, tab) => {
  if (!tab?.id) return;
  try {
    if (info.menuItemId === MENU_CHECK_LINK && info.linkUrl) {
      const verdict = await checkUrl(info.linkUrl, { pageUrl: info.pageUrl, origin: 'context-menu' });
      await messageTab(tab.id, { type: MSG.SHOW_LINK_RESULT, verdict });
    } else if (info.menuItemId === MENU_REPORT_PAGE && info.pageUrl) {
      const host = new URL(info.pageUrl).hostname;
      await addThreatEntries([{ value: host, type: 'domain', category: 'phishing', note: 'Reported via context menu', source: 'manual' }]);
      await messageTab(tab.id, { type: MSG.CONTEXT_CHANGED }).catch(() => {});
    } else if (info.menuItemId === MENU_SCAN_PAGE) {
      await injectInto(tab.id);
    }
  } catch (err) {
    console.warn('[Link Shield] context menu action failed', err);
  }
});

/* ------------------------------------------------------------- helpers */

async function buildRules() {
  const [settings, whitelist, threatEntries] = await Promise.all([store.getSettings(), store.getWhitelist(), store.getThreatEntries()]);
  return createRules({
    sensitivity: settings.sensitivity,
    suspiciousTlds: settings.suspiciousTlds,
    shorteners: settings.shorteners,
    whitelist,
    threatEntries,
    pageBannerLevel: settings.pageBannerLevel,
  });
}

function historyEvent(verdict, { type = 'link', pageUrl = '', text = '', origin = 'scan' } = {}) {
  let pageDomain = '';
  try { pageDomain = pageUrl ? new URL(pageUrl).hostname : ''; } catch { /* ignore */ }
  return {
    id: 'ev_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 7),
    ts: Date.now(),
    type,
    url: verdict.href,
    domain: verdict.hostname,
    unicodeDomain: verdict.unicodeHostname,
    page: pageUrl,
    pageDomain,
    text: String(text || '').slice(0, 120),
    score: verdict.score,
    level: verdict.level,
    source: verdict.source,
    reasons: (verdict.reasons || []).map((r) => ({ id: r.id, label: r.label, weight: r.weight, detail: r.detail })),
    whitelisted: Boolean(verdict.whitelisted),
    origin,
  };
}

/** Score a URL on demand (context menu, dashboard re-check, warning page). */
async function checkUrl(url, { pageUrl = '', origin = 'recheck', log = true } = {}) {
  const rules = await buildRules();
  const verdict = scoreLink({ href: url, text: '', pageUrl }, rules);
  if (log) {
    const settings = await store.getSettings();
    if (settings.historyEnabled) await store.appendHistory([historyEvent(verdict, { pageUrl, origin })]);
    await store.bumpDaily({ scanned: 1, flagged: verdict.level !== 'safe' ? 1 : 0, threat: verdict.source === 'threat-list' ? 1 : 0, heuristic: verdict.source === 'heuristic' && verdict.level !== 'safe' ? 1 : 0 });
  }
  return verdict;
}

async function addThreatEntries(items, source = 'manual') {
  const now = Date.now();
  const entries = items.map((i) => makeEntry({ ...i, source: i.source || source }, now)).filter(Boolean);
  const existing = await store.getThreatEntries();
  const merged = dedupe([...existing, ...entries]);
  await store.setThreatEntries(merged);
  await afterThreatListChange();
  return { added: merged.length - existing.length, total: merged.length, invalid: items.length - entries.length };
}

async function afterThreatListChange() {
  await syncRules().catch((e) => console.warn('[Link Shield] DNR sync failed', e));
  await broadcastContextChanged();
}

/** Tell every tab's content script (if any) that settings/lists changed. */
async function broadcastContextChanged() {
  const tabs = await browser.tabs.query({}).catch(() => []);
  await Promise.all(tabs.map((t) => t.id && browser.tabs.sendMessage(t.id, { type: MSG.CONTEXT_CHANGED }).catch(() => {})));
  browser.runtime.sendMessage({ type: MSG.DATA_CHANGED }).catch(() => {});
}

async function updateBadge(tabId, state) {
  const count = state ? state.flagged.length + (state.page?.flagged ? 1 : 0) : 0;
  let top = 'safe';
  if (state) {
    for (const f of state.flagged) if (LEVEL_ORDER.indexOf(f.level) > LEVEL_ORDER.indexOf(top)) top = f.level;
    if (state.page?.flagged && LEVEL_ORDER.indexOf(state.page.level) > LEVEL_ORDER.indexOf(top)) top = state.page.level;
  }
  try {
    await browser.action.setBadgeText({ tabId, text: count ? String(count) : '' });
    await browser.action.setBadgeBackgroundColor({ tabId, color: BADGE_COLORS[top] });
    if (browser.action.setBadgeTextColor) await browser.action.setBadgeTextColor({ tabId, color: '#ffffff' });
  } catch { /* tab gone */ }
}

/* ----------------------------------------------------------- scan intake */

async function handleScanResult(msg, sender) {
  const tabId = sender.tab?.id;
  if (tabId === undefined) return;
  const settings = await store.getSettings();
  const state = {
    url: msg.pageUrl,
    hostname: msg.hostname,
    flagged: (msg.flagged || []).slice(0, 300),
    page: msg.page || null,
    scanned: msg.scannedTotal || 0,
    enabled: msg.enabled !== false,
    updatedAt: Date.now(),
  };
  await store.setTabState(tabId, state);
  await updateBadge(tabId, state.enabled ? state : null);

  const delta = msg.delta || {};
  const events = [];
  for (const f of delta.newFlagged || []) events.push(historyEvent(f, { type: 'link', pageUrl: msg.pageUrl, text: f.text, origin: 'scan' }));
  if (delta.pageNew && msg.page?.flagged) events.push(historyEvent(msg.page, { type: 'page', pageUrl: msg.pageUrl, origin: 'scan' }));
  if (settings.historyEnabled && events.length) await store.appendHistory(events);

  const newFlagged = delta.newFlagged || [];
  await store.bumpDaily({
    scanned: delta.scanned || 0,
    flagged: newFlagged.length + (delta.pageNew && msg.page?.flagged ? 1 : 0),
    threat: newFlagged.filter((f) => f.source === 'threat-list').length + (delta.pageNew && msg.page?.source === 'threat-list' ? 1 : 0),
    heuristic: newFlagged.filter((f) => f.source === 'heuristic').length,
    page: delta.pageNew && msg.page?.flagged && msg.page.source === 'page' ? 1 : 0,
  });
  if (events.length) browser.runtime.sendMessage({ type: MSG.DATA_CHANGED }).catch(() => {});
}

/* ---------------------------------------------------------- tab events */

browser.tabs.onRemoved.addListener((tabId) => { store.clearTabState(tabId); });
browser.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading') {
    store.clearTabState(tabId);
    updateBadge(tabId, null);
  }
});

/* -------------------------------------------------------------- alarms */

browser.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === REMOTE_ALARM) {
    await updateRemoteList();
    await afterThreatListChange();
  } else if (alarm.name === 'ls-temp-allow-expiry') {
    await syncRules();
  }
});

/* --------------------------------------------------------- permissions */

if (browser.permissions?.onAdded) {
  browser.permissions.onAdded.addListener(async () => { await ensureContentScriptRegistration(); await syncRules(); });
  browser.permissions.onRemoved.addListener(async () => { await ensureContentScriptRegistration(); await syncRules(); });
}

/* ------------------------------------------------------------ messages */

const handlers = {
  async [MSG.GET_CONTEXT](_msg, sender) {
    const [settings, whitelist, threatEntries, siteDisabled] = await Promise.all([
      store.getSettings(), store.getWhitelist(), store.getThreatEntries(), store.getSiteDisabled(),
    ]);
    let hostname = '';
    try { hostname = new URL(sender.tab?.url || sender.url || '').hostname; } catch { /* ignore */ }
    return { settings, whitelist, threatEntries, siteEnabled: !siteDisabled.includes(hostname) };
  },
  async [MSG.SCAN_RESULT](msg, sender) { await handleScanResult(msg, sender); return { ok: true }; },
  async [MSG.INTERSTITIAL_SHOWN](msg, sender) {
    const settings = await store.getSettings();
    if (settings.historyEnabled && msg.verdict) {
      await store.appendHistory([historyEvent(msg.verdict, { pageUrl: sender.tab?.url || msg.pageUrl, origin: 'interstitial' })]);
    }
    return { ok: true };
  },

  async [MSG.GET_TAB_STATE](msg) {
    const state = await store.getTabState(msg.tabId);
    const alwaysOn = await ensureContentScriptRegistration().catch(() => false);
    return { state, alwaysOn };
  },
  async [MSG.SCAN_ACTIVE_TAB](msg) {
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    const tabId = msg.tabId ?? tab?.id;
    if (tabId === undefined) return { ok: false, error: 'No active tab' };
    try {
      await injectInto(tabId);
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  },
  async [MSG.RESCAN_TAB](msg) {
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    const tabId = msg.tabId ?? tab?.id;
    await messageTab(tabId, { type: MSG.CONTEXT_CHANGED, rescan: true });
    return { ok: true };
  },
  async [MSG.SET_SITE_ENABLED](msg) {
    const list = await store.getSiteDisabled();
    const next = msg.enabled ? list.filter((h) => h !== msg.hostname) : [...new Set([...list, msg.hostname])];
    await store.setSiteDisabled(next);
    await broadcastContextChanged();
    return { ok: true };
  },

  async [MSG.GET_SETTINGS]() { return store.getSettings(); },
  async [MSG.SET_SETTINGS](msg) {
    const next = await store.setSettings(msg.settings || {});
    await scheduleRemoteAlarm();
    await broadcastContextChanged();
    return next;
  },
  async [MSG.GET_WHITELIST]() { return store.getWhitelist(); },
  async [MSG.SET_WHITELIST](msg) {
    await store.setWhitelist(msg.whitelist || []);
    if (msg.markHistory) {
      await store.updateHistoryWhere((h) => (msg.whitelist || []).some((d) => h.domain === d || h.domain.endsWith('.' + d)), { whitelisted: true });
    }
    await afterThreatListChange();
    return store.getWhitelist();
  },
  async [MSG.GET_HISTORY]() { return store.getHistory(); },
  async [MSG.CLEAR_HISTORY]() { await store.clearHistory(); await store.clearDaily(); browser.runtime.sendMessage({ type: MSG.DATA_CHANGED }).catch(() => {}); return { ok: true }; },

  async [MSG.THREAT_LIST_GET]() {
    const [entries, sources, settings] = await Promise.all([store.getThreatEntries(), store.getThreatSources(), store.getSettings()]);
    return { entries, sources, remoteList: settings.remoteList };
  },
  async [MSG.THREAT_LIST_ADD](msg) { return addThreatEntries(msg.entries || [], msg.source || 'manual'); },
  async [MSG.THREAT_LIST_REMOVE](msg) {
    const ids = new Set(msg.ids || []);
    const entries = await store.getThreatEntries();
    await store.setThreatEntries(entries.filter((e) => !ids.has(e.id)));
    await afterThreatListChange();
    return { ok: true };
  },
  async [MSG.THREAT_LIST_CLEAR_SOURCE](msg) {
    const entries = await store.getThreatEntries();
    const isTarget = (e) => (msg.source === 'remote' ? e.source.startsWith('remote:') : e.source === msg.source);
    await store.setThreatEntries(entries.filter((e) => !isTarget(e)));
    if (msg.source === 'remote' || msg.source?.startsWith('remote:')) {
      const sources = await store.getThreatSources();
      for (const k of Object.keys(sources)) if (msg.source === 'remote' || k === msg.source) delete sources[k];
      await store.setThreatSources(sources);
    }
    await afterThreatListChange();
    return { ok: true };
  },
  async [MSG.THREAT_LIST_IMPORT](msg) {
    const { entries, errors } = parseImport(msg.text, { source: 'import' });
    const existing = await store.getThreatEntries();
    const merged = dedupe([...existing, ...entries]);
    await store.setThreatEntries(merged);
    await afterThreatListChange();
    return { added: merged.length - existing.length, parsed: entries.length, invalid: errors.length, errors: errors.slice(0, 20) };
  },
  async [MSG.THREAT_LIST_SET_REMOTE](msg) {
    const settings = await store.getSettings();
    const remoteList = { ...settings.remoteList, ...msg.remoteList };
    await store.setSettings({ remoteList });
    await scheduleRemoteAlarm();
    if (!remoteList.enabled) {
      // Keep entries but stop the alarm; the user can clear the source explicitly.
    }
    return remoteList;
  },
  async [MSG.THREAT_LIST_UPDATE_NOW]() {
    const result = await updateRemoteList({ force: true });
    await afterThreatListChange();
    return result;
  },

  async [MSG.RECHECK_URL](msg) {
    return checkUrl(msg.url, { pageUrl: msg.pageUrl || '', origin: msg.origin || 'recheck', log: msg.log !== false });
  },
  async [MSG.ALLOW_BLOCKED_ONCE](msg) {
    const host = new URL(msg.url).hostname;
    const { registrable } = splitHostname(host);
    const expiresAt = await allowTemporarily(registrable);
    return { ok: true, expiresAt };
  },
  async [MSG.PERMISSIONS_CHANGED]() {
    const granted = await ensureContentScriptRegistration();
    await syncRules();
    return { granted };
  },
};

browser.runtime.onMessage.addListener((msg, sender) => {
  const handler = msg && handlers[msg.type];
  if (!handler) return undefined;
  return handler(msg, sender).catch((err) => {
    console.warn('[Link Shield] handler failed', msg.type, err);
    return { ok: false, error: err.message };
  });
});
