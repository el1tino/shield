/**
 * Link Shield — background service worker (Chrome) / background script (Firefox).
 *
 * Design rules:
 *  - MV3 workers are non-persistent and can be terminated between events.
 *    Nothing here relies on in-memory state; every handler reads what it
 *    needs from storage and writes back. Listeners are registered
 *    synchronously at the top level so they re-attach whenever the worker
 *    wakes up.
 *  - Content scripts run inside pages that may be hostile. They get a narrow
 *    message interface (CONTENT_SCRIPT_MESSAGES); everything that changes
 *    settings or lists is only accepted from the extension's own pages.
 */
import browser from 'webextension-polyfill';
import { MSG, CONTENT_SCRIPT_MESSAGES } from '../shared/messages.js';
import * as store from '../shared/storage.js';
import { stripPageUrl } from '../shared/historyModel.js';
import {
  createRules, scoreLink, makeEntry, dedupe, parseImport, splitHostname, matchThreatList, buildIndex,
  suggestThreatIndicator, trustScope, HOSTING_SUFFIXES,
} from '../engine/index.js';
import { syncRules, allowTemporarily, TEMP_ALLOW_ALARM } from './dnr.js';
import { REMOTE_ALARM, scheduleRemoteAlarm, updateRemoteList } from './remoteList.js';
import { ensureContentScriptRegistration, injectInto, messageTab, scanOpenTabs } from './contentScripts.js';
import { maybeAlert } from './sound.js';

const MENU_CHECK_LINK = 'ls-check-link';
const MENU_REPORT_PAGE = 'ls-report-page';
const MENU_SCAN_PAGE = 'ls-scan-page';

const BADGE_COLORS = { safe: '#16a34a', suspicious: '#d97706', high: '#dc2626', critical: '#7f1d1d' };
const LEVEL_ORDER = ['safe', 'suspicious', 'high', 'critical'];
const EXTENSION_ORIGIN = browser.runtime.getURL('');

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
    // Protection is off until the user grants access, so ask right away.
    await browser.tabs.create({ url: browser.runtime.getURL('welcome/welcome.html') }).catch(() => {});
  }
});

browser.runtime.onStartup.addListener(() => { initialise(); });

/* --------------------------------------------------------- context menus */

async function createMenus() {
  await browser.contextMenus.removeAll().catch(() => {});
  browser.contextMenus.create({ id: MENU_CHECK_LINK, title: 'Check this link with Link Shield', contexts: ['link'] });
  browser.contextMenus.create({ id: MENU_REPORT_PAGE, title: 'Block this site with Link Shield', contexts: ['page'] });
  browser.contextMenus.create({ id: MENU_SCAN_PAGE, title: 'Check this page with Link Shield', contexts: ['page'] });
}

browser.contextMenus.onClicked.addListener(async (info, tab) => {
  if (!tab?.id) return;
  try {
    if (info.menuItemId === MENU_CHECK_LINK && info.linkUrl) {
      const verdict = await checkUrl(info.linkUrl, { pageUrl: info.pageUrl, origin: 'context-menu' });
      await messageTab(tab.id, { type: MSG.SHOW_LINK_RESULT, verdict });
    } else if (info.menuItemId === MENU_REPORT_PAGE && info.pageUrl) {
      await reportPage(info.pageUrl, 'Reported via context menu');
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
    // A flagged *page* is the user's own browsing location: store it minimised.
    url: type === 'page' ? stripPageUrl(verdict.href) : verdict.href,
    domain: verdict.hostname,
    unicodeDomain: verdict.unicodeHostname,
    page: stripPageUrl(pageUrl),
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

/** Log events (deduplicated) and bump the daily counters for what was actually new. */
async function recordEvents(events, scanned = 0) {
  const settings = await store.getSettings();
  const stored = settings.historyEnabled ? await store.appendHistory(events) : events;
  const flaggedEvents = stored.filter((e) => e.level !== 'safe' || e.source === 'threat-list');
  await store.bumpDaily({
    scanned,
    flagged: flaggedEvents.length,
    threat: flaggedEvents.filter((e) => e.source === 'threat-list').length,
    heuristic: flaggedEvents.filter((e) => e.source === 'heuristic').length,
    page: flaggedEvents.filter((e) => e.source === 'page').length,
  });
  if (stored.length) browser.runtime.sendMessage({ type: MSG.DATA_CHANGED }).catch(() => {});
  return stored;
}

/** Score a URL on demand (context menu, dashboard re-check, warning page). */
async function checkUrl(url, { pageUrl = '', origin = 'recheck', log = true } = {}) {
  const rules = await buildRules();
  const verdict = scoreLink({ href: url, text: '', pageUrl }, rules);
  if (log) await recordEvents([historyEvent(verdict, { pageUrl, origin })], 1);
  return verdict;
}

async function addThreatEntries(items, source = 'manual') {
  const now = Date.now();
  const entries = items.map((i) => makeEntry({ ...i, source: i.source || source }, now)).filter(Boolean);
  const { before, after } = await store.updateThreatEntries((existing) => dedupe([...existing, ...entries]));
  await afterThreatListChange();
  return { added: after.length - before.length, total: after.length, invalid: items.length - entries.length };
}

async function trustSite(hostname) {
  const domain = trustScope(String(hostname || ''));
  if (!domain) return { ok: false, error: 'No site to trust' };
  await store.updateWhitelist((list) => [...list, domain]);
  await store.updateHistoryWhere((h) => h.domain === domain || h.domain.endsWith('.' + domain), { whitelisted: true });
  await afterThreatListChange();
  return { ok: true, domain };
}

/** Report a page: domain for attacker domains, exact URL on shared/brand platforms. */
async function reportPage(pageUrl, note) {
  const indicator = suggestThreatIndicator(pageUrl, { hostingSuffixes: [...HOSTING_SUFFIXES] });
  if (!indicator) return { added: 0, invalid: 1 };
  return { ...await addThreatEntries([{ ...indicator, category: 'phishing', note }]), type: indicator.type };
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
    await browser.action.setTitle({ tabId, title: count ? `Link Shield: ${count} finding${count > 1 ? 's' : ''} on this page` : 'Link Shield' });
  } catch { /* tab gone */ }
}

/* ----------------------------------------------------------- scan intake */

async function handleScanResult(msg, sender) {
  const tabId = sender.tab?.id;
  if (tabId === undefined) return;
  const state = {
    url: stripPageUrl(msg.pageUrl),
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
  await recordEvents(events, delta.scanned || 0);

  // Sound: the page itself is phishing, or a link points at a threat-list
  // entry. Ordinary heuristic link badges stay silent (an inbox would beep).
  if (state.enabled && delta.pageNew && msg.page?.flagged) {
    await maybeAlert({ level: msg.page.level, key: `page|${state.url}` });
  } else if (state.enabled) {
    const hit = (delta.newFlagged || []).find((f) => f.source === 'threat-list');
    if (hit) await maybeAlert({ level: hit.level, key: `link|${hit.href}` });
  }
}

/* ---------------------------------------------------------- tab events */

browser.tabs.onRemoved.addListener((tabId) => { store.clearTabState(tabId); });
browser.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading') {
    store.clearTabState(tabId);
    updateBadge(tabId, null);
  } else if (changeInfo.status === 'complete') {
    // Going back, or a page changing its own address, "loads" a page whose
    // content script is already running and has nothing new to say. Ask for
    // its findings again, or the badge and popup would stay blank.
    browser.tabs.sendMessage(tabId, { type: MSG.REPORT_STATE }).catch(() => {});
  }
});

/* -------------------------------------------------------------- alarms */

browser.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === REMOTE_ALARM) {
    await updateRemoteList();
    await afterThreatListChange();
  } else if (alarm.name === TEMP_ALLOW_ALARM) {
    await syncRules();
  }
});

/* --------------------------------------------------------- permissions */

if (browser.permissions?.onAdded) {
  browser.permissions.onAdded.addListener(async () => {
    const granted = await ensureContentScriptRegistration();
    await syncRules();
    if (granted) await scanOpenTabs();
  });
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
    if (msg.verdict) {
      await recordEvents([historyEvent(msg.verdict, { pageUrl: sender.tab?.url || '', origin: 'interstitial' })]);
      await maybeAlert({ level: msg.verdict.level, key: `click|${msg.verdict.url || msg.verdict.href || ''}` });
    }
    return { ok: true };
  },
  async [MSG.REPORT_PAGE](msg, sender) {
    // From a content script the page is identified by the browser
    // (sender.tab.url), never by the message. The popup has no tab of its
    // own and passes the active tab's URL explicitly.
    const pageUrl = isExtensionPage(sender) ? String(msg.pageUrl || '') : (sender.tab?.url || '');
    return reportPage(pageUrl, String(msg.note || 'Reported from page banner').slice(0, 200));
  },

  async [MSG.TRUST_PAGE](_msg, sender) {
    // Like REPORT_PAGE: the browser says which page this is, not the message.
    // A site the user put on the threat list is not trusted from its own banner.
    let url;
    try { url = new URL(sender.tab?.url || ''); } catch { return { ok: false, error: 'No site to trust' }; }
    if (!/^https?:$/.test(url.protocol)) return { ok: false, error: 'No site to trust' };
    if (matchThreatList(url.href, buildIndex(await store.getThreatEntries()))) return { ok: false, error: 'This site is on your threat list' };
    return trustSite(url.hostname);
  },

  async [MSG.GET_TAB_STATE](msg) {
    const [state, paused] = await Promise.all([store.getTabState(msg.tabId), store.getSiteDisabled()]);
    const alwaysOn = await browser.permissions.contains({ origins: ['<all_urls>'] }).catch(() => false);
    return { state, alwaysOn, siteEnabled: !paused.includes(msg.hostname) };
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
    await store.updateSiteDisabled((list) => (msg.enabled ? list.filter((h) => h !== msg.hostname) : [...new Set([...list, msg.hostname])]));
    await broadcastContextChanged();
    return { ok: true };
  },
  async [MSG.TRUST_SITE](msg) { return trustSite(msg.hostname); },

  async [MSG.GET_SETTINGS]() { return store.getSettings(); },
  async [MSG.SET_SETTINGS](msg) {
    const next = await store.setSettings(msg.settings || {});
    await scheduleRemoteAlarm();
    await broadcastContextChanged();
    return next;
  },
  async [MSG.GET_WHITELIST]() { return store.getWhitelist(); },
  async [MSG.SET_WHITELIST](msg) {
    const saved = await store.updateWhitelist(() => msg.whitelist || []);
    if (msg.markHistory) {
      await store.updateHistoryWhere((h) => saved.some((d) => h.domain === d || h.domain.endsWith('.' + d)), { whitelisted: true });
    }
    await afterThreatListChange();
    return saved;
  },
  async [MSG.GET_HISTORY]() { return store.getHistory(); },
  async [MSG.CLEAR_HISTORY]() { await store.clearHistory(); await store.clearDaily(); browser.runtime.sendMessage({ type: MSG.DATA_CHANGED }).catch(() => {}); return { ok: true }; },

  async [MSG.THREAT_LIST_GET]() {
    const [entries, sources, settings] = await Promise.all([store.getThreatEntries(), store.getThreatSources(), store.getSettings()]);
    return { entries, sources, remoteList: settings.remoteList };
  },
  async [MSG.THREAT_LIST_ADD](msg) { return addThreatEntries(msg.entries || [], 'manual'); },
  async [MSG.THREAT_LIST_REMOVE](msg) {
    const ids = new Set(msg.ids || []);
    await store.updateThreatEntries((entries) => entries.filter((e) => !ids.has(e.id)));
    await afterThreatListChange();
    return { ok: true };
  },
  async [MSG.THREAT_LIST_CLEAR_SOURCE](msg) {
    const isTarget = (e) => (msg.source === 'remote' ? e.source.startsWith('remote:') : e.source === msg.source);
    await store.updateThreatEntries((entries) => entries.filter((e) => !isTarget(e)));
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
    const { before, after } = await store.updateThreatEntries((existing) => dedupe([...existing, ...entries]));
    await afterThreatListChange();
    return { added: after.length - before.length, parsed: entries.length, invalid: errors.length, errors: errors.slice(0, 20) };
  },
  async [MSG.THREAT_LIST_SET_REMOTE](msg) {
    const settings = await store.getSettings();
    const remoteList = { ...settings.remoteList, ...msg.remoteList };
    await store.setSettings({ remoteList });
    // Disabling stops the alarm but keeps the feed's entries; the user clears them explicitly.
    await scheduleRemoteAlarm();
    return remoteList;
  },
  async [MSG.THREAT_LIST_UPDATE_NOW]() {
    const result = await updateRemoteList({ force: true });
    await afterThreatListChange();
    return result;
  },

  async [MSG.RECHECK_URL](msg) {
    const verdict = await checkUrl(msg.url, { pageUrl: msg.pageUrl || '', origin: msg.origin || 'recheck', log: msg.log !== false });
    // The warning page reports a network-level block this way.
    if (msg.origin === 'blocked' && verdict?.source === 'threat-list') await maybeAlert({ level: verdict.level, key: `blocked|${msg.url}` });
    return verdict;
  },
  async [MSG.ALLOW_BLOCKED_ONCE](msg) {
    // The warning page is web-accessible, so any site can open it with a
    // crafted #u= value, and content scripts live inside hostile pages. Only grant a temporary allow for an http(s) URL that
    // really is on the threat list as a domain entry; never for an empty host
    // (which would have produced an allow-everything rule).
    let url;
    try { url = new URL(String(msg.url || '')); } catch { return { ok: false, error: 'Invalid URL' }; }
    if (!/^https?:$/.test(url.protocol) || !url.hostname) return { ok: false, error: 'Only http(s) URLs can be allowed' };
    const hit = matchThreatList(url.href, buildIndex(await store.getThreatEntries()));
    if (!hit || hit.type !== 'domain') return { ok: false, error: 'This address is not blocked by your threat list' };
    const { registrable } = splitHostname(url.hostname);
    const expiresAt = await allowTemporarily(registrable || url.hostname);
    return { ok: true, expiresAt };
  },
  async [MSG.PERMISSIONS_CHANGED]() {
    const granted = await ensureContentScriptRegistration();
    await syncRules();
    return { granted };
  },
};

/** Extension pages (popup, dashboard, options, …) vs content scripts in web pages. */
function isExtensionPage(sender) {
  return typeof sender?.url === 'string' && sender.url.startsWith(EXTENSION_ORIGIN) && (!sender.tab || sender.tab.url?.startsWith(EXTENSION_ORIGIN));
}

browser.runtime.onMessage.addListener((msg, sender) => {
  const handler = msg && handlers[msg.type];
  if (!handler) return undefined;
  if (!isExtensionPage(sender) && !CONTENT_SCRIPT_MESSAGES.has(msg.type)) {
    console.warn('[Link Shield] rejected privileged message from content script', msg.type);
    return Promise.resolve({ ok: false, error: 'Not allowed from this context' });
  }
  return handler(msg, sender).catch((err) => {
    console.warn('[Link Shield] handler failed', msg.type, err);
    return { ok: false, error: err.message };
  });
});
