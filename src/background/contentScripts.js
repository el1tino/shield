/**
 * Content script lifecycle.
 *
 * Two modes, chosen by the user:
 *  - On-demand (default, activeTab only): the script is injected into the
 *    current tab when the user clicks the toolbar button / context menu.
 *  - Always-on (optional <all_urls> host permission): the script is registered
 *    dynamically so every page is scanned automatically.
 */
import browser from 'webextension-polyfill';
import { hasAllHostsPermission } from './dnr.js';
import { createSerialQueue } from '../shared/historyModel.js';

const SCRIPT_ID = 'link-shield-content';

/** Queued: granting access triggers this twice, and registering an existing id throws. */
const queue = createSerialQueue();
export function ensureContentScriptRegistration() {
  return queue(syncRegistration);
}

/**
 * Registration only affects pages loaded later. Right after the user turns
 * protection on, scan what is already open too, so nobody has to reload.
 */
export async function scanOpenTabs() {
  const tabs = await browser.tabs.query({ url: ['http://*/*', 'https://*/*'] }).catch(() => []);
  await Promise.all(tabs.filter((t) => !t.discarded).map((t) => injectInto(t.id).catch(() => {})));
}

async function syncRegistration() {
  if (!browser.scripting?.registerContentScripts) return false;
  const granted = await hasAllHostsPermission();
  const registered = await browser.scripting.getRegisteredContentScripts({ ids: [SCRIPT_ID] }).catch(() => []);
  if (granted && !registered.length) {
    await browser.scripting.registerContentScripts([{
      id: SCRIPT_ID,
      js: ['content.js'],
      css: ['content/content.css'],
      matches: ['<all_urls>'],
      runAt: 'document_idle',
      allFrames: false,
    }]);
  } else if (!granted && registered.length) {
    await browser.scripting.unregisterContentScripts({ ids: [SCRIPT_ID] });
  }
  return granted;
}

/** Inject into one tab (requires activeTab grant or host permission). Idempotent. */
export async function injectInto(tabId) {
  try {
    await browser.scripting.insertCSS({ target: { tabId }, files: ['content/content.css'] });
  } catch { /* CSS already present or page not injectable */ }
  await browser.scripting.executeScript({ target: { tabId }, files: ['content.js'] });
}

/** Send a message to a tab, injecting the content script first if it is not there. */
export async function messageTab(tabId, message) {
  try {
    return await browser.tabs.sendMessage(tabId, message);
  } catch {
    await injectInto(tabId);
    await new Promise((r) => setTimeout(r, 150));
    return browser.tabs.sendMessage(tabId, message);
  }
}
