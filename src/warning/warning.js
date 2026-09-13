/**
 * Local warning page shown when declarativeNetRequest redirects a navigation
 * matching a threat-list domain. The original URL is carried in the hash
 * (#u=<url>) so it never leaves the browser.
 */
import browser from 'webextension-polyfill';
import { MSG } from '../shared/messages.js';
import { $, openExtensionPage } from '../shared/util.js';

const blocked = decodeURIComponent((location.hash.match(/^#u=(.*)$/) || [])[1] || '');

async function init() {
  if (!blocked) {
    $('#fallback').hidden = false;
    $('#btn-proceed').disabled = true;
    $('#blocked-url').textContent = 'unknown';
  } else {
    $('#blocked-url').textContent = blocked;
    // Logs a "blocked" event and returns the matching threat-list entry.
    const verdict = await browser.runtime.sendMessage({ type: MSG.RECHECK_URL, url: blocked, origin: 'blocked' }).catch(() => null);
    const entry = verdict?.threatEntry;
    if (entry) {
      $('#matched').textContent = `${entry.type}: ${entry.value} (source: ${entry.source})`;
      $('#note').textContent = [entry.category, entry.note].filter(Boolean).join(' — ');
    } else {
      $('#matched').textContent = 'Entry no longer present (rules may be out of date).';
    }
  }
  $('#btn-back').addEventListener('click', () => { if (history.length > 1) history.back(); else window.close(); });
  $('#btn-dashboard').addEventListener('click', () => openExtensionPage('dashboard/dashboard.html'));
  $('#btn-proceed').addEventListener('click', async () => {
    const res = await browser.runtime.sendMessage({ type: MSG.ALLOW_BLOCKED_ONCE, url: blocked });
    if (res?.ok) location.replace(blocked);
  });
}

init();
