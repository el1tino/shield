/**
 * Local warning page shown when declarativeNetRequest redirects a navigation
 * matching a threat-list domain. The original URL is carried in the hash
 * (#u=<url>) so it never leaves the browser.
 */
import browser from 'webextension-polyfill';
import { MSG } from '../shared/messages.js';
import { $, openExtensionPage } from '../shared/util.js';

/**
 * The blocked URL arrives in the fragment. The page is web-accessible (the
 * DNR redirect requires it), so any site can open it with an arbitrary
 * fragment: treat the value as untrusted, accept only http(s), and let the
 * background verify it against the threat list before allowing anything.
 */
function readBlockedUrl() {
  const raw = (location.hash.match(/^#u=(.*)$/) || [])[1] || '';
  let value = raw;
  try { value = decodeURIComponent(raw); } catch { /* DNR passes the URL through verbatim */ }
  try {
    const u = new URL(value);
    return /^https?:$/.test(u.protocol) ? u.href : '';
  } catch {
    return '';
  }
}

const blocked = readBlockedUrl();
// Refuse to work inside a frame, so another site cannot overlay this page and
// trick the user into clicking "Proceed anyway" (clickjacking).
const framed = window.top !== window.self;

async function init() {
  if (framed) {
    document.body.textContent = 'Link Shield: this warning cannot be shown inside a frame.';
    return;
  }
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
      $('#matched').textContent = 'This address is not on your threat list (any more).';
      $('#btn-proceed').textContent = 'Continue to site';
    }
  }
  $('#btn-back').addEventListener('click', () => { if (history.length > 1) history.back(); else window.close(); });
  $('#btn-dashboard').addEventListener('click', () => openExtensionPage('dashboard/dashboard.html'));
  $('#btn-proceed').addEventListener('click', async (e) => {
    if (!e.isTrusted || !blocked) return;
    const res = await browser.runtime.sendMessage({ type: MSG.ALLOW_BLOCKED_ONCE, url: blocked });
    // Not on the list (removed or whitelisted meanwhile): nothing to allow, just go.
    if (res?.ok || /not blocked/.test(res?.error || '')) {
      location.replace(blocked);
      return;
    }
    $('#fallback').hidden = false;
    $('#fallback').textContent = res?.error || 'Could not allow this address.';
  });
}

init();
