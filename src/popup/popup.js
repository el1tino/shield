/** Toolbar popup: compact view of the current tab. */
import browser from 'webextension-polyfill';
import { MSG, SOURCE_LABELS } from '../shared/messages.js';
import { $, el, send, openExtensionPage, levelColorClass, truncate } from '../shared/util.js';

let tab = null;
let hostname = '';
let showAllPageReasons = false;

const PAGE_REASONS_SHOWN = 4;
const levelName = (level) => (level ? level[0].toUpperCase() + level.slice(1) : '');

async function currentTab() {
  const [t] = await browser.tabs.query({ active: true, currentWindow: true });
  return t;
}

function renderPage(page) {
  const card = $('#page-banner');
  if (!page || !page.flagged) { card.hidden = true; return; }
  card.hidden = false;
  card.className = `card verdict ${levelColorClass(page.level)}`;
  $('#page-score').textContent = page.score;
  $('#page-level').textContent = `${levelName(page.level)} risk`;
  $('#page-source').textContent = SOURCE_LABELS[page.source] || page.source;
  const reasons = showAllPageReasons ? page.reasons : page.reasons.slice(0, PAGE_REASONS_SHOWN);
  $('#page-reasons').replaceChildren(...reasons.map((r) => el('li', {}, [
    el('strong', { text: r.label }),
    r.detail ? el('span', { text: r.detail }) : null,
  ])));
  const hiddenCount = page.reasons.length - PAGE_REASONS_SHOWN;
  const more = $('#page-more');
  more.hidden = hiddenCount <= 0;
  more.textContent = showAllPageReasons ? 'Show fewer' : `Show ${hiddenCount} more signal${hiddenCount === 1 ? '' : 's'}`;
}

function renderFlagged(flagged, scanned) {
  const list = $('#flagged-list');
  list.replaceChildren(...flagged
    .sort((a, b) => b.score - a.score)
    .map((f) => el('li', { class: levelColorClass(f.level) }, [
      el('div', { class: 'row' }, [
        el('span', { class: 'text', title: f.text || '', text: truncate(f.text || f.unicodeHostname || f.hostname, 48) }),
        el('span', { class: `pill ${levelColorClass(f.level)}`, text: `${levelName(f.level)} ${f.score}` }),
      ]),
      el('div', { class: 'url', text: truncate(f.unicodeHostname !== f.hostname ? `${f.unicodeHostname} (${f.hostname})` : f.href, 110) }),
      el('div', { class: 'src', text: SOURCE_LABELS[f.source] || f.source }),
      el('ul', { class: 'why' }, f.reasons.slice(0, 3).map((r) => el('li', { text: r.detail ? `${r.label}: ${r.detail}` : r.label }))),
    ])));
  const count = $('#flagged-count');
  count.hidden = flagged.length === 0;
  count.textContent = String(flagged.length);
  const empty = $('#flagged-empty');
  empty.hidden = flagged.length > 0;
  empty.classList.toggle('ok', scanned);
  empty.textContent = scanned ? 'No risky links found on this page.' : 'No scan results yet.';
}

async function refresh() {
  tab = await currentTab();
  if (!tab) return;
  try { hostname = new URL(tab.url || '').hostname; } catch { hostname = ''; }
  $('#site-host').textContent = hostname || (tab.url ? tab.url.slice(0, 60) : 'Unavailable (grant access or click "Scan this page")');

  const { state, alwaysOn } = await send(MSG.GET_TAB_STATE, { tabId: tab.id });
  $('#permission-card').hidden = Boolean(alwaysOn);

  // Counters describe links only; the page's own verdict has its own card above.
  const flagged = state?.flagged || [];
  const threatHits = flagged.filter((f) => f.source === 'threat-list').length;
  $('#count-scanned').textContent = state?.scanned ?? 0;
  $('#count-flagged').textContent = flagged.length;
  $('#count-blocked').textContent = threatHits;
  $('#count-flagged-box').classList.toggle('hot', flagged.length > 0);
  $('#count-blocked-box').classList.toggle('hot', threatHits > 0);
  $('#status-line').textContent = state
    ? (state.enabled === false ? 'Link Shield is disabled on this site.' : `Last scan ${new Date(state.updatedAt).toLocaleTimeString()}`)
    : (alwaysOn ? 'No scan results yet for this tab — the page may still be loading, or it cannot be scanned (browser pages).' : 'Not scanned yet. Click "Scan this page".');
  $('#site-actions').hidden = !hostname || !/^https?:/.test(tab.url || '');
  const toggle = $('#site-toggle');
  toggle.checked = state ? state.enabled !== false : true;
  toggle.disabled = !hostname;
  $('#site-toggle-label').textContent = toggle.checked ? 'Protecting this site' : 'Paused on this site';
  renderPage(state?.page);
  renderFlagged(flagged, Boolean(state) && state.enabled !== false);
}

async function enableAlwaysOn() {
  try {
    const granted = await browser.permissions.request({ origins: ['<all_urls>'] });
    if (granted) {
      await send(MSG.PERMISSIONS_CHANGED);
      $('#status-line').textContent = 'Always-on protection enabled. Reload open tabs to scan them.';
      await send(MSG.SCAN_ACTIVE_TAB, { tabId: tab?.id });
    }
  } catch (err) {
    $('#status-line').textContent = 'Permission request failed: ' + err.message;
  }
  refresh();
}

async function init() {
  await refresh();
  $('#page-more').addEventListener('click', () => { showAllPageReasons = !showAllPageReasons; refresh(); });
  $('#btn-enable-always').addEventListener('click', enableAlwaysOn);
  $('#btn-scan-now').addEventListener('click', async () => {
    const res = await send(MSG.SCAN_ACTIVE_TAB, { tabId: tab?.id });
    $('#status-line').textContent = res?.ok ? 'Scanning…' : `Cannot scan this page: ${res?.error || 'unknown error'}`;
    setTimeout(refresh, 900);
    setTimeout(refresh, 2500);
  });
  $('#btn-rescan').addEventListener('click', async () => {
    await send(MSG.RESCAN_TAB, { tabId: tab?.id }).catch(() => send(MSG.SCAN_ACTIVE_TAB, { tabId: tab?.id }));
    setTimeout(refresh, 900);
  });
  $('#site-toggle').addEventListener('change', async (e) => {
    if (!hostname) return;
    await send(MSG.SET_SITE_ENABLED, { hostname, enabled: e.target.checked });
    $('#site-toggle-label').textContent = e.target.checked ? 'Protecting this site' : 'Paused on this site';
    setTimeout(refresh, 600);
  });
  $('#btn-trust').addEventListener('click', async () => {
    const page = (await send(MSG.GET_TAB_STATE, { tabId: tab.id }))?.state?.page;
    if (page?.flagged && ['high', 'critical'].includes(page.level)
      && !confirm(`This page was flagged as ${page.level} risk.\n\nTrust ${hostname} anyway? Link Shield will stop warning about it.`)) return;
    const res = await send(MSG.TRUST_SITE, { hostname });
    $('#status-line').textContent = res?.ok ? `${res.domain} added to your whitelist.` : (res?.error || 'Could not update the whitelist.');
    setTimeout(refresh, 600);
  });
  $('#btn-report').addEventListener('click', async () => {
    if (!confirm(`Add ${hostname} to your threat list?`)) return;
    const res = await send(MSG.REPORT_PAGE, { pageUrl: tab?.url, note: 'Reported from popup' });
    $('#status-line').textContent = res?.added ? 'Added to your threat list.' : 'Already on your threat list.';
    setTimeout(refresh, 600);
  });
  $('#btn-dashboard').addEventListener('click', () => openExtensionPage('dashboard/dashboard.html'));
  $('#btn-threats').addEventListener('click', () => openExtensionPage('threatlist/threatlist.html'));
  $('#btn-options').addEventListener('click', () => browser.runtime.openOptionsPage());
  browser.storage.onChanged.addListener((changes) => {
    if (tab && changes['tab:' + tab.id]) refresh();
  });
}

init();
