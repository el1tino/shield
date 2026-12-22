/** Options page: settings, whitelist, heuristic lists, history export. */
import browser from 'webextension-polyfill';
import { MSG } from '../shared/messages.js';
import { $, send, downloadText, csvEscape } from '../shared/util.js';
import { DEFAULT_SUSPICIOUS_TLDS, DEFAULT_SHORTENERS } from '../engine/constants.js';
import { playAlertTone } from '../shared/alertTone.js';
import { normalizeWhitelistEntry } from '../shared/historyModel.js';

const fields = ['sensitivity', 'showBadges', 'showInterstitial', 'interstitialLevel', 'showPageBanner', 'pageBannerLevel', 'historyEnabled', 'soundEnabled', 'soundLevel', 'soundVolume'];
const NUMERIC = new Set(['soundVolume']);

/** Grey out dependent controls when their master switch is off. */
function syncDependents() {
  $('#interstitialLevel').disabled = !$('#showInterstitial').checked;
  $('#pageBannerLevel').disabled = !$('#showPageBanner').checked;
  for (const id of ['soundLevel', 'soundVolume', 'btn-test-sound']) $('#' + id).disabled = !$('#soundEnabled').checked;
  $('#soundVolume-out').textContent = `${$('#soundVolume').value}%`;
}

function markDirty() {
  $('#save-status').textContent = 'Unsaved changes';
  $('#save-status').className = 'small dirty';
}

function status(msg) {
  $('#save-status').textContent = msg;
  $('#save-status').className = 'small muted';
  setTimeout(() => { if ($('#save-status').textContent === msg) $('#save-status').textContent = ''; }, 3000);
}

async function load() {
  const settings = await send(MSG.GET_SETTINGS);
  for (const f of fields) {
    const input = $('#' + f);
    if (input.type === 'checkbox') input.checked = Boolean(settings[f]); else input.value = settings[f];
  }
  $('#suspiciousTlds').value = settings.suspiciousTlds.join(', ');
  $('#shorteners').value = settings.shorteners.join(', ');
  $('#whitelist').value = (await send(MSG.GET_WHITELIST)).join('\n');
  syncDependents();
  await refreshPermission();
}

async function refreshPermission() {
  const granted = await browser.permissions.contains({ origins: ['<all_urls>'] }).catch(() => false);
  $('#perm-status').textContent = granted
    ? 'Every page and link is checked automatically.'
    : 'Pages are only checked when you click the Link Shield icon and ask for it. Sites on your threat list are still blocked.';
  $('#perm-mode').textContent = granted ? 'On' : 'Off';
  $('#perm-mode').className = `pill ${granted ? 'lvl-safe' : 'src-clean'}`;
  $('#btn-grant').hidden = granted;
  $('#btn-revoke').hidden = !granted;
}

async function save() {
  const settings = {};
  for (const f of fields) {
    const input = $('#' + f);
    settings[f] = input.type === 'checkbox' ? input.checked : NUMERIC.has(f) ? Number(input.value) : input.value;
  }
  const splitList = (v) => v.split(/[\s,]+/).map((s) => s.trim().toLowerCase().replace(/^\./, '')).filter(Boolean);
  settings.suspiciousTlds = splitList($('#suspiciousTlds').value);
  settings.shorteners = splitList($('#shorteners').value);
  await send(MSG.SET_SETTINGS, { settings });
  const wanted = $('#whitelist').value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const saved = await send(MSG.SET_WHITELIST, { whitelist: wanted });
  // Show what was really stored ("https://example.com/x" becomes "example.com"), and say so when a line was not a site.
  $('#whitelist').value = saved.join('\n');
  const rejected = wanted.filter((s) => !normalizeWhitelistEntry(s));
  status(rejected.length ? `Saved, except: ${rejected.slice(0, 3).join(', ')} (not a site address).` : 'Saved.');
}

async function exportHistory(format) {
  const history = await send(MSG.GET_HISTORY);
  if (format === 'csv') {
    const cols = ['ts', 'type', 'url', 'domain', 'page', 'score', 'level', 'source', 'reasons', 'whitelisted', 'origin'];
    const rows = [cols.join(',')].concat(history.map((h) => cols.map((c) => csvEscape(c === 'ts' ? new Date(h.ts).toISOString() : c === 'reasons' ? h.reasons.map((r) => r.id).join('|') : h[c])).join(',')));
    downloadText('link-shield-history.csv', rows.join('\n'), 'text/csv');
  } else {
    downloadText('link-shield-history.json', JSON.stringify({ exportedAt: new Date().toISOString(), events: history }, null, 2), 'application/json');
  }
}

async function init() {
  await load();
  document.querySelector('main').addEventListener('input', (e) => { if (e.target.closest('section')) { markDirty(); syncDependents(); } });
  $('#btn-test-sound').addEventListener('click', () => playAlertTone($('#soundLevel').value, Number($('#soundVolume').value) / 100));
  $('#btn-save').addEventListener('click', save);
  $('#btn-reset-lists').addEventListener('click', () => {
    $('#suspiciousTlds').value = DEFAULT_SUSPICIOUS_TLDS.join(', ');
    $('#shorteners').value = DEFAULT_SHORTENERS.join(', ');
  });
  $('#btn-grant').addEventListener('click', async () => {
    const ok = await browser.permissions.request({ origins: ['<all_urls>'] }).catch(() => false);
    if (ok) await send(MSG.PERMISSIONS_CHANGED);
    refreshPermission();
  });
  $('#btn-revoke').addEventListener('click', async () => {
    await browser.permissions.remove({ origins: ['<all_urls>'] }).catch(() => false);
    await send(MSG.PERMISSIONS_CHANGED);
    refreshPermission();
  });
  $('#btn-export-json').addEventListener('click', () => exportHistory('json'));
  $('#btn-export-csv').addEventListener('click', () => exportHistory('csv'));
  $('#btn-clear').addEventListener('click', async () => {
    if (!confirm('Delete all history and statistics? This cannot be undone.')) return;
    await send(MSG.CLEAR_HISTORY);
    status('History cleared.');
  });
}

init();
