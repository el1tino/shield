/** Threat list manager page. */
import browser from 'webextension-polyfill';
import { MSG } from '../shared/messages.js';
import { $, $$, el, send, downloadText, fmtTime, fmtRelative } from '../shared/util.js';
import { exportEntries } from '../engine/threatlist.js';

let data = { entries: [], sources: {}, remoteList: {} };
let sort = { key: 'addedAt', dir: -1 };
const selected = new Set();

function sourceLabel(src) {
  if (src === 'manual') return 'Manual';
  if (src === 'import') return 'Imported';
  if (src.startsWith('remote:')) return `Remote (${data.sources[src]?.name || src})`;
  return src;
}

function filtered() {
  const q = $('#filter').value.trim().toLowerCase();
  const type = $('#filter-type').value;
  const src = $('#filter-source').value;
  return data.entries.filter((e) => (!q || e.value.includes(q) || (e.note || '').toLowerCase().includes(q))
    && (!type || e.type === type)
    && (!src || (src === 'remote' ? e.source.startsWith('remote:') : e.source === src)))
    .sort((a, b) => {
      const va = a[sort.key], vb = b[sort.key];
      return (va > vb ? 1 : va < vb ? -1 : 0) * sort.dir;
    });
}

function renderEntries() {
  const rows = filtered();
  $('#entry-count').textContent = `(${rows.length} of ${data.entries.length})`;
  $('#entries-empty').hidden = data.entries.length > 0;
  $('#entries tbody').replaceChildren(...rows.map((e) => el('tr', {}, [
    el('td', {}, [el('input', { type: 'checkbox', 'data-id': e.id, checked: selected.has(e.id) || null, 'aria-label': 'Select entry', onchange: (ev) => { ev.target.checked ? selected.add(e.id) : selected.delete(e.id); updateSelection(); } })]),
    el('td', { class: 'value', text: e.value }),
    el('td', { text: e.type }),
    el('td', { text: e.category }),
    el('td', { text: e.note || '' }),
    el('td', { class: 'src-' + e.source.split(':')[0], text: sourceLabel(e.source) }),
    el('td', { class: 'small muted', text: fmtTime(e.addedAt) }),
    el('td', {}, [el('button', { class: 'btn sm danger', text: 'Remove', onclick: () => remove([e.id]) })]),
  ])));
  updateSelection();
}

function updateSelection() {
  $('#btn-remove-selected').disabled = selected.size === 0;
  $('#btn-remove-selected').textContent = selected.size ? `Remove selected (${selected.size})` : 'Remove selected';
}

function renderSources() {
  const groups = { manual: 0, import: 0 };
  for (const e of data.entries) {
    if (e.source.startsWith('remote:')) groups[e.source] = (groups[e.source] || 0) + 1; else groups[e.source] = (groups[e.source] || 0) + 1;
  }
  const rows = Object.entries(groups).map(([src, count]) => {
    const meta = data.sources[src];
    return el('tr', {}, [
      el('td', {}, [el('strong', { text: sourceLabel(src) }), meta?.url ? el('div', { class: 'small muted mono', text: meta.url }) : null, meta?.error ? el('div', { class: 'small', style: 'color:var(--ls-high)', text: 'Last error: ' + meta.error }) : null]),
      el('td', { text: String(count) }),
      el('td', { class: 'small muted', text: meta?.lastUpdated ? fmtRelative(meta.lastUpdated) : (src === 'manual' ? '—' : 'n/a') }),
      el('td', {}, [count || meta ? el('button', { class: 'btn sm danger', text: src === 'manual' ? 'Clear manual' : 'Clear source', onclick: () => clearSource(src) }) : null]),
    ]);
  });
  $('#sources tbody').replaceChildren(...rows);
}

function renderRemote() {
  const r = data.remoteList || {};
  $('#remote-enabled').checked = Boolean(r.enabled);
  $('#remote-url').value = r.url || '';
  $('#remote-interval').value = r.intervalHours || 24;
  const remoteMeta = Object.values(data.sources).find((s) => s.url === r.url);
  const status = $('#remote-status');
  status.className = 'small' + (remoteMeta?.error ? ' err' : '');
  status.textContent = remoteMeta
    ? `${remoteMeta.count} entries · last updated ${fmtRelative(remoteMeta.lastUpdated)}${remoteMeta.error ? ` · error: ${remoteMeta.error}` : ''}`
    : (r.enabled ? 'Not fetched yet.' : 'Disabled.');
}

async function load() {
  data = await send(MSG.THREAT_LIST_GET);
  renderEntries();
  renderSources();
  renderRemote();
}

async function remove(ids) {
  await send(MSG.THREAT_LIST_REMOVE, { ids });
  ids.forEach((id) => selected.delete(id));
  await load();
}

async function clearSource(src) {
  if (!confirm(`Remove every entry from "${sourceLabel(src)}"? Other sources are untouched.`)) return;
  await send(MSG.THREAT_LIST_CLEAR_SOURCE, { source: src });
  await load();
}

async function importText(text) {
  const res = await send(MSG.THREAT_LIST_IMPORT, { text });
  const out = $('#import-result');
  out.className = 'small ' + (res.parsed ? 'ok' : 'err');
  out.textContent = `Parsed ${res.parsed}, added ${res.added} new (${res.parsed - res.added} duplicates), ${res.invalid} invalid${res.errors?.length ? ': ' + res.errors.join(' · ') : ''}.`;
  await load();
}

function init() {
  load();
  $('#add-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await send(MSG.THREAT_LIST_ADD, { entries: [{ value: $('#add-value').value, type: $('#add-type').value || undefined, category: $('#add-category').value, note: $('#add-note').value }] });
    if (res.invalid) { alert('That does not look like a URL, domain or e-mail address.'); return; }
    $('#add-value').value = ''; $('#add-note').value = '';
    await load();
  });
  $('#btn-import').addEventListener('click', () => importText($('#import-text').value));
  $('#import-file').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (file) await importText(await file.text());
    e.target.value = '';
  });
  $('#btn-remote-save').addEventListener('click', async () => {
    await send(MSG.THREAT_LIST_SET_REMOTE, { remoteList: { enabled: $('#remote-enabled').checked, url: $('#remote-url').value.trim(), intervalHours: Number($('#remote-interval').value) || 24 } });
    await load();
  });
  $('#btn-remote-now').addEventListener('click', async () => {
    await send(MSG.THREAT_LIST_SET_REMOTE, { remoteList: { enabled: $('#remote-enabled').checked, url: $('#remote-url').value.trim(), intervalHours: Number($('#remote-interval').value) || 24 } });
    $('#remote-status').textContent = 'Fetching…';
    const res = await send(MSG.THREAT_LIST_UPDATE_NOW);
    await load();
    if (!res.ok) { $('#remote-status').className = 'small err'; $('#remote-status').textContent = 'Update failed: ' + res.error; }
  });
  $('#btn-export-json').addEventListener('click', () => downloadText('link-shield-threat-list.json', exportEntries(data.entries, 'json'), 'application/json'));
  $('#btn-export-csv').addEventListener('click', () => downloadText('link-shield-threat-list.csv', exportEntries(data.entries, 'csv'), 'text/csv'));
  $('#btn-remove-selected').addEventListener('click', () => remove([...selected]));
  $('#select-all').addEventListener('change', (e) => {
    filtered().forEach((en) => e.target.checked ? selected.add(en.id) : selected.delete(en.id));
    renderEntries();
  });
  ['#filter', '#filter-type', '#filter-source'].forEach((s) => $(s).addEventListener('input', renderEntries));
  $$('th[data-sort]').forEach((th) => th.addEventListener('click', () => {
    const key = th.dataset.sort;
    sort = { key, dir: sort.key === key ? -sort.dir : 1 };
    renderEntries();
  }));
  browser.runtime.onMessage.addListener((msg) => { if (msg?.type === MSG.DATA_CHANGED) load(); });
}

init();
