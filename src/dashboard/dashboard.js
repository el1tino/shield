/** Statistics dashboard. Reads history + daily aggregates from local storage. */
import browser from 'webextension-polyfill';
import { MSG, SOURCE_LABELS } from '../shared/messages.js';
import { $, $$, el, send, fmtTime, truncate, levelColorClass } from '../shared/util.js';
import { getHistory, getDaily, getWhitelist, dayKey } from '../shared/storage.js';
import { REASON_LABELS } from '../engine/constants.js';
import { splitHostname, HOSTING_SUFFIXES } from '../engine/url.js';
import { suggestThreatIndicator } from '../engine/threatlist.js';
import { lineChart, barChart, stackedBar } from './charts.js';

const PAGE_SIZE = 50;
let history = [];
let daily = {};
let whitelist = [];
let range = 30;
let sort = { key: 'ts', dir: -1 };
let page = 0;

const REASON_COLORS = {
  'threat-list': 'var(--ls-threat)', 'cross-origin-password-form': 'var(--ls-chart-5)', 'insecure-password-form': 'var(--ls-chart-5)',
  'brand-impersonation': 'var(--ls-chart-5)', 'context-menu-blocked': 'var(--ls-chart-5)', 'keydown-blocked': 'var(--ls-chart-5)',
};

function toast(msg) {
  const t = $('#toast');
  t.textContent = msg; t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, 2500);
}

/* ------------------------------------------------------------- stats */

function renderTiles() {
  const totals = Object.values(daily).reduce((a, d) => ({ scanned: a.scanned + d.scanned, flagged: a.flagged + d.flagged, threat: a.threat + d.threat, heuristic: a.heuristic + d.heuristic, page: a.page + d.page }), { scanned: 0, flagged: 0, threat: 0, heuristic: 0, page: 0 });
  $('#t-scanned').textContent = totals.scanned.toLocaleString();
  $('#t-flagged').textContent = totals.flagged.toLocaleString();
  $('#t-flagged-rate').textContent = totals.scanned ? `${((totals.flagged / totals.scanned) * 100).toFixed(1)}% of scanned` : '';
  $('#t-sites').textContent = new Set(history.map((h) => h.pageDomain || h.domain)).size.toLocaleString();
  $('#t-threat').textContent = totals.threat.toLocaleString();
  $('#t-heur').textContent = totals.heuristic.toLocaleString();
  $('#t-page').textContent = totals.page.toLocaleString();

  const byLevel = { critical: 0, high: 0, suspicious: 0, safe: 0 };
  for (const h of history) byLevel[h.level] = (byLevel[h.level] || 0) + 1;
  stackedBar($('#risk-breakdown'), [
    { label: 'Critical', value: byLevel.critical, color: '#7f1d1d' },
    { label: 'High', value: byLevel.high, color: '#dc2626' },
    { label: 'Suspicious', value: byLevel.suspicious, color: '#d97706' },
    { label: 'Safe / whitelisted', value: byLevel.safe, color: '#16a34a' },
  ]);
}

function renderTrend() {
  const labels = [], scanned = [], flagged = [];
  for (let i = range - 1; i >= 0; i--) {
    const k = dayKey(Date.now() - i * 86400000);
    const d = daily[k] || { scanned: 0, flagged: 0 };
    labels.push(k.slice(5));
    scanned.push(d.scanned);
    flagged.push(d.flagged);
  }
  lineChart($('#trend'), { labels, series: [
    { name: 'scanned', color: 'var(--ls-chart-1)', values: scanned },
    { name: 'flagged', color: 'var(--ls-chart-2)', values: flagged },
  ] });
}

function renderBreakdowns() {
  const reasonCounts = {};
  const domainCounts = {};
  const sourceCounts = { 'threat-list': 0, heuristic: 0, page: 0, whitelist: 0 };
  for (const h of history) {
    for (const r of h.reasons || []) reasonCounts[r.id] = (reasonCounts[r.id] || 0) + 1;
    if (h.level !== 'safe') domainCounts[h.domain] = (domainCounts[h.domain] || 0) + 1;
    if (h.source in sourceCounts) sourceCounts[h.source] += 1;
  }
  barChart($('#reasons'), Object.entries(reasonCounts).sort((a, b) => b[1] - a[1]).map(([id, value]) => ({ label: REASON_LABELS[id]?.label || id, value, color: REASON_COLORS[id] || 'var(--ls-chart-3)' })), { maxBars: 12 });
  barChart($('#domains'), Object.entries(domainCounts).sort((a, b) => b[1] - a[1]).map(([label, value]) => ({ label: truncate(label, 40), value, color: 'var(--ls-chart-2)' })));
  barChart($('#sources'), [
    { label: 'Threat list', value: sourceCounts['threat-list'], color: 'var(--ls-threat)' },
    { label: 'Heuristic', value: sourceCounts.heuristic, color: 'var(--ls-chart-3)' },
    { label: 'Page-level', value: sourceCounts.page, color: 'var(--ls-chart-5)' },
    { label: 'Whitelisted', value: sourceCounts.whitelist, color: 'var(--ls-chart-4)' },
  ]);
}

/* ----------------------------------------------------------- history */

function filteredHistory() {
  const q = $('#q').value.trim().toLowerCase();
  const src = $('#f-source').value, lvl = $('#f-level').value, type = $('#f-type').value, hideWl = $('#f-hide-wl').checked;
  return history.filter((h) => (!q || h.url.toLowerCase().includes(q) || (h.page || '').toLowerCase().includes(q) || h.reasons.some((r) => (r.label || r.id).toLowerCase().includes(q)))
    && (!src || h.source === src) && (!lvl || h.level === lvl) && (!type || h.type === type) && (!hideWl || !h.whitelisted))
    .sort((a, b) => {
      const va = a[sort.key] ?? '', vb = b[sort.key] ?? '';
      return (va > vb ? 1 : va < vb ? -1 : 0) * sort.dir;
    });
}

function isWhitelisted(domain) {
  return whitelist.some((w) => domain === w || domain.endsWith('.' + w));
}

async function whitelistDomain(domain) {
  const { registrable } = splitHostname(domain);
  const next = [...new Set([...whitelist, registrable])];
  whitelist = await send(MSG.SET_WHITELIST, { whitelist: next, markHistory: true });
  toast(`Whitelisted ${registrable}`);
  await load();
}

async function addToThreatList(h) {
  // Pages: domain for attacker domains, exact URL on shared platforms (see suggestThreatIndicator).
  const indicator = h.type === 'page' ? suggestThreatIndicator(h.url, { hostingSuffixes: [...HOSTING_SUFFIXES] }) : { value: h.url };
  if (!indicator) return;
  const res = await send(MSG.THREAT_LIST_ADD, { entries: [{ ...indicator, category: 'phishing', note: `Added from dashboard (${h.level}, score ${h.score})` }] });
  toast(res.added ? `Added ${indicator.value} to the threat list` : 'Already on the threat list');
}

async function recheck(h) {
  const v = await send(MSG.RECHECK_URL, { url: h.url, pageUrl: h.page, origin: 'recheck' });
  toast(`Re-checked: ${v.level} (${v.score}/100) — ${SOURCE_LABELS[v.source] || v.source}`);
  await load();
}

function renderHistory() {
  const rows = filteredHistory();
  $('#history-count').textContent = `(${rows.length})`;
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  page = Math.min(page, pages - 1);
  const slice = rows.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
  $('#page-info').textContent = `Page ${page + 1} of ${pages}`;
  $('#prev').disabled = page === 0;
  $('#next').disabled = page >= pages - 1;
  $$('th[data-sort]').forEach((th) => { th.classList.toggle('active', th.dataset.sort === sort.key); th.classList.toggle('asc', sort.dir === 1); });

  $('#history tbody').replaceChildren(...slice.map((h) => el('tr', { class: h.type === 'page' ? 'page-event' : '' }, [
    el('td', { class: 'small', text: fmtTime(h.ts) }),
    el('td', { class: 'small', title: h.page || '', text: truncate(h.pageDomain || h.page || '—', 32) }),
    el('td', { class: 'url', title: h.url }, [
      h.type === 'page' ? el('span', { class: 'pill src-page', text: 'page' }) : null, h.type === 'page' ? ' ' : '',
      h.unicodeDomain && h.unicodeDomain !== h.domain ? el('span', { class: 'uni', text: h.unicodeDomain + ' → ' }) : null,
      truncate(h.url, 90),
    ]),
    el('td', { class: `score-cell ${levelColorClass(h.level)}`, text: `${h.score}` }),
    el('td', {}, [el('ul', { class: 'reasons' }, h.reasons.slice(0, 4).map((r) => el('li', { title: r.detail || '', text: r.label || r.id })))]),
    el('td', {}, [el('span', { class: `pill src-${h.source}`, text: h.source }), h.origin && h.origin !== 'scan' ? el('div', { class: 'small muted', text: h.origin }) : null]),
    el('td', { text: h.whitelisted || isWhitelisted(h.domain) ? 'yes' : 'no' }),
    el('td', {}, [el('div', { class: 'actions' }, [
      el('button', { class: 'btn sm', text: 'Whitelist', title: 'Trust this domain', onclick: () => whitelistDomain(h.domain) }),
      el('button', { class: 'btn sm danger', text: '+ Threat list', onclick: () => addToThreatList(h) }),
      el('button', { class: 'btn sm', text: 'Re-check', onclick: () => recheck(h) }),
    ])]),
  ])));
}

/* -------------------------------------------------------------- init */

async function load() {
  [history, daily, whitelist] = await Promise.all([getHistory(), getDaily(), getWhitelist()]);
  renderTiles();
  renderTrend();
  renderBreakdowns();
  renderHistory();
}

function init() {
  load();
  $$('.seg .btn').forEach((b) => b.addEventListener('click', () => {
    $$('.seg .btn').forEach((x) => x.classList.remove('active'));
    b.classList.add('active');
    range = Number(b.dataset.range);
    renderTrend();
  }));
  ['#q', '#f-source', '#f-level', '#f-type', '#f-hide-wl'].forEach((s) => $(s).addEventListener('input', () => { page = 0; renderHistory(); }));
  $$('th[data-sort]').forEach((th) => th.addEventListener('click', () => {
    const key = th.dataset.sort;
    sort = { key, dir: sort.key === key ? -sort.dir : -1 };
    renderHistory();
  }));
  $('#prev').addEventListener('click', () => { page -= 1; renderHistory(); });
  $('#next').addEventListener('click', () => { page += 1; renderHistory(); });
  browser.runtime.onMessage.addListener((msg) => { if (msg?.type === MSG.DATA_CHANGED) load(); });
  window.addEventListener('resize', () => { renderTrend(); renderBreakdowns(); });
}

init();
