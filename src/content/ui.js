/**
 * In-page UI: badges (light DOM), and a shadow-DOM overlay hosting the
 * tooltip, the page-level banner, the click-through interstitial and the
 * "check this link" result panel. The shadow root isolates our styles from
 * the host page in both directions.
 *
 * Threat model: the page we are warning about is hostile and can run
 * arbitrary script. It must not be able to dismiss our warnings or click
 * "Proceed anyway" for the user. Hence:
 *  - the shadow root is *closed*, so page script cannot reach our buttons;
 *  - every action handler requires `event.isTrusted` (a real user gesture);
 *  - if the page removes our host element, it is re-attached.
 * The page can still cover or restyle its own document, so the in-page UI is
 * best-effort; the toolbar badge and popup are the tamper-proof channels.
 */
import { SOURCE_LABELS } from '../shared/messages.js';

const LEVEL_TEXT = { suspicious: 'Suspicious', high: 'High risk', critical: 'Critical' };
const LEVEL_ICON = { suspicious: '!', high: '!', critical: '✕' };

const STYLES = `
:host { all: initial; }
* { box-sizing: border-box; }
.ls-font { font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: #0f172a; }
.ls-banner {
  position: fixed; top: 0; left: 0; right: 0; z-index: 2147483646;
  display: flex; gap: 12px; align-items: flex-start; padding: 12px 16px;
  background: #fff7ed; border-bottom: 3px solid #d97706; box-shadow: 0 4px 16px rgba(15,23,42,.18);
}
.ls-banner[data-level="high"] { background: #fef2f2; border-color: #dc2626; }
.ls-banner[data-level="critical"] { background: #fef2f2; border-color: #7f1d1d; }
.ls-banner .ls-shield { flex: 0 0 auto; width: 28px; height: 28px; }
.ls-banner .ls-body { flex: 1 1 auto; min-width: 0; }
.ls-banner h2 { margin: 0 0 2px; font-size: 15px; font-weight: 700; }
.ls-banner p { margin: 0; font-size: 13px; color: #334155; }
.ls-banner ul { margin: 6px 0 0; padding-left: 18px; font-size: 13px; color: #334155; }
.ls-banner li { margin: 2px 0; }
.ls-banner li small { color: #64748b; margin-left: 6px; }
.ls-banner [hidden] { display: none; }
.ls-banner .ls-help { margin-top: 8px; }
.ls-confirm { margin-top: 8px; padding: 8px 10px; border: 1px solid #94a3b8; border-radius: 8px; background: rgba(255,255,255,.6); }
.ls-confirm p { margin-bottom: 8px; }
.ls-actions { display: flex; gap: 6px; flex-wrap: wrap; flex: 0 0 auto; }
.ls-btn {
  appearance: none; border: 1px solid #94a3b8; background: #fff; color: #0f172a; border-radius: 6px;
  padding: 6px 10px; font: 600 13px system-ui, sans-serif; cursor: pointer;
}
.ls-btn:hover { background: #f1f5f9; }
.ls-btn.primary { background: #2563eb; border-color: #2563eb; color: #fff; }
.ls-btn.primary:hover { background: #1d4ed8; }
.ls-btn.danger { background: #dc2626; border-color: #dc2626; color: #fff; }
.ls-btn.danger:hover { background: #b91c1c; }
.ls-pill { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #fff; background: #d97706; vertical-align: middle; }
.ls-pill[data-level="high"] { background: #dc2626; } .ls-pill[data-level="critical"] { background: #7f1d1d; } .ls-pill[data-level="safe"] { background: #16a34a; }
.ls-tooltip {
  position: fixed; z-index: 2147483647; max-width: 360px; padding: 10px 12px; border-radius: 8px;
  background: #0f172a; color: #e2e8f0; font-size: 12px; box-shadow: 0 8px 24px rgba(0,0,0,.35); pointer-events: none;
}
.ls-tooltip strong { color: #fff; }
.ls-tooltip .ls-host { font-family: ui-monospace, Menlo, monospace; word-break: break-all; color: #fca5a5; }
.ls-tooltip ul { margin: 6px 0 0; padding-left: 16px; }
.ls-tooltip li { margin: 2px 0; }
.ls-overlay {
  position: fixed; inset: 0; z-index: 2147483647; background: rgba(15,23,42,.72); backdrop-filter: blur(2px);
  display: flex; align-items: center; justify-content: center; padding: 24px;
}
.ls-dialog {
  width: min(560px, 100%); background: #fff; border-radius: 14px; overflow: hidden; box-shadow: 0 24px 64px rgba(0,0,0,.4);
}
.ls-dialog header { display: flex; align-items: center; gap: 12px; padding: 16px 20px; color: #fff; background: #dc2626; }
.ls-dialog header[data-level="critical"] { background: #7f1d1d; }
.ls-dialog header[data-level="suspicious"] { background: #d97706; }
.ls-dialog header[data-level="safe"] { background: #16a34a; }
.ls-dialog header h1 { margin: 0; font-size: 18px; }
.ls-dialog header small { display: block; font-size: 12px; opacity: .9; }
.ls-dialog section { padding: 16px 20px; }
.ls-dialog .ls-url { font-family: ui-monospace, Menlo, monospace; font-size: 13px; word-break: break-all; background: #f1f5f9; padding: 8px 10px; border-radius: 6px; }
.ls-dialog ul { margin: 12px 0 0; padding-left: 18px; }
.ls-dialog li { margin: 4px 0; font-size: 13px; }
.ls-dialog li small { color: #64748b; display: block; }
.ls-dialog footer { display: flex; justify-content: flex-end; gap: 8px; padding: 12px 20px 18px; }
.ls-score { font-size: 28px; font-weight: 800; margin-left: auto; }
@media (max-width: 760px) {
  .ls-banner { flex-wrap: wrap; }
  .ls-banner .ls-body { flex-basis: calc(100% - 48px); }
  .ls-banner > .ls-actions { flex-basis: 100%; }
}
@media (prefers-color-scheme: dark) {
  .ls-font { color: #e2e8f0; }
  .ls-banner { background: #3b2a12; }
  .ls-banner[data-level="high"], .ls-banner[data-level="critical"] { background: #3a1616; }
  .ls-banner p, .ls-banner ul { color: #cbd5e1; }
  .ls-banner li small, .ls-dialog li small { color: #94a3b8; }
  .ls-confirm { background: rgba(15,23,42,.4); border-color: #475569; }
  .ls-btn { background: #1e293b; color: #e2e8f0; border-color: #475569; }
  .ls-btn:hover { background: #273449; }
  .ls-dialog { background: #1e293b; }
  .ls-dialog .ls-url { background: #0f172a; }
}
`;

let host = null;
let shadow = null;
let guard = null;

function ensureRoot() {
  if (shadow) {
    if (!host.isConnected) (document.documentElement || document.body).append(host);
    return shadow;
  }
  host = document.createElement('div');
  host.id = 'link-shield-host';
  host.style.cssText = 'all:initial;position:fixed;top:0;left:0;width:0;height:0;z-index:2147483647;';
  // The e2e build uses an open root so Playwright can assert on the UI;
  // scripts/verify-build.mjs checks the release bundles keep it closed.
  shadow = host.attachShadow({ mode: typeof __E2E__ !== 'undefined' && __E2E__ ? 'open' : 'closed' });
  const style = document.createElement('style');
  style.textContent = STYLES;
  shadow.append(style);
  (document.documentElement || document.body).append(host);
  // Re-attach if the page removes our host while a warning is on screen.
  guard = new MutationObserver(() => {
    if (!host.isConnected && (banner || overlay)) (document.documentElement || document.body).append(host);
  });
  guard.observe(document.documentElement, { childList: true, subtree: true });
  return shadow;
}

/** Wrap a click handler so only genuine user gestures trigger it. */
function trusted(fn) {
  return (e) => { if (e && e.isTrusted === false) return; fn(e); };
}

function shieldSvg(size = 28) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 128 128');
  svg.setAttribute('width', size);
  svg.setAttribute('height', size);
  svg.classList.add('ls-shield');
  const p = document.createElementNS(ns, 'path');
  p.setAttribute('d', 'M64 6 L112 24 V60 C112 90 92 112 64 122 C36 112 16 90 16 60 V24 Z');
  p.setAttribute('fill', '#2563eb');
  svg.append(p);
  const g = document.createElementNS(ns, 'path');
  g.setAttribute('d', 'M56 74 L50 80 a14 14 0 0 1 -20 -20 l12 -12 a14 14 0 0 1 20 0 M72 54 L78 48 a14 14 0 0 1 20 20 l-12 12 a14 14 0 0 1 -20 0 M54 74 L74 54');
  g.setAttribute('fill', 'none'); g.setAttribute('stroke', '#fff'); g.setAttribute('stroke-width', '11'); g.setAttribute('stroke-linecap', 'round');
  svg.append(g);
  return svg;
}

function h(tag, props = {}, children = []) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') n.className = v;
    else if (k === 'text') n.textContent = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined && v !== false) n.setAttribute(k, v === true ? '' : v);
  }
  for (const c of [].concat(children)) if (c !== null && c !== undefined) n.append(c instanceof Node ? c : String(c));
  return n;
}

function reasonList(verdict) {
  return h('ul', {}, verdict.reasons.map((r) => h('li', {}, [h('strong', { text: r.label }), r.detail ? h('small', { text: r.detail }) : null])));
}

/* ------------------------------------------------------------- badges */

export function addBadge(anchor, verdict) {
  removeBadge(anchor);
  const badge = h('span', {
    class: 'ls-badge', 'data-level': verdict.level, 'data-source': verdict.source, role: 'img',
    'aria-label': `Link Shield: ${LEVEL_TEXT[verdict.level] || verdict.level}, score ${verdict.score}. ${verdict.reasons[0]?.label || ''}`,
    title: `Link Shield: ${LEVEL_TEXT[verdict.level] || verdict.level} (${verdict.score}/100)`, text: LEVEL_ICON[verdict.level] || '!',
  });
  badge.addEventListener('mouseenter', () => showTooltip(badge, verdict));
  badge.addEventListener('mouseleave', hideTooltip);
  anchor.dataset.linkShield = verdict.level;
  anchor.dataset.linkShieldSource = verdict.source;
  anchor.insertAdjacentElement('afterend', badge);
  anchor.__lsBadge = badge;
}

export function removeBadge(anchor) {
  if (anchor.__lsBadge) { anchor.__lsBadge.remove(); anchor.__lsBadge = null; }
  delete anchor.dataset.linkShield;
  delete anchor.dataset.linkShieldSource;
}

/* ------------------------------------------------------------ tooltip */

let tooltip = null;
export function showTooltip(target, verdict) {
  const root = ensureRoot();
  hideTooltip();
  tooltip = h('div', { class: 'ls-tooltip ls-font' }, [
    h('div', {}, [h('strong', { text: `Link Shield · ${LEVEL_TEXT[verdict.level] || verdict.level} · ${verdict.score}/100` })]),
    h('div', { text: SOURCE_LABELS[verdict.source] || verdict.source }),
    h('div', { class: 'ls-host', text: verdict.unicodeHostname !== verdict.hostname ? `${verdict.unicodeHostname}  →  ${verdict.hostname}` : verdict.hostname }),
    h('ul', {}, verdict.reasons.slice(0, 5).map((r) => h('li', { text: r.detail ? `${r.label}: ${r.detail}` : r.label }))),
  ]);
  root.append(tooltip);
  const rect = target.getBoundingClientRect();
  const tw = tooltip.offsetWidth, th = tooltip.offsetHeight;
  let x = rect.left, y = rect.bottom + 6;
  if (x + tw > window.innerWidth - 8) x = Math.max(8, window.innerWidth - tw - 8);
  if (y + th > window.innerHeight - 8) y = Math.max(8, rect.top - th - 6);
  tooltip.style.left = `${x}px`;
  tooltip.style.top = `${y}px`;
}
export function hideTooltip() {
  if (tooltip) { tooltip.remove(); tooltip = null; }
}

/* ------------------------------------------------------------- banner */

const PASSWORD_REASONS = new Set(['cross-origin-password-form', 'insecure-password-form', 'password-form-on-flagged-url']);

/** One sentence that says what is wrong, for someone who will not read further. */
function bannerTitle(verdict) {
  if (verdict.source === 'threat-list') return 'This site is on your threat list';
  const brand = verdict.reasons.find((r) => r.brand)?.brand;
  if (brand) return `This page may be pretending to be ${brand}`;
  return verdict.reasons.some((r) => PASSWORD_REASONS.has(r.id)) ? 'This page may be trying to steal your password' : 'This page may be a scam';
}

let banner = null;
export function showBanner(verdict, { onDismiss, onReport, onTrust }) {
  const root = ensureRoot();
  hideBanner();
  const site = verdict.unicodeHostname || verdict.hostname;
  const details = h('div', { hidden: true }, [
    reasonList(verdict),
    h('p', { class: 'ls-help', text: 'Already typed a password here? Change it now. Open the real site by typing its address yourself, not from a link.' }),
    h('p', { class: 'ls-help', text: `Risk score ${verdict.score} of 100.` }),
  ]);
  // Trusting a site silences every later warning, and a scam page may tell
  // people to press this very button, so it takes a second, explained step.
  const confirm = onTrust ? h('div', { class: 'ls-confirm', hidden: true }, [
    h('p', { text: `Only do this if you know ${site} yourself. Never do it because the page, an e-mail or a caller told you to.` }),
    h('div', { class: 'ls-actions' }, [
      h('button', { class: 'ls-btn', text: 'Yes, trust this site', onclick: trusted(async () => { hideBanner(); await onTrust(); }) }),
      h('button', { class: 'ls-btn primary', text: 'Keep the warning', onclick: () => { confirm.hidden = true; pushPageDown(); } }),
    ]),
  ]) : null;
  banner = h('div', { class: 'ls-banner ls-font', 'data-level': verdict.level, role: 'alert' }, [
    shieldSvg(28),
    h('div', { class: 'ls-body' }, [
      h('h2', {}, [
        `${bannerTitle(verdict)} `,
        h('span', { class: 'ls-pill', 'data-level': verdict.level, text: LEVEL_TEXT[verdict.level] || verdict.level }),
      ]),
      h('p', { text: `Do not type passwords or card details on ${site}. The safest thing is to close this page.` }),
      details,
      confirm,
    ]),
    h('div', { class: 'ls-actions' }, [
      h('button', { class: 'ls-btn', text: 'Why?', 'aria-expanded': 'false', onclick: trusted((e) => { details.hidden = !details.hidden; e.currentTarget.setAttribute('aria-expanded', String(!details.hidden)); pushPageDown(); }) }),
      h('button', { class: 'ls-btn danger', text: 'Block this site', onclick: trusted((e) => { e.currentTarget.disabled = true; e.currentTarget.textContent = 'Blocked'; onReport?.(); }) }),
      confirm ? h('button', { class: 'ls-btn', text: 'This site is safe', onclick: trusted(() => { confirm.hidden = false; pushPageDown(); }) }) : null,
      h('button', { class: 'ls-btn', text: 'Dismiss', 'aria-label': 'Dismiss warning', onclick: trusted(() => { hideBanner(); onDismiss?.(); }) }),
    ]),
  ]);
  root.append(banner);
  pushPageDown();
}
export function hideBanner() {
  if (banner) { banner.remove(); banner = null; }
  pushPageDown();
}

/** Keep the page content visible below the fixed banner. */
function pushPageDown() {
  const h = banner ? banner.offsetHeight : 0;
  const html = document.documentElement;
  if (h) {
    if (!html.dataset.lsMargin) html.dataset.lsMargin = html.style.marginTop || '';
    html.style.setProperty('margin-top', `${h}px`, 'important');
  } else if (html.dataset.lsMargin !== undefined) {
    html.style.marginTop = html.dataset.lsMargin;
    delete html.dataset.lsMargin;
  }
}

/* ------------------------------------------------------- interstitial */

let overlay = null;
export function showInterstitial(verdict, { onProceed, onBack }) {
  closeOverlay();
  const dialog = h('div', { class: 'ls-dialog ls-font', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'ls-int-title' }, [
    h('header', { 'data-level': verdict.level }, [
      shieldSvg(32),
      h('div', {}, [
        h('h1', { id: 'ls-int-title', text: 'This link looks dangerous' }),
        h('small', { text: SOURCE_LABELS[verdict.source] || verdict.source }),
      ]),
      h('div', { class: 'ls-score', text: `${verdict.score}` }),
    ]),
    h('section', {}, [
      h('p', { text: 'Link Shield stopped it before it opened. It leads to:' }),
      h('div', { class: 'ls-url', text: verdict.href }),
      verdict.unicodeHostname !== verdict.hostname ? h('p', {}, [h('strong', { text: 'Looks like: ' }), verdict.unicodeHostname, ' — really is: ', h('code', { text: verdict.hostname })]) : null,
      reasonList(verdict),
    ]),
    h('footer', {}, [
      h('button', { class: 'ls-btn', text: 'Proceed anyway', onclick: trusted(() => { closeOverlay(); onProceed?.(); }) }),
      h('button', { class: 'ls-btn primary', text: 'Go back (recommended)', autofocus: true, onclick: () => { closeOverlay(); onBack?.(); } }),
    ]),
  ]);
  openOverlay(dialog, onBack);
}

let overlayKeyHandler = null;

/** Show a modal dialog: backdrop click and Escape go back; Tab stays inside the dialog. */
function openOverlay(dialog, onBack) {
  const root = ensureRoot();
  overlay = h('div', { class: 'ls-overlay', onclick: (e) => { if (e.target === overlay) { closeOverlay(); onBack?.(); } } }, [dialog]);
  root.append(overlay);
  (dialog.querySelector('.primary') || dialog.querySelector('button'))?.focus();
  overlayKeyHandler = (e) => {
    if (e.key === 'Escape') { e.stopPropagation(); closeOverlay(); onBack?.(); return; }
    if (e.key === 'Tab') {
      const buttons = [...dialog.querySelectorAll('button')];
      const idx = buttons.indexOf(shadow.activeElement);
      e.preventDefault();
      buttons[(idx + (e.shiftKey ? -1 : 1) + buttons.length) % buttons.length]?.focus();
    }
  };
  document.addEventListener('keydown', overlayKeyHandler, true);
}

/** Result panel for the context-menu "Check this link" action. */
export function showLinkResult(verdict) {
  closeOverlay();
  const safe = verdict.level === 'safe';
  const dialog = h('div', { class: 'ls-dialog ls-font', role: 'dialog' }, [
    h('header', { 'data-level': verdict.level }, [
      shieldSvg(32),
      h('div', {}, [
        h('h1', { text: safe ? 'No problems found' : `${LEVEL_TEXT[verdict.level]} link` }),
        h('small', { text: SOURCE_LABELS[verdict.source] || verdict.source }),
      ]),
      h('div', { class: 'ls-score', text: `${verdict.score}` }),
    ]),
    h('section', {}, [
      h('div', { class: 'ls-url', text: verdict.href }),
      verdict.unicodeHostname && verdict.unicodeHostname !== verdict.hostname ? h('p', {}, ['Displayed as ', h('strong', { text: verdict.unicodeHostname }), ' — real domain ', h('code', { text: verdict.hostname })]) : null,
      verdict.reasons.length ? reasonList(verdict) : h('p', { text: 'Nothing suspicious was found in this address. That is not a guarantee that it is safe.' }),
    ]),
    h('footer', {}, [h('button', { class: 'ls-btn primary', text: 'Close', onclick: closeOverlay })]),
  ]);
  openOverlay(dialog, null);
}

export function closeOverlay() {
  if (overlay) { overlay.remove(); overlay = null; }
  if (overlayKeyHandler) { document.removeEventListener('keydown', overlayKeyHandler, true); overlayKeyHandler = null; }
}
