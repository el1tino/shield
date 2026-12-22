/**
 * Link Shield — content script.
 *
 * Responsibilities:
 *  1. Score every link on the page (viewport-first, then idle) and badge
 *     the flagged ones.
 *  2. Watch for dynamic content (MutationObserver) and SPA navigations.
 *  3. Run page-level analysis (credential forms, inspection blocking, brand
 *     impersonation) and show the banner when the page itself is flagged.
 *  4. Intercept clicks on high-risk links with a click-through interstitial.
 *  5. Report results to the background worker for badge/history/dashboard.
 *
 * The script is idempotent: injecting it twice (activeTab + registered
 * script) just triggers a rescan.
 */
import browser from 'webextension-polyfill';
import { MSG } from '../shared/messages.js';
import { createRules, scoreLink, scorePage, splitHostname } from '../engine/index.js';
import { buildSnapshot } from './snapshot.js';
import * as ui from './ui.js';

const LEVEL_ORDER = ['safe', 'suspicious', 'high', 'critical'];
const IDLE_BATCH = 40;
const MUTATION_DEBOUNCE_MS = 300;
const REPORT_DEBOUNCE_MS = 400;
/** HTML links, SVG links (also the older xlink:href) and image-map areas. */
const LINK_SELECTOR = 'a[*|href], area[href]';

/** Absolute destination. SVG links expose an SVGAnimatedString instead of a string. */
function linkHref(a) {
  if (typeof a.href === 'string') return a.href;
  try { return new URL(a.href?.baseVal ?? '', document.baseURI).href; } catch { return ''; }
}

/** A badge is an HTML element after the link; inside an SVG or image map it would not be drawn. */
const canCarryBadge = (a) => a instanceof HTMLAnchorElement;

/**
 * Identity of the current page for "is this a new page?" and "did the user
 * dismiss this warning?". Jumping to a section (#prices) is the same page;
 * hash routes (#/login) are not.
 */
function pageKey(href = location.href) {
  const i = href.indexOf('#');
  return i < 0 || /^#!?\//.test(href.slice(i)) ? href : href.slice(0, i);
}

if (window.__linkShield) {
  window.__linkShield.rescan();
} else {
  window.__linkShield = start();
}

function start() {
  /** @type {{settings:object, whitelist:string[], threatEntries:object[], siteEnabled:boolean}|null} */
  let context = null;
  let rules = null;
  let pageRegistrable = '';
  let currentPage = pageKey();

  const scanned = new WeakMap();     // anchor -> { href, verdict }
  const counted = new WeakSet();     // anchors already counted in "links scanned"
  const verdictCache = new Map();    // href + text -> verdict (many anchors share an href)
  const flaggedByHref = new Map();   // href -> verdict (+text)
  const reportedHrefs = new Set();
  const allowedOnce = new Set();     // hrefs the user chose to proceed to
  let pageVerdict = null;
  let pageReported = false;
  let bannerDismissedFor = '';
  let scannedTotal = 0;
  let scannedSinceReport = 0;
  let pendingNewFlagged = [];
  let pageNewForReport = false;

  const queue = new Set();
  let idleHandle = null;
  let mutationTimer = null;
  let reportTimer = null;
  let pageAnalysisTimer = null;

  const io = 'IntersectionObserver' in window
    ? new IntersectionObserver((entries) => {
      for (const e of entries) {
        if (e.isIntersecting) { io.unobserve(e.target); scanAnchor(e.target); queue.delete(e.target); }
      }
      scheduleReport();
    }, { rootMargin: '400px' })
    : null;

  /* ------------------------------------------------------- context */

  async function loadContext() {
    try {
      context = await browser.runtime.sendMessage({ type: MSG.GET_CONTEXT });
    } catch {
      context = null;
    }
    if (!context || !context.settings) {
      context = { settings: {}, whitelist: [], threatEntries: [], siteEnabled: true };
    }
    verdictCache.clear();
    rules = createRules({
      sensitivity: context.settings.sensitivity,
      suspiciousTlds: context.settings.suspiciousTlds,
      shorteners: context.settings.shorteners,
      whitelist: context.whitelist,
      threatEntries: context.threatEntries,
      pageBannerLevel: context.settings.pageBannerLevel,
    });
    pageRegistrable = splitHostname(location.hostname).registrable;
  }

  /* -------------------------------------------------------- linking */

  /** False while the user has paused Link Shield on this site. */
  function active() {
    return Boolean(rules) && context?.siteEnabled !== false;
  }

  function anchorText(a) {
    let t = (a.textContent || '').replace(/\s+/g, ' ').trim();
    if (!t) {
      const img = a.querySelector('img[alt]');
      t = (a.getAttribute('aria-label') || a.getAttribute('title') || a.getAttribute('alt') || img?.alt || '').trim();
    }
    return t.slice(0, 200);
  }

  function isFlagged(v) {
    return v.source === 'threat-list' || (v.level !== 'safe' && !v.whitelisted);
  }

  function scanAnchor(a) {
    if (!active() || !a.isConnected) return;
    const href = linkHref(a);
    if (!href || !/^(https?|mailto):/i.test(href)) return;
    const prev = scanned.get(a);
    if (prev && prev.href === href) return;

    const text = anchorText(a);
    const cacheKey = href + '\u0000' + text;
    let verdict = verdictCache.get(cacheKey);
    if (!verdict) {
      verdict = scoreLink({ href, text, pageUrl: location.href }, rules);
      if (verdictCache.size > 5000) verdictCache.clear();
      verdictCache.set(cacheKey, verdict);
    }
    // Same-site links: heuristics are about *outbound* destinations; the page
    // itself is judged by the page-level analysis. Threat-list hits still count,
    // and so does a link that uses this site's own redirector to leave it.
    if (verdict.source === 'heuristic' && verdict.registrable === pageRegistrable && !verdict.redirectTarget) {
      verdict = { ...verdict, score: 0, level: 'safe', reasons: [], source: 'clean' };
    }
    scanned.set(a, { href, verdict });
    // Rescans (settings changed, SPA navigation) do not inflate the statistics.
    if (!counted.has(a)) { counted.add(a); scannedTotal += 1; scannedSinceReport += 1; }

    if (isFlagged(verdict)) {
      if (context.settings.showBadges !== false && canCarryBadge(a)) ui.addBadge(a, verdict); else { a.dataset.linkShield = verdict.level; a.dataset.linkShieldSource = verdict.source; }
      if (!flaggedByHref.has(href)) {
        const entry = { ...verdict, text };
        flaggedByHref.set(href, entry);
        if (!reportedHrefs.has(href)) { reportedHrefs.add(href); pendingNewFlagged.push(entry); }
      }
    } else {
      ui.removeBadge(a);
    }
  }

  function enqueue(anchors) {
    if (!active()) return;
    for (const a of anchors) {
      if (scanned.has(a) && scanned.get(a).href === linkHref(a)) continue;
      queue.add(a);
      if (io) io.observe(a);
    }
    scheduleIdle();
  }

  function scheduleIdle() {
    if (idleHandle || !queue.size) return;
    const run = (deadline) => {
      idleHandle = null;
      let n = 0;
      for (const a of queue) {
        if (n >= IDLE_BATCH && deadline && deadline.timeRemaining && deadline.timeRemaining() < 3) break;
        queue.delete(a);
        if (io) io.unobserve(a);
        scanAnchor(a);
        n += 1;
        if (n >= IDLE_BATCH * 4) break;
      }
      scheduleReport();
      if (queue.size) scheduleIdle();
    };
    idleHandle = 'requestIdleCallback' in window ? requestIdleCallback(run, { timeout: 1500 }) : setTimeout(() => run(null), 50);
  }

  function collectAnchors(root) {
    if (!root || root.nodeType !== 1) return [];
    const out = root.matches?.(LINK_SELECTOR) ? [root] : [];
    if (root.querySelectorAll) out.push(...root.querySelectorAll(LINK_SELECTOR));
    return out;
  }

  function fullScan() {
    enqueue(collectAnchors(document.documentElement));
  }

  /* ---------------------------------------------------------- page */

  function analysePage() {
    if (!active()) return;
    const snapshot = buildSnapshot(document);
    const verdict = scorePage(snapshot, rules);
    const changed = !pageVerdict || pageVerdict.score !== verdict.score || pageVerdict.href !== verdict.href;
    pageVerdict = verdict;
    if (changed && verdict.flagged && !pageReported) { pageReported = true; pageNewForReport = true; }
    if (verdict.flagged && context.settings.showPageBanner !== false && bannerDismissedFor !== pageKey()) {
      ui.showBanner(verdict, {
        onDismiss: () => { bannerDismissedFor = pageKey(); },
        // Not offered for sites on the threat list: those are the user's own decision to block.
        onTrust: verdict.source === 'threat-list' ? null : () => browser.runtime.sendMessage({ type: MSG.TRUST_PAGE }).catch(() => null),
        onReport: async () => {
          await browser.runtime.sendMessage({ type: MSG.REPORT_PAGE, note: 'Reported from page banner' }).catch(() => {});
        },
      });
    } else if (!verdict.flagged) {
      ui.hideBanner();
    }
    // A flagged page is reported immediately; link batches can wait for the debounce.
    if (pageNewForReport) { clearTimeout(reportTimer); reportTimer = null; sendReport(); } else scheduleReport();
  }

  function schedulePageAnalysis() {
    if (pageAnalysisTimer) return;
    pageAnalysisTimer = setTimeout(() => { pageAnalysisTimer = null; analysePage(); }, 1200);
  }

  /* ------------------------------------------------------ reporting */

  function scheduleReport() {
    if (reportTimer) return;
    reportTimer = setTimeout(() => sendReport(), REPORT_DEBOUNCE_MS);
  }

  async function sendReport({ force = false } = {}) {
    reportTimer = null;
    if (!context) return;
    const delta = { scanned: scannedSinceReport, newFlagged: pendingNewFlagged, pageNew: pageNewForReport };
    scannedSinceReport = 0; pendingNewFlagged = []; pageNewForReport = false;
    if (!force && !delta.scanned && !delta.newFlagged.length && !delta.pageNew && !flaggedByHref.size && !pageVerdict?.flagged) return;
    try {
      await browser.runtime.sendMessage({
        type: MSG.SCAN_RESULT,
        pageUrl: location.href,
        hostname: location.hostname,
        flagged: [...flaggedByHref.values()],
        page: pageVerdict,
        scannedTotal,
        enabled: context.siteEnabled,
        delta,
      });
    } catch { /* background asleep or extension reloaded */ }
  }

  /* -------------------------------------------------- navigation */

  function resetForNavigation() {
    currentPage = pageKey();
    if (!active()) return;
    flaggedByHref.clear();
    reportedHrefs.clear();
    pageVerdict = null; pageReported = false;
    scannedTotal = 0; scannedSinceReport = 0; pendingNewFlagged = []; pageNewForReport = false;
    ui.hideBanner();
    ui.closeOverlay();
    // Anchors keep their verdicts (same href => same verdict) but must be re-reported.
    for (const a of document.querySelectorAll(LINK_SELECTOR)) {
      const s = scanned.get(a);
      if (s && isFlagged(s.verdict) && !flaggedByHref.has(s.href)) {
        const entry = { ...s.verdict, text: anchorText(a) };
        flaggedByHref.set(s.href, entry);
        reportedHrefs.add(s.href);
        pendingNewFlagged.push(entry);
      }
    }
    analysePage();
    fullScan();
  }

  function checkNavigation() {
    if (pageKey() !== currentPage) resetForNavigation();
  }

  /* ----------------------------------------------------- observers */

  function onMutations(records) {
    pendingRecords.push(...records);
    if (mutationTimer) return;
    mutationTimer = setTimeout(() => {
      mutationTimer = null;
      checkNavigation();
      const anchors = [];
      let formsChanged = false;
      for (const r of pendingRecords.splice(0)) {
        // Other elements carry href too (<link>, SVG <use>).
        if (r.type === 'attributes') { if (r.target.matches(LINK_SELECTOR)) anchors.push(r.target); continue; }
        for (const n of r.addedNodes) {
          anchors.push(...collectAnchors(n));
          if (n.nodeType === 1 && (n.matches?.('form, input, iframe') || n.querySelector?.('form, input[type="password"]'))) formsChanged = true;
        }
      }
      if (anchors.length) enqueue(anchors);
      if (formsChanged) schedulePageAnalysis();
    }, MUTATION_DEBOUNCE_MS);
  }
  const pendingRecords = [];
  const mo = new MutationObserver(onMutations);

  /* --------------------------------------------------- click guard */

  function onClick(e) {
    if (!active()) return;
    if (context.settings.showInterstitial === false) return;
    // Primary click, or middle-click via auxclick. Right-click must stay free
    // so the user can reach "Check this link with Link Shield".
    if (e.type === 'click' && e.button !== 0) return;
    if (e.type === 'auxclick' && e.button !== 1) return;
    // composedPath() also finds anchors inside open shadow roots of web components.
    const a = e.composedPath().find((n) => n instanceof Element && n.matches(LINK_SELECTOR))
      || e.target?.closest?.(LINK_SELECTOR);
    if (!a) return;
    const href = linkHref(a);
    if (allowedOnce.has(href)) return;
    let s = scanned.get(a);
    if (!s || s.href !== href) { scanAnchor(a); s = scanned.get(a); }
    if (!s) return;
    const v = s.verdict;
    const min = context.settings.interstitialLevel || 'high';
    const blocking = v.source === 'threat-list' || (isFlagged(v) && LEVEL_ORDER.indexOf(v.level) >= LEVEL_ORDER.indexOf(min));
    if (!blocking) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    const newTab = e.type === 'auxclick' || e.ctrlKey || e.metaKey || a.getAttribute('target') === '_blank';
    ui.showInterstitial(v, {
      onProceed: async () => {
        allowedOnce.add(href);
        // The browser blocks listed sites itself; without this the user would
        // say "proceed" here and land on a second warning.
        if (v.source === 'threat-list') await browser.runtime.sendMessage({ type: MSG.ALLOW_BLOCKED_ONCE, url: v.redirectTarget || href }).catch(() => {});
        if (newTab) window.open(href, '_blank', 'noopener');
        else location.href = href;
      },
      onBack: () => {},
    });
    browser.runtime.sendMessage({ type: MSG.INTERSTITIAL_SHOWN, verdict: v, pageUrl: location.href }).catch(() => {});
  }

  /* ----------------------------------------------------- messages */

  browser.runtime.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== 'object') return undefined;
    if (msg.type === MSG.SHOW_LINK_RESULT && msg.verdict) {
      ui.showLinkResult(msg.verdict);
      return Promise.resolve({ ok: true });
    }
    if (msg.type === MSG.REPORT_STATE) {
      checkNavigation();
      if (rules) sendReport({ force: true });
      return Promise.resolve({ ok: true });
    }
    if (msg.type === MSG.CONTEXT_CHANGED) {
      rescan();
      return Promise.resolve({ ok: true });
    }
    return undefined;
  });

  /* --------------------------------------------------------- boot */

  async function rescan() {
    await loadContext();
    // Clear previous verdicts so changed settings/lists are applied.
    for (const a of document.querySelectorAll(LINK_SELECTOR)) { scanned.delete(a); ui.removeBadge(a); }
    flaggedByHref.clear();
    pageVerdict = null;
    if (!active()) {
      queue.clear();
      ui.hideBanner();
      sendReport({ force: true }); // tells the popup and badge that this site is paused
      return;
    }
    analysePage();
    fullScan();
  }

  async function boot() {
    await loadContext();
    if (!active()) { sendReport({ force: true }); return; }
    analysePage();
    fullScan();
  }

  mo.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['href'] }); // local name: also matches xlink:href
  // Capture on window, the earliest point a content script can see a click.
  window.addEventListener('click', onClick, true);
  window.addEventListener('auxclick', onClick, true);
  window.addEventListener('popstate', checkNavigation);
  window.addEventListener('hashchange', checkNavigation);
  window.addEventListener('pagehide', () => { if (reportTimer) { clearTimeout(reportTimer); reportTimer = null; sendReport(); } });
  document.addEventListener('scroll', ui.hideTooltip, { passive: true, capture: true });

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot, { once: true });
  else boot();

  return { rescan, version: typeof __VERSION__ === 'string' ? __VERSION__ : 'dev' };
}
