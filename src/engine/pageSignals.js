/**
 * Page-level signals: is *this page* a phishing / credential-harvesting site?
 *
 * The content script builds a plain `PageSnapshot` object from the DOM and
 * hands it here, so this module has no DOM dependency and can be tested with
 * literal fixtures.
 *
 * @typedef {object} PageSnapshot
 * @property {string}   url                 page URL
 * @property {string}   [title]
 * @property {Object.<string,string>} [meta] name/property -> content
 * @property {string[]} [logoAlts]          alt / aria-label of logo-like elements (header, nav, *logo*)
 * @property {string[]} [leadImageAlts]     alt text of the first images on the page
 * @property {string[]} [headings]          h1/h2 text
 * @property {Array<{action:string, hasPassword:boolean}>} [forms]
 * @property {boolean}  [contextMenuBlocked]
 * @property {boolean}  [keydownBlocked]
 */
import { WEIGHTS, BRANDS } from './constants.js';
import { parseUrl, splitHostname, isPrivateNetworkHost } from './url.js';
import { brandsMentionedInText, brandOwning } from './heuristics.js';

function registrableOf(url) {
  return splitHostname(url.hostname).registrable;
}

/** Password forms whose action posts to a different registrable domain. */
export function checkCrossOriginPasswordForm(snap, pageUrl) {
  const pageReg = registrableOf(pageUrl);
  for (const form of snap.forms || []) {
    if (!form.hasPassword) continue;
    const action = parseUrl(form.action, pageUrl.href);
    if (!action || !/^https?:$/.test(action.protocol)) continue;
    const actionReg = registrableOf(action);
    if (actionReg && actionReg !== pageReg) {
      return {
        id: 'cross-origin-password-form',
        weight: WEIGHTS.CROSS_ORIGIN_PASSWORD_FORM,
        detail: `Password form on ${pageUrl.hostname} submits to ${action.hostname}`,
      };
    }
  }
  return null;
}

/** Password field on a page (or form action) served over plain HTTP. */
export function checkInsecurePasswordForm(snap, pageUrl) {
  // Router admin pages and intranet tools on the user's own network are
  // routinely plain HTTP; flagging them would train users to ignore warnings.
  if (isPrivateNetworkHost(pageUrl.hostname)) return null;
  for (const form of snap.forms || []) {
    if (!form.hasPassword) continue;
    const action = parseUrl(form.action, pageUrl.href);
    if (pageUrl.protocol === 'http:' || (action && action.protocol === 'http:')) {
      return {
        id: 'insecure-password-form',
        weight: WEIGHTS.INSECURE_PASSWORD_FORM,
        detail: 'Password would be transmitted without encryption',
      };
    }
  }
  return null;
}

/** Context-menu / keyboard inspection blocking. */
export function checkInspectionBlocking(snap) {
  const out = [];
  if (snap.contextMenuBlocked) {
    out.push({ id: 'context-menu-blocked', weight: WEIGHTS.CONTEXT_MENU_BLOCKED, detail: 'Page cancels the right-click menu' });
  }
  if (snap.keydownBlocked) {
    out.push({ id: 'keydown-blocked', weight: WEIGHTS.KEYDOWN_BLOCKED, detail: 'Page cancels F12 / Ctrl+U / Ctrl+Shift+I' });
  }
  return out;
}

/**
 * Brand impersonation: the page *presents* itself as a brand while living on
 * a domain that brand does not own.
 *
 * Identity evidence is split by strength:
 *  - strong: site-name / app-name meta tags and logo-like elements. A page
 *    only puts a brand there when it claims to *be* that brand.
 *  - weak: the title, main headings and the first images. News articles and
 *    reviews mention brands here all the time, so weak evidence only counts
 *    when the page also collects a password.
 */
export function checkBrandImpersonation(snap, pageUrl) {
  const pageReg = registrableOf(pageUrl);
  if (brandOwning(pageReg)) return null;
  const meta = snap.meta || {};
  const hasPassword = (snap.forms || []).some((f) => f.hasPassword);

  // Strongest evidence: the page pulls in the brand's own sign-in assets
  // (copied kit, or a reverse proxy relaying the real page).
  const assetRegs = new Set((snap.assetHosts || []).map((h) => splitHostname(h).registrable));
  const copied = BRANDS.find((b) => b.assetDomains?.some((d) => assetRegs.has(d)));
  if (copied) {
    return {
      id: 'brand-impersonation',
      weight: WEIGHTS.BRAND_IMPERSONATION + (hasPassword ? 20 : 0),
      detail: `Page loads ${copied.token} sign-in page assets but ${pageUrl.hostname} is not a ${copied.token} domain`,
    };
  }

  const strongText = [meta['og:site_name'], meta['application-name'], meta['apple-mobile-web-app-title'], ...(snap.logoAlts || [])]
    .filter(Boolean).join(' \n ');
  const strong = brandsMentionedInText(strongText)[0];
  if (strong) {
    return {
      id: 'brand-impersonation',
      weight: WEIGHTS.BRAND_IMPERSONATION + (hasPassword ? 20 : 0),
      detail: `Page is branded as ${strong.token} but ${pageUrl.hostname} is not a ${strong.token} domain`,
    };
  }
  if (!hasPassword) return null;
  const weakText = [snap.title, ...(snap.headings || []).slice(0, 3), ...(snap.leadImageAlts || [])].filter(Boolean).join(' \n ');
  const weak = brandsMentionedInText(weakText)[0];
  if (weak) {
    return {
      id: 'brand-impersonation',
      weight: WEIGHTS.BRAND_IMPERSONATION,
      detail: `Page mentions ${weak.token} and collects a password, but ${pageUrl.hostname} is unrelated`,
    };
  }
  return null;
}

/** Every page-level heuristic in order. */
export function runPageHeuristics(snap) {
  const pageUrl = parseUrl(snap.url);
  if (!pageUrl || !/^https?:$/.test(pageUrl.protocol)) return [];
  const reasons = [];
  const push = (r) => { if (r) reasons.push(r); };
  push(checkCrossOriginPasswordForm(snap, pageUrl));
  push(checkInsecurePasswordForm(snap, pageUrl));
  checkInspectionBlocking(snap).forEach(push);
  push(checkBrandImpersonation(snap, pageUrl));
  return reasons;
}

