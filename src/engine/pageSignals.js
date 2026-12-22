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
 * @property {string[]} [logoAlts]          alt / aria-label of the page's *own* logo candidates (see content/snapshot.js)
 * @property {string[]} [leadImageAlts]     alt text of the first images on the page
 * @property {string[]} [headings]          h1/h2 text
 * @property {Array<{action:string, hasPassword:boolean}>} [forms]
 * @property {boolean}  [contextMenuBlocked]
 * @property {boolean}  [keydownBlocked]
 */
import { WEIGHTS, BRANDS, brandName } from './constants.js';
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
        detail: 'The page or its form uses plain HTTP instead of HTTPS',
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

/** Google, Gmail and YouTube are one company: their domain lists overlap. */
function sameCompany(a, b) {
  return a === b || a.domains.some((d) => b.domains.includes(d));
}

/** Words that go with a brand name without changing who it is ("Apple ID", "Chase Online login"). */
const IDENTITY_WORDS = new Set(('logo id login log in on sign signin account accounts online bank support store app web mail email document documents '
  + 'cloud acrobat pdf reader meeting meetings community official welcome to your my the by for of with secure security verify verification home '
  + 'pay music tv com inc us payment billing help center centre').split(' '));

/**
 * Brands named in texts that say who the page is. Brand names that are also
 * ordinary words only count when nothing else is in the phrase: "Apple ID"
 * is Apple, "Apple Valley School" and "Zoom Dental" are not.
 */
function identityBrands(texts) {
  const out = new Set();
  for (const text of (texts || []).filter(Boolean)) {
    for (const brand of brandsMentionedInText(text)) {
      if (!brand.generic || String(text).toLowerCase().split(/[|\u2013\u2014\u00b7:\u00bb\n]|\s-\s/).some((part) => {
        const words = part.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
        return words.includes(brand.token) && words.every((w) => w === brand.token || IDENTITY_WORDS.has(w));
      })) out.add(brand);
    }
  }
  return [...out];
}

/**
 * The brand the logos claim to be, if they agree on one. Logos of several
 * companies side by side are a list of sign-in or payment options, not an
 * identity: a page can only pretend to be one company at a time.
 */
function brandFromLogos(logoAlts) {
  const brands = identityBrands(logoAlts);
  return brands.length && brands.every((b) => sameCompany(b, brands[0])) ? brands[0] : null;
}

/** "Sign in with Google" names a sign-in option, not the company the page claims to be. */
function withoutSignInOptions(text) {
  return String(text || '').replace(/\b(with|using|via)\s+(?=[A-Z0-9])[\w.]+((\s*[,/]\s*|\s+(or|and)\s+)(?=[A-Z0-9])[\w.]+)*/g, ' ');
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
      brand: brandName(copied),
      detail: `Uses ${brandName(copied)}'s own sign-in page files, but ${pageUrl.hostname} does not belong to ${brandName(copied)}`,
    };
  }

  const siteNames = [meta['og:site_name'], meta['application-name'], meta['apple-mobile-web-app-title']];
  const strong = identityBrands(siteNames)[0] || brandFromLogos(snap.logoAlts);
  if (strong) {
    return {
      id: 'brand-impersonation',
      weight: WEIGHTS.BRAND_IMPERSONATION + (hasPassword ? 20 : 0),
      brand: brandName(strong),
      detail: `Presents itself as ${brandName(strong)}, but ${pageUrl.hostname} does not belong to ${brandName(strong)}`,
    };
  }
  if (!hasPassword) return null;
  const weak = identityBrands([snap.title, ...(snap.headings || []).slice(0, 3), ...(snap.leadImageAlts || [])].map(withoutSignInOptions))[0];
  if (weak) {
    return {
      id: 'brand-impersonation',
      weight: WEIGHTS.BRAND_IMPERSONATION,
      brand: brandName(weak),
      detail: `Mentions ${brandName(weak)} and asks for a password, but ${pageUrl.hostname} does not belong to ${brandName(weak)}`,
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

