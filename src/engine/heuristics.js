/**
 * Per-link heuristics. Each function receives a pre-parsed `LinkContext`
 * and returns either `null` (signal absent) or a `Reason`:
 *   { id, weight, detail }
 *
 * Keeping every heuristic as a tiny pure function makes them individually
 * unit-testable and easy to reason about in a code review.
 */
import {
  BRANDS, KNOWN_BRAND_DOMAINS, HOMOGLYPHS, SUSPICIOUS_KEYWORDS, WEIGHTS,
} from './constants.js';
import {
  canonicalHost, splitHostname, isIpLiteral, isLocalHost, isIdnHostname, toUnicodeHostname,
  extractHostnameFromText, hostMatchesDomain, HOSTING_SUFFIXES,
} from './url.js';

/* ------------------------------------------------------------------ utils */

/**
 * Damerau-Levenshtein distance (optimal string alignment): insertions,
 * deletions, substitutions and adjacent transpositions each cost 1, so the
 * classic swapped-letter typo "micorsoft" is one edit from "microsoft".
 * Small inputs only (domain labels).
 */
export function editDistance(a, b) {
  if (a === b) return 0;
  const m = a.length, n = b.length;
  if (!m) return n;
  if (!n) return m;
  const d = Array.from({ length: m + 1 }, (_, i) => [i, ...new Array(n).fill(0)]);
  for (let j = 0; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[m][n];
}

/**
 * Map look-alike characters back to the Latin letters they imitate:
 * "paypa1" -> "paypal", "rnicrosoft" -> "microsoft", "аррlе" (Cyrillic) -> "apple".
 */
export function normalizeHomoglyphs(label) {
  let s = String(label || '').toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g, '');
  // multi-character substitutions first
  s = s.replace(/vv/g, 'w').replace(/rn/g, 'm').replace(/cl/g, 'd');
  let out = '';
  for (const ch of s) out += HOMOGLYPHS[ch] ?? ch;
  return out;
}

/**
 * Brand tokens with their homoglyph-normalised form and a precompiled
 * whole-word regex. Built once at module load: the content script can score
 * thousands of links per page, and compiling ~55 regexes per link was the
 * single most expensive step on link-heavy pages.
 */
const BRAND_INDEX = BRANDS.map((brand) => ({
  brand,
  token: brand.token,
  norm: normalizeHomoglyphs(brand.token),
  wordRe: new RegExp(`(^|[^a-z0-9])${brand.token}([^a-z0-9]|$)`, 'i'),
}));

/** Whole-word brand lookup in free text ("Sign in to PayPal"). */
export function brandsMentionedInText(text) {
  if (!text) return [];
  const lower = String(text).toLowerCase();
  return BRAND_INDEX.filter((b) => b.wordRe.test(lower)).map((b) => b.brand);
}

/** Visually confusable single-letter substitutions (digits are handled by normalisation). */
const CONFUSABLE_PAIRS = new Set(['il', 'li', 'ij', 'ji', 'lj', 'jl', 'uv', 'vu', 'gq', 'qg', 'mn', 'nm', 'ce', 'ec']);

/**
 * Is `candidate` one *typo-shaped* edit away from `token`? Used for short
 * brand names, where unrestricted Levenshtein distance 1 matches ordinary
 * words (phase→chase, stream→steam, email→gmail, posts→posti). Allowed:
 *   - doubled letter        gooogle, paypall
 *   - dropped letter        gogle, paypl   (not the first letter, result >= 5 chars)
 *   - adjacent transposition googel, micrsoft
 *   - confusable substitution  goqgle, paypai
 */
export function isTypoVariant(candidate, token) {
  const a = candidate, b = token;
  if (a === b) return false;
  if (a.length === b.length + 1) {
    for (let i = 0; i < a.length; i++) {
      const doubled = a[i] === a[i - 1] || a[i] === a[i + 1];
      if (doubled && a.slice(0, i) + a.slice(i + 1) === b) return true;
    }
    return false;
  }
  if (a.length === b.length - 1) {
    if (a.length < 5) return false;
    for (let i = 1; i < b.length; i++) if (b.slice(0, i) + b.slice(i + 1) === a) return true;
    return false;
  }
  if (a.length !== b.length) return false;
  const diff = [];
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) diff.push(i);
  if (diff.length === 1) return CONFUSABLE_PAIRS.has(a[diff[0]] + b[diff[0]]);
  if (diff.length === 2 && diff[1] === diff[0] + 1) return a[diff[0]] === b[diff[1]] && a[diff[1]] === b[diff[0]];
  return false;
}

export function isBrandDomain(registrable, brand) {
  return brand.domains.some((d) => registrable === d || registrable.endsWith('.' + d));
}

/** Find which brand (if any) legitimately owns this registrable domain. */
export function brandOwning(registrable) {
  return BRANDS.find((b) => isBrandDomain(registrable, b)) || null;
}

function keywordsIn(strings) {
  const hay = strings.join(' ').toLowerCase();
  return SUSPICIOUS_KEYWORDS.filter((k) => hay.includes(k));
}

/* -------------------------------------------------------------- context */

/**
 * Build the shared context every heuristic consumes.
 * @param {URL} url          parsed href
 * @param {string} text      visible anchor text (may be empty)
 * @param {object} rules     { suspiciousTlds:Set, shorteners:Set }
 */
export function buildLinkContext(url, text, rules) {
  const hostname = canonicalHost(url.hostname);
  const parts = splitHostname(hostname);
  const path = (url.pathname + url.search).toLowerCase();
  const labelWords = parts.labels.flatMap((l) => l.split('-'));
  return {
    url,
    text: String(text || '').trim(),
    hostname,
    unicodeHostname: toUnicodeHostname(hostname),
    parts,
    path,
    labelWords,
    keywords: keywordsIn([hostname.replace(/[.-]/g, ' '), path.replace(/[^a-z0-9]+/g, ' ')]),
    rules,
    brandOwner: brandOwning(parts.registrable),
  };
}

/* ---------------------------------------------------------- heuristics */

/** Typosquatting / look-alike registrable domain. */
export function checkTyposquat(ctx) {
  const { parts, brandOwner } = ctx;
  if (brandOwner || isIpLiteral(ctx.hostname) || isLocalHost(ctx.hostname)) return null;
  const label = parts.registrableLabel;
  if (!label) return null;
  const norm = normalizeHomoglyphs(label);
  const normNoDash = norm.replace(/-/g, '');
  const hyphenParts = norm.split('-');
  const onHostingPlatform = HOSTING_SUFFIXES.has(parts.tld);
  const hit = (detail) => ({ id: 'typosquat', weight: WEIGHTS.TYPOSQUAT, detail });

  for (const { token: t, norm: tn, brand } of BRAND_INDEX) {
    // 1. Same name after homoglyph normalisation (paypa1.com, pаypal.com).
    if (normNoDash === tn) {
      if (label !== t) return hit(`"${label}" is made to look like "${t}"`);
      // The exact brand name on a TLD the brand does not own is usually the
      // brand's own regional site (paypal.de) or an unrelated, older owner
      // (telegram.com is a newspaper). It only counts on a high-abuse TLD or
      // next to credential keywords (paypal.xyz, paypal.cc/login). Brand
      // accounts on hosting platforms (microsoft.github.io) are skipped.
      if (onHostingPlatform) continue;
      if (ctx.rules.suspiciousTlds.has(parts.tld.split('.').pop()) || ctx.keywords.length) {
        return hit(`"${parts.registrable}" uses the ${t} name on a TLD ${t} does not own`);
      }
      continue;
    }
    // 2. Brand as a whole hyphen-separated word (paypal-secure.com, outlook-login.net).
    if (hyphenParts.includes(tn) && hyphenParts.length > 1) {
      return hit(`"${parts.registrable}" embeds the ${t} brand name but is not a ${t} domain`);
    }
    const affixed = hyphenParts.some((p) => p.length > tn.length && (p.startsWith(tn) || p.endsWith(tn)));
    if (brand.generic) {
      // Common-word brands: only with credential keywords (appleid-verify.top).
      if (affixed && ctx.keywords.length) return hit(`"${parts.registrable}" combines the ${t} brand name with "${ctx.keywords[0]}"`);
      continue;
    }
    if (tn.length < 5) continue;
    // 3. Typo of the brand: only typo-shaped edits (doubled, dropped or
    //    swapped letters, confusable substitutions; see isTypoVariant). Long
    //    multi-word brands (bankofamerica, wellsfargo) also tolerate any two
    //    edits. Plain edit distance 1 matched ordinary words: finance/binance,
    //    discard/discord, revolt/revolut.
    if (isTypoVariant(normNoDash, tn)) return hit(`"${label}" is a one-letter variation of "${t}"`);
    if (tn.length >= 10) {
      const d = editDistance(normNoDash, tn);
      if (d > 0 && d <= 2) return hit(`"${label}" is ${d} edit${d > 1 ? 's' : ''} away from "${t}"`);
    }
    // 4. Brand glued to other words (loginmicrosoft.com, paypalsecure.net).
    //    Requires credential keywords: English words contain brand names too
    //    (revolution ⊃ revolut, discordant ⊃ discord, amazonite ⊃ amazon).
    if ((tn.length >= 6 && normNoDash.includes(tn) || affixed) && ctx.keywords.length) {
      return hit(`"${parts.registrable}" combines the ${t} brand name with "${ctx.keywords[0]}"`);
    }
  }
  return null;
}

/** Punycode / homograph domains. */
export function checkHomograph(ctx) {
  if (!isIdnHostname(ctx.hostname)) return null;
  const unicode = ctx.unicodeHostname;
  const { registrableLabel } = splitHostname(unicode);
  const norm = normalizeHomoglyphs(registrableLabel).replace(/-/g, '');
  const entry = BRAND_INDEX.find((b) => b.norm === norm || (b.norm.length >= 5 && !b.brand.generic && isTypoVariant(norm, b.norm)));
  const brand = entry?.brand;
  if (brand && !ctx.brandOwner) {
    return {
      id: 'homograph-brand',
      weight: WEIGHTS.HOMOGRAPH_BRAND,
      detail: `Displays as "${unicode}" (really ${ctx.hostname}) — mimics ${brand.token}`,
    };
  }
  // Mixed-script labels (Latin + Cyrillic in the same label) are the classic attack shape.
  const mixed = /[a-z]/i.test(registrableLabel) && /[\u0400-\u04ff\u0370-\u03ff]/.test(registrableLabel);
  return {
    id: 'homograph',
    weight: mixed ? WEIGHTS.HOMOGRAPH + 10 : WEIGHTS.HOMOGRAPH,
    detail: `Displays as "${unicode}" but the real domain is ${ctx.hostname}${mixed ? ' (mixed scripts)' : ''}`,
  };
}

/** Bare IP address instead of a domain. */
export function checkIpLiteral(ctx) {
  if (!isIpLiteral(ctx.hostname) || isLocalHost(ctx.hostname)) return null;
  return { id: 'ip-literal', weight: WEIGHTS.IP_LITERAL, detail: `Host is the IP address ${ctx.hostname}` };
}

/** High-abuse TLDs (configurable). */
export function checkSuspiciousTld(ctx) {
  const tld = ctx.parts.tld.split('.').pop();
  if (!tld || !ctx.rules.suspiciousTlds.has(tld)) return null;
  return { id: 'suspicious-tld', weight: WEIGHTS.SUSPICIOUS_TLD, detail: `.${tld} is a high-abuse TLD` };
}

/** Known URL shorteners. */
export function checkShortener(ctx) {
  for (const s of ctx.rules.shorteners) {
    if (hostMatchesDomain(ctx.hostname, s)) {
      return { id: 'shortener', weight: WEIGHTS.SHORTENER, detail: `${s} hides the real destination` };
    }
  }
  return null;
}

/** "http://paypal.com@evil.com" — the part before @ is credentials, not the host. */
export function checkAtSign(ctx) {
  if (!ctx.url.username && !ctx.url.password) return null;
  return { id: 'at-sign', weight: WEIGHTS.AT_SIGN, detail: `"${ctx.url.username}@" precedes the real host ${ctx.hostname}` };
}

/** Deep subdomain chains used to stuff a brand into the visible URL. */
export function checkExcessiveSubdomains(ctx) {
  const subs = ctx.parts.subdomains.filter((s) => s !== 'www');
  if (subs.length >= 5) {
    return { id: 'excessive-subdomains', weight: WEIGHTS.EXCESSIVE_SUBDOMAINS_SEVERE, detail: `${subs.length} subdomain levels before ${ctx.parts.registrable}` };
  }
  if (subs.length >= 3) {
    return { id: 'excessive-subdomains', weight: WEIGHTS.EXCESSIVE_SUBDOMAINS, detail: `${subs.length} subdomain levels before ${ctx.parts.registrable}` };
  }
  return null;
}

/** Visible anchor text shows a different domain than the href. */
export function checkTextHrefMismatch(ctx) {
  const textHost = extractHostnameFromText(ctx.text);
  if (!textHost) return null;
  const textReg = splitHostname(textHost).registrable;
  if (textReg === ctx.parts.registrable) return null;
  // Allow "example.com" text pointing at a brand's own shortener (amzn.to for amazon).
  const textOwner = brandOwning(textReg);
  if (textOwner && ctx.brandOwner && textOwner === ctx.brandOwner) return null;
  return { id: 'text-href-mismatch', weight: WEIGHTS.TEXT_HREF_MISMATCH, detail: `Text says "${textHost}" but the link goes to ${ctx.hostname}` };
}

/** Brand name appears in subdomains / path, but the registrable domain is not the brand's. */
export function checkBrandInUrl(ctx) {
  if (ctx.brandOwner) return null;
  // A brand in a subdomain only counts when it is dressed up to look like the
  // real site: followed by a TLD label (paypal.com.evil.net), hyphenated with
  // other words (microsoft-login.evil.net), or next to credential keywords.
  // A bare topical subdomain (apple.stackexchange.com) is not evidence.
  const subs = ctx.parts.subdomains;
  const subWords = subs.flatMap((s) => s.split('-'));
  const looksLikeTld = (l) => /^(com|net|org|co|io|gov|edu)$/.test(l || '') || (l || '').length === 2;
  const subMention = BRANDS.find((b) => subWords.includes(b.token) || (b.token.length >= 6 && subs.join('.').includes(b.token)));
  if (subMention) {
    const i = subs.findIndex((s) => s.split('-').includes(subMention.token) || s.includes(subMention.token));
    const dressed = i < 0 || looksLikeTld(subs[i + 1]) || subs[i].includes('-') || subs[i] !== subMention.token || ctx.keywords.length > 0;
    if (dressed) {
      return { id: 'brand-url-mismatch', weight: WEIGHTS.BRAND_IN_URL_MISMATCH, detail: `"${subMention.token}" appears in the subdomain of ${ctx.parts.registrable}` };
    }
  }
  // Path mentions only count when paired with credential keywords ("/paypal/login")
  const pathWords = ctx.path.split(/[^a-z0-9]+/).filter(Boolean);
  const pathMention = BRANDS.find((b) => pathWords.includes(b.token) || (b.token.length >= 6 && pathWords.some((w) => w.includes(b.token))));
  if (pathMention && ctx.keywords.length) {
    return { id: 'brand-url-mismatch', weight: WEIGHTS.BRAND_IN_URL_MISMATCH, detail: `"${pathMention.token}" appears in the path of ${ctx.parts.registrable} next to "${ctx.keywords[0]}"` };
  }
  return null;
}

/** Short call-to-action text names a brand ("Sign in to PayPal") but the href is unrelated. */
export function checkBrandInText(ctx) {
  if (ctx.brandOwner || !ctx.text) return null;
  if (extractHostnameFromText(ctx.text)) return null; // handled by text/href mismatch
  const words = ctx.text.split(/\s+/);
  if (words.length > 6) return null; // headlines mention brands legitimately
  const [brand] = brandsMentionedInText(ctx.text);
  if (!brand) return null;
  return { id: 'brand-text-mismatch', weight: WEIGHTS.BRAND_IN_TEXT_MISMATCH, detail: `Link text mentions ${brand.token} but points to ${ctx.hostname}` };
}

/**
 * Credential keywords. Weak alone (every site has /login), strong when paired
 * with any brand mismatch — the classic "secure-login-paypal" shape.
 */
export function checkKeywords(ctx, otherReasons) {
  if (!ctx.keywords.length) return null;
  const brandMismatch = otherReasons.some((r) => ['typosquat', 'brand-url-mismatch', 'brand-text-mismatch', 'homograph-brand', 'text-href-mismatch'].includes(r.id));
  const list = ctx.keywords.slice(0, 4).join(', ');
  if (brandMismatch) {
    return { id: 'suspicious-keywords', weight: WEIGHTS.KEYWORDS_WITH_BRAND, detail: `Credential keywords (${list}) combined with a brand mismatch` };
  }
  if (new Set(ctx.keywords).size >= 2) {
    return { id: 'suspicious-keywords', weight: WEIGHTS.KEYWORDS_ALONE, detail: `Multiple credential keywords in URL (${list})` };
  }
  return null;
}

/** Plain-HTTP link with credential keywords. */
export function checkInsecureScheme(ctx) {
  if (ctx.url.protocol !== 'http:' || !ctx.keywords.length || isLocalHost(ctx.hostname)) return null;
  return { id: 'insecure-scheme', weight: WEIGHTS.INSECURE_SCHEME_WITH_KEYWORDS, detail: `Login-related URL served over plain HTTP` };
}

/** Non-standard ports. */
export function checkPort(ctx) {
  if (!ctx.url.port || isLocalHost(ctx.hostname) || isIpLiteral(ctx.hostname)) return null;
  return { id: 'non-standard-port', weight: WEIGHTS.NON_STANDARD_PORT, detail: `Uses port ${ctx.url.port}` };
}

/** Ordered list of heuristics; `checkKeywords` runs last as it depends on the others. */
export const LINK_HEURISTICS = [
  checkTyposquat,
  checkHomograph,
  checkIpLiteral,
  checkSuspiciousTld,
  checkShortener,
  checkAtSign,
  checkExcessiveSubdomains,
  checkTextHrefMismatch,
  checkBrandInUrl,
  checkBrandInText,
  checkInsecureScheme,
  checkPort,
];

/** Run every heuristic and return the list of reasons. */
export function runLinkHeuristics(ctx) {
  const reasons = [];
  for (const h of LINK_HEURISTICS) {
    const r = h(ctx);
    if (r) reasons.push(r);
  }
  const kw = checkKeywords(ctx, reasons);
  if (kw) reasons.push(kw);
  return reasons;
}

export { KNOWN_BRAND_DOMAINS };
