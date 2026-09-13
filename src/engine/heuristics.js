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
  splitHostname, isIpLiteral, isLocalHost, isIdnHostname, toUnicodeHostname,
  extractHostnameFromText, hostMatchesDomain,
} from './url.js';

/* ------------------------------------------------------------------ utils */

/** Levenshtein edit distance, small inputs only (domain labels). */
export function editDistance(a, b) {
  if (a === b) return 0;
  const m = a.length, n = b.length;
  if (!m) return n;
  if (!n) return m;
  let prev = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i++) {
    const cur = [i];
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
    }
    prev = cur;
  }
  return prev[n];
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

/** Whole-word brand lookup in free text ("Sign in to PayPal"). */
export function brandsMentionedInText(text) {
  if (!text) return [];
  const lower = String(text).toLowerCase();
  const found = [];
  for (const brand of BRANDS) {
    const re = new RegExp(`(^|[^a-z0-9])${brand.token}([^a-z0-9]|$)`, 'i');
    if (re.test(lower)) found.push(brand);
  }
  return found;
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
  const hostname = url.hostname.toLowerCase();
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

  for (const brand of BRANDS) {
    const t = brand.token;
    // 1. Same name after homoglyph normalisation (paypa1.com, pаypal.com, paypal.xyz)
    if (normNoDash === t) {
      const why = label === t ? `"${parts.registrable}" uses the ${t} name on a TLD ${t} does not own`
        : `"${label}" normalises to "${t}"`;
      return { id: 'typosquat', weight: WEIGHTS.TYPOSQUAT, detail: why };
    }
    // 2. One (or two for long names) character edits away (microsfot.com, gooogle.com)
    if (t.length >= 5) {
      const maxDist = t.length >= 10 ? 2 : 1;
      const d = editDistance(normNoDash, t);
      if (d > 0 && d <= maxDist) {
        return { id: 'typosquat', weight: WEIGHTS.TYPOSQUAT, detail: `"${label}" is ${d} edit${d > 1 ? 's' : ''} away from "${t}"` };
      }
    }
    // 3. Brand embedded in the registrable label with extra words (paypal-secure.com, loginmicrosoft.com)
    const hyphenParts = norm.split('-');
    const embedded = hyphenParts.includes(t) || (t.length >= 6 && normNoDash.includes(t));
    if (embedded) {
      return { id: 'typosquat', weight: WEIGHTS.TYPOSQUAT, detail: `"${parts.registrable}" embeds the ${t} brand name but is not a ${t} domain` };
    }
    // 4. Brand as a prefix/suffix of a label (appleid-verify.top). Short brand
    //    names are common words ("apple"), so this only fires alongside
    //    credential keywords to keep applesauce.com out of the results.
    const affixed = t.length >= 5 && hyphenParts.some((p) => p.length > t.length && (p.startsWith(t) || p.endsWith(t)));
    if (affixed && ctx.keywords.length) {
      return { id: 'typosquat', weight: WEIGHTS.TYPOSQUAT, detail: `"${parts.registrable}" combines the ${t} brand name with "${ctx.keywords[0]}"` };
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
  const brand = BRANDS.find((b) => b.token === norm || (b.token.length >= 5 && editDistance(norm, b.token) <= 1));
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
  const subWords = ctx.parts.subdomains.flatMap((s) => s.split('-'));
  const subMention = BRANDS.find((b) => subWords.includes(b.token) || (b.token.length >= 6 && ctx.parts.subdomains.join('.').includes(b.token)));
  if (subMention) {
    return { id: 'brand-url-mismatch', weight: WEIGHTS.BRAND_IN_URL_MISMATCH, detail: `"${subMention.token}" appears in the subdomain of ${ctx.parts.registrable}` };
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
