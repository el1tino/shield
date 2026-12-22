/**
 * URL helpers for the heuristic engine. DOM-independent: relies only on the
 * WHATWG `URL` global, which exists in browsers, service workers and Node.
 */

/**
 * Second-level "public suffixes" that behave like TLDs (co.uk, com.au…).
 * A full Public Suffix List would be ~250 KB; this abbreviated list covers
 * the suffixes users actually encounter and keeps the bundle small. It only
 * affects *where we split* a hostname, never whether it is flagged.
 */
/**
 * Shared hosting platforms where anyone can register a subdomain. A label
 * here (paypal.github.io) is chosen by an account holder, not bought from a
 * registrar, so an *exact* brand name on these is normally the brand's own
 * account. Look-alikes (paypa1.github.io) are still flagged.
 */
export const HOSTING_SUFFIXES = new Set([
  'github.io', 'gitlab.io', 'pages.dev', 'vercel.app', 'netlify.app', 'herokuapp.com', 'web.app',
  'firebaseapp.com', 'azurewebsites.net', 'cloudfront.net', 'amazonaws.com', 'blogspot.com',
  'wordpress.com', 'weebly.com', 'wixsite.com', 'workers.dev', 'r2.dev', 'glitch.me',
]);

const MULTI_LABEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.nz', 'org.nz', 'net.nz', 'govt.nz',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'com.br', 'net.br', 'org.br', 'gov.br',
  'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in',
  'co.za', 'org.za', 'gov.za', 'ac.za',
  'com.mx', 'com.ar', 'com.co', 'com.tr', 'com.cn', 'com.hk', 'com.sg', 'com.my',
  'com.tw', 'com.ua', 'com.pl', 'com.ng', 'com.ph', 'com.vn', 'com.eg', 'com.sa',
  'co.kr', 'co.id', 'co.il', 'co.th', 'co.ke',
  'gov.au', 'gov.cn', 'gov.in',
  'github.io', 'gitlab.io', 'pages.dev', 'vercel.app', 'netlify.app',
  'herokuapp.com', 'web.app', 'firebaseapp.com', 'azurewebsites.net',
  'cloudfront.net', 'amazonaws.com', 'blogspot.com', 'wordpress.com',
  'weebly.com', 'wixsite.com', 'workers.dev', 'r2.dev', 'glitch.me',
]);

/**
 * Parse a href that may be relative, protocol-relative, or garbage.
 * @param {string} href
 * @param {string} [base] page URL used to resolve relative links
 * @returns {URL|null}
 */
export function parseUrl(href, base) {
  if (typeof href !== 'string') return null;
  const trimmed = href.trim();
  if (!trimmed) return null;
  try {
    return base ? new URL(trimmed, base) : new URL(trimmed);
  } catch {
    return null;
  }
}

/**
 * Hostname in the one form everything else compares against: lower case and
 * without the root dot. "evil.com." is the same site as "evil.com", so
 * without this a trailing dot walks past every exact-match list.
 */
export function canonicalHost(hostname) {
  return String(hostname || '').toLowerCase().replace(/\.+$/, '');
}

/** A suffix under which unrelated parties register names (co.uk, vercel.app). */
export function isPublicSuffix(domain) {
  const d = canonicalHost(domain);
  return MULTI_LABEL_SUFFIXES.has(d) || HOSTING_SUFFIXES.has(d);
}

/** Schemes we analyse. Everything else (javascript:, tel:, data:) is skipped. */
export function isAnalysableScheme(url) {
  return url && (url.protocol === 'http:' || url.protocol === 'https:' || url.protocol === 'mailto:');
}

/** IPv4 dotted quad, IPv4 in brackets is not valid; IPv6 is bracketed by URL parser. */
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

export function isIpLiteral(hostname) {
  if (!hostname) return false;
  if (hostname.startsWith('[') && hostname.endsWith(']')) return true; // IPv6
  if (IPV4_RE.test(hostname)) return true;
  // Chrome/Firefox also accept decimal / hex / octal forms: URL normalises them
  // to dotted quads, so the regex above is sufficient after parsing.
  return false;
}

/** Loopback / link-local / private hosts: dev servers, routers, intranets. */
export function isLocalHost(hostname) {
  if (!hostname) return false;
  const h = hostname.toLowerCase();
  return h === 'localhost' || h.endsWith('.localhost') || h === '[::1]'
    || h === '127.0.0.1' || h.startsWith('127.') || h.endsWith('.local');
}

/**
 * Hosts that can only exist on the user's own network: loopback, RFC 1918 /
 * link-local IPv4, mDNS (.local), RFC 8375 (.home.arpa), common LAN suffixes
 * and single-label intranet names. Router admin pages and intranet tools live
 * here and are routinely served over plain HTTP, so page-level transport
 * checks are skipped for them.
 */
/** Query parameters that commonly carry a redirect destination. */
const REDIRECT_PARAMS = new Set(['redirect_uri', 'redirect_url', 'redirecturl', 'redirect', 'url', 'u', 'q', 'target', 'dest', 'destination',
  'next', 'continue', 'return', 'returnurl', 'return_url', 'return_to', 'returnto', 'goto', 'link', 'to', 'out']);

/**
 * Link-protection and outbound-click wrappers: they always forward to the URL
 * in their parameter, so they are treated as transparent (no score of their
 * own) and only the destination is judged.
 */
export const LINK_WRAPPERS = ['safelinks.protection.outlook.com', 'urldefense.com', 'linkprotect.cudasvc.com', 'l.facebook.com', 'lm.facebook.com', 'l.instagram.com', 'www.google.com/url', 'google.com/url'];

export function isLinkWrapper(url) {
  const host = url.hostname.toLowerCase();
  const hostPath = host + url.pathname;
  return LINK_WRAPPERS.some((w) => (w.includes('/') ? hostPath === w : host === w || host.endsWith('.' + w)));
}

/**
 * The first http(s) URL carried in a redirect-style query parameter, if any.
 * @param {URL} url
 * @returns {{param:string, url:URL}|null}
 */
export function findRedirectTarget(url) {
  for (const [key, value] of url.searchParams) {
    if (!REDIRECT_PARAMS.has(key.toLowerCase()) || !/^\s*https?(:|%3a)/i.test(value)) continue;
    for (const candidate of [value, safeDecode(value)]) {
      try {
        const target = new URL(candidate.trim());
        if (/^https?:$/.test(target.protocol) && target.hostname) return { param: key, url: target };
      } catch { /* try the decoded form */ }
    }
  }
  return null;
}

function safeDecode(s) {
  try { return decodeURIComponent(s); } catch { return s; }
}

/** OAuth / OpenID Connect authorisation endpoint (Microsoft, Google, generic). */
export function isOAuthAuthorizeUrl(url) {
  return /\/oauth2\/(v2\.0\/)?authorize\b|\/o\/oauth2\/(v2\/)?auth\b|\/oauth\/authorize\b|\/authorize$/i.test(url.pathname);
}

export function isPrivateNetworkHost(hostname) {
  if (!hostname) return false;
  const h = hostname.toLowerCase().replace(/\.$/, '');
  if (isLocalHost(h) || isPrivateIp(h)) return true;
  if (/\.(lan|home|home\.arpa|internal|intranet|corp|localdomain)$/.test(h)) return true;
  return !h.includes('.') && !h.startsWith('[');
}

export function isPrivateIp(hostname) {
  if (!IPV4_RE.test(hostname)) return false;
  const [a, b] = hostname.split('.').map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a === 127 || (a === 169 && b === 254);
}

/**
 * Split hostname into { labels, tld, registrable, subdomains }.
 *   secure.login.paypal.com.evil.co.uk
 *   -> registrable "evil.co.uk", tld "co.uk", subdomains ["secure","login","paypal","com"]
 */
export function splitHostname(hostname) {
  const h = (hostname || '').toLowerCase().replace(/\.$/, '');
  const labels = h.split('.').filter(Boolean);
  if (labels.length < 2 || isIpLiteral(h)) {
    return { labels, tld: '', registrable: h, registrableLabel: h, subdomains: [] };
  }
  const lastTwo = labels.slice(-2).join('.');
  let suffixLen = 1;
  if (MULTI_LABEL_SUFFIXES.has(lastTwo) && labels.length > 2) suffixLen = 2;
  const tld = labels.slice(-suffixLen).join('.');
  const registrable = labels.slice(-(suffixLen + 1)).join('.');
  const registrableLabel = labels[labels.length - suffixLen - 1] || '';
  const subdomains = labels.slice(0, labels.length - suffixLen - 1);
  return { labels, tld, registrable, registrableLabel, subdomains };
}

/** True if `hostname` is `domain` or a subdomain of it. */
export function hostMatchesDomain(hostname, domain) {
  if (!hostname || !domain) return false;
  const h = canonicalHost(hostname);
  const d = canonicalHost(domain);
  return h === d || h.endsWith('.' + d);
}

/* -------------------------------------------------------------------------
 * Punycode (RFC 3492) decoder. Browsers expose no API to *decode* IDN labels
 * from a content script (URL.hostname always returns the ASCII form), so we
 * carry a compact decoder to show the user what the domain really looks like.
 * ---------------------------------------------------------------------- */
const BASE = 36, TMIN = 1, TMAX = 26, SKEW = 38, DAMP = 700, INITIAL_BIAS = 72, INITIAL_N = 128;

function adapt(delta, numPoints, firstTime) {
  let k = 0;
  delta = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
  delta += Math.floor(delta / numPoints);
  for (; delta > ((BASE - TMIN) * TMAX) >> 1; k += BASE) delta = Math.floor(delta / (BASE - TMIN));
  return Math.floor(k + ((BASE - TMIN + 1) * delta) / (delta + SKEW));
}

function basicToDigit(cp) {
  if (cp >= 48 && cp <= 57) return cp - 22;   // 0-9 -> 26..35
  if (cp >= 65 && cp <= 90) return cp - 65;   // A-Z -> 0..25
  if (cp >= 97 && cp <= 122) return cp - 97;  // a-z -> 0..25
  return BASE;                                // invalid
}

/** Decode a single punycode label body (without the "xn--" prefix). */
export function punycodeDecode(input) {
  const output = [];
  let basic = input.lastIndexOf('-');
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; ++j) {
    if (input.charCodeAt(j) >= 0x80) throw new RangeError('Illegal input');
    output.push(input.charCodeAt(j));
  }
  let n = INITIAL_N, bias = INITIAL_BIAS, i = 0;
  for (let index = basic > 0 ? basic + 1 : 0; index < input.length;) {
    const oldi = i;
    for (let w = 1, k = BASE; ; k += BASE) {
      if (index >= input.length) throw new RangeError('Invalid input');
      const digit = basicToDigit(input.charCodeAt(index++));
      if (digit >= BASE) throw new RangeError('Invalid input');
      i += digit * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (digit < t) break;
      w *= BASE - t;
    }
    const out = output.length + 1;
    bias = adapt(i - oldi, out, oldi === 0);
    n += Math.floor(i / out);
    i %= out;
    output.splice(i++, 0, n);
  }
  return String.fromCodePoint(...output);
}

/** Decode every "xn--" label of a hostname. Returns the hostname unchanged if not IDN. */
export function toUnicodeHostname(hostname) {
  if (!hostname || !hostname.includes('xn--')) return hostname;
  return hostname.split('.').map((label) => {
    if (!label.toLowerCase().startsWith('xn--')) return label;
    try { return punycodeDecode(label.slice(4)); } catch { return label; }
  }).join('.');
}

export function isIdnHostname(hostname) {
  return typeof hostname === 'string' && /(^|\.)xn--/i.test(hostname);
}

/**
 * TLDs accepted for *bare* domain-looking text ("paypal.com"). Anything with
 * an explicit scheme, "www." or a path is trusted regardless; bare text has to
 * end in one of these, or in a two-letter ccTLD that is not also a common
 * file extension or tech-name suffix. Without this, link text such as
 * "Node.js", "Vue.js" or "README.md" was parsed as a domain and produced a
 * text/href mismatch on perfectly normal links.
 */
const BARE_TEXT_TLDS = new Set([
  'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'info', 'biz', 'co', 'io', 'me', 'app', 'dev',
  'xyz', 'top', 'online', 'site', 'shop', 'store', 'live', 'click', 'link', 'zip', 'mov', 'icu',
  'cloud', 'tech', 'pro', 'name', 'mobi', 'support', 'help', 'email', 'bank', 'pay', 'money',
]);
const FILE_LIKE_CCTLDS = new Set(['js', 'ts', 'md', 'sh', 'py', 'rb', 'rs', 'cs', 'pl', 'cc', 'ps', 'ai', 'so', 'mm', 'gz', 'db', 'el', 'go', 'vb', 'kt', 'hs', 'ml']);

const TEXT_URL_RE = /(https?:\/\/)?(www\.)?((?:[a-z0-9\u00a1-\uffff-]+\.)+(?:[a-z\u00a1-\uffff]{2,}))([/:?#][^\s]*)?(?=$|\s|[),;!"'])/i;

/**
 * Extract the first thing that looks like a URL or a domain from free text
 * (anchor text such as "https://www.paypal.com/login" or "chase.com").
 * @returns {string|null} hostname in lower case, or null
 */
export function extractHostnameFromText(text) {
  if (!text) return null;
  const m = String(text).trim().match(TEXT_URL_RE);
  if (!m) return null;
  const [, scheme, www, hostPart, rest] = m;
  const candidate = hostPart.toLowerCase().replace(/\.$/, '');
  // Reject things like "e.g." or version numbers "v1.2".
  if (!/^[a-z0-9\u00a1-\uffff-]+(\.[a-z0-9\u00a1-\uffff-]+)+$/.test(candidate)) return null;
  const tld = candidate.split('.').pop();
  if (!/^[a-z\u00a1-\uffff]{2,}$/.test(tld)) return null;
  const explicit = Boolean(scheme || www || (rest && rest.startsWith('/')));
  if (!explicit) {
    const ok = BARE_TEXT_TLDS.has(tld) || /^xn--/.test(tld) || (tld.length === 2 && !FILE_LIKE_CCTLDS.has(tld));
    if (!ok) return null;
  }
  try {
    return new URL('http://' + candidate).hostname;
  } catch {
    return null;
  }
}

/** Canonical form for exact-URL threat list matching. */
export function normalizeUrl(input) {
  const u = parseUrl(input);
  if (!u) return String(input || '').trim().toLowerCase();
  u.hash = '';
  // "https://paypal.com@evil.com./x" opens the same page as "https://evil.com/x".
  if (/^https?:$/.test(u.protocol)) {
    u.username = '';
    u.password = '';
    if (u.hostname.endsWith('.')) u.hostname = canonicalHost(u.hostname);
  }
  let s = u.href.toLowerCase();
  if (s.endsWith('/')) s = s.slice(0, -1);
  return s;
}
