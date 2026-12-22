/**
 * Custom threat list: user-managed indicators (URLs, domains, e-mail senders).
 *
 * Pure functions only — storage lives in src/shared/storage.js. Entries look like:
 *   { id, type: 'url'|'domain'|'email', value, category, note, source, addedAt }
 *
 * `source` is 'manual', 'import' or 'remote:<listId>' so that a whole import
 * or remote feed can be cleared without touching hand-added entries.
 */
import { parseUrl, normalizeUrl, splitHostname, canonicalHost, isPublicSuffix } from './url.js';
import { KNOWN_BRAND_DOMAINS } from './constants.js';

export const CATEGORIES = ['phishing', 'malware', 'scam', 'spam', 'suspicious', 'other'];

/** Classify a raw indicator string into { type, value }. Returns null if unusable. */
export function classifyIndicator(raw) {
  const s = String(raw || '').trim();
  if (!s || s.startsWith('#') || s.startsWith('//')) return null;

  // e-mail address or "@domain" sender pattern
  if (/^[^\s/]+@[^\s/]+\.[^\s/]+$/.test(s)) return { type: 'email', value: s.toLowerCase() };
  if (/^@[^\s/]+\.[^\s/]+$/.test(s)) return { type: 'email', value: s.slice(1).toLowerCase() };

  // URL with scheme
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    const u = parseUrl(s);
    if (!u) return null;
    const bareHost = (u.pathname === '/' || u.pathname === '') && !u.search;
    return bareHost ? { type: 'domain', value: canonicalHost(u.hostname) } : { type: 'url', value: normalizeUrl(s) };
  }
  // host with path -> url
  if (/^[^\s/]+\.[^\s/]+\/\S*/.test(s)) {
    const u = parseUrl('http://' + s);
    if (!u) return null;
    return (u.pathname === '/' && !u.search) ? { type: 'domain', value: canonicalHost(u.hostname) } : { type: 'url', value: normalizeUrl('http://' + s) };
  }
  // bare domain
  if (/^[a-z0-9\u00a1-\uffff.-]+\.[a-z\u00a1-\uffff]{2,}$/i.test(s) || /^(\d{1,3}\.){3}\d{1,3}$/.test(s)) {
    const u = parseUrl('http://' + s);
    return u ? { type: 'domain', value: canonicalHost(u.hostname) } : null;
  }
  return null;
}

export function makeId() {
  return 'tl_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
}

/**
 * Turn a classified indicator into the type the user asked for. Pasting a
 * full address and choosing "Domain" must block that domain: storing the
 * address as a domain value would match nothing.
 */
function coerceIndicator({ type, value }, wanted) {
  if (!['url', 'domain', 'email'].includes(wanted) || wanted === type) return { type, value };
  if (wanted === 'url') return type === 'domain' ? { type: 'url', value: normalizeUrl('http://' + value) } : { type, value };
  const host = type === 'url' ? canonicalHost(parseUrl(value)?.hostname) : value.split('@').pop();
  return host ? { type: wanted, value: host } : { type, value };
}

/** Build a normalised entry from user input. Returns null if invalid. */
export function makeEntry({ value, type, category = 'phishing', note = '', source = 'manual' }, now = Date.now()) {
  const classified = classifyIndicator(value);
  if (!classified) return null;
  return {
    id: makeId(),
    ...coerceIndicator(classified, type),
    category: CATEGORIES.includes(category) ? category : 'other',
    note: String(note || '').slice(0, 500),
    source,
    addedAt: now,
  };
}

/** Key used for dedupe. */
export function entryKey(e) {
  return `${e.type}:${e.value}`;
}

/** Remove duplicates, keeping the first occurrence. */
export function dedupe(entries) {
  const seen = new Set();
  return entries.filter((e) => {
    const k = entryKey(e);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/** Split one CSV line, honouring "quoted, fields" and doubled quotes. */
function splitCsvLine(line) {
  const cols = [];
  let cur = '', quoted = false, wasQuoted = false;
  const push = () => { cols.push(wasQuoted ? cur : cur.trim()); cur = ''; wasQuoted = false; };
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quoted) {
      if (ch !== '"') cur += ch;
      else if (line[i + 1] === '"') { cur += '"'; i += 1; } else quoted = false;
    } else if (ch === '"' && !cur.trim() && !wasQuoted) { quoted = true; wasQuoted = true; cur = ''; } else if (ch === ',') push();
    else if (!wasQuoted || ch.trim()) cur += ch;
  }
  push();
  return cols;
}

/**
 * One headerless "value,category,note" line. Commas are legal in URLs, so the
 * value ends at the first known category; a URL line with no category and no
 * spaces is one address, not a truncated one.
 */
function parsePlainLine(line) {
  const cols = splitCsvLine(line);
  const cat = cols.findIndex((c, i) => i > 0 && CATEGORIES.includes(c.toLowerCase()));
  if (cat > 0) return { value: cols.slice(0, cat).join(','), category: cols[cat].toLowerCase(), note: cols.slice(cat + 1).join(', ') };
  if (cols.length > 1 && cols[0].includes('/') && !/[\s"]/.test(line)) return { value: line };
  return { value: cols[0], category: cols[1] || undefined, note: cols.slice(2).join(', ') };
}

/**
 * Parse bulk input. Accepts:
 *  - newline-separated indicators (optionally "value,category,note" per line)
 *  - CSV with a header row containing "value"
 *  - JSON array of strings / objects, or { entries: [...] } (our export format)
 *  - hosts-file style "0.0.0.0 evil.com"
 */
export function parseImport(text, { source = 'import', now = Date.now() } = {}) {
  const raw = String(text || '').trim();
  const entries = [];
  const errors = [];
  if (!raw) return { entries, errors };

  if (raw.startsWith('[') || raw.startsWith('{')) {
    try {
      const json = JSON.parse(raw);
      const list = Array.isArray(json) ? json : Array.isArray(json.entries) ? json.entries : null;
      if (!list) throw new Error('Expected an array or { entries: [...] }');
      for (const item of list) {
        const obj = typeof item === 'string' ? { value: item } : item;
        const e = makeEntry({ ...obj, source }, now);
        if (e) entries.push(e); else errors.push(String(obj?.value ?? item));
      }
      return { entries: dedupe(entries), errors };
    } catch (err) {
      errors.push('JSON parse error: ' + err.message);
      return { entries, errors };
    }
  }

  const lines = raw.split(/\r?\n/);
  let header = null;
  for (let line of lines) {
    line = line.trim();
    if (!line || line.startsWith('#') || line.startsWith('!')) continue;
    // hosts file style
    const hosts = line.match(/^(?:0\.0\.0\.0|127\.0\.0\.1)\s+(\S+)/);
    if (hosts) line = hosts[1];
    let obj;
    if (header) {
      const cols = splitCsvLine(line);
      obj = {};
      header.forEach((h, i) => { obj[h] = cols[i]; });
    } else {
      const names = splitCsvLine(line).map((c) => c.toLowerCase());
      if (names.length > 1 && names.includes('value')) { header = names; continue; }
      obj = parsePlainLine(line);
    }
    const e = makeEntry({ ...obj, source }, now);
    if (e) entries.push(e); else errors.push(line);
  }
  return { entries: dedupe(entries), errors };
}

/** Serialise entries for export. */
export function exportEntries(entries, format = 'json') {
  if (format === 'csv') {
    // One entry per line: the importer reads line by line, so a line break in a note becomes a space.
    const esc = (v) => `"${String(v ?? '').replace(/\s*[\r\n]+\s*/g, ' ').replace(/"/g, '""')}"`;
    const rows = [['value', 'type', 'category', 'note', 'source', 'addedAt'].join(',')];
    for (const e of entries) rows.push([e.value, e.type, e.category, e.note, e.source, new Date(e.addedAt).toISOString()].map(esc).join(','));
    return rows.join('\n');
  }
  return JSON.stringify({ format: 'link-shield-threat-list', version: 1, exportedAt: new Date().toISOString(), entries }, null, 2);
}

/** Hostname of a domain entry. Lists saved before type coercion may hold a full address here. */
function entryDomain(e) {
  return e.value.includes('/') ? canonicalHost(parseUrl(e.value)?.hostname) : e.value;
}

/** Pre-computed lookup structure for fast matching. */
export function buildIndex(entries) {
  const idx = { urls: new Map(), domains: new Map(), emails: new Map() };
  for (const e of entries || []) {
    if (e.type === 'url') idx.urls.set(e.value.includes('@') ? normalizeUrl(e.value) : e.value, e);
    else if (e.type === 'domain') idx.domains.set(entryDomain(e), e);
    else if (e.type === 'email') idx.emails.set(e.value, e);
  }
  return idx;
}

/** Walk parent domains: a.b.evil.com -> [a.b.evil.com, b.evil.com, evil.com]. */
function parentDomains(hostname) {
  const labels = hostname.split('.');
  const out = [];
  for (let i = 0; i < labels.length - 1; i++) out.push(labels.slice(i).join('.'));
  return out;
}

/**
 * Exact-match a link against the index.
 * @returns {object|null} the matched entry
 */
export function matchThreatList(href, index) {
  if (!index) return null;
  const u = parseUrl(href);
  if (!u) return null;
  if (u.protocol === 'mailto:') {
    const addr = u.pathname.split('?')[0].toLowerCase();
    if (index.emails.has(addr)) return index.emails.get(addr);
    const dom = addr.split('@')[1];
    if (dom && index.emails.has(dom)) return index.emails.get(dom);
    return null;
  }
  if (index.urls.size) {
    const norm = normalizeUrl(href);
    if (index.urls.has(norm)) return index.urls.get(norm);
  }
  const host = canonicalHost(u.hostname);
  for (const d of parentDomains(host)) {
    if (index.domains.has(d)) return index.domains.get(d);
  }
  if (index.domains.has(host)) return index.domains.get(host); // IP literals
  return null;
}

/**
 * Hostnames for declarativeNetRequest blocking. The browser rejects a whole
 * rule update when one name in it is malformed, so anything that is not a
 * plain ASCII host (or a bracketed IPv6 address) is left out here.
 */
export function blockableDomains(entries) {
  const hosts = (entries || []).filter((e) => e.type === 'domain').map(entryDomain);
  return [...new Set(hosts)].filter((h) => /^([a-z0-9_-]+(\.[a-z0-9_-]+)*|\[[0-9a-f:.]+\])$/.test(h));
}

/**
 * What "I trust this site" covers: normally the whole registrable domain, but
 * only the exact host on platforms where strangers have pages too
 * (contoso.sharepoint.com, sites.google.com).
 */
export function trustScope(hostname) {
  const { registrable } = splitHostname(hostname);
  return KNOWN_BRAND_DOMAINS.has(registrable) ? canonicalHost(hostname) : registrable;
}

/**
 * Pick the right indicator when the user reports a page as phishing.
 *
 * Reporting by domain is right for attacker-registered domains, but phishing
 * is often hosted on shared platforms (sites.google.com, forms.office.com,
 * a Dropbox share). Blocking those by domain would block the whole platform,
 * so pages on known brand domains or shared-hosting suffixes are reported as
 * an exact URL instead.
 * @returns {{type:'url'|'domain', value:string}|null}
 */
export function suggestThreatIndicator(pageUrl, { hostingSuffixes = [] } = {}) {
  const u = parseUrl(pageUrl);
  if (!u || !/^https?:$/.test(u.protocol)) return null;
  const host = canonicalHost(u.hostname);
  const { registrable, tld } = splitHostname(host);
  const brandOwned = [...KNOWN_BRAND_DOMAINS].some((d) => registrable === d || registrable.endsWith('.' + d) || host === d || host.endsWith('.' + d));
  const shared = hostingSuffixes.includes(tld);
  if (brandOwned || shared) return { type: 'url', value: normalizeUrl(u.href) };
  return { type: 'domain', value: host };
}

/**
 * Entries a remote feed may not contain: domain entries that would block a
 * well-known brand wholesale (google.com, microsoft.com, …) or everything
 * under a shared suffix (co.uk, vercel.app). A poisoned or buggy feed should
 * not be able to take out the user's mail or bank. The user can still add
 * such an entry manually.
 */
export function isProtectedDomainEntry(entry) {
  if (!entry || entry.type !== 'domain') return false;
  if (isPublicSuffix(entry.value)) return true;
  const { registrable } = splitHostname(entry.value);
  return KNOWN_BRAND_DOMAINS.has(registrable) || KNOWN_BRAND_DOMAINS.has(entry.value);
}
