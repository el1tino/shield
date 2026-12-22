/**
 * Pure helpers for the scan log and storage writes. No browser APIs, so they
 * are unit-tested directly (tests/unit/historyModel.test.js).
 */
import { classifyIndicator } from '../engine/threatlist.js';

export const HISTORY_CAP = 2000;
/** The same flagged link on the same site is logged at most once per window. */
export const DEDUPE_WINDOW_MS = 30 * 60 * 1000;
/** How far back from the newest event the dedupe check looks. */
const DEDUPE_LOOKBACK = 300;

/**
 * Data minimisation: keep only scheme, host and path of the *page* a finding
 * was seen on. Query strings and fragments of the user's own pages often hold
 * session ids, search terms or mail ids, and the dashboard does not need them.
 */
export function stripPageUrl(url) {
  try {
    const u = new URL(url);
    if (!/^https?:$/.test(u.protocol)) return '';
    return `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    return '';
  }
}

/** Calendar day in the user's own time zone, as YYYY-MM-DD. */
export function dayKey(ts = Date.now()) {
  const d = new Date(ts);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** The last `count` day keys, oldest first. Steps by calendar day, so DST changes neither skip nor repeat one. */
export function recentDayKeys(count, now = Date.now()) {
  const d = new Date(now);
  return Array.from({ length: count }, (_, i) => dayKey(new Date(d.getFullYear(), d.getMonth(), d.getDate() - (count - 1 - i), 12).getTime()));
}

function dedupeKey(ev) {
  return `${ev.type}|${ev.source}|${ev.url}|${ev.pageDomain}`;
}

/**
 * Append events to the history: drop events already logged inside the dedupe
 * window (webmail re-renders the same links on every SPA navigation) and
 * rotate the oldest entries beyond the cap.
 * @returns {{ history: object[], added: object[] }}
 */
export function mergeHistory(history, events, { cap = HISTORY_CAP, windowMs = DEDUPE_WINDOW_MS } = {}) {
  const recent = new Map();
  for (const h of history.slice(-DEDUPE_LOOKBACK)) recent.set(dedupeKey(h), h.ts);
  const added = [];
  for (const ev of events) {
    const k = dedupeKey(ev);
    const last = recent.get(k);
    if (last !== undefined && ev.ts - last < windowMs) continue;
    recent.set(k, ev.ts);
    added.push(ev);
  }
  const next = history.concat(added);
  if (next.length > cap) next.splice(0, next.length - cap);
  return { history: next, added };
}

/**
 * Serialise async read-modify-write operations. The background handles
 * messages from many tabs concurrently; without this, two scan reports that
 * both read `history` before either writes would silently drop events.
 * The queue only orders work, it holds no state worth persisting, so it is
 * safe for a non-persistent service worker.
 */
export function createSerialQueue() {
  let tail = Promise.resolve();
  return function run(fn) {
    const result = tail.then(fn, fn);
    tail = result.catch(() => {});
    return result;
  };
}

/**
 * Accept whatever the user pastes into the whitelist ("https://example.com/x",
 * "*.example.com", "Example.com") and store a bare lower-case hostname.
 */
export function normalizeWhitelistEntry(raw) {
  const s = String(raw || '').trim().replace(/^\*\./, '');
  if (!s) return null;
  const c = classifyIndicator(s);
  if (!c) return null;
  if (c.type === 'domain') return c.value;
  if (c.type === 'url') {
    try { return new URL(c.value).hostname; } catch { return null; }
  }
  return null;
}
