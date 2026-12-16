/**
 * Optional remote threat feed. OFF by default. This is the only place in the
 * extension that performs a network request, and it only ever contacts the
 * single URL the user typed into the Threat List page.
 */
import browser from 'webextension-polyfill';
import { getSettings, updateThreatEntries, getThreatSources, setThreatSources } from '../shared/storage.js';
import { parseImport, dedupe, isProtectedDomainEntry } from '../engine/threatlist.js';

export const REMOTE_ALARM = 'ls-remote-update';
const MAX_REMOTE_BYTES = 5 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 30_000;

/** Stable id for a feed URL so entries can be replaced atomically per source. */
export function remoteSourceId(url) {
  let h = 5381;
  for (const ch of url) h = ((h << 5) + h + ch.charCodeAt(0)) | 0;
  return 'remote:' + (h >>> 0).toString(36);
}

/** Create or clear the periodic alarm to match settings. */
export async function scheduleRemoteAlarm() {
  const { remoteList } = await getSettings();
  await browser.alarms.clear(REMOTE_ALARM);
  if (remoteList.enabled && remoteList.url) {
    const period = Math.max(1, Number(remoteList.intervalHours) || 24) * 60;
    await browser.alarms.create(REMOTE_ALARM, { periodInMinutes: period, delayInMinutes: 1 });
  }
}

/** Fetch the feed and replace all entries from that source. */
export async function updateRemoteList({ force = false } = {}) {
  const { remoteList } = await getSettings();
  if (!remoteList.url || (!remoteList.enabled && !force)) return { ok: false, error: 'Remote list is disabled' };
  let url;
  try {
    url = new URL(remoteList.url);
    if (!/^https?:$/.test(url.protocol)) throw new Error('Only http(s) URLs are allowed');
  } catch (err) {
    return { ok: false, error: err.message };
  }

  const sourceId = remoteSourceId(url.href);
  const sources = await getThreatSources();
  const meta = { id: sourceId, name: url.hostname, url: url.href, lastUpdated: sources[sourceId]?.lastUpdated || 0, count: sources[sourceId]?.count || 0, error: '' };

  try {
    // A hung server must not keep the worker alive indefinitely.
    const res = await fetch(url.href, { cache: 'no-store', credentials: 'omit', redirect: 'follow', signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const len = Number(res.headers.get('content-length') || 0);
    if (len > MAX_REMOTE_BYTES) throw new Error('Feed larger than 5 MB');
    const text = await res.text();
    if (text.length > MAX_REMOTE_BYTES) throw new Error('Feed larger than 5 MB');

    const parsed = parseImport(text, { source: sourceId });
    // Feed-poisoning guard: a remote list may not block well-known brand
    // domains wholesale (google.com, microsoft.com, …).
    const entries = parsed.entries.filter((e) => !isProtectedDomainEntry(e));
    const protectedCount = parsed.entries.length - entries.length;
    // Manual/import entries win over remote duplicates.
    const { after } = await updateThreatEntries((existing) => dedupe([...existing.filter((e) => e.source !== sourceId), ...entries]));
    meta.lastUpdated = Date.now();
    meta.count = after.filter((e) => e.source === sourceId).length;
    meta.skipped = parsed.errors.length;
    meta.protected = protectedCount;
    sources[sourceId] = meta;
    await setThreatSources(sources);
    return { ok: true, count: meta.count, skipped: parsed.errors.length, protected: protectedCount };
  } catch (err) {
    meta.error = err.name === 'TimeoutError' ? `No response within ${FETCH_TIMEOUT_MS / 1000} s` : err.message;
    meta.lastAttempt = Date.now();
    sources[sourceId] = meta;
    await setThreatSources(sources);
    return { ok: false, error: err.message };
  }
}
