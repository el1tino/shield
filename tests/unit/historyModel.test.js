import { stripPageUrl, mergeHistory, createSerialQueue, normalizeWhitelistEntry, DEDUPE_WINDOW_MS, dayKey, recentDayKeys } from '../../src/shared/historyModel.js';

const ev = (over = {}) => ({ ts: 1_000_000, type: 'link', source: 'heuristic', url: 'https://evil.example/', pageDomain: 'mail.example', level: 'high', ...over });

describe('stripPageUrl', () => {
  test('drops query and fragment', () => expect(stripPageUrl('https://mail.example/u/0/?tok=SECRET#inbox/123')).toBe('https://mail.example/u/0/'));
  test('keeps port', () => expect(stripPageUrl('http://localhost:8080/a?b')).toBe('http://localhost:8080/a'));
  test('non-web and garbage', () => {
    expect(stripPageUrl('chrome://settings')).toBe('');
    expect(stripPageUrl('not a url')).toBe('');
  });
});

describe('mergeHistory', () => {
  test('dedupes the same finding on the same site inside the window', () => {
    const first = mergeHistory([], [ev()]);
    const again = mergeHistory(first.history, [ev({ ts: 1_000_000 + 60_000 })]);
    expect(again.added).toHaveLength(0);
    expect(again.history).toHaveLength(1);
  });
  test('logs it again after the window', () => {
    const first = mergeHistory([], [ev()]);
    expect(mergeHistory(first.history, [ev({ ts: 1_000_000 + DEDUPE_WINDOW_MS + 1 })]).added).toHaveLength(1);
  });
  test('different page, source or type is a different finding', () => {
    const base = mergeHistory([], [ev()]).history;
    expect(mergeHistory(base, [ev({ pageDomain: 'other.example' }), ev({ source: 'threat-list' }), ev({ type: 'page' })]).added).toHaveLength(3);
  });
  test('dedupes within one batch', () => expect(mergeHistory([], [ev(), ev({ ts: 1_000_001 })]).added).toHaveLength(1));
  test('rotates beyond the cap, oldest first', () => {
    const events = Array.from({ length: 5 }, (_, i) => ev({ url: `https://e${i}.example/`, ts: i }));
    const { history } = mergeHistory([], events, { cap: 3 });
    expect(history.map((h) => h.url)).toEqual(['https://e2.example/', 'https://e3.example/', 'https://e4.example/']);
  });
});

describe('createSerialQueue', () => {
  test('runs read-modify-write operations one at a time', async () => {
    const run = createSerialQueue();
    let value = 0;
    const bump = () => run(async () => { const v = value; await new Promise((r) => setTimeout(r, 5)); value = v + 1; });
    await Promise.all([bump(), bump(), bump(), bump()]);
    expect(value).toBe(4); // without the queue this ends at 1
  });
  test('a failing task does not block the queue', async () => {
    const run = createSerialQueue();
    await expect(run(() => { throw new Error('boom'); })).rejects.toThrow('boom');
    await expect(run(() => 42)).resolves.toBe(42);
  });
});

describe('normalizeWhitelistEntry', () => {
  test.each([
    ['example.com', 'example.com'], ['https://Example.com/path?x=1', 'example.com'], ['*.corp.example', 'corp.example'],
    ['  intranet.example  ', 'intranet.example'], ['https://example.com/', 'example.com'],
  ])('%s -> %s', (input, expected) => expect(normalizeWhitelistEntry(input)).toBe(expected));
  test.each(['', 'not a domain', 'user@example.com'])('rejects %s', (input) => expect(normalizeWhitelistEntry(input)).toBeNull());
});

describe('calendar days', () => {
  test('a day is the local day, not the UTC one', () => {
    expect(dayKey(new Date(2026, 11, 22, 0, 30).getTime())).toBe('2026-12-22');
    expect(dayKey(new Date(2026, 11, 22, 23, 30).getTime())).toBe('2026-12-22');
  });
  test('the last days are consecutive, also across a clock change and a month end', () => {
    const keys = recentDayKeys(10, new Date(2026, 2, 31, 0, 15).getTime());
    expect(keys[0]).toBe('2026-03-22');
    expect(keys[9]).toBe('2026-03-31');
    expect(new Set(keys).size).toBe(10);
  });
});
