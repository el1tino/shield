import {
  classifyIndicator, makeEntry, dedupe, parseImport, exportEntries, buildIndex, matchThreatList, blockableDomains, isProtectedDomainEntry, trustScope,
} from '../../src/engine/threatlist.js';

describe('classifyIndicator', () => {
  test.each([
    ['evil.example', { type: 'domain', value: 'evil.example' }],
    ['https://evil.example/', { type: 'domain', value: 'evil.example' }],
    ['https://evil.example/login?x=1', { type: 'url', value: 'https://evil.example/login?x=1' }],
    ['evil.example/login', { type: 'url', value: 'http://evil.example/login' }],
    ['billing@evil.example', { type: 'email', value: 'billing@evil.example' }],
    ['@evil.example', { type: 'email', value: 'evil.example' }],
    ['192.168.1.1', { type: 'domain', value: '192.168.1.1' }],
    ['EVIL.Example', { type: 'domain', value: 'evil.example' }],
  ])('%s', (input, expected) => expect(classifyIndicator(input)).toEqual(expected));
  test.each(['', '# comment', 'not an indicator', 'hello world'])('rejects %s', (i) => expect(classifyIndicator(i)).toBeNull());
});

describe('makeEntry / dedupe', () => {
  test('creates normalised entries', () => {
    const e = makeEntry({ value: 'Evil.Example', category: 'bogus', note: 'n' }, 123);
    expect(e).toMatchObject({ type: 'domain', value: 'evil.example', category: 'other', note: 'n', source: 'manual', addedAt: 123 });
    expect(e.id).toMatch(/^tl_/);
  });
  test('honours explicit type', () => {
    expect(makeEntry({ value: 'evil.example', type: 'email' }).type).toBe('email');
  });
  test('dedupe keeps first', () => {
    const a = makeEntry({ value: 'evil.example', note: 'first' });
    const b = makeEntry({ value: 'EVIL.example', note: 'second' });
    expect(dedupe([a, b]).map((e) => e.note)).toEqual(['first']);
  });
});

describe('parseImport', () => {
  test('newline list with inline csv columns and comments', () => {
    const { entries, errors } = parseImport('# my list\nphish.example\nhttps://evil.example/login,scam,ticket 42\n\n@spam.example\nphish.example\ngarbage line here');
    expect(entries.map((e) => [e.type, e.value, e.category])).toEqual([
      ['domain', 'phish.example', 'phishing'], ['url', 'https://evil.example/login', 'scam'], ['email', 'spam.example', 'phishing'],
    ]);
    expect(entries[1].note).toBe('ticket 42');
    expect(errors).toEqual(['garbage line here']);
  });
  test('csv with header', () => {
    const { entries } = parseImport('value,type,category,note\n"evil.example","domain","malware","c2"\nx@y.example,email,spam,');
    expect(entries).toHaveLength(2);
    expect(entries[0]).toMatchObject({ value: 'evil.example', category: 'malware', note: 'c2' });
    expect(entries[1].type).toBe('email');
  });
  test('json array and export format', () => {
    expect(parseImport('["a.example", {"value":"b.example","category":"scam"}]').entries).toHaveLength(2);
    const exported = exportEntries([makeEntry({ value: 'c.example' })], 'json');
    expect(parseImport(exported).entries[0].value).toBe('c.example');
  });
  test('hosts file format', () => {
    expect(parseImport('0.0.0.0 ads.example\n127.0.0.1 tracker.example').entries.map((e) => e.value)).toEqual(['ads.example', 'tracker.example']);
  });
  test('bad json reports an error', () => {
    const r = parseImport('{not json');
    expect(r.entries).toEqual([]);
    expect(r.errors[0]).toMatch(/JSON parse error/);
  });
  test('csv export round-trips', () => {
    const csv = exportEntries([makeEntry({ value: 'd.example', note: 'has "quotes", commas' })], 'csv');
    expect(csv.split('\n')[0]).toBe('value,type,category,note,source,addedAt');
    expect(csv).toContain('"has ""quotes"", commas"');
  });
});

describe('matching', () => {
  const index = buildIndex([
    makeEntry({ value: 'evil.example' }),
    makeEntry({ value: 'https://ok.example/bad/path' }),
    makeEntry({ value: 'scammer@mail.example' }),
    makeEntry({ value: '@spamdomain.example' }),
  ]);
  test('domain and subdomains', () => {
    expect(matchThreatList('https://evil.example/x', index)?.value).toBe('evil.example');
    expect(matchThreatList('http://a.b.evil.example/', index)?.value).toBe('evil.example');
    expect(matchThreatList('https://notevil.example/', index)).toBeNull();
  });
  test('exact url only', () => {
    expect(matchThreatList('https://ok.example/bad/path#frag', index)?.type).toBe('url');
    expect(matchThreatList('https://OK.example/bad/path/', index)?.type).toBe('url');
    expect(matchThreatList('https://ok.example/other', index)).toBeNull();
  });
  test('mailto', () => {
    expect(matchThreatList('mailto:scammer@mail.example?subject=x', index)?.type).toBe('email');
    expect(matchThreatList('mailto:anyone@spamdomain.example', index)?.value).toBe('spamdomain.example');
    expect(matchThreatList('mailto:friend@good.example', index)).toBeNull();
  });
  test('blockableDomains only returns domains', () => {
    expect(blockableDomains([makeEntry({ value: 'a.example' }), makeEntry({ value: 'https://b.example/p' })])).toEqual(['a.example']);
  });
});

describe('addresses written another way', () => {
  const index = buildIndex([makeEntry({ value: 'evil.example' }), makeEntry({ value: 'https://ok.example/bad/path' })]);
  test.each([
    'https://evil.example./login', 'https://sub.evil.example./', 'https://paypal.com@evil.example/', 'https://EVIL.example/',
    'https://user:pw@ok.example/bad/path', 'https://ok.example./bad/path',
  ])('%s still matches', (href) => expect(matchThreatList(href, index)).not.toBeNull());
  test('a root dot typed by the user is dropped', () => expect(makeEntry({ value: 'evil.example.' })?.value ?? makeEntry({ value: 'https://evil.example./' }).value).toBe('evil.example'));
});

describe('chosen type wins over the shape of the input', () => {
  test.each([
    ['https://evil.example/login', 'domain', 'domain', 'evil.example'],
    ['billing@evil.example', 'domain', 'domain', 'evil.example'],
    ['https://evil.example/login', 'email', 'email', 'evil.example'],
    ['evil.example', 'url', 'url', 'http://evil.example'],
    ['evil.example', 'nonsense', 'domain', 'evil.example'],
  ])('%s as %s', (value, type, outType, outValue) => expect(makeEntry({ value, type })).toMatchObject({ type: outType, value: outValue }));
  test('entries saved before this rule are repaired when used', () => {
    const old = { ...makeEntry({ value: 'evil.example' }), value: 'https://evil.example/login' };
    expect(matchThreatList('https://evil.example/', buildIndex([old]))).toBe(old);
    expect(blockableDomains([old])).toEqual(['evil.example']);
  });
  test('names the browser would reject are left out of the block rule', () => {
    const bad = { ...makeEntry({ value: 'evil.example' }), value: 'not a host' };
    expect(blockableDomains([bad, makeEntry({ value: 'evil.example' }), makeEntry({ value: '10.1.2.3' })])).toEqual(['evil.example', '10.1.2.3']);
  });
});

describe('commas in imports', () => {
  test('a URL containing commas is kept whole', () => {
    expect(parseImport('https://evil.example/a,b/login').entries[0].value).toBe('https://evil.example/a,b/login');
    expect(parseImport('https://evil.example/a,b,scam,from SMS, March').entries[0]).toMatchObject({ value: 'https://evil.example/a,b', category: 'scam', note: 'from SMS, March' });
  });
  test('our own CSV export imports back unchanged', () => {
    const list = [
      makeEntry({ value: 'evil.example', note: 'seen in "SMS", March' }), makeEntry({ value: 'https://evil.example/a,b', category: 'scam' }),
      makeEntry({ value: 'x@y.example', note: '' }), makeEntry({ value: 'two.example', note: 'line one\nline two' }),
    ];
    const pick = (e) => [e.type, e.value, e.category, e.note.replace(/\n/g, ' ')];
    expect(parseImport(exportEntries(list, 'csv')).entries.map(pick)).toEqual(list.map(pick));
  });
});

test('a remote feed may not block a whole shared suffix', () => {
  for (const value of ['co.uk', 'vercel.app', 'github.io', 'paypal.com']) expect(isProtectedDomainEntry(makeEntry({ value }))).toBe(true);
  for (const value of ['evil.co.uk', 'scam.vercel.app']) expect(isProtectedDomainEntry(makeEntry({ value }))).toBe(false);
});

test('trusting a page on a shared platform trusts that host only', () => {
  expect(trustScope('www.myclub.example')).toBe('myclub.example');
  expect(trustScope('contoso.sharepoint.com')).toBe('contoso.sharepoint.com');
  expect(trustScope('sites.google.com')).toBe('sites.google.com');
  expect(trustScope('me.github.io')).toBe('me.github.io');
});
