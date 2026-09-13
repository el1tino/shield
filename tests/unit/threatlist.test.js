import {
  classifyIndicator, makeEntry, dedupe, parseImport, exportEntries, buildIndex, matchThreatList, blockableDomains,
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
