import {
  parseUrl, splitHostname, isIpLiteral, isLocalHost, punycodeDecode, toUnicodeHostname,
  isIdnHostname, extractHostnameFromText, normalizeUrl, hostMatchesDomain,
} from '../../src/engine/url.js';

describe('parseUrl', () => {
  test('parses absolute and relative URLs', () => {
    expect(parseUrl('https://example.com/a').hostname).toBe('example.com');
    expect(parseUrl('/path', 'https://example.com/x').href).toBe('https://example.com/path');
    expect(parseUrl('//cdn.example.com/x', 'https://a.com').hostname).toBe('cdn.example.com');
  });
  test('returns null for garbage', () => {
    expect(parseUrl('')).toBeNull();
    expect(parseUrl('not a url')).toBeNull();
    expect(parseUrl(null)).toBeNull();
  });
  test('encodes unicode hosts to punycode', () => {
    expect(parseUrl('https://аpple.com/').hostname).toMatch(/^xn--/);
  });
});

describe('splitHostname', () => {
  test('simple domain', () => {
    expect(splitHostname('www.example.com')).toMatchObject({ tld: 'com', registrable: 'example.com', registrableLabel: 'example', subdomains: ['www'] });
  });
  test('multi-label public suffix', () => {
    expect(splitHostname('shop.example.co.uk')).toMatchObject({ tld: 'co.uk', registrable: 'example.co.uk', subdomains: ['shop'] });
  });
  test('deep subdomain chain', () => {
    const p = splitHostname('secure.login.account.paypal.verify-user.com');
    expect(p.registrable).toBe('verify-user.com');
    expect(p.subdomains).toEqual(['secure', 'login', 'account', 'paypal']);
  });
  test('ip literal has no tld', () => {
    expect(splitHostname('192.168.1.1')).toMatchObject({ tld: '', registrable: '192.168.1.1' });
  });
});

describe('IP / local host detection', () => {
  test.each(['192.168.1.5', '10.0.0.1', '8.8.8.8', '[::1]'])('isIpLiteral(%s)', (h) => expect(isIpLiteral(h)).toBe(true));
  test.each(['example.com', '1.2.3', 'a.b.c.d'])('not ip: %s', (h) => expect(isIpLiteral(h)).toBe(false));
  test('local hosts', () => {
    expect(isLocalHost('localhost')).toBe(true);
    expect(isLocalHost('127.0.0.1')).toBe(true);
    expect(isLocalHost('dev.local')).toBe(true);
    expect(isLocalHost('example.com')).toBe(false);
  });
});

describe('punycode', () => {
  test('decodes RFC 3492 sample', () => {
    expect(punycodeDecode('egbpdaj6bu4bxfgehfvwxn')).toBe('ليهمابتكلموشعربي؟');
  });
  test('decodes mixed ascii/unicode label', () => {
    expect(punycodeDecode('pple-43d')).toBe('аpple'); // Cyrillic а
  });
  test('toUnicodeHostname round-trips', () => {
    const host = parseUrl('https://раypal.com').hostname; // Cyrillic р + а
    expect(isIdnHostname(host)).toBe(true);
    expect(toUnicodeHostname(host)).toBe('раypal.com');
    expect(toUnicodeHostname('example.com')).toBe('example.com');
  });
  test('invalid punycode is returned unchanged', () => {
    expect(toUnicodeHostname('xn--!!!.com')).toBe('xn--!!!.com');
  });
});

describe('extractHostnameFromText', () => {
  test.each([
    ['https://www.paypal.com/signin', 'paypal.com'],
    ['Visit chase.com today', 'chase.com'],
    ['www.microsoft.com', 'microsoft.com'],
    ['http://example.co.uk/path?x=1', 'example.co.uk'],
  ])('%s -> %s', (text, expected) => expect(extractHostnameFromText(text)).toBe(expected));
  test.each(['Click here', 'v1.2 release', 'e.g. something', '', null, 'Sign in'])('no host in %s', (t) => expect(extractHostnameFromText(t)).toBeNull());
});

describe('normalizeUrl + hostMatchesDomain', () => {
  test('normalises case, hash and trailing slash', () => {
    expect(normalizeUrl('HTTPS://Evil.Example/Login/#frag')).toBe('https://evil.example/login');
    expect(normalizeUrl('https://evil.example/')).toBe('https://evil.example');
  });
  test('domain suffix matching', () => {
    expect(hostMatchesDomain('a.b.example.com', 'example.com')).toBe(true);
    expect(hostMatchesDomain('notexample.com', 'example.com')).toBe(false);
  });
});
