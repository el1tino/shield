/**
 * One describe block per heuristic. Each is exercised in isolation through
 * its own check function so a regression points at exactly one rule.
 */
import { parseUrl } from '../../src/engine/url.js';
import { createRules } from '../../src/engine/score.js';
import {
  buildLinkContext, checkTyposquat, checkHomograph, checkIpLiteral, checkSuspiciousTld, checkShortener,
  checkAtSign, checkExcessiveSubdomains, checkTextHrefMismatch, checkBrandInUrl, checkBrandInText,
  checkKeywords, checkInsecureScheme, checkPort, editDistance, normalizeHomoglyphs, runLinkHeuristics,
} from '../../src/engine/heuristics.js';

const rules = createRules();
const ctx = (href, text = '') => buildLinkContext(parseUrl(href), text, rules);

describe('helpers', () => {
  test('editDistance', () => {
    expect(editDistance('paypal', 'paypal')).toBe(0);
    expect(editDistance('paypal', 'paypa1')).toBe(1);
    expect(editDistance('microsoft', 'microsfot')).toBe(1); // adjacent transposition
    expect(editDistance('microsoft', 'micrsft')).toBe(2);
    expect(editDistance('', 'abc')).toBe(3);
  });
  test('normalizeHomoglyphs', () => {
    expect(normalizeHomoglyphs('paypa1')).toBe('paypal');
    expect(normalizeHomoglyphs('rnicros0ft')).toBe('microsoft');
    expect(normalizeHomoglyphs('аррlе')).toBe('apple'); // Cyrillic
    expect(normalizeHomoglyphs('g00gle')).toBe('google');
  });
});

describe('typosquat', () => {
  test.each([
    'https://paypa1.com/', 'https://micros0ft.com/', 'https://gooogle.com/', 'https://paypal-secure.com/',
    'https://loginmicrosoft.com/', 'https://paypal.xyz/', 'https://arnazon.com/', 'https://netfIix.com/',
  ])('flags %s', (u) => expect(checkTyposquat(ctx(u))?.id).toBe('typosquat'));
  test.each([
    'https://www.paypal.com/', 'https://paypal.me/x', 'https://accounts.google.com/', 'https://login.microsoftonline.com/',
    'https://example.com/', 'https://apple.com/', 'https://www.amazon.co.uk/', 'https://payload.io/', 'https://gitlab.com/',
  ])('does not flag %s', (u) => expect(checkTyposquat(ctx(u))).toBeNull());
  test('short brand tokens only match as whole labels', () => {
    expect(checkTyposquat(ctx('https://cups.com/'))).toBeNull();      // "ups" inside cups
    expect(checkTyposquat(ctx('https://ups-tracking.com/'))?.id).toBe('typosquat');
  });
});

describe('homograph', () => {
  test('brand look-alike IDN', () => {
    const r = checkHomograph(ctx('https://раypal.com/')); // Cyrillic р, а
    expect(r.id).toBe('homograph-brand');
    expect(r.detail).toContain('раypal.com');
    expect(r.detail).toContain('xn--');
  });
  test('non-brand IDN still noted', () => {
    const r = checkHomograph(ctx('https://münchen.de/'));
    expect(r.id).toBe('homograph');
    expect(r.detail).toContain('münchen.de');
  });
  test('ascii domain ignored', () => expect(checkHomograph(ctx('https://example.com/'))).toBeNull());
});

describe('ip literal', () => {
  test('flags public and private IPs', () => {
    expect(checkIpLiteral(ctx('http://192.168.1.5/admin'))?.id).toBe('ip-literal');
    expect(checkIpLiteral(ctx('http://45.33.32.156/x'))?.id).toBe('ip-literal');
  });
  test('ignores loopback', () => expect(checkIpLiteral(ctx('http://127.0.0.1:8080/'))).toBeNull());
  test('ignores domains', () => expect(checkIpLiteral(ctx('https://example.com/'))).toBeNull());
});

describe('suspicious tld', () => {
  test.each(['https://files.zip/', 'https://promo.top/', 'https://x.xyz/', 'https://free.tk/'])('flags %s', (u) => expect(checkSuspiciousTld(ctx(u))?.id).toBe('suspicious-tld'));
  test.each(['https://example.com/', 'https://example.org/', 'https://example.co.uk/'])('ok %s', (u) => expect(checkSuspiciousTld(ctx(u))).toBeNull());
  test('respects a custom list', () => {
    const custom = createRules({ suspiciousTlds: ['example'] });
    expect(checkSuspiciousTld(buildLinkContext(parseUrl('https://a.zip/'), '', custom))).toBeNull();
  });
});

describe('shortener', () => {
  test.each(['https://bit.ly/3abc', 'https://tinyurl.com/x', 'https://t.co/abc'])('flags %s', (u) => expect(checkShortener(ctx(u))?.id).toBe('shortener'));
  test('ignores others', () => expect(checkShortener(ctx('https://example.com/'))).toBeNull());
});

describe('@ sign trick', () => {
  test('flags credentials in authority', () => {
    const r = checkAtSign(ctx('https://www.paypal.com@evil.net/login'));
    expect(r.id).toBe('at-sign');
    expect(r.detail).toContain('evil.net');
  });
  test('ignores @ in path/query', () => expect(checkAtSign(ctx('https://example.com/@user'))).toBeNull());
});

describe('excessive subdomains', () => {
  test('severe chain', () => {
    const r = checkExcessiveSubdomains(ctx('https://secure.login.account.paypal.com.verify-user.com/'));
    expect(r.weight).toBe(25);
  });
  test('moderate chain', () => expect(checkExcessiveSubdomains(ctx('https://a.b.c.example.com/'))?.weight).toBe(15));
  test('normal hosts', () => {
    expect(checkExcessiveSubdomains(ctx('https://www.example.com/'))).toBeNull();
    expect(checkExcessiveSubdomains(ctx('https://mail.google.com/'))).toBeNull();
  });
});

describe('anchor text vs href', () => {
  test('mismatch flagged', () => {
    expect(checkTextHrefMismatch(ctx('https://evil.example/x', 'https://www.chase.com/login'))?.id).toBe('text-href-mismatch');
    expect(checkTextHrefMismatch(ctx('https://evil.example/x', 'paypal.com'))?.id).toBe('text-href-mismatch');
  });
  test('same registrable domain ok', () => {
    expect(checkTextHrefMismatch(ctx('https://www.example.com/x', 'example.com/x'))).toBeNull();
  });
  test('brand shortener owned by same brand ok', () => {
    expect(checkTextHrefMismatch(ctx('https://amzn.to/abc', 'amazon.com/deal'))).toBeNull();
  });
  test('plain text ignored', () => expect(checkTextHrefMismatch(ctx('https://evil.example/x', 'Click here'))).toBeNull());
});

describe('brand in URL', () => {
  test('brand in subdomain of unrelated domain', () => {
    expect(checkBrandInUrl(ctx('https://paypal.com.evil.net/'))?.id).toBe('brand-url-mismatch');
    expect(checkBrandInUrl(ctx('https://microsoft-login.evil.net/'))?.id).toBe('brand-url-mismatch');
  });
  test('brand in path only counts with keywords', () => {
    expect(checkBrandInUrl(ctx('https://evil.net/paypal/login'))?.id).toBe('brand-url-mismatch');
    expect(checkBrandInUrl(ctx('https://en.wikipedia.org/wiki/PayPal'))).toBeNull();
    expect(checkBrandInUrl(ctx('https://github.com/paypal/paypal-sdk'))).toBeNull();
  });
  test('brand-owned domains exempt', () => expect(checkBrandInUrl(ctx('https://www.paypal.com/paypal/login'))).toBeNull());
});

describe('brand in anchor text', () => {
  test('short CTA naming a brand', () => expect(checkBrandInText(ctx('https://evil.net/x', 'Sign in to PayPal'))?.id).toBe('brand-text-mismatch'));
  test('long headline ignored', () => expect(checkBrandInText(ctx('https://news.example/x', 'PayPal announces record quarterly earnings and new CEO appointment today'))).toBeNull());
  test('brand-owned href ok', () => expect(checkBrandInText(ctx('https://www.paypal.com/x', 'Sign in to PayPal'))).toBeNull());
});

describe('keywords', () => {
  test('amplify brand mismatch', () => {
    const c = ctx('https://paypal.com.evil.net/verify');
    expect(checkKeywords(c, [{ id: 'brand-url-mismatch' }])?.weight).toBe(15);
  });
  test('multiple keywords alone is weak', () => {
    expect(checkKeywords(ctx('https://example.com/login/verify'), [])?.weight).toBe(8);
  });
  test('single keyword alone is ignored', () => {
    expect(checkKeywords(ctx('https://example.com/login'), [])).toBeNull();
  });
});

describe('scheme and port', () => {
  test('http + keywords', () => expect(checkInsecureScheme(ctx('http://example.com/login'))?.id).toBe('insecure-scheme'));
  test('https ok', () => expect(checkInsecureScheme(ctx('https://example.com/login'))).toBeNull());
  test('http without keywords ok', () => expect(checkInsecureScheme(ctx('http://example.com/news'))).toBeNull());
  test('non-standard port', () => expect(checkPort(ctx('https://example.com:8443/'))?.id).toBe('non-standard-port'));
  test('standard ports ok', () => expect(checkPort(ctx('https://example.com:443/'))).toBeNull());
  test('localhost ports ignored', () => expect(checkPort(ctx('http://localhost:3000/'))).toBeNull());
});

describe('runLinkHeuristics', () => {
  test('collects every triggered reason once', () => {
    const ids = runLinkHeuristics(ctx('http://secure.login.paypal.com.verify-user.top/verify')).map((r) => r.id);
    expect(ids).toEqual(expect.arrayContaining(['suspicious-tld', 'excessive-subdomains', 'brand-url-mismatch', 'suspicious-keywords', 'insecure-scheme']));
    expect(new Set(ids).size).toBe(ids.length);
  });
});
