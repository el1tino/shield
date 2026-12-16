/**
 * Regression tests for false positives and misses found during review.
 * Each case reproduced a wrong verdict before the fix it guards.
 */
import { createRules, scoreLink, scorePage } from '../../src/engine/score.js';
import { isTypoVariant } from '../../src/engine/heuristics.js';
import { extractHostnameFromText, isPrivateNetworkHost } from '../../src/engine/url.js';
import { suggestThreatIndicator, isProtectedDomainEntry, makeEntry } from '../../src/engine/threatlist.js';
import { HOSTING_SUFFIXES } from '../../src/engine/url.js';

const rules = createRules();
const high = createRules({ sensitivity: 'high' });

describe('ordinary words are not typosquats', () => {
  test.each([
    'https://phase.com/',        // chase
    'https://stream.com/',       // steam
    'https://email.com/',        // gmail
    'https://posts.com/',        // posti
    'https://www.outlookindia.com/', // outlook (generic word)
    'https://steamboat.com/',
    'https://applesauce.com/',
    'https://ample.com/',
    'https://case.com/',
    'https://cloud.com/',
  ])('%s is safe', (href) => expect(scoreLink({ href }, rules).level).toBe('safe'));
});

describe('real typosquats are still caught', () => {
  test.each([
    ['https://office365-login.com/', 'typosquat'],   // token containing digits (was missed)
    ['https://0ffice365.com/', 'typosquat'],
    ['https://app1e.com/', 'typosquat'],             // generic brand, homoglyph-equal
    ['https://appleid-verify.top/', 'typosquat'],    // generic brand + credential keywords
    ['https://outlook-login.net/', 'typosquat'],     // generic brand as hyphenated word
    ['https://gooogle.com/', 'typosquat'],
    ['https://googel.com/', 'typosquat'],
    ['https://gogle.com/', 'typosquat'],
    ['https://micorsoft.com/', 'typosquat'],
  ])('%s -> %s', (href, id) => expect(scoreLink({ href }, rules).reasons.map((r) => r.id)).toContain(id));
});

describe('isTypoVariant', () => {
  test.each([
    ['gooogle', 'google', true], ['googel', 'google', true], ['gogle', 'google', true], ['gooqle', 'google', true],
    ['paypai', 'paypal', true], ['phase', 'chase', false], ['stream', 'steam', false], ['email', 'gmail', false],
    ['posts', 'posti', false], ['oogle', 'google', false], ['googles', 'google', false], ['google', 'google', false],
  ])('%s vs %s -> %s', (a, b, expected) => expect(isTypoVariant(a, b)).toBe(expected));
});

describe('brand names in subdomains', () => {
  test('topical subdomain is fine', () => expect(scoreLink({ href: 'https://apple.stackexchange.com/questions/1' }, rules).level).toBe('safe'));
  test('dressed-up subdomain is flagged', () => {
    expect(scoreLink({ href: 'https://paypal.com.evil.net/' }, rules).reasons.map((r) => r.id)).toContain('brand-url-mismatch');
    expect(scoreLink({ href: 'https://apple.evil.net/verify' }, rules).reasons.map((r) => r.id)).toContain('brand-url-mismatch');
  });
  test('brand account on a hosting platform is fine', () => {
    expect(scoreLink({ href: 'https://microsoft.github.io/vscode/' }, rules).level).toBe('safe');
    expect(scoreLink({ href: 'https://paypal.netlify.app/' }, rules).level).toBe('safe');
  });
  test('look-alike on a hosting platform is flagged', () => {
    expect(scoreLink({ href: 'https://paypa1.netlify.app/login' }, rules).level).not.toBe('safe');
  });
});

describe('link text that only looks like a domain', () => {
  test.each([['Node.js', 'https://nodejs.org/'], ['Vue.js', 'https://github.com/vuejs/core'], ['README.md', 'https://github.com/a/b'], ['ASP.NET', 'https://dotnet.microsoft.com/']])(
    '"%s" -> %s is safe', (text, href) => expect(scoreLink({ href, text }, rules).level).toBe('safe'));
  test.each(['Node.js', 'Vue.js', 'README.md', 'main.py', 'app.ts'])('"%s" is not a hostname', (t) => expect(extractHostnameFromText(t)).toBeNull());
  test('explicit URL with any TLD still counts', () => expect(extractHostnameFromText('https://login.example.md/x')).toBe('login.example.md'));
});

describe('private network pages', () => {
  test.each(['192.168.1.1', '10.0.0.138', 'router.home.arpa', 'nas.local', 'intranet', 'fritz.box.lan'])('%s is private', (h) => expect(isPrivateNetworkHost(h)).toBe(true));
  test.each(['example.com', '8.8.8.8', '172.32.0.1'])('%s is public', (h) => expect(isPrivateNetworkHost(h)).toBe(false));
  test('router login over HTTP is not flagged', () => {
    const v = scorePage({ url: 'http://192.168.1.1/login.html', forms: [{ action: '/cgi-bin/login', hasPassword: true }] }, rules);
    expect(v.score).toBe(0);
  });
  test('public HTTP login page still is', () => {
    expect(scorePage({ url: 'http://shop.example/login', forms: [{ action: '', hasPassword: true }] }, rules).reasons.map((r) => r.id)).toContain('insecure-password-form');
  });
});

describe('brand impersonation evidence strength', () => {
  const article = { url: 'https://news.example/tech/paypal-fine', title: 'PayPal fined by EU regulator', headings: ['PayPal fined by EU regulator'], leadImageAlts: ['PayPal logo on a phone'], forms: [] };
  test('news article about a brand is not flagged, even on high sensitivity', () => {
    expect(scorePage(article, high).flagged).toBe(false);
    expect(scorePage(article, high).score).toBe(0);
  });
  test('same weak evidence plus a password form is flagged', () => {
    const v = scorePage({ ...article, forms: [{ action: '', hasPassword: true }] }, rules);
    expect(v.reasons.map((r) => r.id)).toContain('brand-impersonation');
  });
  test('strong evidence (logo element) counts without a form', () => {
    expect(scorePage({ url: 'https://x.example/', logoAlts: ['PayPal'], forms: [] }, rules).reasons.map((r) => r.id)).toContain('brand-impersonation');
  });
});

describe('reporting and feed safety', () => {
  const opts = { hostingSuffixes: [...HOSTING_SUFFIXES] };
  test('attacker domain is reported as a domain', () => {
    expect(suggestThreatIndicator('https://paypa1-login.top/x?y=1', opts)).toEqual({ type: 'domain', value: 'paypa1-login.top' });
  });
  test('phishing on a brand platform is reported as an exact URL', () => {
    expect(suggestThreatIndicator('https://sites.google.com/view/phish#top', opts)).toEqual({ type: 'url', value: 'https://sites.google.com/view/phish' });
    expect(suggestThreatIndicator('https://forms.office.com/r/abc', opts).type).toBe('url');
  });
  test('phishing on shared hosting is reported as an exact URL', () => {
    expect(suggestThreatIndicator('https://evil.web.app/login', opts).type).toBe('url');
  });
  test('non-web pages cannot be reported', () => expect(suggestThreatIndicator('chrome://settings', opts)).toBeNull());
  test('remote feeds may not block brand domains', () => {
    expect(isProtectedDomainEntry(makeEntry({ value: 'google.com' }))).toBe(true);
    expect(isProtectedDomainEntry(makeEntry({ value: 'mail.google.com' }))).toBe(true);
    expect(isProtectedDomainEntry(makeEntry({ value: 'evil.example' }))).toBe(false);
    expect(isProtectedDomainEntry(makeEntry({ value: 'https://sites.google.com/view/phish' }))).toBe(false);
  });
});
