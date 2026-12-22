/**
 * Everyday pages that must stay quiet, and the fakes that must not slip
 * through the same exceptions.
 */
import { createRules, scoreLink, scorePage } from '../../src/engine/score.js';
import { makeEntry } from '../../src/engine/threatlist.js';

const rules = createRules();
const password = [{ action: '/login', hasPassword: true }];
const page = (url, extra = {}) => scorePage({ url, title: '', meta: {}, logoAlts: [], headings: [], forms: password, ...extra }, rules);
const ids = (v) => v.reasons.map((r) => r.id);

describe('ordinary sign-in pages', () => {
  test.each([
    ['several sign-in providers', { logoAlts: ['Local Bakery', 'Google', 'Facebook'] }],
    ['payment methods', { logoAlts: ['PayPal', 'Amazon Pay'] }],
    ['"or sign in with Google" heading', { headings: ['Log in', 'Or sign in with Google'] }],
    ['a list of providers in a heading', { headings: ['Continue with Google, Facebook or LinkedIn'] }],
    ['a dentist called Zoom', { meta: { 'og:site_name': 'Zoom Dental' }, title: 'Zoom Dental | Log in' }],
    ['a school called Apple Valley', { logoAlts: ['Apple Valley School'], title: 'Log in - Apple Valley School' }],
  ])('%s', (_name, extra) => {
    const v = page('https://www.localbakery.example/login', extra);
    expect(ids(v)).not.toContain('brand-impersonation');
    expect(v.flagged).toBe(false);
  });

  test.each([
    ['https://signin.ebay.fr/ws/eBayISAPI.dll?SignIn', 'eBay'],
    ['https://www.amazon.com.au/ap/signin', 'Amazon'],
    ['https://www.amazon.pl/ap/signin', 'Amazon'],
    ['https://www.walmart.ca/sign-in', 'Walmart'],
  ])('the real brand on its national site: %s', (url, logo) => expect(page(url, { logoAlts: [logo] }).score).toBe(0));
});

describe('fakes are still caught', () => {
  test.each([
    ['one brand logo', { logoAlts: ['PayPal'] }, 'PayPal'],
    ['two logos of the same company', { logoAlts: ['Google', 'Gmail'] }, 'Google'],
    ['site name', { meta: { 'og:site_name': 'Netflix' } }, 'Netflix'],
    ['generic-word brand on its own', { logoAlts: ['Apple logo'] }, 'Apple'],
    ['generic-word brand in a product name', { meta: { 'og:site_name': 'Chase Online' } }, 'Chase'],
  ])('%s', (_name, extra, brand) => {
    const v = page('https://account-check.example/', extra);
    expect(v.reasons.find((r) => r.id === 'brand-impersonation')?.brand).toBe(brand);
    expect(v.flagged).toBe(true);
  });
  test('title and heading without any logo', () => {
    expect(ids(page('https://account-check.example/', { title: 'Steam - Sign in' }))).toContain('brand-impersonation');
    expect(ids(page('https://account-check.example/', { headings: ['Sign in to your Microsoft account'] }))).toContain('brand-impersonation');
  });
});

describe('links that leave through a redirector', () => {
  const PHISH = encodeURIComponent('https://paypa1-login.top/');
  test("a site's own redirector is judged by its destination", () => {
    const v = scoreLink({ href: `https://social.example/l.php?u=${PHISH}`, text: 'Your prize', pageUrl: 'https://www.social.example/feed' }, rules);
    expect(v.redirectTarget).toBe('https://paypa1-login.top/');
    expect(['high', 'critical']).toContain(v.level);
    expect(ids(v)).not.toContain('redirect-via');
  });
  test('harmless destinations and app sign-ins on the same site stay quiet', () => {
    const quiet = (href, pageUrl) => expect(scoreLink({ href, text: 'open', pageUrl }, rules).score).toBe(0);
    quiet('https://social.example/l.php?u=https%3A%2F%2Fnews.example%2Fstory', 'https://social.example/feed');
    quiet('https://github.com/login/oauth/authorize?client_id=1&redirect_uri=https%3A%2F%2Fapp.example%2Fcb', 'https://github.com/marketplace');
    quiet('https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwww.paypal.com%2F', 'https://outlook.office.com/mail');
  });
  test('trusting a site does not cover a blocked site it forwards to', () => {
    const r = createRules({ whitelist: ['google.com'], threatEntries: [makeEntry({ value: 'evil.example' })] });
    expect(scoreLink({ href: 'https://www.google.com/url?q=https://evil.example/' }, r).source).toBe('threat-list');
    expect(scoreLink({ href: 'https://www.google.com/url?q=https://fine.example/' }, r).source).toBe('whitelist');
  });
});
