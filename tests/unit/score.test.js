/**
 * End-to-end scoring: precedence rules, sensitivity, and fixture sets of
 * known-phishy vs known-safe links to guard against false positives.
 */
import { createRules, scoreLink, scorePage, levelFor } from '../../src/engine/score.js';
import { makeEntry } from '../../src/engine/threatlist.js';
import { SENSITIVITY_PRESETS } from '../../src/engine/constants.js';

const rules = createRules();

describe('precedence', () => {
  const tl = createRules({ threatEntries: [makeEntry({ value: 'evil.example', category: 'malware', note: 'c2' })], whitelist: ['trusted.example'] });
  test('threat list => 100 / critical / threat-list', () => {
    const v = scoreLink({ href: 'https://sub.evil.example/anything' }, tl);
    expect(v).toMatchObject({ score: 100, level: 'critical', source: 'threat-list' });
    expect(v.threatEntry.category).toBe('malware');
    expect(v.reasons[0].label).toBe('Matches your threat list');
  });
  test('whitelist beats threat list and heuristics', () => {
    const both = createRules({ threatEntries: [makeEntry({ value: 'paypa1.com' })], whitelist: ['paypa1.com'] });
    const v = scoreLink({ href: 'http://paypa1.com/login' }, both);
    expect(v).toMatchObject({ score: 0, level: 'safe', source: 'whitelist', whitelisted: true });
  });
  test('non-http schemes are ignored', () => {
    expect(scoreLink({ href: 'javascript:void(0)' }, rules).source).toBe('clean');
    expect(scoreLink({ href: 'tel:+123' }, rules).score).toBe(0);
  });
  test('mailto only matches the threat list', () => {
    const r = createRules({ threatEntries: [makeEntry({ value: 'phisher@evil.example' })] });
    expect(scoreLink({ href: 'mailto:phisher@evil.example' }, r).source).toBe('threat-list');
    expect(scoreLink({ href: 'mailto:someone@fine.example' }, r).score).toBe(0);
  });
  test('relative hrefs resolve against the page url', () => {
    expect(scoreLink({ href: '/login', pageUrl: 'https://paypa1.com/' }, rules).hostname).toBe('paypa1.com');
  });
});

describe('levels & sensitivity', () => {
  test('levelFor thresholds', () => {
    const t = SENSITIVITY_PRESETS.medium;
    expect(levelFor(0, t)).toBe('safe');
    expect(levelFor(30, t)).toBe('suspicious');
    expect(levelFor(60, t)).toBe('high');
    expect(levelFor(80, t)).toBe('critical');
  });
  test('sensitivity shifts the level for the same score', () => {
    const href = 'http://192.168.1.5/admin'; // 30 points
    expect(scoreLink({ href }, createRules({ sensitivity: 'low' })).level).toBe('safe');
    expect(scoreLink({ href }, createRules({ sensitivity: 'medium' })).level).toBe('suspicious');
    expect(scoreLink({ href }, createRules({ sensitivity: 'high' })).level).toBe('suspicious');
  });
  test('score is clamped to 100', () => {
    const v = scoreLink({ href: 'http://secure.login.account.paypal.com.verify-user.top/verify/update', text: 'https://www.paypal.com/login' }, rules);
    expect(v.score).toBe(100);
    expect(v.level).toBe('critical');
  });
});

describe('known-phishy fixtures', () => {
  test.each([
    ['http://paypa1.com/login', 'high'],
    ['https://micros0ft-login.com/verify', 'high'],
    ['https://xn--pypal-4ve.com/', 'suspicious'],
    ['https://secure.login.account.paypal.verify-user.com/x', 'high'],
    ['https://www.paypal.com@evil.net/', 'suspicious'],
    ['http://45.33.32.156/office365/login', 'high'],
    ['https://appleid-verify.top/', 'high'],
    ['https://netflix-billing-update.xyz/account', 'high'],
    ['https://dropbox.com.shared-file.click/login', 'high'],
  ])('%s is at least %s', (href, minLevel) => {
    const order = ['safe', 'suspicious', 'high', 'critical'];
    const v = scoreLink({ href }, rules);
    expect(order.indexOf(v.level)).toBeGreaterThanOrEqual(order.indexOf(minLevel));
    expect(v.source).toBe('heuristic');
  });
  test('anchor text mismatch alone is suspicious', () => {
    expect(scoreLink({ href: 'https://evil.example/x', text: 'https://www.chase.com/login' }, rules).level).toBe('suspicious');
  });
});

describe('known-safe fixtures (false-positive guard)', () => {
  test.each([
    'https://www.paypal.com/signin',
    'https://accounts.google.com/ServiceLogin?service=mail',
    'https://login.microsoftonline.com/common/oauth2/authorize',
    'https://github.com/login',
    'https://en.wikipedia.org/wiki/Phishing',
    'https://www.amazon.co.uk/ap/signin',
    'https://www.bbc.co.uk/news/technology-123',
    'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords.html',
    'https://stackoverflow.com/questions/123/how-to-verify-a-jwt',
    'https://www.nordea.fi/henkiloasiakkaat/',
    'https://mail.google.com/mail/u/0/#inbox',
    'https://support.apple.com/en-us/HT201487',
    'https://appleid.apple.com/account/manage',
    'https://www.chase.com/personal/credit-cards',
    'https://myaccount.google.com/security',
    'https://outlook.live.com/owa/',
    'https://www.dropbox.com/login',
    'https://example.com/',
  ])('%s is safe', (href) => {
    const v = scoreLink({ href, text: 'Link' }, rules);
    expect(v.level).toBe('safe');
  });
  test('news headlines mentioning brands are not flagged', () => {
    const v = scoreLink({ href: 'https://www.reuters.com/technology/paypal-shares-jump-2024-01-01/', text: 'PayPal shares jump after strong quarter, company raises outlook' }, rules);
    expect(v.level).toBe('safe');
  });
  test('brand links with matching text', () => {
    expect(scoreLink({ href: 'https://www.paypal.com/signin', text: 'Log in to PayPal' }, rules).score).toBe(0);
  });
});

describe('scorePage', () => {
  const snap = (extra) => ({ url: 'https://login-verify.top/index.html', title: 'PayPal - Log in', meta: { 'og:site_name': 'PayPal' }, logoAlts: ['PayPal logo'], headings: [], forms: [], ...extra });
  test('credential-harvesting page is critical and flagged', () => {
    const v = scorePage(snap({ forms: [{ action: 'https://collector.ru/p.php', hasPassword: true }], contextMenuBlocked: true }), rules);
    expect(v).toMatchObject({ score: 100, level: 'critical', source: 'page', flagged: true });
    expect(v.reasons.map((r) => r.id)).toEqual(expect.arrayContaining(['cross-origin-password-form', 'brand-impersonation', 'context-menu-blocked', 'suspicious-tld', 'password-form-on-flagged-url']));
  });
  test('page url heuristics apply even without a form', () => {
    const v = scorePage({ url: 'https://paypa1.com/', forms: [] }, rules);
    expect(v.reasons.map((r) => r.id)).toContain('typosquat');
    expect(v.reasons.map((r) => r.id)).not.toContain('password-form-on-flagged-url');
  });
  test('legitimate login pages are not flagged', () => {
    const v = scorePage({ url: 'https://www.paypal.com/signin', title: 'Log in to your PayPal account', meta: { 'og:site_name': 'PayPal' }, logoAlts: ['PayPal'], forms: [{ action: '/signin', hasPassword: true }] }, rules);
    expect(v.score).toBe(0);
    expect(v.flagged).toBe(false);
  });
  test('article mentioning a brand is not flagged', () => {
    const v = scorePage({ url: 'https://www.bbc.co.uk/news/paypal', title: 'PayPal fined - BBC News', forms: [] }, rules);
    expect(v.flagged).toBe(false);
  });
  test('banner threshold follows settings', () => {
    const s = snap({});
    expect(scorePage(s, createRules({ pageBannerLevel: 'critical' })).flagged).toBe(false);
    expect(scorePage(s, createRules({ pageBannerLevel: 'suspicious' })).flagged).toBe(true);
  });
  test('threat list and whitelist apply to pages', () => {
    expect(scorePage({ url: 'https://bad.example/' }, createRules({ threatEntries: [makeEntry({ value: 'bad.example' })] })).source).toBe('threat-list');
    expect(scorePage(snap({}), createRules({ whitelist: ['login-verify.top'] })).flagged).toBe(false);
  });
  test('non-http pages are clean', () => expect(scorePage({ url: 'chrome://extensions' }, rules).flagged).toBe(false));
});
