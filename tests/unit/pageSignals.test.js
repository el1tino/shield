import {
  checkCrossOriginPasswordForm, checkInsecurePasswordForm, checkInspectionBlocking, checkBrandImpersonation, runPageHeuristics,
} from '../../src/engine/pageSignals.js';
import { parseUrl } from '../../src/engine/url.js';

const page = (url, extra = {}) => ({ url, title: '', meta: {}, logoAlts: [], headings: [], forms: [], ...extra });
const u = (s) => parseUrl(s);

describe('cross-origin password form', () => {
  test('flags a form posting elsewhere', () => {
    const r = checkCrossOriginPasswordForm(page('https://login.example/', { forms: [{ action: 'https://collector.ru/p.php', hasPassword: true }] }), u('https://login.example/'));
    expect(r.id).toBe('cross-origin-password-form');
    expect(r.detail).toContain('collector.ru');
  });
  test('relative / same-origin action ok', () => {
    expect(checkCrossOriginPasswordForm(page('https://a.example/', { forms: [{ action: '/login', hasPassword: true }] }), u('https://a.example/'))).toBeNull();
    expect(checkCrossOriginPasswordForm(page('https://a.example/', { forms: [{ action: '', hasPassword: true }] }), u('https://a.example/'))).toBeNull();
    expect(checkCrossOriginPasswordForm(page('https://www.a.example/', { forms: [{ action: 'https://auth.a.example/login', hasPassword: true }] }), u('https://www.a.example/'))).toBeNull();
  });
  test('forms without a password are ignored', () => {
    expect(checkCrossOriginPasswordForm(page('https://a.example/', { forms: [{ action: 'https://search.other/', hasPassword: false }] }), u('https://a.example/'))).toBeNull();
  });
});

describe('insecure password form', () => {
  test('http page', () => expect(checkInsecurePasswordForm(page('http://a.example/', { forms: [{ action: '', hasPassword: true }] }), u('http://a.example/'))?.id).toBe('insecure-password-form'));
  test('https page posting to http', () => expect(checkInsecurePasswordForm(page('https://a.example/', { forms: [{ action: 'http://a.example/login', hasPassword: true }] }), u('https://a.example/'))?.id).toBe('insecure-password-form'));
  test('https ok', () => expect(checkInsecurePasswordForm(page('https://a.example/', { forms: [{ action: '', hasPassword: true }] }), u('https://a.example/'))).toBeNull());
  test('localhost dev server ignored', () => expect(checkInsecurePasswordForm(page('http://localhost:3000/', { forms: [{ action: '', hasPassword: true }] }), u('http://localhost:3000/'))).toBeNull());
});

describe('inspection blocking', () => {
  test('both signals', () => {
    const ids = checkInspectionBlocking({ contextMenuBlocked: true, keydownBlocked: true }).map((r) => r.id);
    expect(ids).toEqual(['context-menu-blocked', 'keydown-blocked']);
  });
  test('none', () => expect(checkInspectionBlocking({})).toEqual([]));
});

describe('brand impersonation', () => {
  test('site name meta on unrelated domain', () => {
    const r = checkBrandImpersonation(page('https://secure-update.example/', { meta: { 'og:site_name': 'PayPal' } }), u('https://secure-update.example/'));
    expect(r.id).toBe('brand-impersonation');
    expect(r.weight).toBe(45);
  });
  test('logo alt + password form is stronger', () => {
    const r = checkBrandImpersonation(page('https://x.example/', { logoAlts: ['Microsoft logo'], forms: [{ action: '', hasPassword: true }] }), u('https://x.example/'));
    expect(r.weight).toBe(65);
  });
  test('title-only mention needs a password form', () => {
    expect(checkBrandImpersonation(page('https://news.example/', { title: 'PayPal fined by regulator' }), u('https://news.example/'))).toBeNull();
    expect(checkBrandImpersonation(page('https://x.example/', { title: 'PayPal - Log in', forms: [{ action: '', hasPassword: true }] }), u('https://x.example/'))?.id).toBe('brand-impersonation');
  });
  test('the brand on its own domain is fine', () => {
    expect(checkBrandImpersonation(page('https://www.paypal.com/signin', { meta: { 'og:site_name': 'PayPal' }, logoAlts: ['PayPal'], forms: [{ action: '', hasPassword: true }] }), u('https://www.paypal.com/signin'))).toBeNull();
  });
});

describe('runPageHeuristics', () => {
  test('non-http pages produce nothing', () => expect(runPageHeuristics(page('about:blank'))).toEqual([]));
  test('combines signals', () => {
    const ids = runPageHeuristics(page('http://x.example/', { meta: { 'og:site_name': 'Netflix' }, forms: [{ action: 'https://c.example/', hasPassword: true }], contextMenuBlocked: true })).map((r) => r.id);
    expect(ids).toEqual(['cross-origin-password-form', 'insecure-password-form', 'context-menu-blocked', 'brand-impersonation']);
  });
});
