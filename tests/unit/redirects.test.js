/**
 * Springboard links and copied sign-in pages, modelled on AitM account-takeover
 * kits such as "Hostile Harbor" (Huntress, Dec 2026): the e-mail link starts on
 * the real Microsoft sign-in host and an attacker-registered app forwards the
 * victim to the kit; the kit page relays credentials over a WebSocket, so there
 * is no cross-origin form action to catch.
 */
import { scoreLink, scorePage, createRules } from '../../src/engine/score.js';
import { findRedirectTarget, isLinkWrapper, isOAuthAuthorizeUrl } from '../../src/engine/url.js';
import { makeEntry } from '../../src/engine/threatlist.js';

const rules = createRules();
const INBOX = 'https://outlook.office.com/mail/inbox';
const enc = encodeURIComponent;
const ms = (redirect, extra = '') => `https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=0b1c2d3e&response_type=code&redirect_uri=${enc(redirect)}${extra}`;
const link = (href, text = 'View document', pageUrl = INBOX) => scoreLink({ href, text, pageUrl }, rules);
const ids = (v) => v.reasons.map((r) => r.id);

describe('findRedirectTarget / helpers', () => {
  test('finds encoded and plain destinations in known parameters', () => {
    expect(findRedirectTarget(new URL(ms('https://evil.example/cb'))).url.hostname).toBe('evil.example');
    expect(findRedirectTarget(new URL('https://www.google.com/url?q=https://x.example/a&sa=D')).url.hostname).toBe('x.example');
    expect(findRedirectTarget(new URL(`https://t.example/c?u=${enc(enc('https://double.example/'))}`)).url.hostname).toBe('double.example');
  });
  test('ignores non-URL values and unknown parameters', () => {
    expect(findRedirectTarget(new URL('https://click.example/?u=abc123'))).toBeNull();
    expect(findRedirectTarget(new URL('https://x.example/?ref=https://y.example/'))).toBeNull();
    expect(findRedirectTarget(new URL('https://x.example/?url=javascript:alert(1)'))).toBeNull();
  });
  test('recognises wrappers and OAuth endpoints', () => {
    expect(isLinkWrapper(new URL('https://eur01.safelinks.protection.outlook.com/?url=x'))).toBe(true);
    expect(isLinkWrapper(new URL('https://www.google.com/url?q=x'))).toBe(true);
    expect(isLinkWrapper(new URL('https://www.google.com/search?q=x'))).toBe(false);
    expect(isOAuthAuthorizeUrl(new URL(ms('https://a.example')))).toBe(true);
    expect(isOAuthAuthorizeUrl(new URL('https://accounts.google.com/o/oauth2/v2/auth?x=1'))).toBe(true);
    expect(isOAuthAuthorizeUrl(new URL('https://login.microsoftonline.com/common/login'))).toBe(false);
  });
});

describe('springboard links', () => {
  test('Microsoft sign-in link forwarding to an unrelated site is flagged', () => {
    const v = link(ms('https://invoice-docs-portal.com/auth'));
    expect(ids(v)).toContain('oauth-redirect');
    expect(v.level).not.toBe('safe');
    expect(v.redirectTarget).toBe('https://invoice-docs-portal.com/auth');
  });

  test('silent forward (prompt=none) to a high-abuse TLD reaches high', () => {
    const v = link(ms('https://secure-docs.top/cb', '&prompt=none'));
    expect(v.reasons.find((r) => r.id === 'oauth-redirect').detail).toMatch(/prompt=none/);
    expect(ids(v)).toContain('suspicious-tld');
    expect(['high', 'critical']).toContain(v.level);
  });

  test('an open redirect on a trusted host does not hide a look-alike destination', () => {
    const v = link('https://www.google.com/url?q=https://micros0ft-login.top/x', 'Open');
    expect(ids(v)).toEqual(expect.arrayContaining(['typosquat', 'suspicious-tld']));
    expect(v.reasons.find((r) => r.id === 'typosquat').detail).toMatch(/^Destination:/);
    expect(['high', 'critical']).toContain(v.level);
  });

  test('Safe Links wrapping is transparent: the real destination is judged', () => {
    const bad = link(`https://eur01.safelinks.protection.outlook.com/?url=${enc('http://paypa1.com/login')}&data=05%7C01`, 'Sign in to PayPal');
    expect(ids(bad)).toContain('typosquat');
    expect(ids(bad)).not.toContain('redirect-via');
    const good = link(`https://eur01.safelinks.protection.outlook.com/?url=${enc('https://www.nytimes.com/2026/12/01/world.html')}&data=05`, 'Read more');
    expect(good.level).toBe('safe');
    expect(good.score).toBe(0);
  });

  test('a threat-listed destination behind a redirector is a threat-list hit', () => {
    const custom = createRules({ threatEntries: [makeEntry({ value: 'evil-kit.example', type: 'domain' })] });
    const v = scoreLink({ href: ms('https://evil-kit.example/cb'), text: 'Open', pageUrl: INBOX }, custom);
    expect(v.source).toBe('threat-list');
    expect(v.level).toBe('critical');
    expect(v.reasons[0].detail).toMatch(/reached through login\.microsoftonline\.com/);
  });

  describe('false-positive guards', () => {
    test('"Sign in with Microsoft" on the site the redirect returns to', () => {
      expect(link(ms('https://app.example-saas.com/auth/callback'), 'Sign in with Microsoft', 'https://app.example-saas.com/login').level).toBe('safe');
    });
    test('invites that bounce through sign-in to a Microsoft property', () => {
      expect(link(ms('https://teams.microsoft.com/l/meetup-join/x'), 'Join meeting').score).toBe(0);
    });
    test('generic outbound redirector to a clean site stays below every threshold', () => {
      const v = link(`https://l.facebook.com/l.php?u=${enc('https://www.bbc.co.uk/news')}`, 'bbc.co.uk', 'https://www.facebook.com/');
      expect(v.level).toBe('safe');
      const tracker = link(`https://click.news.example/track?url=${enc('https://shop.example/sale')}`, 'Shop now');
      expect(tracker.score).toBeLessThan(createRules({ sensitivity: 'high' }).thresholds.suspicious);
    });
    test('whitelisted destination is not analysed', () => {
      const custom = createRules({ whitelist: ['invoice-docs-portal.com'] });
      expect(ids(scoreLink({ href: ms('https://invoice-docs-portal.com/auth'), text: 'x', pageUrl: INBOX }, custom))).not.toContain('oauth-redirect');
    });
  });
});

describe('copied sign-in pages', () => {
  const kitPage = (extra = {}) => ({
    url: 'https://docsign-review-portal.com/s/abc', title: 'Sign in to your account', headings: ['Sign in'], meta: {},
    logoAlts: [], leadImageAlts: [], assetHosts: ['aadcdn.msftauth.net'], forms: [{ action: '', hasPassword: true, method: 'js' }], ...extra,
  });

  test('a non-Microsoft page loading Microsoft sign-in assets with a password field gets the banner', () => {
    const v = scorePage(kitPage(), rules);
    expect(v.reasons[0].detail).toMatch(/loads microsoft sign-in page assets/);
    expect(v.flagged).toBe(true);
  });
  test('the e-mail step (no password yet) is already suspicious', () => {
    expect(scorePage(kitPage({ forms: [] }), rules).level).toBe('suspicious');
  });
  test('Microsoft\'s own sign-in page is not flagged', () => {
    for (const url of ['https://login.microsoftonline.com/common/oauth2/v2.0/authorize', 'https://login.live.com/login.srf']) {
      expect(scorePage(kitPage({ url }), rules).score).toBe(0);
    }
  });
  test('ordinary pages with unrelated CDNs are untouched', () => {
    expect(scorePage(kitPage({ assetHosts: ['cdn.jsdelivr.net', 'fonts.gstatic.com'], forms: [] }), rules).score).toBe(0);
  });
});

test('a redirect parameter cannot be used to hide a text/href mismatch', () => {
  const v = link(`https://evil-redirect.com/go?u=${enc('https://mybank-secure.com/')}`, 'mybank-secure.com');
  expect(ids(v)).toContain('text-href-mismatch');
  expect(v.level).not.toBe('safe');
});
