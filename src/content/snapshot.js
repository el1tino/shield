/**
 * Builds the DOM-independent `PageSnapshot` consumed by engine/pageSignals.js.
 * This is the only file that knows how page-level signals are *collected*;
 * how they are *scored* lives in the engine.
 */

const BRAND_META = ['og:site_name', 'application-name', 'apple-mobile-web-app-title', 'og:title', 'description', 'og:description'];

function text(node, max = 120) {
  return (node?.textContent || '').replace(/\s+/g, ' ').trim().slice(0, max);
}

/** Password forms + orphan password fields. */
export function collectForms(doc = document) {
  const forms = [];
  const seenForms = new Set();
  for (const input of doc.querySelectorAll('input[type="password"]')) {
    const form = input.form || input.closest('form');
    if (form) {
      if (seenForms.has(form)) continue;
      seenForms.add(form);
      // getAttribute: `form.action` can be shadowed by an <input name="action">.
      forms.push({ action: form.getAttribute('action') || '', hasPassword: true, method: (form.getAttribute('method') || 'get').toLowerCase() });
    } else {
      forms.push({ action: '', hasPassword: true, method: 'js' });
    }
  }
  return forms;
}

/**
 * Hostnames the page loads images, icons, styles and scripts from (plus
 * url(...) in inline styles, where copied login pages put their background).
 * Only hostnames leave this function; capped so huge pages stay cheap.
 */
export function collectAssetHosts(doc = document, cap = 60) {
  const hosts = new Set();
  const add = (u) => {
    if (hosts.size >= cap) return;
    try {
      const { protocol, hostname } = new URL(u, doc.baseURI);
      if (/^https?:$/.test(protocol) && hostname) hosts.add(hostname.toLowerCase());
    } catch { /* not a URL */ }
  };
  for (const n of doc.querySelectorAll('img[src], script[src], link[href][rel~="icon"], link[href][rel~="stylesheet"], link[href][rel~="preload"]')) {
    add(n.getAttribute('src') || n.getAttribute('href'));
  }
  for (const n of doc.querySelectorAll('[style*="url("]')) {
    for (const m of (n.getAttribute('style') || '').matchAll(/url\(\s*['"]?([^'")\s]+)/g)) add(m[1]);
  }
  return [...hosts];
}

export function collectMeta(doc = document) {
  const meta = {};
  for (const name of BRAND_META) {
    const el = doc.querySelector(`meta[property="${name}"], meta[name="${name}"]`);
    if (el?.content) meta[name] = el.content.slice(0, 200);
  }
  return meta;
}

/** Places where other companies' logos live: buttons, footers, social and payment rows. */
const OPTION_CONTEXT = [
  'button', '[role="button"]', '[class*="btn" i]', '[class*="button" i]', 'label', 'footer', '[role="contentinfo"]', 'aside', 'iframe',
  ...['social', 'share', 'follow', 'oauth', 'sso', 'payment', 'pay-', 'checkout', 'partner', 'sponsor', 'integration', 'provider'].map((w) => `[class*="${w}" i]`),
].join(', ');

/** "/", "/en", "/en-us/", "/us/home", "/index.html": where a logo normally links. */
const HOME_PATH = /^\/([a-z]{2}([-_][a-z]{2})?\/?)?(home|index\.\w+)?\/?$/i;

/**
 * Is this logo-like element part of the page's own identity? Ordinary sites
 * show other companies' logos all the time ("Sign in with Google", a Facebook
 * icon in the footer, PayPal at checkout), and those say nothing about who
 * the page claims to be. An identity logo is not inside a button, footer or
 * options row, links nowhere or to a home page, and comes before the password
 * field (or, without one, sits in the page header).
 */
function isOwnLogo(el, doc) {
  const password = [...doc.querySelectorAll('input[type="password"]')].pop();
  const options = el.closest(OPTION_CONTEXT);
  // A wrapper that also holds the password field is the page itself (<body class="sso">), not an options row.
  if (options && !(password && options.contains(password))) return false;
  const href = el.closest('a[href]')?.getAttribute('href');
  if (href && !/^(#|javascript:)/i.test(href)) {
    try {
      const u = new URL(href, doc.baseURI);
      if (/^https?:$/.test(u.protocol) && !HOME_PATH.test(u.pathname)) return false;
    } catch { return false; }
  }
  if (password) return Boolean(el.compareDocumentPosition(password) & 4 /* DOCUMENT_POSITION_FOLLOWING */);
  return Boolean(el.closest('header, nav, [role="banner"], a[href="/"]'));
}

/** Alt text / aria-label of the elements that look like the page's own logo. */
export function collectLogoAlts(doc = document) {
  const out = new Set();
  const selectors = [
    'header img[alt]', 'nav img[alt]', 'img[alt][src*="logo" i]', 'img[alt][class*="logo" i]', 'img[alt][id*="logo" i]',
    '[class*="logo" i] img[alt]', '[id*="logo" i] img[alt]', 'a[aria-label][href="/"]', 'header a[aria-label]', 'svg[aria-label]', 'img[alt][class*="brand" i]',
  ];
  for (const sel of selectors) {
    for (const el of doc.querySelectorAll(sel)) {
      const v = (el.getAttribute('alt') || el.getAttribute('aria-label') || '').trim();
      if (v && isOwnLogo(el, doc)) out.add(v.slice(0, 120));
      if (out.size > 12) return [...out];
    }
  }
  return [...out];
}

/** Alt text of the first images: often the masthead, but also article photos (weak evidence). */
export function collectLeadImageAlts(doc = document) {
  return [...doc.images].slice(0, 3).filter((img) => isOwnLogo(img, doc)).map((img) => (img.alt || '').trim().slice(0, 120)).filter(Boolean);
}

export function collectHeadings(doc = document) {
  return [...doc.querySelectorAll('h1, h2')].slice(0, 6).map((h) => text(h)).filter(Boolean);
}

/**
 * Detect inspection-blocking handlers by dispatching *cancelable synthetic*
 * events. Synthetic events run the page's listeners but never trigger the
 * browser's default action, so the user sees nothing. A listener calling
 * `preventDefault()` flips `defaultPrevented`, which is what we read.
 */
export function detectInspectionBlocking(doc = document) {
  const target = doc.body || doc.documentElement;
  if (!target) return { contextMenuBlocked: false, keydownBlocked: false };

  let contextMenuBlocked = false;
  try {
    // Off-screen coordinates so web apps with custom context menus (docs
    // editors, webmail) do not visibly open them in response to the probe.
    const ev = new MouseEvent('contextmenu', { bubbles: true, cancelable: true, button: 2, clientX: -10000, clientY: -10000 });
    contextMenuBlocked = !target.dispatchEvent(ev);
  } catch { /* ignore */ }
  if (!contextMenuBlocked) {
    contextMenuBlocked = target.hasAttribute('oncontextmenu') || doc.documentElement.hasAttribute('oncontextmenu');
  }

  let keydownBlocked = false;
  const active = doc.activeElement;
  const inEditable = active && (active.isContentEditable || /^(input|textarea|select)$/i.test(active.tagName));
  if (!inEditable) {
    const combos = [
      { key: 'F12', code: 'F12', keyCode: 123 },
      { key: 'u', code: 'KeyU', keyCode: 85, ctrlKey: true },
      { key: 'I', code: 'KeyI', keyCode: 73, ctrlKey: true, shiftKey: true },
    ];
    for (const c of combos) {
      try {
        const ev = new KeyboardEvent('keydown', { bubbles: true, cancelable: true, ...c });
        if (!target.dispatchEvent(ev)) { keydownBlocked = true; break; }
      } catch { /* ignore */ }
    }
  }
  return { contextMenuBlocked, keydownBlocked };
}

/**
 * @param {Document} doc
 * @param {{probeInspection?: boolean}} [opts] probeInspection is only worth
 *   its side effects (page handlers run) when the page collects a password;
 *   inspection blocking is a supporting signal for credential harvesting.
 */
export function buildSnapshot(doc = document, { probeInspection } = {}) {
  const forms = collectForms(doc);
  const probe = probeInspection ?? forms.some((f) => f.hasPassword);
  return {
    url: doc.location.href,
    title: doc.title || '',
    meta: collectMeta(doc),
    logoAlts: collectLogoAlts(doc),
    leadImageAlts: collectLeadImageAlts(doc),
    headings: collectHeadings(doc),
    assetHosts: collectAssetHosts(doc),
    forms,
    ...(probe ? detectInspectionBlocking(doc) : { contextMenuBlocked: false, keydownBlocked: false }),
  };
}
