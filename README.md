# Link Shield

**A privacy-first browser extension that flags suspicious links, phishing attempts and credential-harvesting pages — using only local heuristics.**

No accounts. No cloud lookups. No telemetry. One Manifest V3 codebase for Chrome and Firefox.

[![CI](https://github.com/el1tino/shield/actions/workflows/ci.yml/badge.svg)](https://github.com/el1tino/shield/actions/workflows/ci.yml)
![Manifest V3](https://img.shields.io/badge/manifest-v3-blue)
![Chrome 116+](https://img.shields.io/badge/chrome-116%2B-4285F4?logo=googlechrome&logoColor=white)
![Firefox 140+](https://img.shields.io/badge/firefox-140%2B-FF7139?logo=firefoxbrowser&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

| Flagged links with tooltips | Click-through interstitial |
| --- | --- |
| ![Badges and tooltip](docs/screenshots/badges-tooltip.png) | ![Interstitial](docs/screenshots/interstitial.png) |

| Page-level banner on a credential-harvesting page | Network-level block from the threat list |
| --- | --- |
| ![Page banner](docs/screenshots/page-banner.png) | ![Warning page](docs/screenshots/warning-page.png) |

| Toolbar popup (light) | Toolbar popup (dark) |
| --- | --- |
| ![Popup light](docs/screenshots/popup-light.png) | ![Popup dark](docs/screenshots/popup-dark.png) |

<details>
<summary>More screenshots: first run, dashboard (light / dark), threat list, options</summary>

![First run: one button turns protection on](docs/screenshots/welcome.png)
![Dashboard light](docs/screenshots/dashboard-light.png)
![Dashboard dark](docs/screenshots/dashboard-dark.png)
![Threat list](docs/screenshots/threat-list.png)
![Options](docs/screenshots/options.png)

</details>

---

## Contents

- [Why this exists](#why-this-exists)
- [Features](#features)
- [Architecture](#architecture)
- [Detection methodology](#detection-methodology)
  - [Per-link URL heuristics](#per-link-url-heuristics)
  - [Page-level signals](#page-level-signals)
  - [Scoring and precedence](#scoring-and-precedence)
  - [Known limitations and false-positive controls](#known-limitations-and-false-positive-controls)
- [Custom threat list](#custom-threat-list)
- [Dashboard and data model](#dashboard-and-data-model)
- [Permissions model](#permissions-model)
- [Threat model & hardening](#threat-model--hardening)
- [Privacy & data handling](#privacy--data-handling)
- [Install](#install)
- [Development](#development)
- [Testing & CI](#testing--ci)
- [Project layout](#project-layout)

---

## Why this exists

Most anti-phishing protection lives in the cloud: every URL you visit is hashed or sent to a vendor for a reputation lookup. That works, but it costs privacy and it fails silently on brand-new infrastructure that no feed has seen yet.

Link Shield takes the opposite approach. It applies the same **URL-structure and page-behaviour heuristics a SOC analyst would use when triaging a suspicious email**, entirely inside the browser, and explains every verdict in plain language. It is meant to be read as much as run: the heuristics, weights and trade-offs are documented below so a reviewer can judge the reasoning, not just the result.

## Features

- **Per-link risk score (0–100)** for every `<a href>` on a page: typosquatting, punycode/homograph domains, IP-literal URLs, high-abuse TLDs, URL shorteners, `@`-tricks, subdomain stuffing, anchor-text/href mismatch, brand-keyword mismatch.
- **Page-level analysis** that catches the phishing page *itself*: password forms posting cross-origin or over plain HTTP, right-click/DevTools blocking, and brand impersonation (page branded as PayPal/Microsoft/… on an unrelated domain).
- **In-page UI**: colour-coded badges with tooltips (showing the decoded Unicode host next to the real punycode host), a full-page click-through interstitial for high-risk links (including SVG links and image maps), and a page banner when the page is the threat. The banner says in one sentence what is wrong ("This page may be pretending to be PayPal"); the technical evidence and score sit behind "Why?".
- **Made for non-experts too**: a first-run page with one "Turn on protection" button, plain-language warnings, a "This site is safe" button for false alarms (with a second, explained step), and an Options page that keeps thresholds and rule lists under "Advanced settings".
- **Custom threat list**: manual entries, bulk import (text/CSV/JSON/hosts-file, deduplicated), export, per-source clearing, and optional opt-in remote feed updates. Domain entries are enforced with `declarativeNetRequest`, so typed-in URLs and redirect chains hit a local warning page before anything loads.
- **Alert sound**: a short tone synthesised with Web Audio (no audio file) when a page is phishing, you click a dangerous link, or the threat list blocks a site; high and critical only by default, rate-limited, never for plain link badges, with on/off, level and volume in Options.
- **Context menu**: "Check this link with Link Shield" and "Report this page as phishing".
- **Popup, statistics dashboard, options page** — light and dark mode, dependency-free SVG charts, searchable/sortable history with inline trust / block / re-check actions.
- **Performance-aware scanning**: viewport-first via `IntersectionObserver`, the rest during idle time, dynamic content via a debounced `MutationObserver`, SPA navigations detected and re-analysed.
- **Restart-safe background worker**: no state lives only in memory, so MV3 service-worker termination is a non-event.
- **Minimal permissions by default**: `activeTab` + `scripting`; broad host access is optional and requested only when the user turns on automatic protection.

## Architecture

```
┌────────────────────────────────────────────────────────────────────────────┐
│  src/engine/  ── pure JS, no DOM, no browser APIs (unit-tested with Jest)  │
│  constants ─ url ─ heuristics ─ pageSignals ─ threatlist ─ score            │
└──────────┬──────────────────────────────┬──────────────────────┬───────────┘
           │ scoreLink / scorePage        │ createRules          │ matchThreatList
┌──────────▼──────────┐        ┌──────────▼──────────┐   ┌───────▼───────────────┐
│  content script     │◄──────►│  background worker  │◄─►│ popup / dashboard /   │
│  scan <a>, forms,   │ runtime│  message router,    │   │ options / threat list │
│  badges, banner,    │ .send  │  badge, history,    │   │ / warning page        │
│  interstitial       │Message │  DNR rules, alarms, │   │ (extension pages)     │
└─────────────────────┘        │  context menus      │   └───────────────────────┘
                               └──────────┬──────────┘
                                          │ browser.storage.local / .session
                               ┌──────────▼──────────┐
                               │ settings, whitelist, │
                               │ threatEntries,       │
                               │ history, dailyStats, │
                               │ per-tab state        │
                               └──────────────────────┘
```

**One source tree, two bundles.** `scripts/build.mjs` runs esbuild over `src/` and assembles `manifest.json` from `src/manifests/base.json` plus a per-browser overlay:

| | Chrome (`dist/chrome`) | Firefox (`dist/firefox`) |
| --- | --- | --- |
| Background | `background.service_worker` | `background.scripts` (event page) |
| Optional host access | `optional_host_permissions` | `optional_host_permissions` |
| Alert sound | `offscreen` document (MV3 workers have no audio) | played by the event page directly |
| Extra | `minimum_chrome_version: 116` | `browser_specific_settings.gecko.id`, `strict_min_version: 140` (142 on Android), `data_collection_permissions: none` |

`webextension-polyfill` gives every module a promise-based `browser.*` API on both platforms. The Firefox build is checked with `web-ext lint --warnings-as-errors` (0 errors, 0 warnings, 0 notices) for AMO compliance.

**Component responsibilities**

| Component | File(s) | Role |
| --- | --- | --- |
| Engine | `src/engine/*` | All scoring logic. DOM-independent, imported by everything else and by the tests. |
| Content script | `src/content/*` | Builds a `PageSnapshot`, scans links (viewport-first, idle for the rest), renders badges/tooltips/interstitial/banner in a shadow root, detects SPA navigation, reports deltas to the worker. Idempotent: injecting it twice triggers a rescan. |
| Background | `src/background/*` | Message router; per-tab state + toolbar badge; scan log + daily aggregates; `declarativeNetRequest` rule sync; optional remote-list alarm; context menus; dynamic content-script registration. |
| Popup | `src/popup/*` | Current tab: flagged links, page verdict, per-site toggle, "always-on" opt-in, links to the other pages. |
| Dashboard | `src/dashboard/*` | Stat tiles, trend/breakdown charts (hand-rolled SVG), top domains, history table with actions. |
| Threat list | `src/threatlist/*` | Add / import / export / remote feed / per-source management. |
| Options | `src/options/*` | Protection on/off, warning toggles, sound, trusted sites, history; sensitivity, levels, rule lists and export under "Advanced settings". |
| Welcome page | `src/welcome/*` | Opened once on install; asks for host access with one button and shows what warnings look like. |
| Warning page | `src/warning/*` | Target of the DNR redirect; shows the matched indicator, "go back" or a 15-minute temporary allow. |

## Detection methodology

Every heuristic is a small pure function in `src/engine/heuristics.js` (per link) or `src/engine/pageSignals.js` (per page) returning `{ id, weight, detail }` or `null`. Weights live in one table (`WEIGHTS` in `constants.js`) and encode *how often that signal alone indicates phishing*. Scores are additive and clamp at 100.

### Per-link URL heuristics

| Signal | Weight | Why it matters |
| --- | ---: | --- |
| **Look-alike / typosquat domain** (`paypa1.com`, `rnicrosoft.com`, `paypal-secure.com`, `paypal.xyz`) | 45 | The registrable domain is compared against ~55 frequently-impersonated brands after homoglyph normalisation (`1→l`, `0→o`, `rn→m`, Cyrillic `а→a`, …), then by *typo-shaped* edits only: a doubled letter (`gooogle`), a dropped letter (`paypl`), an adjacent swap (`micorsoft`) or a visually confusable substitution (`l↔i`, `m↔n`, `q↔g`, …); names of 10+ characters also allow Damerau distance 2. Brand tokens shorter than 5 characters never match by edit distance. A brand as a hyphenated part (`paypal-secure.com`) is flagged; a brand glued to other words (`paypalsupport.com`) only with credential keywords. The exact brand name on a TLD it does not own counts only on a high-abuse TLD or with keywords, so country sites (`paypal.de`) stay clean. Brands that are also dictionary words (`apple`, `chase`, `zoom`, `steam`, …) are marked *generic* and only match when affixed *and* paired with keywords. Brand-owned domains (`paypal.me`, `microsoftonline.com`, `amzn.to`, …) are exempt. A regression test runs ~275 000 English words as `.com` domains through the check; only 3 known look-alikes (`papal`, `revolt`, `titter`) are allowed to fire. |
| **Punycode / homograph** (`xn--pypal-4ve.com` → `раypal.com`) | 35 / 55 | Browsers show IDN labels as Unicode, so a Cyrillic `р` is indistinguishable from Latin `p`. The engine decodes punycode (RFC 3492 decoder in `url.js`), normalises confusables and checks for a brand match (55) or mixed scripts (45); other IDNs get 35 and the tooltip always shows *both* forms. |
| **IP-literal URL** (`http://203.0.113.5/admin`) | 30 | Legitimate services link to names, not addresses. Loopback (`127.x`, `localhost`) is ignored so dev servers stay quiet, and a page *on* a private-network host (router admin at `192.168.1.1`, `nas.local`, single-label intranet names) does not score its own IP/HTTP/port. |
| **High-abuse TLD** (`.zip`, `.top`, `.xyz`, `.tk`, …) | 15 | Registries with cheap/free registration attract disproportionate abuse (Spamhaus / Interisle data); `.zip`/`.mov` additionally collide with file extensions. Weak alone, so it is a modest amplifier. The list is editable in Options. |
| **Sign-in link forwards to an outside site** (`login.microsoftonline.com/…/authorize?redirect_uri=https://kit.example`) | 30 (+15 with `prompt=none`) | Account-takeover kits such as Hostile Harbor (Huntress, Dec 2026) start the lure on the *real* Microsoft sign-in host and let an attacker-registered app forward the victim to the kit, so the visible host is genuine. Flagged when the `redirect_uri` is an unrelated site; round trips back to the current site (normal "Sign in with Microsoft") and Microsoft destinations (Teams invites) are exempt. |
| **Redirect through another site** (`google.com/url?q=…`, `?next=https://…`) | 10 | Trusted hosts are used as springboards. The destination in the parameter is scored with every per-link heuristic ("Destination: …"), and a threat-listed destination is a threat-list hit. Link-protection wrappers (Outlook Safe Links, Proofpoint, Facebook outbound) are transparent: only the destination is judged, which also removes their own noise. |
| **URL shortener** (`bit.ly`, `t.co`, …) | 15 | The destination is hidden. Informational rather than damning. Editable. |
| **`@` in the authority** (`https://paypal.com@evil.net/`) | 30 | Everything before `@` is userinfo; the real host is what follows. Old trick, still works on humans. |
| **Excessive subdomains** (`secure.login.account.paypal.verify-user.com`) | 15 / 25 | Attackers push a trusted name into the *visible* left part of a hostname; the registrable domain on the right is what matters. ≥3 levels scores 15, ≥5 scores 25. |
| **Anchor text ≠ href domain** (text says `chase.com`, href goes to `evil.example`) | 35 | If the visible link is itself a URL/domain, it should match where the click goes. Brand-owned shorteners (`amzn.to` for Amazon) are exempt. Bare text only counts as a domain when it ends in a real-world TLD, so `Node.js` or `config.ts` are not mistaken for hosts. |
| **Brand in URL, wrong domain** (`paypal.com.evil.net`, `evil.net/paypal/login`) | 30 | A brand token in a subdomain counts when it is *dressed up* — followed by a TLD-looking label (`paypal.com.evil.net`), hyphenated, a look-alike spelling, or paired with keywords — so community sites such as `apple.stackexchange.com` stay clean; in the path it only counts when paired with credential keywords, so `wikipedia.org/wiki/PayPal` and `github.com/paypal/sdk` stay clean. |
| **Brand in link text, wrong domain** ("Sign in to PayPal" → `evil.net`) | 25 | Only short, call-to-action-length text (≤6 words) counts; headlines legitimately mention brands. |
| **Credential keywords** (`login`, `verify`, `secure`, `confirm`, `update`, `account`, …) | 15 / 8 | Every real site has a login page, so keywords alone are weak (8 for ≥2 distinct keywords). Paired with any brand mismatch they amplify (15): "secure-login-paypal" is the canonical phishing shape. |
| **Plain HTTP + credential keywords** | 10 | A login-related URL without TLS. |
| **Non-standard port** | 10 | Ad-hoc attacker infrastructure. |

Same-site links (same registrable domain as the page) skip the heuristics and only get threat-list/whitelist checks, unless they use the site's own redirector to leave it (`l.facebook.com/l.php?u=…` on facebook.com), in which case the destination is judged — an internal link on a `.xyz` site is not evidence of anything; the page-level analysis judges the site itself.

### Page-level signals

These run once per page (and again on SPA navigation or when forms are added), and answer a different question: *is this page a phishing site?*

| Signal | Weight | Why it matters |
| --- | ---: | --- |
| **Password form posts to a different domain** | 70 | The defining feature of a credential-harvesting kit: an HTML form containing `input[type=password]` whose resolved `action` has a different registrable domain than the page. Near-certain on its own, hence the highest single weight. (`getAttribute('action')` is used because `form.action` can be shadowed by an `<input name="action">`.) |
| **Password field over plain HTTP** | 40 | Credentials in the clear, on the page or the form target. |
| **Right-click disabled** | 15 | Phishing kits routinely cancel `contextmenu` to stop "View source"/"Inspect". Detected by dispatching a *cancelable synthetic* event and reading `defaultPrevented` — the page's handler runs, the browser's default action does not, so the user sees nothing. |
| **Keyboard shortcuts blocked** (F12, Ctrl+U, Ctrl+Shift+I) | 10 | Same trick, same detection. Skipped while an editable element has focus. |
| **Brand impersonation** | 45 (+20 with a password form) | Strongest evidence: the page loads the brand's own sign-in assets (Microsoft's `aadcdn.msftauth.net` / `msauth.net` CDNs) from a domain the brand does not own: a copied kit or a reverse proxy relaying the real page, even when no meta tag names Microsoft and credentials leave over a WebSocket instead of a form. Strong evidence: the page's *identity* fields (`og:site_name`, `application-name`, `apple-mobile-web-app-title`, the `alt` of the page's own logo) name a brand that does not own the domain. Other companies' logos are not identity: images inside buttons, footers, labels and payment or social rows, images that link deeper than a home page, images after the password field, and logos of several unrelated companies are ignored, so "Sign in with Google", a Facebook icon or a PayPal checkout logo does not make a shop look like a fake. Brand names that are also words (Apple, Zoom, Chase) only count when nothing else is in the phrase. Weak evidence (title, headings, lead-image `alt`) is what news articles and reviews also contain, so it only counts when the page collects a password. |
| **Page URL heuristics** | as above | The page's own URL goes through the per-link heuristics, so `paypa1-login.top` is flagged before any form is even rendered; +20 if it also has a password field. |

The page banner appears at **high** by default (configurable); individual signals below that threshold still show in the popup.

### Scoring and precedence

```
whitelist  >  custom threat list  >  heuristics
```

1. **Whitelist** (domain + subdomains) → score 0, source `whitelist`. It wins over everything so a false positive in a remote feed can always be silenced.
2. **Threat list** exact match (URL, domain/subdomain, or e-mail sender for `mailto:`) → score 100, source `threat-list`.
3. **Heuristics** → sum of weights, clamped to 100, source `heuristic` (links) or `page` (pages).

Levels are derived from the score by the sensitivity setting:

| Sensitivity | suspicious | high | critical |
| --- | ---: | ---: | ---: |
| low | 45 | 70 | 90 |
| **medium** (default) | **30** | **60** | **80** |
| high | 20 | 45 | 70 |

The UI distinguishes three kinds of finding everywhere they appear (badge, popup, dashboard, history): **Blocked — matched your threat list**, **Flagged — heuristic score**, **Flagged — page-level signal**.

### Known limitations and false-positive controls

- Heuristics see URL *structure*, not content or reputation. A phishing page on a clean-looking domain with a same-origin form will not be caught by the URL layer; the page-level layer (brand impersonation, inspection blocking) is there for that case, but a careful kit can avoid those tells.
- A page that shows several companies' logos and asks for a password ("choose your e-mail provider") is not treated as impersonation on that evidence alone, because ordinary sign-in pages look the same.
- The brand list is finite (~55 brands, biased towards global services plus Nordic banks/agencies). Add local brands in `constants.js`.
- Short brand tokens (`ups`, `dhl`, `irs`) only match as whole labels, never by edit distance — so `cups.com` is fine but `ups-tracking.com` is flagged.
- Brands hosted on shared platforms (`github.io`, `netlify.app`, `web.app`, `pages.dev`, …) are reported by exact URL rather than by domain, so one bad page cannot get a whole platform blocked.
- Kits that exfiltrate credentials with `fetch()`/`XMLHttpRequest`/WebSockets instead of a form `action` are invisible to the static form check; brand impersonation (including copied sign-in assets) and the URL layer are the defences there. A kit that self-hosts every asset and names no brand can still pass.
- Adversary-in-the-middle kits relay the real login and MFA prompt, so *nothing* in the browser can stop the session cookie being stolen once the user signs in. The extension's job is to stop the sign-in; the account-side fix is phishing-resistant MFA (FIDO2 keys, passkeys), which is bound to the real origin and cannot be relayed.
- Microsoft-hosted custom sign-in domains (Entra External ID / B2C on a company domain) load the same CDN assets and may be flagged; whitelist them.
- The abbreviated public-suffix list in `url.js` covers common multi-label suffixes (`co.uk`, `github.io`, `amazonaws.com`, …) but is not the full PSL; it only affects where a hostname is split, never whether it is flagged.
- The test suite includes a **known-safe fixture set** (real login pages of PayPal, Google, Microsoft, GitHub, Amazon, banks, news articles mentioning brands) that must score `safe`, so tuning a weight upward cannot silently introduce a false positive.

## Custom threat list

`src/engine/threatlist.js` (pure) + `src/background/dnr.js` + `src/background/remoteList.js`.

- **Entry shape**: `{ id, type: 'url'|'domain'|'email', value, category, note, source, addedAt }`. `source` is `manual`, `import` or `remote:<id>`, so an entire import or feed can be cleared without touching hand-added entries.
- **Input formats** (add form, paste box, `.txt/.csv/.json` upload, remote feed): newline lists (optionally `value,category,note`), CSV with a header, JSON arrays or Link Shield's own export, and hosts-file syntax (`0.0.0.0 evil.example`). Everything is classified automatically (`@domain` → sender domain, bare host → domain, host+path → exact URL) and deduplicated on `(type, value)`.
- **Matching**: URL entries match the normalised URL exactly (case, fragment and trailing slash ignored). Domain entries match the host and any subdomain. E-mail entries match `mailto:` links by address or sender domain.
- **Network-level enforcement**: all domain entries go into one `declarativeNetRequest` dynamic rule for `main_frame` navigations (`requestDomains`), so there is no per-domain rule budget to run out of. Because the browser matches the request's *host*, `https://paypal.com@evil.com/` and `https://evil.com./` are blocked like `https://evil.com/`. With host access granted the rule *redirects* to `warning/warning.html#u=<original url>`. Without host access, redirects are not permitted, so the rule degrades to a plain *block*. The warning page offers "go back" or a 15-minute temporary allow (a higher-priority `allow` rule that expires via an alarm). Whitelisted domains are left out of the rule, and a trusted subdomain of a blocked domain is an explicit exception. A remote feed cannot block a well-known brand or a whole shared suffix (`co.uk`, `vercel.app`).
- **Remote feed** (off by default): a single user-supplied URL fetched with `credentials: 'omit'`, a 30-second timeout and a 5 MB cap, on an `alarms` schedule (default 24 h) or via "Check now". Entries from a feed replace only that feed's previous entries; manual/import duplicates win. Host permission is requested for the feed's origin only (not `<all_urls>`), and a feed cannot add a domain entry for a known brand domain (`paypal.com`, `google.com`, …), so a poisoned feed cannot redirect the user's bank to a warning page; the number of dropped entries is shown. The page shows last-updated time, entry count, source URL and the last error.

**Privacy trade-off.** Enabling the remote feed means one origin (chosen by you) learns your IP and the extension's `User-Agent` on every fetch — nothing else, no browsing data. That is why the feature is explicit, opt-in and confined to one file, and why the core engine never makes a network request.

## Dashboard and data model

All data lives in `browser.storage.local` (per-tab state in `storage.session` when available, falling back to local).

| Key | Contents | Retention |
| --- | --- | --- |
| `settings` | sensitivity, UI toggles, heuristic lists, remote-feed config | until changed |
| `whitelist` | trusted domains | until changed |
| `threatEntries`, `threatSources` | threat list + per-source metadata | until removed |
| `history` | **flagged** scan events only (page URLs stored without query string or fragment, so tokens and session IDs are never logged; the same finding on the same page within 30 minutes is recorded once): `{ ts, type, url, domain, unicodeDomain, page, pageDomain, text, score, level, source, reasons[], whitelisted, origin }` | capped at 2 000 events (oldest rotated out); clearable/exportable as JSON or CSV |
| `dailyStats` | per-day counters `{ scanned, flagged, threat, heuristic, page }` | 90 days |
| `siteDisabled`, `tempAllow` | per-site pause list, temporary DNR allowances | until changed / expiry |

Clean scans are **counted** in `dailyStats` but never **stored**: the history is a log of findings, not a browsing log. That keeps storage bounded on link-heavy pages and means the extension does not accumulate a record of ordinary browsing.

The dashboard renders stat tiles, a 7/30-day trend line (scans vs flags, from `dailyStats` so rotation does not distort it), a "what triggers most often" bar chart, top flagged domains, the sites where risky links appeared (which inbox or forum keeps serving them), and a searchable/filterable/sortable history table with inline **Trust**, **Block** and **Re-check** actions. Charts are ~150 lines of hand-written SVG; there is no charting library and no framework anywhere in the extension.

## Permissions model

| Permission | Why |
| --- | --- |
| `storage` | all local state |
| `activeTab` + `scripting` | scan the current tab when the user clicks the toolbar button or a context-menu item |
| `contextMenus` | "Check this link" / "Report this page" |
| `alarms` | remote-feed schedule, temporary-allow expiry |
| `declarativeNetRequest` | threat-list blocking / redirect |
| `offscreen` (Chrome only) | a hidden page that plays the alert tone; it can only play audio and is closed by Chrome when idle. No install warning. |
| `<all_urls>` (**optional**) | always-on scanning of every page + redirect (rather than block) to the warning page |

The extension therefore installs with **no host permissions**. A first-run page (and the popup and options page) explains this and lets the user grant `<all_urls>` from a click; the background then registers the content script dynamically (`scripting.registerContentScripts`), scans the tabs that are already open and rebuilds the DNR rule. Revoking the permission reverses both. This is deliberate: security-category extensions get extra scrutiny from the Chrome Web Store and AMO, and "read and change all your data on all websites" at install time is exactly the prompt a cautious user should refuse.

## Threat model & hardening

A security extension runs inside the very pages it distrusts, so the hostile page is part of the threat model. The question for each surface is: *what can a malicious page do to the extension?*

| Surface | Attack | Mitigation |
| --- | --- | --- |
| In-page UI (badges, banner, interstitial) | Script on the page removes the banner, clicks "Proceed anyway" or "Dismiss" for the user, or restyles the warning | UI lives in a **closed** shadow root (open only in the e2e build, where tests need to reach it); every button handler requires `event.isTrusted`; a `MutationObserver` re-attaches the host element if the page removes it. |
| Interstitial click guard | Page fires synthetic clicks, or the user's right-click / middle-click opens the interstitial by mistake | Only trusted primary-button clicks are intercepted, read via `composedPath()` from a window-level capture listener. |
| Messages from content scripts | A compromised renderer (or a bug) sends privileged messages: edit the whitelist, add threat entries, allow a blocked URL | The background router accepts privileged messages **only from extension pages**; content scripts get a short allowlist (`GET_CONTEXT`, `SCAN_RESULT`, `INTERSTITIAL_SHOWN`, `REPORT_PAGE`, `TRUST_PAGE`, `ALLOW_BLOCKED_ONCE`). Reporting and trusting use the sender's tab URL, never one the message supplies, so a compromised renderer could at most silence warnings about its own site; a site on the threat list cannot be trusted this way. A temporary allow is only created for an address that really is on the threat list. |
| Warning page | Crafted `warning.html#u=…` links used to whitelist arbitrary URLs, open `javascript:` URLs, or embed the page in a frame and clickjack "Proceed" | Only `http(s)` URLs are accepted; a temporary allow is created only if the host actually matches a threat-list domain entry; "Proceed" requires a trusted click; the page refuses to render inside a frame. |
| Remote feed | Feed operator (or someone who took over its domain) lists `paypal.com` to send users' real bank traffic to the warning page | Domain entries for known brand domains are dropped and counted; fetch has a timeout and size cap; host permission is per-origin; an `http:` feed URL gets a warning. |
| Shared storage | Two quick events race a read-modify-write and lose data | All storage writes that read first go through a serial queue. |
| Settings | A corrupted or hand-edited setting (e.g. an unknown `soundLevel`) silently widens behaviour | Every read and write goes through `sanitizeSettings`: enums, booleans, ranges and lists are coerced, unknown values fall back to defaults. |
| Accidental trust | One click on "Trust" silences a real phishing domain for good | Trusting a site flagged high/critical or by the threat list asks for confirmation (popup and dashboard). |
| Supply chain / build | A dependency starts shipping `eval`, `innerHTML` or remote code | ESLint security rules on the source; `npm run verify` greps the **built** bundles for HTML sinks, `eval`/`new Function`, remote scripts and stray `fetch`; `npm audit --audit-level=high` and Dependabot in CI. |

Known limitation: a page script that registers a capture-phase listener on `window` before the content script runs can still see a click first. Content scripts run at `document_idle`, so the interstitial guard is defence-in-depth, not a sandbox.

## Privacy & data handling

This section is written to be precise, because it doubles as the design contract.

- **All analysis is local.** Link scoring, page analysis and threat-list matching run inside the browser. No URL, page content, hostname, hash of a URL, or any derived signal is ever sent anywhere by the extension.
- **All storage is local.** Everything listed in the data model above lives in the browser profile's extension storage. There is no account, no sync, no backend. Uninstalling the extension deletes all of it.
- **No telemetry, no analytics, no crash reporting, no update pings** — none, not "anonymised", not opt-out. The codebase contains exactly one `fetch()` call (`src/background/remoteList.js`), it is disabled by default, and it targets only the URL the user typed in. You can verify this with `grep -rn "fetch(" src/`; `npm run verify` also asserts it on the *built* bundles (exactly one `fetch` in `background.js`, none anywhere else, no remote scripts or stylesheets).
- **Data minimisation.** Only flagged events are logged; clean scans are counted, not recorded. History is capped and rotated, daily counters expire after 90 days, and the user can clear or export everything from the Options page at any time.
- **Purpose limitation.** Data is used solely to render the popup/dashboard and to enforce the user's own lists. Nothing is repurposed, correlated with identity, or shared.
- **User control.** Per-site pause, whitelist, adjustable sensitivity, toggles for badges/interstitial/banner, and explicit opt-in for the only network feature.
- **Third parties.** None. The only runtime dependency is `webextension-polyfill` (an API shim; it makes no requests).
- **Firefox data-collection declaration**: `browser_specific_settings.gecko.data_collection_permissions.required = ["none"]`.

In GDPR terms: the extension processes URLs (which can be personal data) strictly on the user's device, under the user's control, for the user's own purposes, with no controller or processor other than the user. The remote feed, if enabled, is a user-initiated request to a third party of the user's choosing.

## Install

### Build first

```bash
npm ci
npm run build          # -> dist/chrome and dist/firefox
```

### Chrome / Chromium / Edge / Brave (load unpacked)

1. Open `chrome://extensions` (Edge: `edge://extensions`).
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and select the `dist/chrome` folder.
4. Pin the shield icon. The welcome page opens by itself: press **Turn on protection** to have every page checked automatically, or skip it and use **Check this page** in the popup or the context menu.

### Firefox (temporary add-on)

1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…** and select `dist/firefox/manifest.json`.
3. The add-on is removed when Firefox restarts; for a persistent install, package it with `npx web-ext build --source-dir dist/firefox` and sign it through AMO (unlisted/self-distributed is fine).
4. Firefox treats all MV3 host permissions as optional — grant "Access your data for all websites" from the popup or from `about:addons` → Link Shield → Permissions.

Minimum versions: Chrome 116, Firefox 140 ESR (Firefox for Android 142) — the floor AMO requires for the `data_collection_permissions` declaration. `storage.session` is used when present and falls back to `storage.local` otherwise.

## Development

```bash
npm run watch          # rebuild dist/chrome on change
npm run build:firefox  # single target
npm run lint           # eslint
npm run lint:webext    # web-ext lint on dist/firefox (AMO rules, warnings fail)
npm run verify         # static checks on the built bundles (see Threat model)
npm test               # jest (engine)
npm run test:coverage  # jest with coverage thresholds
npm run test:e2e       # builds dist/chrome-e2e and runs playwright
npm run icons          # re-rasterise assets/icons/icon.svg -> PNGs
npm run screenshots    # regenerate docs/screenshots
npm run package        # build + verify + zip both targets into web-ext-artifacts/
npm run check          # everything, in CI order
```

Node 20+ is required. Set `CHROMIUM_PATH=/path/to/chrome` to run the Playwright-based scripts against a preinstalled browser instead of Playwright's own download.

## Testing & CI

- **Unit (Jest, 337 tests)** — `tests/unit/`. One `describe` per heuristic exercising its check function in isolation; page-signal tests against literal `PageSnapshot` fixtures; threat-list parsing/matching/export round-trips; scoring precedence, sensitivity thresholds and clamping; a **known-phishy** fixture set that must reach a minimum level and a **known-safe** set (real login pages, news links, brand mentions in headlines) that must stay `safe`; `regressions` and `falseAlarms` files pinning every false positive found in review (`phase.com`, `apple.stackexchange.com`, `Node.js` link text, router admin pages, …); and a **dictionary sweep** that runs ~275 000 English words through the typosquat check. Coverage thresholds (90% statements/functions/lines, 80% branches) are enforced.
- **End-to-end (Playwright)** — `tests/e2e/`. Loads the built extension into a persistent Chromium context and serves fixture pages under `*.test` hostnames (mapped to localhost with `--host-resolver-rules` so the engine sees realistic domains). Asserts: no badges/banner on a clean page; badges, data attributes, the decoded-homograph tooltip and the interstitial on a typosquat page (including a link inserted after load); the critical banner with the right reasons on a fake credential form; a threat-list entry added through the real UI redirecting a navigation to the warning page and flagging links; the dashboard reflecting all of it. A separate `hardening.spec.js` plays the hostile page: right-clicks, script-triggered clicks on links and on "Proceed", deleting the banner, crafted warning-page URLs (asserting no `allow` rule is created) and framing the warning page. `aitm.spec.js` covers Microsoft 365 adversary-in-the-middle kits: a sign-in link that bounces to an outside site is flagged while a Teams invite is not, and a cloned sign-in page that loads Microsoft's assets and adds its password field after load gets the banner. `alerts.spec.js` checks that a phishing page plays exactly one tone through the offscreen document, that a reload does not repeat it, and that the Options switch silences it. `behaviour.spec.js` covers what only shows in a real browser: seven ordinary sign-in pages that must stay quiet and five fakes that must not, paused and dismissed pages, SVG and image-map links, blocked sites reached through `user@` or a trailing dot, "Proceed anyway", findings surviving the back/forward cache, trusting a site, and the first-run page. The e2e build (`--variant=e2e`) pre-grants `<all_urls>` because Playwright cannot click a permission prompt; the code path is identical to a user enabling always-on mode.
- **CI (GitHub Actions)** — `.github/workflows/ci.yml` runs ESLint → build both targets → bundle verification → `web-ext lint` → Jest with coverage → `npm audit` → Playwright → packaged zips on every push and PR, with read-only `contents` permission, no persisted checkout credentials, and cancellation of superseded runs. The zips are uploaded as an artifact, and the Playwright report on failure. Dependabot keeps npm packages and Actions up to date weekly.

## Project layout

```
src/
  engine/          pure scoring engine (constants, url, heuristics, pageSignals, threatlist, score)
  background/      service worker: index (router), dnr, remoteList, contentScripts
  content/         content script: index (scanner), snapshot (DOM → PageSnapshot), ui (shadow-DOM overlay), content.css
  popup/ dashboard/ options/ threatlist/ warning/ welcome/   extension pages (html + css + js each)
  shared/          messages, storage, historyModel / settingsModel / alertPolicy (pure, tested), alertTone (Web Audio), util, theme.css (design tokens)
  offscreen/       Chrome-only hidden page that plays the alert tone
  manifests/       base.json + chrome.json + firefox.json overlays
scripts/           build.mjs (esbuild), verify-build.mjs, generate-icons.mjs, screenshots.mjs
assets/icons/      icon.svg + 16/32/48/128 PNGs
tests/unit/        Jest
tests/e2e/         Playwright + fixture pages
docs/screenshots/  README images
.github/          CI workflow, Dependabot
```

## License

MIT — see [LICENSE](LICENSE).
