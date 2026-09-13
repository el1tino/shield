# Link Shield

**A privacy-first browser extension that flags suspicious links, phishing attempts and credential-harvesting pages — using only local heuristics.**

No accounts. No cloud lookups. No telemetry. One Manifest V3 codebase for Chrome and Firefox.

[![CI](https://github.com/el1tino/shield/actions/workflows/ci.yml/badge.svg)](https://github.com/el1tino/shield/actions/workflows/ci.yml)
![Manifest V3](https://img.shields.io/badge/manifest-v3-blue)
![Chrome 116+](https://img.shields.io/badge/chrome-116%2B-4285F4?logo=googlechrome&logoColor=white)
![Firefox 113+](https://img.shields.io/badge/firefox-113%2B-FF7139?logo=firefoxbrowser&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

| Flagged links with tooltips | Click-through interstitial |
| --- | --- |
| ![Badges and tooltip](docs/screenshots/badges-tooltip.png) | ![Interstitial](docs/screenshots/interstitial.png) |

| Page-level banner on a credential-harvesting page | Network-level block from the threat list |
| --- | --- |
| ![Page banner](docs/screenshots/page-banner.png) | ![Warning page](docs/screenshots/warning-page.png) |

<details>
<summary>More screenshots: dashboard (light / dark), threat list, options</summary>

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
- **In-page UI**: colour-coded badges with tooltips (showing the decoded Unicode host next to the real punycode host), a full-page click-through interstitial for high-risk links, and a page banner when the page is the threat.
- **Custom threat list**: manual entries, bulk import (text/CSV/JSON/hosts-file, deduplicated), export, per-source clearing, and optional opt-in remote feed updates. Domain entries are enforced with `declarativeNetRequest`, so typed-in URLs and redirect chains hit a local warning page before anything loads.
- **Context menu**: "Check this link with Link Shield" and "Report this page as phishing".
- **Popup, statistics dashboard, options page** — light and dark mode, dependency-free SVG charts, searchable/sortable history with inline whitelist / add-to-threat-list / re-check actions.
- **Performance-aware scanning**: viewport-first via `IntersectionObserver`, the rest during idle time, dynamic content via a debounced `MutationObserver`, SPA navigations detected and re-analysed.
- **Restart-safe background worker**: no state lives only in memory, so MV3 service-worker termination is a non-event.
- **Minimal permissions by default**: `activeTab` + `scripting`; broad host access is optional and requested only when the user turns on always-on protection.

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
| Optional host access | `optional_host_permissions` | `optional_permissions` |
| Extra | `minimum_chrome_version: 116` | `browser_specific_settings.gecko.id`, `strict_min_version: 113`, `data_collection_permissions: none` |

`webextension-polyfill` gives every module a promise-based `browser.*` API on both platforms. The Firefox build is checked with `web-ext lint` (0 errors, 0 warnings) for AMO compliance.

**Component responsibilities**

| Component | File(s) | Role |
| --- | --- | --- |
| Engine | `src/engine/*` | All scoring logic. DOM-independent, imported by everything else and by the tests. |
| Content script | `src/content/*` | Builds a `PageSnapshot`, scans links (viewport-first, idle for the rest), renders badges/tooltips/interstitial/banner in a shadow root, detects SPA navigation, reports deltas to the worker. Idempotent: injecting it twice triggers a rescan. |
| Background | `src/background/*` | Message router; per-tab state + toolbar badge; scan log + daily aggregates; `declarativeNetRequest` rule sync; optional remote-list alarm; context menus; dynamic content-script registration. |
| Popup | `src/popup/*` | Current tab: flagged links, page verdict, per-site toggle, "always-on" opt-in, links to the other pages. |
| Dashboard | `src/dashboard/*` | Stat tiles, trend/breakdown charts (hand-rolled SVG), top domains, history table with actions. |
| Threat list | `src/threatlist/*` | Add / import / export / remote feed / per-source management. |
| Options | `src/options/*` | Sensitivity, UI toggles, whitelist, heuristic lists, permissions, history export/clear. |
| Warning page | `src/warning/*` | Target of the DNR redirect; shows the matched indicator, "go back" or a 15-minute temporary allow. |

## Detection methodology

Every heuristic is a small pure function in `src/engine/heuristics.js` (per link) or `src/engine/pageSignals.js` (per page) returning `{ id, weight, detail }` or `null`. Weights live in one table (`WEIGHTS` in `constants.js`) and encode *how often that signal alone indicates phishing*. Scores are additive and clamp at 100.

### Per-link URL heuristics

| Signal | Weight | Why it matters |
| --- | ---: | --- |
| **Look-alike / typosquat domain** (`paypa1.com`, `rnicrosoft.com`, `paypal-secure.com`, `paypal.xyz`) | 45 | The registrable domain is compared against ~55 frequently-impersonated brands after homoglyph normalisation (`1→l`, `0→o`, `rn→m`, Cyrillic `а→a`, …), then by edit distance (≤1, ≤2 for long names) and by brand-name embedding. A brand on a TLD it does not own (`paypal.xyz`) counts too. Brand-owned domains (`paypal.me`, `microsoftonline.com`, `amzn.to`, …) are exempt. |
| **Punycode / homograph** (`xn--pypal-4ve.com` → `раypal.com`) | 35 / 55 | Browsers show IDN labels as Unicode, so a Cyrillic `р` is indistinguishable from Latin `p`. The engine decodes punycode (RFC 3492 decoder in `url.js`), normalises confusables and checks for a brand match (55) or mixed scripts (45); other IDNs get 35 and the tooltip always shows *both* forms. |
| **IP-literal URL** (`http://192.168.1.5/admin`) | 30 | Legitimate services link to names, not addresses. Loopback (`127.x`, `localhost`) is ignored so dev servers stay quiet. |
| **High-abuse TLD** (`.zip`, `.top`, `.xyz`, `.tk`, …) | 15 | Registries with cheap/free registration attract disproportionate abuse (Spamhaus / Interisle data); `.zip`/`.mov` additionally collide with file extensions. Weak alone, so it is a modest amplifier. The list is editable in Options. |
| **URL shortener** (`bit.ly`, `t.co`, …) | 15 | The destination is hidden. Informational rather than damning. Editable. |
| **`@` in the authority** (`https://paypal.com@evil.net/`) | 30 | Everything before `@` is userinfo; the real host is what follows. Old trick, still works on humans. |
| **Excessive subdomains** (`secure.login.account.paypal.verify-user.com`) | 15 / 25 | Attackers push a trusted name into the *visible* left part of a hostname; the registrable domain on the right is what matters. ≥3 levels scores 15, ≥5 scores 25. |
| **Anchor text ≠ href domain** (text says `chase.com`, href goes to `evil.example`) | 35 | If the visible link is itself a URL/domain, it should match where the click goes. Brand-owned shorteners (`amzn.to` for Amazon) are exempt. |
| **Brand in URL, wrong domain** (`paypal.com.evil.net`, `evil.net/paypal/login`) | 30 | A brand token in a subdomain is scored on its own; in the path it only counts when paired with credential keywords, so `wikipedia.org/wiki/PayPal` and `github.com/paypal/sdk` stay clean. |
| **Brand in link text, wrong domain** ("Sign in to PayPal" → `evil.net`) | 25 | Only short, call-to-action-length text (≤6 words) counts; headlines legitimately mention brands. |
| **Credential keywords** (`login`, `verify`, `secure`, `confirm`, `update`, `account`, …) | 15 / 8 | Every real site has a login page, so keywords alone are weak (8 for ≥2 distinct keywords). Paired with any brand mismatch they amplify (15): "secure-login-paypal" is the canonical phishing shape. |
| **Plain HTTP + credential keywords** | 10 | A login-related URL without TLS. |
| **Non-standard port** | 10 | Ad-hoc attacker infrastructure. |

Same-site links (same registrable domain as the page) skip the heuristics and only get threat-list/whitelist checks — an internal link on a `.xyz` site is not evidence of anything; the page-level analysis judges the site itself.

### Page-level signals

These run once per page (and again on SPA navigation or when forms are added), and answer a different question: *is this page a phishing site?*

| Signal | Weight | Why it matters |
| --- | ---: | --- |
| **Password form posts to a different domain** | 70 | The defining feature of a credential-harvesting kit: an HTML form containing `input[type=password]` whose resolved `action` has a different registrable domain than the page. Near-certain on its own, hence the highest single weight. (`getAttribute('action')` is used because `form.action` can be shadowed by an `<input name="action">`.) |
| **Password field over plain HTTP** | 40 | Credentials in the clear, on the page or the form target. |
| **Right-click disabled** | 15 | Phishing kits routinely cancel `contextmenu` to stop "View source"/"Inspect". Detected by dispatching a *cancelable synthetic* event and reading `defaultPrevented` — the page's handler runs, the browser's default action does not, so the user sees nothing. |
| **Keyboard shortcuts blocked** (F12, Ctrl+U, Ctrl+Shift+I) | 10 | Same trick, same detection. Skipped while an editable element has focus. |
| **Brand impersonation** | 45 (+20 with a password form) | The page's *identity* fields (`og:site_name`, `application-name`, logo `alt` text, first headings) name a brand that does not own the domain. A title-only mention is weak (news articles) and only counts when the page also collects a password. |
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
- The brand list is finite (~55 brands, biased towards global services plus Nordic banks/agencies). Add local brands in `constants.js`.
- Short brand tokens (`ups`, `dhl`, `irs`) only match as whole labels, never by edit distance — so `cups.com` is fine but `ups-tracking.com` is flagged.
- The abbreviated public-suffix list in `url.js` covers common multi-label suffixes (`co.uk`, `github.io`, `amazonaws.com`, …) but is not the full PSL; it only affects where a hostname is split, never whether it is flagged.
- The test suite includes a **known-safe fixture set** (real login pages of PayPal, Google, Microsoft, GitHub, Amazon, banks, news articles mentioning brands) that must score `safe`, so tuning a weight upward cannot silently introduce a false positive.

## Custom threat list

`src/engine/threatlist.js` (pure) + `src/background/dnr.js` + `src/background/remoteList.js`.

- **Entry shape**: `{ id, type: 'url'|'domain'|'email', value, category, note, source, addedAt }`. `source` is `manual`, `import` or `remote:<id>`, so an entire import or feed can be cleared without touching hand-added entries.
- **Input formats** (add form, paste box, `.txt/.csv/.json` upload, remote feed): newline lists (optionally `value,category,note`), CSV with a header, JSON arrays or Link Shield's own export, and hosts-file syntax (`0.0.0.0 evil.example`). Everything is classified automatically (`@domain` → sender domain, bare host → domain, host+path → exact URL) and deduplicated on `(type, value)`.
- **Matching**: URL entries match the normalised URL exactly (case, fragment and trailing slash ignored). Domain entries match the host and any subdomain. E-mail entries match `mailto:` links by address or sender domain.
- **Network-level enforcement**: every domain entry becomes a `declarativeNetRequest` dynamic rule for `main_frame` navigations. With host access granted the rule *redirects* to `warning/warning.html#u=<original url>` (a regex rule with `\0` substitution for the first 900 domains, `urlFilter` + `extensionPath` beyond that, capped at 4 500 rules to stay inside Chrome's safe budget). Without host access, redirects are not permitted, so the rule degrades to a plain *block*. The warning page offers "go back" or a 15-minute temporary allow (a higher-priority `allow` rule that expires via an alarm). Whitelisted domains are never turned into rules.
- **Remote feed** (off by default): a single user-supplied URL fetched with `credentials: 'omit'`, capped at 5 MB, on an `alarms` schedule (default 24 h) or via "Check now". Entries from a feed replace only that feed's previous entries; manual/import duplicates win. The page shows last-updated time, entry count, source URL and the last error.

**Privacy trade-off.** Enabling the remote feed means one origin (chosen by you) learns your IP and the extension's `User-Agent` on every fetch — nothing else, no browsing data. That is why the feature is explicit, opt-in and confined to one file, and why the core engine never makes a network request.

## Dashboard and data model

All data lives in `browser.storage.local` (per-tab state in `storage.session` when available, falling back to local).

| Key | Contents | Retention |
| --- | --- | --- |
| `settings` | sensitivity, UI toggles, heuristic lists, remote-feed config | until changed |
| `whitelist` | trusted domains | until changed |
| `threatEntries`, `threatSources` | threat list + per-source metadata | until removed |
| `history` | **flagged** scan events only: `{ ts, type, url, domain, unicodeDomain, page, pageDomain, text, score, level, source, reasons[], whitelisted, origin }` | capped at 2 000 events (oldest rotated out); clearable/exportable as JSON or CSV |
| `dailyStats` | per-day counters `{ scanned, flagged, threat, heuristic, page }` | 90 days |
| `siteDisabled`, `tempAllow` | per-site pause list, temporary DNR allowances | until changed / expiry |

Clean scans are **counted** in `dailyStats` but never **stored**: the history is a log of findings, not a browsing log. That keeps storage bounded on link-heavy pages and means the extension does not accumulate a record of ordinary browsing.

The dashboard renders stat tiles, a 7/30-day trend line (scans vs flags, from `dailyStats` so rotation does not distort it), a "what triggers most often" bar chart, top flagged domains, a source breakdown, and a searchable/filterable/sortable history table with inline **Whitelist**, **+ Threat list** and **Re-check** actions. Charts are ~150 lines of hand-written SVG; there is no charting library and no framework anywhere in the extension.

## Permissions model

| Permission | Why |
| --- | --- |
| `storage` | all local state |
| `activeTab` + `scripting` | scan the current tab when the user clicks the toolbar button or a context-menu item |
| `contextMenus` | "Check this link" / "Report this page" |
| `alarms` | remote-feed schedule, temporary-allow expiry |
| `declarativeNetRequest` | threat-list blocking / redirect |
| `<all_urls>` (**optional**) | always-on scanning of every page + redirect (rather than block) to the warning page |

The extension therefore installs with **no host permissions**. The popup and options page explain the two modes and let the user grant `<all_urls>` from a click; the background then registers the content script dynamically (`scripting.registerContentScripts`) and rebuilds the DNR rules. Revoking the permission reverses both. This is deliberate: security-category extensions get extra scrutiny from the Chrome Web Store and AMO, and "read and change all your data on all websites" at install time is exactly the prompt a cautious user should refuse.

## Privacy & data handling

This section is written to be precise, because it doubles as the design contract.

- **All analysis is local.** Link scoring, page analysis and threat-list matching run inside the browser. No URL, page content, hostname, hash of a URL, or any derived signal is ever sent anywhere by the extension.
- **All storage is local.** Everything listed in the data model above lives in the browser profile's extension storage. There is no account, no sync, no backend. Uninstalling the extension deletes all of it.
- **No telemetry, no analytics, no crash reporting, no update pings** — none, not "anonymised", not opt-out. The codebase contains exactly one `fetch()` call (`src/background/remoteList.js`), it is disabled by default, and it targets only the URL the user typed in. You can verify this with `grep -rn "fetch(" src/`.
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
4. Pin the shield icon. Click it → **Enable always-on protection** if you want every page scanned automatically; otherwise use **Scan this page** or the context menu on demand.

### Firefox (temporary add-on)

1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…** and select `dist/firefox/manifest.json`.
3. The add-on is removed when Firefox restarts; for a persistent install, package it with `npx web-ext build --source-dir dist/firefox` and sign it through AMO (unlisted/self-distributed is fine).
4. Firefox treats all MV3 host permissions as optional — grant "Access your data for all websites" from the popup or from `about:addons` → Link Shield → Permissions.

Minimum versions: Chrome 116, Firefox 113 (declarativeNetRequest). `storage.session` is used when present (Firefox 115+) and falls back to `storage.local` otherwise.

## Development

```bash
npm run watch          # rebuild dist/chrome on change
npm run build:firefox  # single target
npm run lint           # eslint
npm run lint:webext    # web-ext lint on dist/firefox (AMO rules)
npm test               # jest (engine)
npm run test:e2e       # builds dist/chrome-e2e and runs playwright
npm run icons          # re-rasterise assets/icons/icon.svg -> PNGs
npm run screenshots    # regenerate docs/screenshots
npm run check          # everything, in CI order
```

Set `CHROMIUM_PATH=/path/to/chrome` to run the Playwright-based scripts against a preinstalled browser instead of Playwright's own download.

## Testing & CI

- **Unit (Jest, 179 tests)** — `tests/unit/`. One `describe` per heuristic exercising its check function in isolation; page-signal tests against literal `PageSnapshot` fixtures; threat-list parsing/matching/export round-trips; scoring precedence, sensitivity thresholds and clamping; a **known-phishy** fixture set that must reach a minimum level and a **known-safe** set (real login pages, news links, brand mentions in headlines) that must stay `safe`.
- **End-to-end (Playwright)** — `tests/e2e/`. Loads the built extension into a persistent Chromium context and serves fixture pages under `*.test` hostnames (mapped to localhost with `--host-resolver-rules` so the engine sees realistic domains). Asserts: no badges/banner on a clean page; badges, data attributes, the decoded-homograph tooltip and the interstitial on a typosquat page (including a link inserted after load); the critical banner with the right reasons on a fake credential form; a threat-list entry added through the real UI redirecting a navigation to the warning page and flagging links; the dashboard reflecting all of it. The e2e build (`--variant=e2e`) pre-grants `<all_urls>` because Playwright cannot click a permission prompt; the code path is identical to a user enabling always-on mode.
- **CI (GitHub Actions)** — `.github/workflows/ci.yml` runs ESLint → build both targets → `web-ext lint` → Jest → Playwright on every push and PR, uploading the built extensions as an artifact and the Playwright report on failure.

## Project layout

```
src/
  engine/          pure scoring engine (constants, url, heuristics, pageSignals, threatlist, score)
  background/      service worker: index (router), dnr, remoteList, contentScripts
  content/         content script: index (scanner), snapshot (DOM → PageSnapshot), ui (shadow-DOM overlay), content.css
  popup/ dashboard/ options/ threatlist/ warning/   extension pages (html + css + js each)
  shared/          messages (constants), storage (persistence), util (DOM helpers), theme.css (design tokens)
  manifests/       base.json + chrome.json + firefox.json overlays
scripts/           build.mjs (esbuild), generate-icons.mjs, screenshots.mjs
assets/icons/      icon.svg + 16/32/48/128 PNGs
tests/unit/        Jest
tests/e2e/         Playwright + fixture pages
docs/screenshots/  README images
.github/workflows/ CI
```

## License

MIT — see [LICENSE](LICENSE).
