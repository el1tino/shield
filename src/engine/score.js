/**
 * Scoring: combines heuristics, the custom threat list and the whitelist into
 * a single verdict for a link or a page.
 *
 *   score   0..100 (clamped)
 *   level   'safe' | 'suspicious' | 'high' | 'critical'
 *   source  'whitelist' | 'threat-list' | 'heuristic' | 'page' | 'clean'
 *
 * Precedence: whitelist > threat list > heuristics. The whitelist wins so a
 * false positive on a remote feed can always be silenced by the user.
 */
import {
  DEFAULT_SUSPICIOUS_TLDS, DEFAULT_SHORTENERS, SENSITIVITY_PRESETS, REASON_LABELS, WEIGHTS,
} from './constants.js';
import { parseUrl, isAnalysableScheme, hostMatchesDomain, toUnicodeHostname, splitHostname, isPrivateNetworkHost } from './url.js';
import { buildLinkContext, runLinkHeuristics } from './heuristics.js';
import { runPageHeuristics } from './pageSignals.js';
import { matchThreatList, buildIndex } from './threatlist.js';

/**
 * Build a rule set from user settings. Cheap, so the content script can rebuild
 * it whenever settings change.
 */
export function createRules({
  sensitivity = 'medium',
  suspiciousTlds = DEFAULT_SUSPICIOUS_TLDS,
  shorteners = DEFAULT_SHORTENERS,
  whitelist = [],
  threatEntries = [],
  threatIndex = null,
  pageBannerLevel = 'high',
} = {}) {
  return {
    thresholds: SENSITIVITY_PRESETS[sensitivity] || SENSITIVITY_PRESETS.medium,
    suspiciousTlds: new Set((suspiciousTlds || []).map((t) => String(t).toLowerCase().replace(/^\./, ''))),
    shorteners: new Set((shorteners || []).map((s) => String(s).toLowerCase())),
    whitelist: (whitelist || []).map((d) => String(d).toLowerCase().trim()).filter(Boolean),
    threatIndex: threatIndex || buildIndex(threatEntries),
    pageBannerLevel,
  };
}

export function levelFor(score, thresholds) {
  if (score >= thresholds.critical) return 'critical';
  if (score >= thresholds.high) return 'high';
  if (score >= thresholds.suspicious) return 'suspicious';
  return 'safe';
}

export function isWhitelisted(hostname, whitelist) {
  return (whitelist || []).some((d) => hostMatchesDomain(hostname, d));
}

/** Attach human readable labels to reasons. */
export function describeReasons(reasons) {
  return reasons.map((r) => ({ ...r, label: REASON_LABELS[r.id]?.label || r.id, help: REASON_LABELS[r.id]?.help || '' }));
}

function clamp(n) {
  return Math.max(0, Math.min(100, Math.round(n)));
}

function emptyVerdict(href, extra = {}) {
  return { href, hostname: '', unicodeHostname: '', score: 0, level: 'safe', reasons: [], source: 'clean', whitelisted: false, ...extra };
}

/**
 * Score a single link.
 * @param {{href:string, text?:string, pageUrl?:string}} link
 * @param {ReturnType<typeof createRules>} rules
 */
export function scoreLink(link, rules) {
  const url = parseUrl(link.href, link.pageUrl);
  if (!url || !isAnalysableScheme(url)) return emptyVerdict(link.href);

  const hostname = url.hostname.toLowerCase();
  const base = {
    href: url.href,
    hostname,
    unicodeHostname: toUnicodeHostname(hostname),
    registrable: splitHostname(hostname).registrable,
  };

  // 1. Whitelist wins.
  if (url.protocol !== 'mailto:' && isWhitelisted(hostname, rules.whitelist)) {
    return { ...base, score: 0, level: 'safe', source: 'whitelist', whitelisted: true, reasons: describeReasons([{ id: 'whitelisted', weight: 0, detail: `${hostname} is on your whitelist` }]) };
  }

  // 2. Custom threat list: exact match => maximum risk.
  const hit = matchThreatList(url.href, rules.threatIndex);
  if (hit) {
    return {
      ...base, score: 100, level: 'critical', source: 'threat-list', whitelisted: false, threatEntry: hit,
      reasons: describeReasons([{ id: 'threat-list', weight: 100, detail: `${hit.type} "${hit.value}" (${hit.category}${hit.note ? ': ' + hit.note : ''})` }]),
    };
  }

  // 3. Heuristics (http/https only; mailto has nothing to analyse).
  if (url.protocol === 'mailto:') return emptyVerdict(url.href, base);

  // Same-site links: skip brand/text checks that only make sense for outbound links.
  const ctx = buildLinkContext(url, link.text, rules);
  const reasons = runLinkHeuristics(ctx);
  const score = clamp(reasons.reduce((s, r) => s + r.weight, 0));
  const level = levelFor(score, rules.thresholds);
  return {
    ...base, score, level, whitelisted: false,
    source: score > 0 ? 'heuristic' : 'clean',
    reasons: describeReasons(reasons),
  };
}

/**
 * Score the page itself. Includes the page URL's own link heuristics so a
 * page hosted at "paypa1-login.top" is flagged even before any form is found.
 */
export function scorePage(snapshot, rules) {
  const url = parseUrl(snapshot.url);
  if (!url || !/^https?:$/.test(url.protocol)) return { ...emptyVerdict(snapshot.url), flagged: false };
  const hostname = url.hostname.toLowerCase();
  const base = { href: url.href, hostname, unicodeHostname: toUnicodeHostname(hostname), registrable: splitHostname(hostname).registrable };

  if (isWhitelisted(hostname, rules.whitelist)) {
    return { ...base, score: 0, level: 'safe', source: 'whitelist', whitelisted: true, flagged: false, reasons: describeReasons([{ id: 'whitelisted', weight: 0, detail: `${hostname} is on your whitelist` }]) };
  }

  const hit = matchThreatList(url.href, rules.threatIndex);
  if (hit) {
    return {
      ...base, score: 100, level: 'critical', source: 'threat-list', whitelisted: false, flagged: true, threatEntry: hit,
      reasons: describeReasons([{ id: 'threat-list', weight: 100, detail: `${hit.type} "${hit.value}" (${hit.category})` }]),
    };
  }

  const reasons = runPageHeuristics(snapshot);
  // The page's own URL through the link heuristics (typosquat host, IP literal, …)
  const selfCtx = buildLinkContext(url, '', rules);
  // Shorteners never serve pages themselves; IP-literal / plain-HTTP signals
  // are meaningless for hosts on the user's own network (router, NAS, intranet).
  const privateNet = isPrivateNetworkHost(hostname);
  const selfReasons = runLinkHeuristics(selfCtx)
    .filter((r) => r.id !== 'shortener' && !(privateNet && ['ip-literal', 'insecure-scheme', 'non-standard-port'].includes(r.id)));
  const hasPassword = (snapshot.forms || []).some((f) => f.hasPassword);
  if (selfReasons.length) {
    reasons.push(...selfReasons);
    if (hasPassword) {
      reasons.push({ id: 'password-form-on-flagged-url', weight: WEIGHTS.PASSWORD_FORM_ON_FLAGGED_URL, detail: 'Page collects a password and its own URL is suspicious' });
    }
  }

  const score = clamp(reasons.reduce((s, r) => s + r.weight, 0));
  const level = levelFor(score, rules.thresholds);
  const bannerLevel = rules.pageBannerLevel || 'high';
  const order = ['safe', 'suspicious', 'high', 'critical'];
  return {
    ...base, score, level, whitelisted: false,
    source: score > 0 ? 'page' : 'clean',
    flagged: order.indexOf(level) >= order.indexOf(bannerLevel),
    reasons: describeReasons(reasons),
  };
}
