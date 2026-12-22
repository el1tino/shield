/**
 * Message type constants shared by every component. Using constants (not
 * string literals) keeps the message bus greppable and typo-proof.
 */
export const MSG = {
  // content -> background
  GET_CONTEXT: 'ls:get-context',          // settings + whitelist + threat entries + per-site state
  SCAN_RESULT: 'ls:scan-result',          // flagged links + page verdict for a tab
  INTERSTITIAL_SHOWN: 'ls:interstitial',  // user hit an interstitial
  REPORT_PAGE: 'ls:report-page',          // "Report as phishing" from the page banner
  TRUST_PAGE: 'ls:trust-page',            // "This site is safe" from the page banner
  ALLOW_BLOCKED_ONCE: 'ls:allow-blocked-once', // "Proceed anyway" on a blocked link or the warning page
  // background -> offscreen document (Chrome)
  PLAY_ALERT_SOUND: 'ls:play-alert-sound',
  // popup/dashboard/options -> background
  GET_TAB_STATE: 'ls:get-tab-state',
  RESCAN_TAB: 'ls:rescan-tab',
  SCAN_ACTIVE_TAB: 'ls:scan-active-tab',  // inject content script via activeTab
  GET_SETTINGS: 'ls:get-settings',
  SET_SETTINGS: 'ls:set-settings',
  GET_WHITELIST: 'ls:get-whitelist',
  SET_WHITELIST: 'ls:set-whitelist',
  GET_HISTORY: 'ls:get-history',
  CLEAR_HISTORY: 'ls:clear-history',
  SET_SITE_ENABLED: 'ls:set-site-enabled',
  TRUST_SITE: 'ls:trust-site',            // popup: whitelist the current site's registrable domain
  THREAT_LIST_GET: 'ls:tl-get',
  THREAT_LIST_ADD: 'ls:tl-add',
  THREAT_LIST_REMOVE: 'ls:tl-remove',
  THREAT_LIST_CLEAR_SOURCE: 'ls:tl-clear-source',
  THREAT_LIST_IMPORT: 'ls:tl-import',
  THREAT_LIST_SET_REMOTE: 'ls:tl-set-remote',
  THREAT_LIST_UPDATE_NOW: 'ls:tl-update-now',
  RECHECK_URL: 'ls:recheck-url',
  PERMISSIONS_CHANGED: 'ls:permissions-changed',
  // background -> content
  SHOW_LINK_RESULT: 'ls:show-link-result',
  CONTEXT_CHANGED: 'ls:context-changed',
  REPORT_STATE: 'ls:report-state',        // tab finished loading: send the current findings again
  // background -> pages
  DATA_CHANGED: 'ls:data-changed',
};

/**
 * Messages a content script may send. Content scripts run inside web pages
 * the extension considers potentially hostile, so they get the narrowest
 * interface: everything else (settings, whitelist, threat-list edits,
 * history) is reserved for the extension's own pages.
 */
export const CONTENT_SCRIPT_MESSAGES = new Set([
  MSG.GET_CONTEXT, MSG.SCAN_RESULT, MSG.INTERSTITIAL_SHOWN, MSG.REPORT_PAGE, MSG.TRUST_PAGE, MSG.ALLOW_BLOCKED_ONCE,
]);

export const SOURCE_LABELS = {
  'threat-list': 'On your threat list',
  heuristic: 'The address looks suspicious',
  page: 'The page looks suspicious',
  whitelist: 'You trust this site',
  clean: 'No warning signs found',
};
