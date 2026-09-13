/**
 * Message type constants shared by every component. Using constants (not
 * string literals) keeps the message bus greppable and typo-proof.
 */
export const MSG = {
  // content -> background
  GET_CONTEXT: 'ls:get-context',          // settings + whitelist + threat entries + per-site state
  SCAN_RESULT: 'ls:scan-result',          // flagged links + page verdict for a tab
  INTERSTITIAL_SHOWN: 'ls:interstitial',  // user hit an interstitial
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
  GET_STATS: 'ls:get-stats',
  SET_SITE_ENABLED: 'ls:set-site-enabled',
  THREAT_LIST_GET: 'ls:tl-get',
  THREAT_LIST_ADD: 'ls:tl-add',
  THREAT_LIST_REMOVE: 'ls:tl-remove',
  THREAT_LIST_CLEAR_SOURCE: 'ls:tl-clear-source',
  THREAT_LIST_IMPORT: 'ls:tl-import',
  THREAT_LIST_SET_REMOTE: 'ls:tl-set-remote',
  THREAT_LIST_UPDATE_NOW: 'ls:tl-update-now',
  RECHECK_URL: 'ls:recheck-url',
  ALLOW_BLOCKED_ONCE: 'ls:allow-blocked-once',
  PERMISSIONS_CHANGED: 'ls:permissions-changed',
  // background -> content
  SHOW_LINK_RESULT: 'ls:show-link-result',
  CONTEXT_CHANGED: 'ls:context-changed',
  // background -> pages
  DATA_CHANGED: 'ls:data-changed',
};

export const SOURCE_LABELS = {
  'threat-list': 'Blocked — matched your threat list',
  heuristic: 'Flagged — heuristic score',
  page: 'Flagged — page-level signal',
  whitelist: 'Whitelisted',
  clean: 'Clean',
};
