/**
 * Settings validation. Values arrive from the Options page (or an older
 * stored version) and drive security decisions, so each one is coerced to its
 * expected type and enum; anything unrecognised falls back to the default.
 * Pure, so it is unit-tested.
 */
const ENUMS = {
  sensitivity: ['low', 'medium', 'high'],
  interstitialLevel: ['suspicious', 'high', 'critical'],
  pageBannerLevel: ['suspicious', 'high', 'critical'],
  soundLevel: ['high', 'critical'],
};
const BOOLEANS = ['showBadges', 'showInterstitial', 'showPageBanner', 'historyEnabled', 'soundEnabled'];
const RANGES = { soundVolume: [0, 100] };
const LISTS = ['suspiciousTlds', 'shorteners'];
const LIST_ITEM = /^[a-z0-9.-]{1,253}$/;

export function sanitizeSettings(input, defaults) {
  const s = { ...defaults, ...(input && typeof input === 'object' ? input : {}) };
  const out = { ...s };
  for (const [k, allowed] of Object.entries(ENUMS)) out[k] = allowed.includes(s[k]) ? s[k] : defaults[k];
  for (const k of BOOLEANS) out[k] = typeof s[k] === 'boolean' ? s[k] : defaults[k];
  for (const [k, [lo, hi]] of Object.entries(RANGES)) {
    const n = Number(s[k]);
    out[k] = Number.isFinite(n) ? Math.min(hi, Math.max(lo, Math.round(n))) : defaults[k];
  }
  for (const k of LISTS) {
    out[k] = Array.isArray(s[k])
      ? [...new Set(s[k].map((v) => String(v).trim().toLowerCase().replace(/^\./, '')).filter((v) => LIST_ITEM.test(v)))]
      : defaults[k];
  }
  const r = s.remoteList && typeof s.remoteList === 'object' ? s.remoteList : {};
  const hours = Number(r.intervalHours);
  out.remoteList = {
    enabled: r.enabled === true,
    url: typeof r.url === 'string' ? r.url.trim().slice(0, 2048) : '',
    intervalHours: Number.isFinite(hours) ? Math.min(720, Math.max(1, Math.round(hours))) : defaults.remoteList.intervalHours,
  };
  return out;
}
