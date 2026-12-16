/**
 * Decides whether a detection deserves an audible alert. Pure (no browser
 * APIs) so it can be unit-tested; the background owns one gate instance.
 *
 * Rules, in order:
 *  - the user has sound turned on;
 *  - the finding is at or above the chosen level (default: high);
 *  - at least ALERT_MIN_GAP_MS since the last alert (bursts become one beep);
 *  - the same finding (key) has not beeped in the last ALERT_REPEAT_MS, so SPA
 *    rescans and repeated clicks on the same link stay quiet.
 */
export const ALERT_MIN_GAP_MS = 3000;
export const ALERT_REPEAT_MS = 60_000;
const LEVELS = ['safe', 'suspicious', 'high', 'critical'];
const MAX_KEYS = 200;

export function levelMeetsThreshold(level, threshold = 'high') {
  const i = LEVELS.indexOf(level);
  return i > 0 && i >= LEVELS.indexOf(threshold);
}

export function createAlertGate() {
  const recent = new Map();
  let lastAt = -Infinity;
  return function allow({ level, key = '' }, settings, now = Date.now()) {
    if (!settings?.soundEnabled) return false;
    if (!levelMeetsThreshold(level, settings.soundLevel)) return false;
    if (now - lastAt < ALERT_MIN_GAP_MS) return false;
    const prev = recent.get(key);
    if (prev !== undefined && now - prev < ALERT_REPEAT_MS) return false;
    lastAt = now;
    recent.delete(key);
    recent.set(key, now);
    if (recent.size > MAX_KEYS) recent.delete(recent.keys().next().value);
    return true;
  };
}
